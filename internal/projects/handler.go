package projects

import (
	"bytes"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
)

type Dependencies struct {
	DB           func() *sql.DB
	Authenticate func(*http.Request) (Principal, error)
	Audit        func(*http.Request, string, string, string, string, string, string)
}

type Handler struct {
	deps Dependencies
}

func NewHandler(deps Dependencies) (*Handler, error) {
	if deps.DB == nil || deps.Authenticate == nil || deps.Audit == nil {
		return nil, errors.New("projects requires database, authentication, and audit dependencies")
	}
	return &Handler{deps: deps}, nil
}

//go:embed index.html
var page string

var pageTemplate = template.Must(template.New("projects").Parse(page))

type PageOptions struct {
	AppName            string
	IsAdmin            bool
	HasOperators       bool
	HasBackup          bool
	HasBlog            bool
	AllowOperatorAudit bool
	Timezone           string
}

func RenderPage(w http.ResponseWriter, options PageOptions) error {
	var output bytes.Buffer
	if err := pageTemplate.Execute(&output, options); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, err := output.WriteTo(w)
	return err
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	principal, err := h.deps.Authenticate(r)
	action := map[string]string{"GET": "read", "POST": "create", "PUT": "update", "DELETE": "delete"}[r.Method]
	if action == "" {
		w.Header().Set("Allow", "GET, POST, PUT, DELETE")
		h.fail(w, r, principal, "request", http.StatusMethodNotAllowed, "method not allowed", "invalid_method")
		return
	}
	if err != nil {
		status, message := http.StatusInternalServerError, "could not verify project access"
		switch {
		case errors.Is(err, ErrUnauthenticated):
			status, message = http.StatusUnauthorized, err.Error()
		case errors.Is(err, ErrForbidden):
			status, message = http.StatusForbidden, err.Error()
		default:
			log.Print("ERROR: projects authentication lookup failed")
		}
		h.fail(w, r, principal, action, status, message, "access_denied")
		return
	}
	if principal.Username == "" || (principal.Role != "admin" && principal.Role != "operator") ||
		(principal.Readonly && r.Method != http.MethodGet) {
		h.fail(w, r, principal, action, http.StatusForbidden, "permission denied", "permission_denied")
		return
	}
	db := h.deps.DB()
	if db == nil {
		h.fail(w, r, principal, action, http.StatusServiceUnavailable, "project database unavailable", "storage_error")
		return
	}
	rawID := r.PathValue("id")
	var id int64
	if rawID != "" {
		id, err = strconv.ParseInt(rawID, 10, 64)
		if err != nil || id < 1 {
			h.fail(w, r, principal, action, http.StatusBadRequest, "id must be a positive integer", "invalid_id")
			return
		}
	}
	status := http.StatusOK
	var response any
	switch r.Method {
	case http.MethodGet:
		if id == 0 {
			limit, limitErr := pageNumber(r, "limit", 20, 100)
			offset, offsetErr := pageNumber(r, "offset", 0, 1000000)
			if limitErr != nil || offsetErr != nil {
				h.fail(w, r, principal, action, http.StatusBadRequest,
					"limit must be 1-100 and offset must be 0-1000000", "invalid_pagination")
				return
			}
			var items []Project
			items, err = list(r.Context(), db, principal, limit, offset)
			response = map[string]any{"items": items, "limit": limit, "offset": offset}
			action = "list"
		} else {
			response, err = get(r.Context(), db, principal, id)
		}
	case http.MethodPost, http.MethodPut:
		var input Input
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		decodeErr := decoder.Decode(&input)
		var extra any
		if decodeErr != nil || decoder.Decode(&extra) != io.EOF {
			h.fail(w, r, principal, action, http.StatusBadRequest, "expected one JSON object with only name, description, status, and version", "invalid_request")
			return
		}
		if err := input.Validate(); err != nil {
			h.fail(w, r, principal, action, http.StatusBadRequest, err.Error(), "validation_failed")
			return
		}
		if r.Method == http.MethodPost {
			if id != 0 || input.Version != 0 {
				h.fail(w, r, principal, action, http.StatusBadRequest, "create requires no id or version", "invalid_request")
				return
			}
			var project Project
			project, err = create(r.Context(), db, principal, input)
			response, id, status = project, project.ID, http.StatusCreated
		} else {
			if id == 0 || input.Version < 1 {
				h.fail(w, r, principal, action, http.StatusBadRequest, "update requires an id and positive version", "invalid_version")
				return
			}
			response, err = update(r.Context(), db, principal, id, input)
		}
	case http.MethodDelete:
		version, parseErr := strconv.ParseInt(r.URL.Query().Get("version"), 10, 64)
		if id == 0 || parseErr != nil || version < 1 {
			h.fail(w, r, principal, action, http.StatusBadRequest, "delete requires an id and positive version query parameter", "invalid_version")
			return
		}
		err = remove(r.Context(), db, principal, id, version)
		status = http.StatusNoContent
	}
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			h.fail(w, r, principal, action, http.StatusNotFound, ErrNotFound.Error(), "not_found")
		case errors.Is(err, ErrConflict):
			h.fail(w, r, principal, action, http.StatusConflict, ErrConflict.Error(), "version_conflict")
		default:
			log.Print("ERROR: projects database operation failed")
			h.fail(w, r, principal, action, http.StatusInternalServerError, "could not complete project operation", "storage_error")
		}
		return
	}
	resource := "projects"
	if id > 0 {
		resource += "/" + strconv.FormatInt(id, 10)
	}
	h.deps.Audit(r, "project_"+action, "success", principal.Actor, principal.Source, resource, "")
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	writeJSON(w, status, response)
}

func pageNumber(r *http.Request, name string, fallback, max int) (int, error) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 || value > max || (name == "limit" && value == 0) {
		return 0, errors.New("invalid pagination")
	}
	return value, nil
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, principal Principal, action string, status int, message, detail string) {
	source := principal.Source
	if source == "" {
		source = "web"
		if strings.HasPrefix(r.URL.Path, "/api/") {
			source = "api"
		}
	}
	h.deps.Audit(r, "project_"+action, "failure", principal.Actor, source, "projects", detail)
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Print("ERROR: could not write projects response")
	}
}
