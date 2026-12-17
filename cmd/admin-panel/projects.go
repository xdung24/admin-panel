package main

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"admin-panel/internal/projects"
)

const projectsApplication = "projects"

func initializeProjects(db *sql.DB) error {
	if err := projects.Initialize(db); err != nil {
		return err
	}
	if _, err := db.Exec(`INSERT OR IGNORE INTO applications(id, display_name, secret_mount)
		VALUES ('projects', 'Projects', 'projects')`); err != nil {
		return fmt.Errorf("register projects application: %w", err)
	}
	return nil
}

func (s *server) projectCRUD(w http.ResponseWriter, r *http.Request) {
	handler, err := projects.NewHandler(projects.Dependencies{
		DB:           func() *sql.DB { return s.db },
		Authenticate: s.projectPrincipal,
		Audit:        s.recordAuditEvent,
	})
	if err != nil {
		log.Print("ERROR: could not configure projects handler")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load projects"})
		return
	}
	handler.ServeHTTP(w, r)
}

func (s *server) projectPrincipal(r *http.Request) (projects.Principal, error) {
	principal := projects.Principal{Source: "web"}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		principal.Source = "api"
	}
	principal.Actor = s.auditRequestActor(r, principal.Source)
	if principal.Source == "web" {
		session, ok := s.sessionFromRequest(r)
		if !ok {
			return principal, projects.ErrUnauthenticated
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			scheme := "http"
			if s.requestIsHTTPS(r) {
				scheme = "https"
			}
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" ||
				(r.Header.Get("Origin") != "" && r.Header.Get("Origin") != scheme+"://"+r.Host) {
				return principal, projects.ErrForbidden
			}
		}
		principal.Username, principal.Role = session.username, session.role
		return principal, nil
	}
	var tokenID int64
	if err := s.lookupActiveAPITokenForRequest(r, apiTokenFromRequest(r), &tokenID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return principal, projects.ErrUnauthenticated
		}
		return principal, err
	}
	enforced, err := s.mtlsSettingsForRequest(r)
	if err != nil {
		return principal, err
	}
	if enforced {
		certificateID, ok := s.certificateTokenID(r)
		if !ok || certificateID != tokenID {
			return principal, projects.ErrUnauthenticated
		}
	}
	err = s.db.QueryRowContext(r.Context(), `
		SELECT accounts.username, accounts.role, api_tokens.readonly
		FROM api_tokens JOIN accounts ON accounts.username = api_tokens.created_by
		WHERE api_tokens.id = ? AND api_tokens.application = ?
		  AND accounts.role = 'admin' AND accounts.locked = 0`,
		tokenID, projectsApplication,
	).Scan(&principal.Username, &principal.Role, &principal.Readonly)
	if errors.Is(err, sql.ErrNoRows) {
		return principal, projects.ErrUnauthenticated
	}
	return principal, err
}

func (s *server) serveProjects(w http.ResponseWriter, r *http.Request) {
	if s.adminName == "" {
		http.Redirect(w, r, "/setup.html", http.StatusSeeOther)
		return
	}
	session, ok := s.sessionFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/login.html", http.StatusSeeOther)
		return
	}
	if session.role != "admin" && session.role != "operator" {
		http.Error(w, "permission denied", http.StatusForbidden)
		return
	}
	allowOperatorAudit := false
	if session.role == "operator" {
		var err error
		allowOperatorAudit, err = s.operatorAuditEnabled()
		if err != nil {
			log.Print("ERROR: could not read operator audit setting for projects page")
			http.Error(w, "could not verify audit access", http.StatusInternalServerError)
			return
		}
	}
	if err := projects.RenderPage(w, projects.PageOptions{
		AppName: s.displayName(), IsAdmin: session.role == "admin",
		HasOperators: s.operatorDB != nil, HasBackup: s.backupEnabled, HasBlog: s.blogEnabled,
		AllowOperatorAudit: allowOperatorAudit, Timezone: sessionTimezone(session),
	}); err != nil {
		log.Print("ERROR: could not render projects page")
		http.Error(w, "could not render projects page", http.StatusInternalServerError)
	}
}
