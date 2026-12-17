package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (s *server) recordAuditEvent(r *http.Request, action, outcome, actor, source, resource, detail string) {
	if s.auditStore == nil {
		return
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "unknown"
	}
	if len(actor) > 128 {
		actor = actor[:128]
	}
	if len(resource) > 1024 {
		resource = resource[:1024]
	}
	if len(detail) > 1024 {
		detail = detail[:1024]
	}
	err := s.auditStore.recordForRequest(r, time.Now().UTC().Unix(), action, outcome, actor, s.clientIP(r), source, resource, detail)
	if err != nil {
		log.Printf("WARNING: could not write audit event %s/%s: %v", action, outcome, err)
	}
}

func (s *server) auditRequestActor(r *http.Request, source string) string {
	if source == "web" {
		if cookie, err := r.Cookie("vault_session"); err == nil {
			s.mu.Lock()
			session, ok := s.sessions[cookie.Value]
			s.mu.Unlock()
			if ok {
				return session.username
			}
		}
		if session, ok := s.sessionFromRequest(r); ok {
			return session.username
		}
		return "anonymous"
	}
	token := r.Header.Get("X-Vault-Token")
	if token == "" {
		token = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	if token == "" {
		return "anonymous"
	}
	sum := sha256.Sum256([]byte(token))
	return "api-token:" + hex.EncodeToString(sum[:6])
}

func (s *server) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	if !s.requireOperatorAudit(w, r) {
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}

	year := time.Now().UTC().Year()
	if rawYear := strings.TrimSpace(r.URL.Query().Get("year")); rawYear != "" {
		parsedYear, err := strconv.Atoi(rawYear)
		if err != nil || parsedYear < 1970 || parsedYear > 9999 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid year"})
			return
		}
		year = parsedYear
	}
	years, err := s.auditStore.AvailableYears()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list audit years"})
		return
	}
	yearExists := false
	for _, availableYear := range years {
		if availableYear == year {
			yearExists = true
			break
		}
	}
	if !yearExists {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no audit database for selected year"})
		return
	}

	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
	if err != nil || offset < 0 {
		offset = 0
	}

	conditions := []string{"1 = 1"}
	args := make([]any, 0)
	addFilter := func(column, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		conditions = append(conditions, column+" = ?")
		args = append(args, value)
	}
	addFilter("action", r.URL.Query().Get("action"))
	addFilter("outcome", r.URL.Query().Get("outcome"))
	addFilter("actor", r.URL.Query().Get("actor"))
	addFilter("source", r.URL.Query().Get("source"))
	if !access.unrestricted {
		scopeFilter, scopeArgs := auditResourceScopeFilter(access, s.auditRequestActor(r, "web"))
		conditions = append(conditions, scopeFilter)
		args = append(args, scopeArgs...)
	}

	if search := strings.TrimSpace(r.URL.Query().Get("q")); search != "" {
		conditions = append(conditions, "(actor LIKE ? OR resource LIKE ? OR detail LIKE ?)")
		pattern := "%" + search + "%"
		args = append(args, pattern, pattern, pattern)
	}
	if from, ok := parseAuditDate(r.URL.Query().Get("from")); ok {
		if from.UTC().Year() != year {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from date must be in selected year"})
			return
		}
		conditions = append(conditions, "created_at >= ?")
		args = append(args, from.Unix())
	} else if strings.TrimSpace(r.URL.Query().Get("from")) != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid from date"})
		return
	}
	if to, ok := parseAuditDate(r.URL.Query().Get("to")); ok {
		if to.UTC().Year() != year {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "to date must be in selected year"})
			return
		}
		conditions = append(conditions, "created_at < ?")
		args = append(args, to.Add(24*time.Hour).Unix())
	} else if strings.TrimSpace(r.URL.Query().Get("to")) != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid to date"})
		return
	}

	where := strings.Join(conditions, " AND ")
	var result map[string]any
	err = s.auditStore.withYear(year, func(db *sql.DB) error {
		var queryErr error
		result, queryErr = queryAuditEvents(db, year, where, args, limit, offset)
		return queryErr
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not query selected audit year"})
		return
	}
	session, _ := s.sessionFromRequest(r)
	if err := s.addAuditTokenNames(result, session.username, access.unrestricted); err != nil {
		log.Printf("ERROR: could not resolve audit token names: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not resolve audit token names"})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *server) addAuditTokenNames(result map[string]any, actor string, unrestricted bool) error {
	events, ok := result["events"].([]map[string]any)
	if !ok {
		return nil
	}
	namesByID := make(map[string]string)
	namesByFingerprint := make(map[string]string)
	rows, err := s.db.Query(`
		SELECT id, name, token_hash
		FROM api_tokens
		WHERE (? = 1 OR COALESCE(created_by, '') = ?)`, unrestricted, actor)
	if err != nil {
		return fmt.Errorf("list API token metadata: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, hash string
		if err := rows.Scan(&id, &name, &hash); err != nil {
			return fmt.Errorf("read API token metadata: %w", err)
		}
		namesByID[id] = name
		if len(hash) >= 12 {
			namesByFingerprint[hash[:12]] = name
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read API token metadata: %w", err)
	}
	for _, event := range events {
		resource, _ := event["resource"].(string)
		eventActor, _ := event["actor"].(string)
		name := ""
		if strings.HasPrefix(resource, "api-token:") {
			name = namesByID[strings.TrimPrefix(resource, "api-token:")]
		}
		if name == "" && strings.HasPrefix(eventActor, "api-token:") {
			name = namesByFingerprint[strings.TrimPrefix(eventActor, "api-token:")]
		}
		if name != "" {
			event["token_name"] = name
		}
	}
	return nil
}

func queryAuditEvents(db *sql.DB, year int, where string, args []any, limit, offset int) (map[string]any, error) {
	var total int
	if err := db.QueryRow("SELECT COUNT(*) FROM audit_events WHERE "+where, args...).Scan(&total); err != nil {
		return nil, fmt.Errorf("count audit events: %w", err)
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := db.Query(`
		SELECT id, created_at, action, outcome, actor, client_ip, source, resource, detail
		FROM audit_events
		WHERE `+where+`
		ORDER BY created_at DESC, id DESC
		LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()

	events := make([]map[string]any, 0)
	for rows.Next() {
		var id, createdAt int64
		var action, outcome, actor, clientIP, source, resource, detail string
		if err := rows.Scan(&id, &createdAt, &action, &outcome, &actor, &clientIP, &source, &resource, &detail); err != nil {
			return nil, fmt.Errorf("read audit event: %w", err)
		}
		events = append(events, map[string]any{
			"id":         id,
			"created_at": time.Unix(createdAt, 0).UTC().Format(time.RFC3339),
			"action":     action,
			"outcome":    outcome,
			"actor":      actor,
			"client_ip":  clientIP,
			"source":     source,
			"resource":   resource,
			"detail":     detail,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read audit events: %w", err)
	}
	return map[string]any{
		"year":   year,
		"events": events,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	}, nil
}

func auditResourceScopeFilter(access secretMountAccess, actor string) (string, []any) {
	if access.unrestricted {
		return "", nil
	}
	return `(
		EXISTS (
			SELECT 1
			FROM json_each(?) AS scope
			WHERE audit_events.resource = scope.value
			   OR substr(audit_events.resource, 1, length(scope.value) + 1) = scope.value || '/'
			   OR substr(scope.value, 1, length(audit_events.resource) + 1) = audit_events.resource || '/'
		)
		OR (
			audit_events.action = 'list'
			AND audit_events.source = 'api'
			AND audit_events.resource = ''
		)
		OR (
			audit_events.action = 'list'
			AND audit_events.source = 'web'
			AND audit_events.resource = '*'
			AND audit_events.actor = ?
		)
	)`, []any{access.encoded, actor}
}

func (s *server) listAuditYears(w http.ResponseWriter, r *http.Request) {
	if !s.requireOperatorAudit(w, r) {
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	years, err := s.auditStore.AvailableYears()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list audit years"})
		return
	}
	if !access.unrestricted {
		filter, args := auditResourceScopeFilter(access, s.auditRequestActor(r, "web"))
		visibleYears := make([]int, 0, len(years))
		for _, year := range years {
			hasEvents := false
			if err := s.auditStore.withYear(year, func(db *sql.DB) error {
				return db.QueryRow("SELECT EXISTS (SELECT 1 FROM audit_events WHERE "+filter+")", args...).Scan(&hasEvents)
			}); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not query audit years"})
				return
			}
			if hasEvents {
				visibleYears = append(visibleYears, year)
			}
		}
		if len(visibleYears) == 0 {
			visibleYears = append(visibleYears, time.Now().UTC().Year())
		}
		years = visibleYears
	}
	writeJSON(w, http.StatusOK, map[string]any{"years": years})
}

func (s *server) requireOperatorAudit(w http.ResponseWriter, r *http.Request) bool {
	session, ok := s.sessionFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	if session.role != "operator" {
		return true
	}
	enabled, err := s.operatorAuditEnabled()
	if err != nil {
		log.Printf("ERROR: could not read operator audit setting: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify audit access"})
		return false
	}
	if !enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "operator audit access is disabled"})
		return false
	}
	return true
}

func parseAuditDate(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	parsed, err := time.Parse("2006-01-02", value)
	return parsed, err == nil
}
