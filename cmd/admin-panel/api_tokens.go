package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func tokenApplicationForRequest(r *http.Request) string {
	if r != nil && (strings.HasPrefix(r.URL.Path, "/api/projects/") ||
		strings.HasPrefix(r.URL.Path, "/v1/projects/")) {
		return projectsApplication
	}
	return blogApplication
}

func (s *server) createAPIToken(w http.ResponseWriter, r *http.Request) {
	application := tokenApplicationForRequest(r)
	if application == blogApplication && !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	session, _ := s.sessionFromRequest(r)
	if !s.requestIsHTTPS(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "HTTPS is required to create tokens and client credentials"})
		return
	}
	var req struct {
		Name          string `json:"name"`
		ExpiresInDays *int   `json:"expires_in_days"`
		Readonly      *bool  `json:"readonly"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	readonly := application == projectsApplication
	if req.Readonly != nil {
		readonly = *req.Readonly
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 128 {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "invalid_name")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required and must be at most 128 characters"})
		return
	}
	mounts := []string{}
	if application == blogApplication {
		mounts = append(mounts, blogMount)
	}
	if err := s.requireActiveMounts(mounts); err != nil {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "mount_not_found")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	encodedMounts, err := encodeSecretMounts(mounts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not encode API token mounts"})
		return
	}
	lifetime := apiTokenLifetime
	if req.ExpiresInDays != nil {
		maxDays := int(maxAPITokenLifetime / (24 * time.Hour))
		if *req.ExpiresInDays < 1 || *req.ExpiresInDays > maxDays {
			s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "invalid_expiration")
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "expires_in_days must be between 1 and 365",
			})
			return
		}
		lifetime = time.Duration(*req.ExpiresInDays) * 24 * time.Hour
	}

	tokenBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, tokenBytes); err != nil {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "random_generation_failed")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create API token"})
		return
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256([]byte(token))
	createdAt := time.Now().UTC().Truncate(time.Second)
	expiresAt := createdAt.Add(lifetime)
	tx, err := s.db.Begin()
	if err != nil {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create API token"})
		return
	}
	defer tx.Rollback()

	// Check if mTLS enforcement is enabled in the server settings
	var mtlsSetting string
	if err := tx.QueryRow("SELECT value FROM server_settings WHERE key = 'enforce_mtls'").Scan(&mtlsSetting); err != nil && err != sql.ErrNoRows {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "settings_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read mTLS settings"})
		return
	}
	enforceMTLS := mtlsSetting == "true"
	var nameExists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM api_tokens WHERE application = ? AND name = ?)", application, req.Name).Scan(&nameExists); err != nil {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not check API token name"})
		return
	}
	if nameExists {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "duplicate_name")
		writeJSON(w, http.StatusConflict, map[string]string{"error": "an API token with this name already exists"})
		return
	}
	result, err := tx.Exec(
		"INSERT INTO api_tokens(application, name, token_hash, created_at, expires_at, secret_mounts, created_by, readonly) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		application,
		req.Name,
		hex.EncodeToString(tokenHash[:]),
		createdAt.Unix(),
		expiresAt.Unix(),
		encodedMounts,
		session.username,
		readonly,
	)
	if err != nil {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create API token"})
		return
	}
	id, err := result.LastInsertId()
	if err != nil {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create API token"})
		return
	}
	var issued issuedClientCertificate
	if enforceMTLS {
		issued, err = s.issueClientCertificate(id, expiresAt)
		if err != nil {
			s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "certificate_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not issue client certificate"})
			return
		}
		if err := s.saveClientCertificate(tx, id, issued); err != nil {
			s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "certificate_storage_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save client certificate"})
			return
		}
	}
	if err := tx.Commit(); err != nil {
		s.recordAuditEvent(r, "create_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create API token"})
		return
	}
	s.recordAuditEvent(r, "create_token", "success", s.auditRequestActor(r, "web"), "web", "api-token:"+strconv.FormatInt(id, 10), "")
	response := map[string]any{
		"id":          id,
		"name":        req.Name,
		"token":       token,
		"created_at":  createdAt.UTC().Format(time.RFC3339),
		"expires_at":  expiresAt.UTC().Format(time.RFC3339),
		"mounts":      mounts,
		"readonly":    readonly,
		"application": application,
	}
	if enforceMTLS {
		response["client_certificate"] = issued.Certificate
		response["client_private_key"] = issued.PrivateKey
		response["client_certificate_expires_at"] = issued.ExpiresAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusCreated, response)
}

func (s *server) listAPITokens(w http.ResponseWriter, r *http.Request) {
	application := tokenApplicationForRequest(r)
	if application == blogApplication && !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	query := `
		SELECT tokens.id, tokens.name, tokens.created_at, tokens.expires_at, tokens.revoked_at, tokens.secret_mounts, tokens.readonly,
		       MAX(certificates.not_after)
		FROM api_tokens AS tokens
		LEFT JOIN managed_client_certificates AS certificates
		  ON certificates.token_id = tokens.id AND certificates.revoked_at IS NULL
	`
	query += " WHERE tokens.application = ?"
	args := []any{application}
	query += `
		GROUP BY tokens.id, tokens.name, tokens.created_at, tokens.expires_at, tokens.revoked_at, tokens.secret_mounts, tokens.readonly
		ORDER BY tokens.created_at DESC, tokens.id DESC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list API tokens"})
		return
	}
	defer rows.Close()

	tokens := make([]map[string]any, 0)
	for rows.Next() {
		var id, createdAt, expiresAt int64
		var revokedAt, certificateExpiresAt sql.NullInt64
		var name, encodedMounts string
		var readonly bool
		if err := rows.Scan(&id, &name, &createdAt, &expiresAt, &revokedAt, &encodedMounts, &readonly, &certificateExpiresAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read API tokens"})
			return
		}
		mounts, err := decodeSecretMounts(encodedMounts)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read API token secret mounts"})
			return
		}
		item := map[string]any{
			"id":              id,
			"name":            name,
			"created_at":      time.Unix(createdAt, 0).UTC().Format(time.RFC3339),
			"expires_at":      time.Unix(expiresAt, 0).UTC().Format(time.RFC3339),
			"expired":         expiresAt <= time.Now().Unix(),
			"revoked":         revokedAt.Valid,
			"has_certificate": certificateExpiresAt.Valid && certificateExpiresAt.Int64 > time.Now().Unix(),
			"mounts":          mounts,
			"readonly":        readonly,
		}
		if certificateExpiresAt.Valid {
			item["certificate_expires_at"] = time.Unix(certificateExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
		}
		tokens = append(tokens, item)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list API tokens"})
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (s *server) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	application := tokenApplicationForRequest(r)
	if application == blogApplication && !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		s.recordAuditEvent(r, "revoke_token", "failure", s.auditRequestActor(r, "web"), "web", "api-token", "invalid_token_id")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid token id"})
		return
	}
	resource := "api-token:" + strconv.FormatInt(id, 10)
	tx, err := s.db.Begin()
	if err != nil {
		s.recordAuditEvent(r, "revoke_token", "failure", s.auditRequestActor(r, "web"), "web", resource, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not revoke API token"})
		return
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	result, err := tx.Exec("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND application = ? AND revoked_at IS NULL", now, id, application)
	if err != nil {
		s.recordAuditEvent(r, "revoke_token", "failure", s.auditRequestActor(r, "web"), "web", resource, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not revoke API token"})
		return
	}
	if _, err := tx.Exec(
		"UPDATE managed_client_certificates SET revoked_at = ? WHERE token_id = ? AND revoked_at IS NULL",
		now, id,
	); err != nil {
		s.recordAuditEvent(r, "revoke_token", "failure", s.auditRequestActor(r, "web"), "web", resource, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not revoke API token"})
		return
	}
	affected, err := result.RowsAffected()
	if err != nil || affected != 1 {
		s.recordAuditEvent(r, "revoke_token", "failure", s.auditRequestActor(r, "web"), "web", resource, "active_token_not_found")
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "active API token not found"})
		return
	}
	if err := tx.Commit(); err != nil {
		s.recordAuditEvent(r, "revoke_token", "failure", s.auditRequestActor(r, "web"), "web", resource, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not revoke API token"})
		return
	}
	s.recordAuditEvent(r, "revoke_token", "success", s.auditRequestActor(r, "web"), "web", resource, "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *server) operatorOwnsAPIToken(id int64, username string) (bool, error) {
	var owned bool
	err := s.db.QueryRow(
		"SELECT EXISTS(SELECT 1 FROM api_tokens WHERE id = ? AND created_by = ?)",
		id, username,
	).Scan(&owned)
	return owned, err
}
