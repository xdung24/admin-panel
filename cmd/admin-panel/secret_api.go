package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (s *server) getKVSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "api", r.PathValue("mount"), r.PathValue("path")
	if !validSecretMount(mount) || !validSecretPath(mount+"/"+path) {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, "invalid_secret_path")
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.apiSecretAccessForRequest(w, r)
	if !ok {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, "unauthorized")
		return
	}
	allowed, err := s.secretMountAllowedForRequest(r, access, mount)
	if err != nil {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, "scope_lookup_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	path = secretStoragePath(mount, path)
	var requestedVersion *int64
	if versionValue := r.URL.Query().Get("version"); versionValue != "" {
		version, err := strconv.ParseInt(versionValue, 10, 64)
		if err != nil || version < 1 {
			s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, "invalid_version")
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "version must be a positive integer"})
			return
		}
		requestedVersion = &version
	}
	versionRecord, err := measureDBQuery(r, func() (secretVersionRecord, error) {
		return s.readSecretVersion(path, requestedVersion)
	})
	if err != nil {
		version := versionRecord.Version
		if version == 0 && requestedVersion != nil {
			version = *requestedVersion
		}
		if err == sql.ErrNoRows || errors.Is(err, errSecretDeleted) || errors.Is(err, errSecretDestroyed) {
			s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("not_found", version))
			writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"secret not found"}})
		} else {
			s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("storage_error", version))
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read secret"})
		}
		return
	}
	plaintext, err := s.decryptSecret(versionRecord.Data.String)
	if err != nil {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("storage_error", versionRecord.Version))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored secret"})
		return
	}
	var data map[string]any
	if err := json.Unmarshal(plaintext, &data); err != nil {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("storage_error", versionRecord.Version))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored secret"})
		return
	}
	s.recordAuditEvent(r, "read", "success", s.auditRequestActor(r, source), source, path, auditVersionDetail("", versionRecord.Version))
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"data": data,
		"metadata": map[string]any{
			"version":      versionRecord.Version,
			"created_time": time.Unix(versionRecord.CreatedAt, 0).UTC().Format(time.RFC3339),
			"destroyed":    versionRecord.DestroyedAt.Valid,
		},
	}})
}

func (s *server) putKVSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "api", r.PathValue("mount"), r.PathValue("path")
	if !validSecretMount(mount) || !validSecretPath(mount+"/"+path) {
		s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, path, "invalid_secret_path")
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.apiSecretAccessForRequest(w, r)
	if !ok {
		s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, path, "unauthorized")
		return
	}
	allowed, err := s.secretMountAllowedForRequest(r, access, mount)
	if err != nil {
		s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, path, "scope_lookup_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	if !s.requireWritableAPIAccess(w, r, access, "update", path) {
		return
	}
	path = secretStoragePath(mount, path)
	action := "create"
	var currentVersion int64
	_, currentVersionErr := measureDBQuery(r, func() (struct{}, error) {
		return struct{}{}, s.secretsDB.QueryRow("SELECT current_version FROM secrets WHERE path = ?", path).Scan(&currentVersion)
	})
	if currentVersionErr == nil {
		action = "update"
	} else if currentVersionErr != sql.ErrNoRows {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	var req secretRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Data == nil {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid secret data"})
		return
	}
	if req.Options.CAS != nil && *req.Options.CAS < 0 {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "compare-and-set version must not be negative"})
		return
	}
	plaintext, err := json.Marshal(req.Data)
	if err != nil {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "invalid_request")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid secret data"})
		return
	}
	encrypted, err := s.encryptSecret(plaintext)
	if err != nil {
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	version, created, err := s.writeSecretVersionForRequest(r, path, encrypted, s.auditRequestActor(r, source), req.Options.CAS)
	if err != nil {
		if errors.Is(err, errSecretCASMismatch) {
			detail := "cas_mismatch"
			if req.Options.CAS != nil {
				detail += fmt.Sprintf(";expected_version=%d", *req.Options.CAS)
			}
			if currentVersion > 0 {
				detail += fmt.Sprintf(";current_version=%d", currentVersion)
			}
			s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, detail)
			writeJSON(w, http.StatusConflict, map[string]string{"error": "secret version changed; read the latest version and retry"})
			return
		}
		s.recordAuditEvent(r, action, "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	if created {
		action = "create"
	}
	s.recordAuditEvent(r, action, "success", s.auditRequestActor(r, source), source, path, auditVersionDetail("", version))
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"version": version}})
}

func (s *server) deleteKVSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "api", r.PathValue("mount"), r.PathValue("path")
	if !validSecretMount(mount) || !validSecretPath(mount+"/"+path) {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, path, "invalid_secret_path")
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.apiSecretAccessForRequest(w, r)
	if !ok {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, path, "unauthorized")
		return
	}
	allowed, err := s.secretMountAllowedForRequest(r, access, mount)
	if err != nil {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, path, "scope_lookup_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	if !s.requireWritableAPIAccess(w, r, access, "delete", path) {
		return
	}
	path = secretStoragePath(mount, path)
	version, found, err := s.softDeleteCurrentSecretForRequest(r, path)
	if err != nil {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete secret"})
		return
	}
	detail := "no_current_version"
	if found {
		detail = auditVersionDetail("", version)
	}
	s.recordAuditEvent(r, "delete", "success", s.auditRequestActor(r, source), source, path, detail)
	writeJSON(w, http.StatusNoContent, nil)
}

func (s *server) listKVMetadata(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "api", r.PathValue("mount"), r.PathValue("path")
	if !validSecretMount(mount) || (path != "" && !validSecretPath(path)) {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "invalid_secret_path")
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.apiSecretAccessForRequest(w, r)
	if !ok {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "unauthorized")
		return
	}
	allowed, err := s.secretMountAllowedForRequest(r, access, mount)
	if err != nil {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "scope_lookup_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	prefix := ""
	if path != "" {
		prefix = path + "/"
	}
	storagePrefix := mount + "/" + prefix
	rows, err := trackDBRowsNamed(r, "metadata_listing", func() (*sql.Rows, error) {
		return s.secretsDB.Query(`
			SELECT child_key
			FROM secret_listing
			WHERE parent_path = ?
			ORDER BY child_key`, strings.TrimSuffix(storagePrefix, "/"))
	})
	if err != nil {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secret metadata"})
		return
	}
	rowsOpen := true
	closeRows := func() {
		if rowsOpen {
			_ = rows.Close()
			rowsOpen = false
		}
	}
	defer closeRows()
	keys := make([]string, 0)
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			closeRows()
			s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read secret metadata"})
			return
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		closeRows()
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, source), source, path, "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secret metadata"})
		return
	}
	closeRows()
	s.recordAuditEvent(r, "list", "success", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "")
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"keys": keys}})
}
