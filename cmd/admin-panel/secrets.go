package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

type secretRequest struct {
	Data    map[string]any `json:"data"`
	Options struct {
		CAS *int64 `json:"cas"`
	} `json:"options"`
}

func (s *server) getSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "web", r.URL.Query().Get("mount"), r.PathValue("path")
	if mount == "" {
		mount = "kv"
	}
	if mount == blogMount {
		s.serveNotFound(w, r)
		return
	}
	if !validSecretMount(mount) || !validSecretPath(path) {
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	allowed, err := s.secretMountAllowed(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	path = secretStoragePath(mount, path)
	if r.URL.Query().Get("metadata") == "true" {
		current, createdAt, updatedAt, versions, err := s.secretVersionSummaries(path)
		if err != nil {
			detail := "storage_error"
			status := http.StatusInternalServerError
			message := "could not read secret versions"
			if err == sql.ErrNoRows {
				detail = "not_found"
				status = http.StatusNotFound
				message = "secret not found"
			}
			s.recordAuditEvent(r, "read_metadata", "failure", s.auditRequestActor(r, source), source, path, detail)
			writeJSON(w, status, map[string]string{"error": message})
			return
		}
		s.recordAuditEvent(
			r, "read_metadata", "success", s.auditRequestActor(r, source), source, path,
			fmt.Sprintf("current_version=%d", current),
		)
		writeJSON(w, http.StatusOK, map[string]any{
			"current_version": current,
			"created_at":      createdAt,
			"updated_at":      updatedAt,
			"versions":        versions,
		})
		return
	}
	var requestedVersion *int64
	if versionValue := r.URL.Query().Get("version"); versionValue != "" {
		version, err := strconv.ParseInt(versionValue, 10, 64)
		if err != nil || version < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "version must be a positive integer"})
			return
		}
		requestedVersion = &version
	}
	versionRecord, err := s.readSecretVersion(path, requestedVersion)
	if err != nil {
		version := versionRecord.Version
		if version == 0 && requestedVersion != nil {
			version = *requestedVersion
		}
		if err == sql.ErrNoRows || errors.Is(err, errSecretDeleted) || errors.Is(err, errSecretDestroyed) {
			s.recordAuditEvent(r, "read", "failure", s.auditRequestActor(r, source), source, path, auditVersionDetail("not_found", version))
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "secret not found"})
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
	writeJSON(w, http.StatusOK, map[string]any{"data": data, "version": versionRecord.Version})
}

func (s *server) putSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "web", r.URL.Query().Get("mount"), r.PathValue("path")
	if mount == "" {
		mount = "kv"
	}
	if mount == blogMount {
		s.serveNotFound(w, r)
		return
	}
	if !validSecretMount(mount) || !validSecretPath(path) {
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	allowed, err := s.secretMountAllowed(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "update", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	path = secretStoragePath(mount, path)
	action := "create"
	var currentVersion int64
	if err := s.secretsDB.QueryRow("SELECT current_version FROM secrets WHERE path = ?", path).Scan(&currentVersion); err == nil {
		action = "update"
	} else if err != sql.ErrNoRows {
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
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid secret data"})
		return
	}
	encrypted, err := s.encryptSecret(plaintext)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	version, created, err := s.writeSecretVersion(path, encrypted, s.auditRequestActor(r, source), req.Options.CAS)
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
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not store secret"})
		return
	}
	if created {
		action = "create"
	}
	s.recordAuditEvent(r, action, "success", s.auditRequestActor(r, source), source, path, auditVersionDetail("", version))
	writeJSON(w, http.StatusOK, map[string]any{"path": path, "version": version})
}

func (s *server) deleteSecret(w http.ResponseWriter, r *http.Request) {
	source, mount, path := "web", r.URL.Query().Get("mount"), r.PathValue("path")
	if mount == "" {
		mount = "kv"
	}
	if mount == blogMount {
		s.serveNotFound(w, r)
		return
	}
	if !validSecretMount(mount) || !validSecretPath(path) {
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	allowed, err := s.secretMountAllowed(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "delete", "failure", s.auditRequestActor(r, source), source, secretStoragePath(mount, path), "scope_denied")
		denySecretScope(w)
		return
	}
	path = secretStoragePath(mount, path)
	version, found, err := s.softDeleteCurrentSecret(path)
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
	writeJSON(w, http.StatusOK, map[string]string{"path": path})
}

func (s *server) listSecrets(w http.ResponseWriter, r *http.Request) {
	mount := r.URL.Query().Get("mount")
	if mount == "" {
		mount = "kv"
	}
	if mount == blogMount {
		s.serveNotFound(w, r)
		return
	}
	if !validSecretMount(mount) {
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	if access.empty() {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, "web"), "web", "*", "scope_denied")
		denySecretScope(w)
		return
	}
	allowed, err := s.secretMountAllowed(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, "web"), "web", mount, "scope_denied")
		denySecretScope(w)
		return
	}
	rows, err := s.visibleSecretPaths(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secrets"})
		return
	}
	defer rows.Close()
	paths := []string{}
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read secrets"})
			return
		}
		paths = append(paths, path)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secrets"})
		return
	}
	s.recordAuditEvent(r, "list", "success", s.auditRequestActor(r, "web"), "web", mount, "")
	writeJSON(w, http.StatusOK, paths)
}

func validSecretPath(path string) bool {
	segments := strings.Split(path, "/")
	if len(segments) == 0 {
		return false
	}
	for _, segment := range segments {
		if len(segment) < 1 || len(segment) > 127 {
			return false
		}
		for _, char := range segment {
			if (char < 'a' || char > 'z') &&
				(char < 'A' || char > 'Z') &&
				(char < '0' || char > '9') &&
				char != '-' {
				return false
			}
		}
	}
	return true
}

func writeInvalidSecretPath(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, map[string]string{
		"error": "invalid secret path: each segment must be 1-127 characters and contain only letters, numbers, or hyphens",
	})
}

func (s *server) browseSecrets(w http.ResponseWriter, r *http.Request) {
	mount := r.URL.Query().Get("mount")
	if mount == "" {
		mount = "kv"
	}
	if mount == blogMount {
		s.serveNotFound(w, r)
		return
	}
	if !validSecretMount(mount) {
		writeInvalidSecretPath(w)
		return
	}
	access, ok := s.webSecretAccessForRequest(w, r)
	if !ok {
		return
	}
	if access.empty() {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, "web"), "web", "*", "scope_denied")
		denySecretScope(w)
		return
	}

	allowed, err := s.secretMountAllowed(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify secret access"})
		return
	}
	if !allowed {
		s.recordAuditEvent(r, "list", "failure", s.auditRequestActor(r, "web"), "web", mount, "scope_denied")
		denySecretScope(w)
		return
	}
	rows, err := s.visibleSecretPaths(access, mount)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secrets"})
		return
	}
	defer rows.Close()

	groupCounts := make(map[string]int)
	groupPaths := make(map[string][]string)
	allPaths := make([]string, 0)
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read secrets"})
			return
		}
		group := secretGroup(path)
		groupCounts[group]++
		groupPaths[group] = append(groupPaths[group], path)
		allPaths = append(allPaths, path)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list secrets"})
		return
	}

	groups := make([]map[string]any, 0, len(groupCounts))
	groupNames := make([]string, 0, len(groupCounts))
	for group := range groupCounts {
		groupNames = append(groupNames, group)
	}
	sort.Strings(groupNames)
	for _, group := range groupNames {
		groups = append(groups, map[string]any{"name": group, "count": groupCounts[group]})
	}

	all := r.URL.Query().Get("all") == "true"
	selected := strings.TrimSpace(r.URL.Query().Get("group"))
	if all {
		selected = ""
	} else if selected == "" && len(groupNames) > 0 {
		selected = groupNames[0]
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || (limit != 10 && limit != 20 && limit != 50 && limit != 100) {
		limit = 20
	}
	offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
	if err != nil || offset < 0 {
		offset = 0
	}
	var paths []string
	if all {
		paths = allPaths
	} else {
		var groupExists bool
		paths, groupExists = groupPaths[selected]
		if selected != "" && (!groupExists || !strings.Contains(selected, "/")) {
			if !validSecretPath(selected) {
				writeInvalidSecretPath(w)
				return
			}
			paths = make([]string, 0)
			for _, path := range allPaths {
				if path == selected || strings.HasPrefix(path, selected+"/") {
					paths = append(paths, path)
				}
			}
		}
	}
	total := len(paths)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	pagedPaths := append([]string{}, paths[offset:end]...)

	writeJSON(w, http.StatusOK, map[string]any{
		"mount":  mount,
		"groups": groups,
		"group":  selected,
		"paths":  pagedPaths,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

func secretGroup(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 {
		return parts[0]
	}
	return strings.Join(parts[:2], "/")
}
