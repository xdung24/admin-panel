package main

import (
	"bytes"
	"embed"
	"html/template"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"admin-panel/internal/backup"
	"admin-panel/internal/blog"
	"admin-panel/internal/operator"
	timezonecatalog "admin-panel/internal/timezone"
)

//go:embed *.gohtml public
var embeddedFiles embed.FS

var configuredAppName atomic.Value

func init() {
	configuredAppName.Store("Admin Panel")
}

func currentConfiguredAppName() string {
	return configuredAppName.Load().(string)
}

var pageTemplate = template.Must(template.New("admin").Funcs(template.FuncMap{
	"appName": currentConfiguredAppName,
}).ParseFS(embeddedFiles, "*.gohtml"))

func serveEmbeddedAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := embeddedFiles.ReadFile("public/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(data)
	}
}

func (s *server) serveHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		if r.Method == http.MethodGet {
			if postType, year, month, day, slug, ok := parsePublicBlogPath(r.URL.Path); ok {
				r.SetPathValue("postType", postType)
				r.SetPathValue("year", year)
				r.SetPathValue("month", month)
				r.SetPathValue("day", day)
				r.SetPathValue("slug", slug)
				s.servePublicBlogPost(w, r)
				return
			}
		}
		s.serveNotFound(w, r)
		return
	}
	destination := "/projects.html"
	if s.adminName == "" {
		destination = "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
	} else if !s.authorizedWeb(r) {
		destination = "/login.html"
	}
	s.renderPage(w, "index.gohtml", http.StatusOK, map[string]string{"Destination": destination})
}

func (s *server) serveSetup(w http.ResponseWriter, r *http.Request) {
	if s.adminName != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if s.setupLocked() {
		s.serveLocked(w, r)
		return
	}
	s.renderPage(w, "setup.gohtml", http.StatusOK, map[string]bool{"ACMEAvailable": s.acmeAvailable})
}

func (s *server) serveLogin(w http.ResponseWriter, r *http.Request) {
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	if s.authorizedWeb(r) {
		http.Redirect(w, r, "/projects.html", http.StatusSeeOther)
		return
	}
	autoBlockLoginIPEnabled, err := s.autoBlockLoginIPEnabled()
	if err != nil {
		log.Printf("ERROR: could not read automatic login IP blocking setting: %v", err)
		http.Error(w, "could not load login page", http.StatusInternalServerError)
		return
	}
	s.renderPage(w, "login.gohtml", http.StatusOK, map[string]bool{
		"AutoBlockLoginIPEnabled": autoBlockLoginIPEnabled,
	})
}

func (s *server) serveSecrets(w http.ResponseWriter, r *http.Request) {
	s.serveProtectedPage(w, r, "secret.gohtml")
}

func (s *server) serveSecretBrowser(w http.ResponseWriter, r *http.Request) {
	s.serveProtectedPage(w, r, "secrets.gohtml")
}

func (s *server) serveBlogTokens(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	enforceMTLS, err := s.mtlsSettings()
	if err != nil {
		http.Error(w, "could not read mTLS settings", http.StatusInternalServerError)
		return
	}
	if err := s.blogHandler.RenderTokensPage(w, blog.PageOptions{
		AppName:      s.displayName(),
		HasOperators: s.operatorDB != nil,
		HasBackup:    s.backupEnabled,
		EnforceMTLS:  enforceMTLS,
	}); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}

func (s *server) serveAudit(w http.ResponseWriter, r *http.Request) {
	s.serveProtectedPage(w, r, "audit.gohtml")
}

func (s *server) serveBlog(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	session, ok := s.sessionFromRequest(r)
	if !ok {
		s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
		return
	}
	if session.role != "admin" {
		http.Error(w, "administrator access required", http.StatusForbidden)
		return
	}
	if err := s.blogHandler.RenderPage(w, blog.PageOptions{
		AppName:        s.displayName(),
		HasOperators:   s.operatorDB != nil,
		HasBackup:      s.backupEnabled,
		Timezone:       sessionTimezone(session),
		MailConfigured: s.blogMailer != nil,
	}); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}

func (s *server) serveAccount(w http.ResponseWriter, r *http.Request) {
	s.serveProtectedPage(w, r, "account.gohtml")
}

func redirectSecurityPage(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/security.html", http.StatusMovedPermanently)
}

func (s *server) serveSecurity(w http.ResponseWriter, r *http.Request) {
	s.serveAdminProtectedPage(w, r, "security.gohtml")
}

func (s *server) serveBackup(w http.ResponseWriter, r *http.Request) {
	if !s.backupEnabled {
		s.serveNotFound(w, r)
		return
	}
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	session, ok := s.sessionFromRequest(r)
	if !ok {
		s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
		return
	}
	if session.role != "admin" {
		http.Error(w, "administrator access required", http.StatusForbidden)
		return
	}
	var output bytes.Buffer
	if err := backup.RenderPageWithBrandAndBlog(&output, s.operatorDB != nil, s.displayName(), s.blogEnabled); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = output.WriteTo(w)
}

func (s *server) serveOperators(w http.ResponseWriter, r *http.Request) {
	if s.operatorDB == nil {
		s.serveNotFound(w, r)
		return
	}
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	session, ok := s.sessionFromRequest(r)
	if !ok {
		s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
		return
	}
	if session.role != "admin" {
		http.Error(w, "administrator access required", http.StatusForbidden)
		return
	}
	var output bytes.Buffer
	if err := operator.RenderPageWithBrandAndBlog(&output, s.backupEnabled, s.displayName(), s.blogEnabled); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = output.WriteTo(w)
}

func (s *server) serveMounts(w http.ResponseWriter, r *http.Request) {
	s.serveAdminProtectedPage(w, r, "mounts.gohtml")
}

func (s *server) serveAdminProtectedPage(w http.ResponseWriter, r *http.Request, name string) {
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	session, ok := s.sessionFromRequest(r)
	if !ok {
		s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
		return
	}
	if session.role != "admin" {
		http.Error(w, "administrator access required", http.StatusForbidden)
		return
	}
	s.renderPage(w, name, http.StatusOK, map[string]any{
		"IsAdmin":      true,
		"HasOperators": s.operatorDB != nil,
		"HasBackup":    s.backupEnabled,
		"HasBlog":      s.blogEnabled,
		"Timezone":     sessionTimezone(session),
	})
}

func (s *server) serveProtectedPage(w http.ResponseWriter, r *http.Request, name string) {
	if s.adminName == "" {
		destination := "/setup.html"
		if s.setupLocked() {
			destination = "/lock.html"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	session, ok := s.sessionFromRequest(r)
	if !ok {
		s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
		return
	}
	allowOperatorAudit := false
	if session.role == "operator" {
		var err error
		allowOperatorAudit, err = s.operatorAuditEnabled()
		if err != nil {
			log.Printf("ERROR: could not read operator audit setting: %v", err)
			http.Error(w, "could not verify audit access", http.StatusInternalServerError)
			return
		}
		if name == "audit.gohtml" && !allowOperatorAudit {
			http.Error(w, "operator audit access is disabled", http.StatusForbidden)
			return
		}
	}
	data := map[string]any{
		"IsAdmin":            session.role == "admin",
		"HasOperators":       s.operatorDB != nil,
		"HasBackup":          s.backupEnabled,
		"HasBlog":            s.blogEnabled,
		"AllowOperatorAudit": allowOperatorAudit,
		"Timezone":           sessionTimezone(session),
	}
	s.renderPage(w, name, http.StatusOK, data)
}

func sessionTimezone(session sessionInfo) string {
	timezone := strings.TrimSpace(session.timezone)
	timezone = canonicalTimezone(timezone)
	if _, err := time.LoadLocation(timezone); err == nil {
		return timezone
	}
	return timezonecatalog.UTC
}

func (s *server) serveLocked(w http.ResponseWriter, r *http.Request) {
	if s.adminName != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.renderPage(w, "lock.gohtml", http.StatusLocked, nil)
}

func (s *server) serveUnauthorized(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, "401.gohtml", http.StatusUnauthorized, nil)
}

func (s *server) serveNotFound(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s.renderPage(w, "404.gohtml", http.StatusNotFound, nil)
}

func (s *server) renderPage(w http.ResponseWriter, name string, status int, data any) {
	var output bytes.Buffer
	if err := pageTemplate.ExecuteTemplate(&output, name, data); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = output.WriteTo(w)
}
