package main

import (
	"net/http"
)

func (s *server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("GET /live", s.liveness)

	// Serve static assets from embedded files.
	mux.HandleFunc("GET /normalize.css", serveEmbeddedAsset("normalize.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /miligram.css", serveEmbeddedAsset("miligram.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /admin.css", serveEmbeddedAsset("admin.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /notyf.css", serveEmbeddedAsset("notyf.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /notyf.js", serveEmbeddedAsset("notyf.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /sweetalert2.js", serveEmbeddedAsset("sweetalert2.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /confirmations.js", serveEmbeddedAsset("confirmations.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /notifications.js", serveEmbeddedAsset("notifications.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /api-loading.js", serveEmbeddedAsset("api-loading.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /date-time.js", serveEmbeddedAsset("date-time.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /qrcode.js", serveEmbeddedAsset("qrcode.js", "text/javascript; charset=utf-8"))

	// Serve HTML pages.
	for _, path := range []string{"/projects", "/projects.html"} {
		mux.HandleFunc("GET "+path, s.serveProjects)
	}
	for _, path := range []string{"/setup", "/setup.html"} {
		mux.HandleFunc("GET "+path, s.serveSetup)
	}
	for _, path := range []string{"/lock", "/lock.html"} {
		mux.HandleFunc("GET "+path, s.serveLocked)
	}
	for _, path := range []string{"/login", "/login.html"} {
		mux.HandleFunc("GET "+path, s.serveLogin)
	}
	for _, path := range []string{"/record", "/record.html", "/secret", "/secret.html"} {
		mux.HandleFunc("GET "+path, s.serveSecrets)
	}
	for _, path := range []string{"/records", "/records.html", "/secrets", "/secrets.html"} {
		mux.HandleFunc("GET "+path, s.serveSecretBrowser)
	}
	for _, path := range []string{"/blog", "/blog.html"} {
		mux.HandleFunc("GET "+path, s.serveBlog)
	}
	for _, path := range []string{"/blog/tokens", "/blog/tokens.html"} {
		mux.HandleFunc("GET "+path, s.serveBlogTokens)
	}
	for _, path := range []string{"/security", "/security.html"} {
		mux.HandleFunc("GET "+path, s.serveSecurity)
	}
	mux.HandleFunc("GET /settings", redirectSecurityPage)
	mux.HandleFunc("GET /settings.html", redirectSecurityPage)
	for _, path := range []string{"/operators", "/operators.html"} {
		mux.HandleFunc("GET "+path, s.serveOperators)
	}
	for _, path := range []string{"/applications", "/applications.html", "/mounts", "/mounts.html"} {
		mux.HandleFunc("GET "+path, s.serveMounts)
	}
	for _, path := range []string{"/backup", "/backup.html"} {
		mux.HandleFunc("GET "+path, s.serveBackup)
	}
	for _, path := range []string{"/audits", "/audits.html"} {
		mux.HandleFunc("GET "+path, s.serveAudit)
	}
	for _, path := range []string{"/account", "/account.html"} {
		mux.HandleFunc("GET "+path, s.serveAccount)
	}
	for _, path := range []string{"/audit", "/audit.html"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/audits.html", http.StatusMovedPermanently)
		})
	}
	for _, path := range []string{"/401", "/401.html"} {
		mux.HandleFunc("GET "+path, s.serveUnauthorized)
	}
	for _, path := range []string{"/404", "/404.html"} {
		mux.HandleFunc("GET "+path, s.serveNotFound)
	}

	// Web endpoints: use same-origin cookie sessions.
	mux.HandleFunc("POST /v1/setup/validate-key", s.validateSetupKey)
	mux.HandleFunc("POST /v1/setup/domains", s.saveSetupDomains)
	mux.HandleFunc("POST /v1/setup", s.setup)
	mux.HandleFunc("POST /v1/auth/login", s.login)
	mux.HandleFunc("POST /v1/auth/logout", s.logout)
	for _, prefix := range []string{"/v1/projects", "/api/projects/v1/projects"} {
		mux.HandleFunc("GET "+prefix, s.projectCRUD)
		mux.HandleFunc("POST "+prefix, s.projectCRUD)
		mux.HandleFunc("GET "+prefix+"/{id}", s.projectCRUD)
		mux.HandleFunc("PUT "+prefix+"/{id}", s.projectCRUD)
		mux.HandleFunc("DELETE "+prefix+"/{id}", s.projectCRUD)
	}
	mux.HandleFunc("POST /v1/projects/tokens", s.createAPIToken)
	mux.HandleFunc("GET /v1/projects/tokens", s.listAPITokens)
	mux.HandleFunc("DELETE /v1/projects/tokens/{id}", s.revokeAPIToken)
	mux.HandleFunc("POST /v1/projects/tokens/{id}/certificate", s.issueAPITokenCertificate)
	mux.HandleFunc("GET /v1/secrets/{path...}", s.getSecret)
	mux.HandleFunc("PUT /v1/secrets/{path...}", s.putSecret)
	mux.HandleFunc("DELETE /v1/secrets/{path...}", s.deleteSecret)
	mux.HandleFunc("GET /v1/secrets", s.listSecrets)
	mux.HandleFunc("GET /v1/secrets-browser", s.browseSecrets)
	mux.HandleFunc("GET /v1/mounts", s.listMounts)
	mux.HandleFunc("GET /v1/mounts/managed", s.listManagedMounts)
	mux.HandleFunc("POST /v1/mounts", s.createMount)
	mux.HandleFunc("DELETE /v1/mounts", s.softDeleteMount)
	mux.HandleFunc("PUT /v1/mounts/restore", s.restoreMount)
	mux.HandleFunc("GET /v1/session", s.webSession)
	mux.HandleFunc("GET /v1/blog/posts", s.listBlogPosts)
	mux.HandleFunc("GET /v1/blog/posts/{slug}", s.getBlogPost)
	mux.HandleFunc("PUT /v1/blog/posts/{slug}", s.putBlogPost)
	mux.HandleFunc("DELETE /v1/blog/posts/{slug}", s.deleteBlogPost)
	mux.HandleFunc("POST /v1/blog/mail/test", s.testBlogMail)
	mux.HandleFunc("POST /v1/blog/tokens", s.createAPIToken)
	mux.HandleFunc("GET /v1/blog/tokens", s.listAPITokens)
	mux.HandleFunc("DELETE /v1/blog/tokens/{id}", s.revokeAPIToken)
	mux.HandleFunc("POST /v1/blog/tokens/{id}/certificate", s.issueAPITokenCertificate)
	mux.HandleFunc("GET /v1/settings", s.getSettings)
	mux.HandleFunc("PUT /v1/settings", s.updateSettings)
	mux.HandleFunc("GET /v1/settings/blocked-login-ips", s.listBlockedLoginIPs)
	mux.HandleFunc("DELETE /v1/settings/blocked-login-ips/{ip}", s.unblockLoginIP)
	mux.HandleFunc("GET /v1/backup", s.listServerBackups)
	mux.HandleFunc("POST /v1/backup", s.createServerBackupNow)
	mux.HandleFunc("POST /v1/backup/restore", s.restoreServerBackup)
	mux.HandleFunc("GET /v1/backup/settings", s.getBackupSettings)
	mux.HandleFunc("PUT /v1/backup/settings", s.updateBackupSettings)
	mux.HandleFunc("POST /v1/backup/s3/test", s.testS3Connection)
	mux.HandleFunc("GET /v1/operators", s.listOperators)
	mux.HandleFunc("GET /v1/operators/details", s.listOperatorDetails)
	mux.HandleFunc("POST /v1/operators", s.createOperator)
	mux.HandleFunc("DELETE /v1/operators", s.deleteOperator)
	mux.HandleFunc("POST /v1/operators/password", s.resetOperatorPassword)
	mux.HandleFunc("PATCH /v1/operators/lock", s.setOperatorLock)
	mux.HandleFunc("DELETE /v1/operators/totp", s.removeOperatorTOTP)
	mux.HandleFunc("PUT /v1/operators/mounts", s.updateOperatorSecretMounts)
	mux.HandleFunc("GET /v1/account/totp", s.getAccountTOTP)
	mux.HandleFunc("POST /v1/account/totp/setup", s.setupAccountTOTP)
	mux.HandleFunc("POST /v1/account/totp/enable", s.enableAccountTOTP)
	mux.HandleFunc("POST /v1/account/totp/recovery-codes", s.regenerateAccountRecoveryCodes)
	mux.HandleFunc("DELETE /v1/account/totp", s.disableAccountTOTP)
	mux.HandleFunc("POST /v1/account/password", s.changeAccountPassword)
	mux.HandleFunc("GET /v1/account/timezone", s.getAccountTimezone)
	mux.HandleFunc("GET /v1/account/timezones", s.listAccountTimezones)
	mux.HandleFunc("PUT /v1/account/timezone", s.updateAccountTimezone)
	mux.HandleFunc("GET /v1/audit/years", s.listAuditYears)
	mux.HandleFunc("GET /v1/audit", s.listAuditEvents)

	// Application APIs require managed application tokens.
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/blog/v1/posts", s.listBlogAPI)
	mux.HandleFunc("GET /api/blog/v1/posts/{slug}", s.getBlogAPI)
	mux.HandleFunc("GET /api/blog/v1/feed.xml", s.blogFeed)
	mux.HandleFunc("GET /api/blog/v1/sitemap.xml", s.blogSitemap)
	mux.HandleFunc("GET /blog/site", s.serveBlogSite)
	mux.HandleFunc("GET /blog/tag/{tag}", s.serveBlogSite)
	mux.HandleFunc("GET /blog/feed.xml", s.blogPublicFeed)
	mux.HandleFunc("GET /blog/sitemap.xml", s.blogPublicSitemap)

	mux.HandleFunc("/", s.serveHome)
	return mux
}
