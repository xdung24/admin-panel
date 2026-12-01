package main

import (
	"database/sql"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestBlogExtensionRoutesReturnNotFoundWhenDisabled(t *testing.T) {
	s := &server{}
	tests := []struct {
		name    string
		path    string
		handler http.HandlerFunc
	}{
		{"page", "/blog.html", s.serveBlog},
		{"list", "/v1/blog/posts", s.listBlogPosts},
		{"read", "/v1/blog/posts/welcome", s.getBlogPost},
		{"write", "/v1/blog/posts/welcome", s.putBlogPost},
		{"delete", "/v1/blog/posts/welcome", s.deleteBlogPost},
		{"token page", "/blog/tokens.html", s.serveBlogTokens},
		{"token list", "/v1/blog/tokens", s.listAPITokens},
		{"token API", "/api/blog/v1/posts", s.listBlogAPI},
		{"public site", "/blog/site", s.serveBlogSite},
		{"public post", "/notes/2024/01/02/welcome", s.servePublicBlogPost},
		{"public feed", "/blog/feed.xml", s.blogPublicFeed},
		{"test mail", "/v1/blog/mail/test", s.testBlogMail},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.SetPathValue("slug", "welcome")

			test.handler(response, request)

			if response.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusNotFound)
			}
		})
	}
}

func TestBlogRequestOriginTrustsOnlyConfiguredProxy(t *testing.T) {
	s := &server{}
	request := httptest.NewRequest(http.MethodGet, "http://blog.example.test/blog/site", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.RemoteAddr = "203.0.113.10:1234"
	if got := s.blogRequestOrigin(request); got != "http://blog.example.test" {
		t.Fatalf("untrusted forwarded origin = %q", got)
	}
	_, trusted, err := net.ParseCIDR("203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	s.trustedProxies = []*net.IPNet{trusted}
	if got := s.blogRequestOrigin(request); got != "https://blog.example.test" {
		t.Fatalf("trusted forwarded origin = %q", got)
	}
}

func TestParsePublicBlogPath(t *testing.T) {
	for _, test := range []struct {
		path string
		ok   bool
	}{
		{"/notes/2024/01/02/release", true},
		{"/notes/2024/1/2/release", false},
		{"/notes/2024/02/30/release", false},
		{"/notes/2024/01/02/Bad_Slug", false},
		{"/v1/secrets", false},
		{"/v1/secrets//day/slug", false},
	} {
		_, _, _, _, _, ok := parsePublicBlogPath(test.path)
		if ok != test.ok {
			t.Errorf("parsePublicBlogPath(%q) ok = %t, want %t", test.path, ok, test.ok)
		}
	}
}

func TestBlogExtensionMovesLegacyPostsIntoBlogMount(t *testing.T) {
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "secrets.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := initializeSecretsDatabase(db); err != nil {
		t.Fatal(err)
	}
	s := &server{secretsDB: db}
	if _, _, err := s.writeSecretVersion("kv/blog/posts/welcome", "ciphertext", "admin", nil); err != nil {
		t.Fatal(err)
	}

	if err := s.enableBlogExtension(); err != nil {
		t.Fatal(err)
	}

	var oldExists, newExists, mountExists int
	if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM secrets WHERE path = ?)", "kv/blog/posts/welcome").Scan(&oldExists); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM secrets WHERE path = ?)", "blog/posts/welcome").Scan(&newExists); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM secret_mounts WHERE name = ?)", blogMount).Scan(&mountExists); err != nil {
		t.Fatal(err)
	}
	if oldExists != 0 || newExists != 1 || mountExists != 1 {
		t.Fatalf("migration state old=%d new=%d mount=%d", oldExists, newExists, mountExists)
	}
}
