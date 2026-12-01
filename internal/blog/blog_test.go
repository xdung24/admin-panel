package blog

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "github.com/CovenantSQL/go-sqlite3-encrypt"
)

func TestPutPersistsPostInSecretNamespace(t *testing.T) {
	var storedPath string
	var storedData []byte
	handler := NewHandler(Dependencies{
		RequireAdmin: func(http.ResponseWriter, *http.Request) bool { return true },
		IsHTTPS:      func(*http.Request) bool { return true },
		Actor:        func(*http.Request) string { return "admin" },
		ReadSecret: func(string) ([]byte, int64, error) {
			return nil, 0, ErrNotFound
		},
		WriteSecret: func(path string, data []byte, actor string, cas *int64) (int64, error) {
			storedPath = path
			storedData = append([]byte(nil), data...)
			return 1, nil
		},
	})
	request := httptest.NewRequest(http.MethodPut, "/v1/blog/posts/welcome", bytes.NewBufferString(
		`{"title":"Welcome","excerpt":"Hello","content":"Trusted **content**","status":"published","author":"Admin","description":"Welcome post","tags":["GoLang","platform"],"post_type":"notes"}`,
	))
	request.SetPathValue("slug", "welcome")
	response := httptest.NewRecorder()

	handler.Put(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if storedPath != "posts/welcome" {
		t.Fatalf("secret path = %q", storedPath)
	}
	var stored Post
	if err := json.Unmarshal(storedData, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Slug != "welcome" || stored.PublishedAt == 0 || stored.CreatedAt == 0 {
		t.Fatalf("stored post = %#v", stored)
	}
	if stored.Author != "Admin" || stored.Description != "Welcome post" ||
		strings.Join(stored.Tags, ",") != "golang,platform" || stored.PostType != "notes" {
		t.Fatalf("GoBlog metadata = %#v", stored)
	}
}

func TestPutUsesVersionAsOptimisticLock(t *testing.T) {
	existing, err := json.Marshal(Post{
		Slug: "welcome", Title: "Old", Content: "Old content", Status: "draft",
		CreatedAt: 1, UpdatedAt: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(Dependencies{
		RequireAdmin: func(http.ResponseWriter, *http.Request) bool { return true },
		IsHTTPS:      func(*http.Request) bool { return true },
		Actor:        func(*http.Request) string { return "admin" },
		ReadSecret: func(string) ([]byte, int64, error) {
			return existing, 2, nil
		},
		WriteSecret: func(string, []byte, string, *int64) (int64, error) {
			return 0, ErrConflict
		},
	})
	request := httptest.NewRequest(http.MethodPut, "/v1/blog/posts/welcome", bytes.NewBufferString(
		`{"title":"New","content":"New content","status":"draft","version":2}`,
	))
	request.SetPathValue("slug", "welcome")
	response := httptest.NewRecorder()

	handler.Put(response, request)

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
}

func TestReadRejectsSecretPathIdentityMismatch(t *testing.T) {
	stored, err := json.Marshal(Post{
		Slug: "other", Title: "Other", Content: "Content", Status: "draft",
		CreatedAt: 1, UpdatedAt: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(Dependencies{
		ReadSecret: func(string) ([]byte, int64, error) { return stored, 1, nil },
	})

	_, err = handler.readPost("posts/welcome")
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatal("expected identity validation error")
	}
}

func TestPutRejectsInvalidSlug(t *testing.T) {
	handler := NewHandler(Dependencies{
		RequireAdmin: func(http.ResponseWriter, *http.Request) bool { return true },
		IsHTTPS:      func(*http.Request) bool { return true },
	})
	request := httptest.NewRequest(http.MethodPut, "/v1/blog/posts/Bad_Slug", bytes.NewBufferString(
		`{"title":"Title","content":"Content","status":"draft"}`,
	))
	request.SetPathValue("slug", "Bad_Slug")
	response := httptest.NewRecorder()

	handler.Put(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
}

func TestReadExtensionEnabled(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE server_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
		t.Fatal(err)
	}

	enabled, err := ReadExtensionEnabled(db)
	if err != nil || enabled {
		t.Fatalf("default enabled = %t, error = %v", enabled, err)
	}
	if _, err := db.Exec("INSERT INTO server_settings(key, value) VALUES (?, 'true')", EnabledSetting); err != nil {
		t.Fatal(err)
	}
	enabled, err = ReadExtensionEnabled(db)
	if err != nil || !enabled {
		t.Fatalf("configured enabled = %t, error = %v", enabled, err)
	}
}

func TestRenderTokensPageIsBlogOwned(t *testing.T) {
	handler := NewHandler(Dependencies{})
	response := httptest.NewRecorder()

	if err := handler.RenderTokensPage(response, PageOptions{AppName: "Example Admin"}); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	for _, marker := range []string{
		"Blog API Tokens - Example Admin",
		`href="/blog/tokens.html"`,
		"/v1/blog/tokens",
		"/api/blog/v1/posts",
	} {
		if !bytes.Contains([]byte(body), []byte(marker)) {
			t.Errorf("missing marker %q", marker)
		}
	}
	if bytes.Contains([]byte(body), []byte(`/v1/tokens`)) || bytes.Contains([]byte(body), []byte(`href="/tokens.html"`)) {
		t.Error("token page still uses the global token surface")
	}
}

func TestGoBlogDerivedPostRenderingAndFiltering(t *testing.T) {
	post := Post{
		Slug: "release", Title: "Release", Content: "# Shipping\n\nUse **Go** and [more](/docs).\n<script>alert(1)</script>",
		Status: "published", Tags: []string{"release", "golang"}, PostType: "notes",
		CreatedAt: 1704153600, PublishedAt: 1704153600,
	}
	public := post.Public()
	if public.Permalink != "/notes/2024/01/02/release" {
		t.Fatalf("permalink = %q", public.Permalink)
	}
	if !strings.Contains(public.HTML, "<strong>Go</strong>") || strings.Contains(public.HTML, "<script") {
		t.Fatalf("rendered HTML = %q", public.HTML)
	}
	if public.Excerpt == "" || !strings.Contains(public.Excerpt, "Shipping") {
		t.Fatalf("excerpt = %q", public.Excerpt)
	}
	filtered := FilterPosts([]Post{post}, "shipping", "golang", "notes")
	if len(filtered) != 1 {
		t.Fatalf("filtered posts = %#v", filtered)
	}
}

func TestRenderSiteListsOnlyPublishedMatchingPosts(t *testing.T) {
	posts := []Post{
		{
			Slug: "release", Title: "Release", Content: "**Go**", Status: "published",
			Tags: []string{"release"}, PostType: "notes", CreatedAt: 1704153600,
			UpdatedAt: 1704153600, PublishedAt: 1704153600,
		},
		{
			Slug: "private-draft", Title: "Private", Content: "Draft", Status: "draft",
			CreatedAt: 1704153600, UpdatedAt: 1704153600,
		},
	}
	handler := NewHandler(Dependencies{
		ListSecrets: func() ([]string, error) {
			return []string{"posts/release", "posts/private-draft"}, nil
		},
		ReadSecret: func(path string) ([]byte, int64, error) {
			for _, post := range posts {
				if "posts/"+post.Slug == path {
					data, _ := json.Marshal(post)
					return data, 1, nil
				}
			}
			return nil, 0, ErrNotFound
		},
	})
	response := httptest.NewRecorder()

	if err := handler.RenderSite(response, SiteOptions{
		AppName: "Example", Query: "go", Tag: "release", Origin: "https://example.test",
	}); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	for _, expected := range []string{"Release", "/notes/2024/01/02/release", "Go"} {
		if !strings.Contains(body, expected) {
			t.Errorf("site missing %q", expected)
		}
	}
	if strings.Contains(body, "Private") {
		t.Error("site exposed draft post")
	}
}

func TestMatchPermalinkRejectsChangedDateAndType(t *testing.T) {
	post := Post{
		Slug: "release", PostType: "notes", Status: "published",
		PublishedAt: 1704153600,
	}
	if !MatchPermalink(post, "notes", "2024", "01", "02", "release") {
		t.Fatal("valid permalink did not match")
	}
	if MatchPermalink(post, "posts", "2024", "01", "02", "release") {
		t.Fatal("post type mismatch was accepted")
	}
	if MatchPermalink(post, "notes", "2024", "01", "03", "release") {
		t.Fatal("date mismatch was accepted")
	}
}
