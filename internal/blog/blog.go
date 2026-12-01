package blog

import (
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

const SecretNamespace = "posts/"
const EnabledSetting = "blog_extension_enabled"

var (
	ErrConflict  = errors.New("secret changed")
	ErrNotFound  = errors.New("blog post not found")
	validSlug    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$`)
	allowedState = map[string]bool{"draft": true, "published": true}
)

type Dependencies struct {
	RequireAdmin func(http.ResponseWriter, *http.Request) bool
	IsHTTPS      func(*http.Request) bool
	Actor        func(*http.Request) string
	Audit        func(*http.Request, string, string, string, string, string, string)
	ListSecrets  func() ([]string, error)
	ReadSecret   func(string) ([]byte, int64, error)
	WriteSecret  func(string, []byte, string, *int64) (int64, error)
	DeleteSecret func(string, string) error
}

type Handler struct {
	deps Dependencies
}

type Post struct {
	Slug        string   `json:"slug"`
	Title       string   `json:"title"`
	Excerpt     string   `json:"excerpt"`
	Content     string   `json:"content"`
	Status      string   `json:"status"`
	Author      string   `json:"author,omitempty"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	PostType    string   `json:"post_type"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
	PublishedAt int64    `json:"published_at,omitempty"`
	Version     int64    `json:"version"`
}

type PublicPost struct {
	Slug        string   `json:"slug"`
	Title       string   `json:"title"`
	Excerpt     string   `json:"excerpt"`
	Content     string   `json:"content"`
	HTML        string   `json:"html"`
	Status      string   `json:"status"`
	Author      string   `json:"author,omitempty"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	PostType    string   `json:"post_type"`
	Permalink   string   `json:"permalink"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
	PublishedAt int64    `json:"published_at,omitempty"`
	Version     int64    `json:"version"`
}

type postRequest struct {
	Title       string   `json:"title"`
	Excerpt     string   `json:"excerpt"`
	Content     string   `json:"content"`
	Status      string   `json:"status"`
	Author      string   `json:"author"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
	PostType    string   `json:"post_type"`
	Version     *int64   `json:"version,omitempty"`
}

type PageOptions struct {
	AppName        string
	HasOperators   bool
	HasBackup      bool
	Timezone       string
	EnforceMTLS    bool
	MailConfigured bool
}

//go:embed *.gohtml
var pageFiles embed.FS

var pageTemplate = template.Must(template.ParseFS(pageFiles, "*.gohtml"))

func NewHandler(deps Dependencies) *Handler {
	return &Handler{deps: deps}
}

func ReadExtensionEnabled(db *sql.DB) (bool, error) {
	var value string
	err := db.QueryRow("SELECT value FROM server_settings WHERE key = ?", EnabledSetting).Scan(&value)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read blog extension setting: %w", err)
	}
	if value != "true" && value != "false" {
		return false, fmt.Errorf("invalid %s setting", EnabledSetting)
	}
	return value == "true", nil
}

func (h *Handler) RenderPage(w http.ResponseWriter, options PageOptions) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return pageTemplate.ExecuteTemplate(w, "blog.gohtml", options)
}

func (h *Handler) RenderTokensPage(w http.ResponseWriter, options PageOptions) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return pageTemplate.ExecuteTemplate(w, "tokens.gohtml", options)
}

func ValidSlug(value string) bool {
	return validSlug.MatchString(value)
}

func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(w, r) {
		return
	}
	paths, err := h.deps.ListSecrets()
	if err != nil {
		h.audit(r, "list_blog_posts", "failure", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list blog posts"})
		return
	}
	posts := make([]Post, 0, len(paths))
	for _, path := range paths {
		post, err := h.readPost(path)
		if err != nil {
			h.audit(r, "list_blog_posts", "failure", "storage_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read a stored blog post"})
			return
		}
		posts = append(posts, post)
	}
	sort.Slice(posts, func(i, j int) bool {
		if posts[i].UpdatedAt == posts[j].UpdatedAt {
			return posts[i].Slug < posts[j].Slug
		}
		return posts[i].UpdatedAt > posts[j].UpdatedAt
	})
	h.audit(r, "list_blog_posts", "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"posts": posts})
}

func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(w, r) {
		return
	}
	slug := r.PathValue("slug")
	if !validSlug.MatchString(slug) {
		h.audit(r, "read_blog_post", "failure", "invalid_slug")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slug must use 1-100 lowercase letters, numbers, or single hyphens"})
		return
	}
	post, err := h.readPost(secretPath(slug))
	if errors.Is(err, ErrNotFound) {
		h.audit(r, "read_blog_post", "failure", "not_found:"+slug)
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "blog post not found"})
		return
	}
	if err != nil {
		h.audit(r, "read_blog_post", "failure", "storage_error:"+slug)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read blog post"})
		return
	}
	h.audit(r, "read_blog_post", "success", slug)
	writeJSON(w, http.StatusOK, map[string]any{"post": post})
}

func (h *Handler) Put(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(w, r) {
		return
	}
	if !h.requireHTTPS(w, r) {
		return
	}
	slug := r.PathValue("slug")
	if !validSlug.MatchString(slug) {
		h.audit(r, "update_blog_post", "failure", "invalid_slug")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slug must use 1-100 lowercase letters, numbers, or single hyphens"})
		return
	}
	var request postRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		h.audit(r, "update_blog_post", "failure", "invalid_request:"+slug)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid blog post"})
		return
	}
	request.Title = strings.TrimSpace(request.Title)
	request.Excerpt = strings.TrimSpace(request.Excerpt)
	request.Content = strings.TrimSpace(request.Content)
	request.Status = strings.TrimSpace(request.Status)
	request.Author = strings.TrimSpace(request.Author)
	request.Description = strings.TrimSpace(request.Description)
	request.PostType = normalizePostType(request.PostType)
	request.Tags = normalizeTags(request.Tags)
	if err := validatePostRequest(request); err != nil {
		h.audit(r, "update_blog_post", "failure", "invalid_post:"+slug)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	now := time.Now().UTC().Unix()
	post := Post{
		Slug:        slug,
		Title:       request.Title,
		Excerpt:     request.Excerpt,
		Content:     request.Content,
		Status:      request.Status,
		Author:      request.Author,
		Description: request.Description,
		Tags:        request.Tags,
		PostType:    request.PostType,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	path := secretPath(slug)
	previous, err := h.readPost(path)
	if err == nil {
		post.CreatedAt = previous.CreatedAt
		if previous.Status != "published" && post.Status == "published" {
			post.PublishedAt = now
		} else {
			post.PublishedAt = previous.PublishedAt
		}
	} else if !errors.Is(err, ErrNotFound) {
		h.audit(r, "update_blog_post", "failure", "storage_error:"+slug)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify blog post"})
		return
	}
	if previous.Status != "published" && post.Status == "published" && post.PublishedAt == 0 {
		post.PublishedAt = now
	}
	encoded, err := json.Marshal(post)
	if err != nil {
		h.audit(r, "update_blog_post", "failure", "encoding_error:"+slug)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save blog post"})
		return
	}
	version, err := h.deps.WriteSecret(path, encoded, h.actor(r), request.Version)
	if errors.Is(err, ErrConflict) {
		h.audit(r, "update_blog_post", "failure", "conflict:"+slug)
		writeJSON(w, http.StatusConflict, map[string]string{"error": "blog post changed; reload it and try again"})
		return
	}
	if err != nil {
		h.audit(r, "update_blog_post", "failure", "storage_error:"+slug)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save blog post"})
		return
	}
	post.Version = version
	h.audit(r, "update_blog_post", "success", slug)
	writeJSON(w, http.StatusOK, map[string]any{"post": post})
}

func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(w, r) {
		return
	}
	if !h.requireHTTPS(w, r) {
		return
	}
	slug := r.PathValue("slug")
	if !validSlug.MatchString(slug) {
		h.audit(r, "delete_blog_post", "failure", "invalid_slug")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid blog post slug"})
		return
	}
	if _, err := h.readPost(secretPath(slug)); errors.Is(err, ErrNotFound) {
		h.audit(r, "delete_blog_post", "failure", "not_found:"+slug)
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "blog post not found"})
		return
	} else if err != nil {
		h.audit(r, "delete_blog_post", "failure", "storage_error:"+slug)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify blog post"})
		return
	}
	if err := h.deps.DeleteSecret(secretPath(slug), h.actor(r)); err != nil {
		h.audit(r, "delete_blog_post", "failure", "storage_error:"+slug)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete blog post"})
		return
	}
	h.audit(r, "delete_blog_post", "success", slug)
	writeJSON(w, http.StatusOK, map[string]string{"slug": slug})
}

func (h *Handler) readPost(path string) (Post, error) {
	data, version, err := h.deps.ReadSecret(path)
	if err != nil {
		return Post{}, err
	}
	var post Post
	if err := json.Unmarshal(data, &post); err != nil {
		return Post{}, fmt.Errorf("decode stored blog post: %w", err)
	}
	expectedSlug := strings.TrimPrefix(path, SecretNamespace)
	if post.Slug != expectedSlug || !validSlug.MatchString(post.Slug) {
		return Post{}, errors.New("stored blog post identity does not match its secret path")
	}
	if err := validateStoredPost(post); err != nil {
		return Post{}, err
	}
	post.Version = version
	return post, nil
}

func (h *Handler) publishedPosts() ([]Post, error) {
	paths, err := h.deps.ListSecrets()
	if err != nil {
		return nil, err
	}
	posts := make([]Post, 0, len(paths))
	for _, path := range paths {
		post, err := h.readPost(path)
		if err != nil {
			return nil, err
		}
		if post.Status == "published" {
			posts = append(posts, post)
		}
	}
	return FilterPosts(posts, "", "", ""), nil
}

func (h *Handler) PublishedPosts() ([]Post, error) {
	return h.publishedPosts()
}

func (h *Handler) PublishedPost(slug string) (Post, error) {
	if !ValidSlug(slug) {
		return Post{}, ErrNotFound
	}
	post, err := h.readPost(secretPath(slug))
	if err != nil {
		return Post{}, err
	}
	if post.Status != "published" {
		return Post{}, ErrNotFound
	}
	return post, nil
}

func validatePostRequest(request postRequest) error {
	if request.Title == "" || len(request.Title) > 200 {
		return errors.New("title must contain between 1 and 200 characters")
	}
	if len(request.Excerpt) > 500 {
		return errors.New("excerpt must not exceed 500 characters")
	}
	if request.Content == "" || len(request.Content) > 100000 {
		return errors.New("content must contain between 1 and 100000 characters")
	}
	if len(request.Author) > 100 {
		return errors.New("author must not exceed 100 characters")
	}
	if len(request.Description) > 300 {
		return errors.New("description must not exceed 300 characters")
	}
	if len(request.Tags) > 20 {
		return errors.New("a post can have at most 20 tags")
	}
	for _, tag := range request.Tags {
		if !validSlug.MatchString(tag) {
			return errors.New("tags must use lowercase letters, numbers, or hyphens")
		}
	}
	if !validSlug.MatchString(request.PostType) {
		return errors.New("post_type must use lowercase letters, numbers, or hyphens")
	}
	if !allowedState[request.Status] {
		return errors.New("status must be draft or published")
	}
	return nil
}

func validateStoredPost(post Post) error {
	return validatePostRequest(postRequest{
		Title: post.Title, Excerpt: post.Excerpt, Content: post.Content, Status: post.Status,
		Author: post.Author, Description: post.Description, Tags: post.Tags,
		PostType: normalizePostType(post.PostType),
	})
}

func normalizeTags(values []string) []string {
	seen := make(map[string]bool, len(values))
	tags := make([]string, 0, len(values))
	for _, value := range values {
		tag := strings.ToLower(strings.TrimSpace(value))
		if tag != "" && !seen[tag] {
			seen[tag] = true
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	return tags
}

func normalizePostType(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "posts"
	}
	return value
}

func FilterPosts(posts []Post, query, tag, postType string) []Post {
	query = strings.ToLower(strings.TrimSpace(query))
	tag = strings.ToLower(strings.TrimSpace(tag))
	requestedPostType := strings.ToLower(strings.TrimSpace(postType))
	filtered := make([]Post, 0, len(posts))
	for _, post := range posts {
		if tag != "" && !contains(post.Tags, tag) {
			continue
		}
		if requestedPostType != "" && normalizePostType(post.PostType) != requestedPostType {
			continue
		}
		if query != "" {
			haystack := strings.ToLower(strings.Join([]string{
				post.Title, post.Excerpt, post.Content, post.Author,
				strings.Join(post.Tags, " "),
			}, " "))
			if !strings.Contains(haystack, query) {
				continue
			}
		}
		filtered = append(filtered, post)
	}
	sort.Slice(filtered, func(i, j int) bool {
		left, right := filtered[i].PublishedAt, filtered[j].PublishedAt
		if left == right {
			left, right = filtered[i].UpdatedAt, filtered[j].UpdatedAt
		}
		return left > right
	})
	return filtered
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func secretPath(slug string) string {
	return SecretNamespace + slug
}

func (h *Handler) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	return h.deps.RequireAdmin != nil && h.deps.RequireAdmin(w, r)
}

func (h *Handler) requireHTTPS(w http.ResponseWriter, r *http.Request) bool {
	if h.deps.IsHTTPS != nil && h.deps.IsHTTPS(r) {
		return true
	}
	h.audit(r, "update_blog_post", "failure", "https_required")
	writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "HTTPS is required to manage blog posts"})
	return false
}

func (h *Handler) actor(r *http.Request) string {
	if h.deps.Actor == nil {
		return "unknown"
	}
	return h.deps.Actor(r)
}

func (h *Handler) audit(r *http.Request, action, outcome, detail string) {
	if h.deps.Audit != nil {
		h.deps.Audit(r, action, outcome, h.actor(r), "web", "blog", detail)
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
