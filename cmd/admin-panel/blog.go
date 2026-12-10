package main

import (
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	stdmail "net/mail"
	"strconv"
	"strings"
	"time"

	"admin-panel/internal/blog"
)

const (
	blogApplication = "blog"
	blogMount       = "blog"
	blogLegacyRoot  = "kv/blog/posts/"
	blogStorageRoot = blogMount + "/" + blog.SecretNamespace
)

func (s *server) enableBlogExtension() error {
	if s.secretsDB == nil {
		return errors.New("secrets database is unavailable")
	}
	if _, err := s.secretsDB.Exec(
		"INSERT OR IGNORE INTO secret_mounts(name, created_at) VALUES (?, ?)",
		blogMount,
		time.Now().UTC().Unix(),
	); err != nil {
		return fmt.Errorf("initialize blog secret mount: %w", err)
	}
	if _, err := s.secretsDB.Exec(
		"UPDATE secret_mounts SET deleted_at = NULL WHERE name = ?",
		blogMount,
	); err != nil {
		return fmt.Errorf("restore blog secret mount: %w", err)
	}
	tx, err := s.secretsDB.Begin()
	if err != nil {
		return fmt.Errorf("begin blog application migration: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.Query(
		"SELECT path, current_version, created_at, updated_at FROM secrets WHERE path LIKE ? ORDER BY path",
		blogLegacyRoot+"%",
	)
	if err != nil {
		return fmt.Errorf("list legacy blog posts: %w", err)
	}
	type secretMove struct {
		oldPath              string
		newPath              string
		currentVersion       int64
		createdAt, updatedAt int64
	}
	moves := make([]secretMove, 0)
	for rows.Next() {
		var move secretMove
		if err := rows.Scan(&move.oldPath, &move.currentVersion, &move.createdAt, &move.updatedAt); err != nil {
			rows.Close()
			return fmt.Errorf("read legacy blog post: %w", err)
		}
		move.newPath = blogStorageRoot + strings.TrimPrefix(move.oldPath, blogLegacyRoot)
		moves = append(moves, move)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, move := range moves {
		var conflict int
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM secrets WHERE path = ?)", move.newPath).Scan(&conflict); err != nil {
			return fmt.Errorf("check blog migration destination: %w", err)
		}
		if conflict != 0 {
			return fmt.Errorf("blog migration conflict at %q", move.newPath)
		}
		wasVisible, err := currentSecretIsVisible(tx, move.oldPath)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(
			"INSERT INTO secrets(path, current_version, created_at, updated_at) VALUES (?, ?, ?, ?)",
			move.newPath, move.currentVersion, move.createdAt, move.updatedAt,
		); err != nil {
			return fmt.Errorf("create migrated blog post: %w", err)
		}
		if _, err := tx.Exec(`
			INSERT INTO secret_versions(path, version, data, created_at, created_by, deleted_at, destroyed_at)
			SELECT ?, version, data, created_at, created_by, deleted_at, destroyed_at
			FROM secret_versions WHERE path = ?`,
			move.newPath, move.oldPath,
		); err != nil {
			return fmt.Errorf("copy migrated blog post versions: %w", err)
		}
		if _, err := tx.Exec("DELETE FROM secrets WHERE path = ?", move.oldPath); err != nil {
			return fmt.Errorf("remove legacy blog post: %w", err)
		}
		if wasVisible {
			if err := updateSecretListingPath(tx, move.oldPath, -1); err != nil {
				return err
			}
			if err := updateSecretListingPath(tx, move.newPath, 1); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *server) newBlogHandler() *blog.Handler {
	return blog.NewHandler(blog.Dependencies{
		RequireAdmin: s.requireAdmin,
		IsHTTPS:      s.requestIsHTTPS,
		Actor: func(r *http.Request) string {
			return s.auditRequestActor(r, "web")
		},
		Audit: s.recordAuditEvent,
		ListSecrets: func() ([]string, error) {
			rows, err := s.secretsDB.Query(`
				SELECT v.path
				FROM secrets s
				JOIN secret_versions v ON v.path = s.path AND v.version = s.current_version
				WHERE v.path LIKE ?
				  AND v.deleted_at IS NULL
				  AND v.destroyed_at IS NULL
				ORDER BY s.updated_at DESC`,
				blogStorageRoot+"%",
			)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			paths := make([]string, 0)
			for rows.Next() {
				var path string
				if err := rows.Scan(&path); err != nil {
					return nil, err
				}
				paths = append(paths, strings.TrimPrefix(path, blogMount+"/"))
			}
			return paths, rows.Err()
		},
		ReadSecret: func(path string) ([]byte, int64, error) {
			record, err := s.readSecretVersion(secretStoragePath(blogMount, path), nil)
			if err == sql.ErrNoRows || errors.Is(err, errSecretDeleted) || errors.Is(err, errSecretDestroyed) {
				return nil, 0, blog.ErrNotFound
			}
			if err != nil {
				return nil, 0, err
			}
			plaintext, err := s.decryptSecret(record.Data.String)
			return plaintext, record.Version, err
		},
		WriteSecret: func(path string, data []byte, actor string, cas *int64) (int64, error) {
			encrypted, err := s.encryptSecret(data)
			if err != nil {
				return 0, err
			}
			version, _, err := s.writeSecretVersion(secretStoragePath(blogMount, path), encrypted, actor, cas)
			if errors.Is(err, errSecretCASMismatch) {
				return 0, blog.ErrConflict
			}
			return version, err
		},
		DeleteSecret: func(path, actor string) error {
			_, _, err := s.softDeleteCurrentSecret(secretStoragePath(blogMount, path))
			return err
		},
	})
}

func (s *server) listBlogPosts(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	s.blogHandler.List(w, r)
}

func (s *server) getBlogPost(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	s.blogHandler.Get(w, r)
}

func (s *server) putBlogPost(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	s.blogHandler.Put(w, r)
}

func (s *server) deleteBlogPost(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	s.blogHandler.Delete(w, r)
}

func (s *server) testBlogMail(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	if !s.requestIsHTTPS(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "HTTPS is required to test blog mail"})
		return
	}
	if s.blogMailer == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "blog SMTP is not configured"})
		return
	}
	var request struct {
		To string `json:"to"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid test mail request"})
		return
	}
	address, err := stdmail.ParseAddress(strings.TrimSpace(request.To))
	if err != nil || address.Address != strings.TrimSpace(request.To) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "to must be a valid email address"})
		return
	}
	appName := s.displayName()
	if err := s.blogMailer.Send(
		address.Address,
		appName+" Blog SMTP test",
		"The "+appName+" Blog extension SMTP connection is working.",
	); err != nil {
		s.recordAuditEvent(r, "test_blog_mail", "failure", s.auditRequestActor(r, "web"), "web", "blog:mail", "delivery_error")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not deliver test message"})
		return
	}
	s.recordAuditEvent(r, "test_blog_mail", "success", s.auditRequestActor(r, "web"), "web", "blog:mail", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

func (s *server) serveBlogSite(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	tag := strings.TrimSpace(r.PathValue("tag"))
	if tag == "" {
		tag = strings.TrimSpace(r.URL.Query().Get("tag"))
	}
	if err := s.blogHandler.RenderSite(w, blog.SiteOptions{
		AppName:  s.displayName(),
		Query:    r.URL.Query().Get("q"),
		Tag:      tag,
		PostType: r.URL.Query().Get("type"),
		Origin:   s.blogRequestOrigin(r),
	}); err != nil {
		s.handleBlogRenderError(w, r, err)
	}
}

func (s *server) servePublicBlogPost(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	post, err := s.blogHandler.PublishedPost(r.PathValue("slug"))
	if err != nil {
		s.handleBlogRenderError(w, r, err)
		return
	}
	if !blog.MatchPermalink(
		post,
		r.PathValue("postType"),
		r.PathValue("year"),
		r.PathValue("month"),
		r.PathValue("day"),
		r.PathValue("slug"),
	) {
		s.serveNotFound(w, r)
		return
	}
	if err := s.blogHandler.RenderPublishedPost(w, post.Slug, blog.SiteOptions{
		AppName: s.displayName(),
		Origin:  s.blogRequestOrigin(r),
	}); err != nil {
		s.handleBlogRenderError(w, r, err)
	}
}

func parsePublicBlogPath(path string) (postType, year, month, day, slug string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) != 5 || !blog.ValidSlug(parts[0]) || !blog.ValidSlug(parts[4]) {
		return "", "", "", "", "", false
	}
	yearNumber, yearErr := strconv.Atoi(parts[1])
	monthNumber, monthErr := strconv.Atoi(parts[2])
	dayNumber, dayErr := strconv.Atoi(parts[3])
	if yearErr != nil || monthErr != nil || dayErr != nil {
		return "", "", "", "", "", false
	}
	parsed, err := time.Parse("2006/01/02", fmt.Sprintf("%04d/%02d/%02d", yearNumber, monthNumber, dayNumber))
	if err != nil || parsed.Format("2006/01/02") != strings.Join(parts[1:4], "/") {
		return "", "", "", "", "", false
	}
	return parts[0], parts[1], parts[2], parts[3], parts[4], true
}

func (s *server) handleBlogRenderError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, blog.ErrNotFound) {
		s.serveNotFound(w, r)
		return
	}
	http.Error(w, "could not load blog", http.StatusInternalServerError)
}

func (s *server) blogAPIAccess(w http.ResponseWriter, r *http.Request) bool {
	access, ok := s.apiSecretAccessForRequest(w, r)
	if !ok {
		return false
	}
	allowed, err := s.secretMountAllowed(access, blogMount)
	if err != nil || !allowed {
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify blog API access"})
		} else {
			denySecretScope(w)
		}
		return false
	}
	return true
}

func (s *server) listBlogAPI(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	if !s.blogAPIAccess(w, r) {
		return
	}
	rows, err := s.secretsDB.Query(`
		SELECT sv.path, sv.data
		FROM secrets s
		JOIN secret_versions sv ON sv.path = s.path AND sv.version = s.current_version
		WHERE s.path LIKE ? AND sv.deleted_at IS NULL AND sv.destroyed_at IS NULL
		ORDER BY s.updated_at DESC`,
		blogStorageRoot+"%",
	)
	if err != nil {
		s.recordAuditEvent(r, "list_blog_posts", "failure", s.auditRequestActor(r, "api"), "api", "blog:posts", "storage_error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list blog posts"})
		return
	}
	defer rows.Close()
	posts := make([]blog.Post, 0)
	for rows.Next() {
		var path, encoded string
		if err := rows.Scan(&path, &encoded); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read blog posts"})
			return
		}
		plaintext, err := s.decryptSecret(encoded)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored blog post"})
			return
		}
		var post blog.Post
		if err := json.Unmarshal(plaintext, &post); err != nil || post.Slug != strings.TrimPrefix(path, blogStorageRoot) {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored blog post"})
			return
		}
		if post.Status == "published" {
			posts = append(posts, post)
		}
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list blog posts"})
		return
	}
	posts = blog.FilterPosts(
		posts,
		r.URL.Query().Get("q"),
		r.URL.Query().Get("tag"),
		r.URL.Query().Get("type"),
	)
	publicPosts := make([]blog.PublicPost, len(posts))
	for index := range posts {
		publicPosts[index] = posts[index].Public()
	}
	s.recordAuditEvent(r, "list_blog_posts", "success", s.auditRequestActor(r, "api"), "api", "blog:posts", "")
	writeJSON(w, http.StatusOK, map[string]any{"posts": publicPosts})
}

func (s *server) getBlogAPI(w http.ResponseWriter, r *http.Request) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return
	}
	if !s.blogAPIAccess(w, r) {
		return
	}
	slug := r.PathValue("slug")
	if !validBlogSlug(slug) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid blog post slug"})
		return
	}
	record, err := s.readSecretVersion(blogStorageRoot+slug, nil)
	if err == sql.ErrNoRows || errors.Is(err, errSecretDeleted) || errors.Is(err, errSecretDestroyed) {
		s.recordAuditEvent(r, "read_blog_post", "failure", s.auditRequestActor(r, "api"), "api", "blog:"+slug, "not_found")
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "blog post not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read blog post"})
		return
	}
	plaintext, err := s.decryptSecret(record.Data.String)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored blog post"})
		return
	}
	var post blog.Post
	if err := json.Unmarshal(plaintext, &post); err != nil || post.Slug != slug {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored blog post"})
		return
	}
	if post.Status != "published" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "blog post not found"})
		return
	}
	post.Version = record.Version
	s.recordAuditEvent(r, "read_blog_post", "success", s.auditRequestActor(r, "api"), "api", "blog:"+slug, "")
	writeJSON(w, http.StatusOK, map[string]any{"post": post.Public()})
}

func validBlogSlug(value string) bool {
	return blog.ValidSlug(value)
}

type blogRSS struct {
	XMLName xml.Name       `xml:"rss"`
	Version string         `xml:"version,attr"`
	Channel blogRSSChannel `xml:"channel"`
}

type blogRSSChannel struct {
	Title       string        `xml:"title"`
	Link        string        `xml:"link"`
	Description string        `xml:"description"`
	Items       []blogRSSItem `xml:"item"`
}

type blogRSSItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	GUID        string `xml:"guid"`
	Description string `xml:"description"`
	PubDate     string `xml:"pubDate"`
}

func (s *server) blogFeed(w http.ResponseWriter, r *http.Request) {
	posts, ok := s.publishedBlogPosts(w, r)
	if !ok {
		return
	}
	s.renderBlogFeed(w, r, posts)
}

func (s *server) blogPublicFeed(w http.ResponseWriter, r *http.Request) {
	posts, ok := s.publicBlogPosts(w, r)
	if !ok {
		return
	}
	s.renderBlogFeed(w, r, posts)
}

func (s *server) renderBlogFeed(w http.ResponseWriter, r *http.Request, posts []blog.PublicPost) {
	origin := s.blogRequestOrigin(r)
	items := make([]blogRSSItem, 0, len(posts))
	for _, post := range posts {
		published := time.Unix(post.PublishedAt, 0).UTC()
		items = append(items, blogRSSItem{
			Title: post.Title, Link: origin + post.Permalink, GUID: origin + post.Permalink,
			Description: post.Excerpt, PubDate: published.Format(time.RFC1123Z),
		})
	}
	appName := s.displayName()
	feed := blogRSS{
		Version: "2.0",
		Channel: blogRSSChannel{
			Title:       appName + " Blog",
			Link:        origin + "/blog/site",
			Description: "Published posts from " + appName,
			Items:       items,
		},
	}
	w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(feed)
}

type blogSitemap struct {
	XMLName xml.Name         `xml:"urlset"`
	XMLNS   string           `xml:"xmlns,attr"`
	URLs    []blogSitemapURL `xml:"url"`
}

type blogSitemapURL struct {
	Loc     string `xml:"loc"`
	LastMod string `xml:"lastmod"`
}

func (s *server) blogSitemap(w http.ResponseWriter, r *http.Request) {
	posts, ok := s.publishedBlogPosts(w, r)
	if !ok {
		return
	}
	s.renderBlogSitemap(w, r, posts)
}

func (s *server) blogPublicSitemap(w http.ResponseWriter, r *http.Request) {
	posts, ok := s.publicBlogPosts(w, r)
	if !ok {
		return
	}
	s.renderBlogSitemap(w, r, posts)
}

func (s *server) renderBlogSitemap(w http.ResponseWriter, r *http.Request, posts []blog.PublicPost) {
	origin := s.blogRequestOrigin(r)
	urls := make([]blogSitemapURL, 0, len(posts))
	for _, post := range posts {
		urls = append(urls, blogSitemapURL{
			Loc:     origin + post.Permalink,
			LastMod: time.Unix(post.UpdatedAt, 0).UTC().Format(time.RFC3339),
		})
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(blogSitemap{
		XMLNS: "http://www.sitemaps.org/schemas/sitemap/0.9",
		URLs:  urls,
	})
}

func (s *server) publishedBlogPosts(w http.ResponseWriter, r *http.Request) ([]blog.PublicPost, bool) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return nil, false
	}
	if !s.blogAPIAccess(w, r) {
		return nil, false
	}
	rows, err := s.secretsDB.Query(`
		SELECT sv.data
		FROM secrets s
		JOIN secret_versions sv ON sv.path = s.path AND sv.version = s.current_version
		WHERE s.path LIKE ? AND sv.deleted_at IS NULL AND sv.destroyed_at IS NULL
		ORDER BY s.updated_at DESC`,
		blogStorageRoot+"%",
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read blog feed"})
		return nil, false
	}
	defer rows.Close()
	posts := make([]blog.Post, 0)
	for rows.Next() {
		var encoded string
		if err := rows.Scan(&encoded); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read blog feed"})
			return nil, false
		}
		plaintext, err := s.decryptSecret(encoded)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored blog post"})
			return nil, false
		}
		var post blog.Post
		if err := json.Unmarshal(plaintext, &post); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid stored blog post"})
			return nil, false
		}
		if post.Status == "published" {
			posts = append(posts, post)
		}
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read blog feed"})
		return nil, false
	}
	posts = blog.FilterPosts(posts, "", "", "")
	result := make([]blog.PublicPost, len(posts))
	for index := range posts {
		result[index] = posts[index].Public()
	}
	return result, true
}

func (s *server) publicBlogPosts(w http.ResponseWriter, r *http.Request) ([]blog.PublicPost, bool) {
	if !s.blogEnabled {
		s.serveNotFound(w, r)
		return nil, false
	}
	posts, err := s.blogHandler.PublishedPosts()
	if err != nil {
		http.Error(w, "could not read blog feed", http.StatusInternalServerError)
		return nil, false
	}
	result := make([]blog.PublicPost, len(posts))
	for index := range posts {
		result[index] = posts[index].Public()
	}
	return result, true
}

func (s *server) blogRequestOrigin(r *http.Request) string {
	scheme := "http"
	if s.requestIsHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}
