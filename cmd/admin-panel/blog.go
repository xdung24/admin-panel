package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
	s.recordAuditEvent(r, "list_blog_posts", "success", s.auditRequestActor(r, "api"), "api", "blog:posts", "")
	writeJSON(w, http.StatusOK, map[string]any{"posts": posts})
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
	writeJSON(w, http.StatusOK, map[string]any{"post": post})
}

func validBlogSlug(value string) bool {
	return blog.ValidSlug(value)
}
