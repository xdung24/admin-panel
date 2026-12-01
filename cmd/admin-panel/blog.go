package main

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"admin-panel/internal/blog"
)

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
				secretStoragePath("kv", blog.SecretNamespace)+"%",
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
				paths = append(paths, strings.TrimPrefix(path, "kv/"))
			}
			return paths, rows.Err()
		},
		ReadSecret: func(path string) ([]byte, int64, error) {
			record, err := s.readSecretVersion(secretStoragePath("kv", path), nil)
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
			version, _, err := s.writeSecretVersion(secretStoragePath("kv", path), encrypted, actor, cas)
			if errors.Is(err, errSecretCASMismatch) {
				return 0, blog.ErrConflict
			}
			return version, err
		},
		DeleteSecret: func(path, actor string) error {
			_, _, err := s.softDeleteCurrentSecret(secretStoragePath("kv", path))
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
