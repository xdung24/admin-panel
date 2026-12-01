package main

import (
	"net/http"
	"net/http/httptest"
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
