// Adapted from GoBlog's public post and tag-listing behavior.
// Copyright the GoBlog contributors.
// Modified for the admin-panel Blog extension to use encrypted SQLite-backed
// secrets and the admin panel's HTTP server. Licensed under Apache-2.0.

package blog

import (
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"time"
)

type SiteOptions struct {
	AppName  string
	Query    string
	Tag      string
	PostType string
	Origin   string
}

type SiteData struct {
	AppName  string
	Query    string
	Tag      string
	PostType string
	Posts    []SitePost
	Tags     []string
	Origin   string
}

type SitePost struct {
	PublicPost
	Rendered      template.HTML
	PublishedDate string
}

func (h *Handler) RenderSite(w http.ResponseWriter, options SiteOptions) error {
	posts, err := h.publishedPosts()
	if err != nil {
		return err
	}
	posts = FilterPosts(posts, options.Query, options.Tag, options.PostType)
	sitePosts := make([]SitePost, len(posts))
	tagSet := make(map[string]struct{})
	for index, post := range posts {
		public := post.Public()
		sitePosts[index] = SitePost{
			PublicPost:    public,
			Rendered:      renderMarkdown(post.Content),
			PublishedDate: time.Unix(post.PublishedAt, 0).UTC().Format("January 2, 2006"),
		}
		for _, tag := range post.Tags {
			tagSet[tag] = struct{}{}
		}
	}
	tags := make([]string, 0, len(tagSet))
	for tag := range tagSet {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return pageTemplate.ExecuteTemplate(w, "site.gohtml", SiteData{
		AppName:  options.AppName,
		Query:    options.Query,
		Tag:      options.Tag,
		PostType: options.PostType,
		Posts:    sitePosts,
		Tags:     tags,
		Origin:   options.Origin,
	})
}

func (h *Handler) RenderPublishedPost(w http.ResponseWriter, slug string, options SiteOptions) error {
	post, err := h.PublishedPost(slug)
	if err != nil {
		return err
	}
	public := post.Public()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return pageTemplate.ExecuteTemplate(w, "site-post.gohtml", struct {
		AppName string
		Origin  string
		Post    SitePost
	}{
		AppName: options.AppName,
		Origin:  options.Origin,
		Post: SitePost{
			PublicPost:    public,
			Rendered:      renderMarkdown(post.Content),
			PublishedDate: time.Unix(post.PublishedAt, 0).UTC().Format("January 2, 2006"),
		},
	})
}

func MatchPermalink(post Post, postType, year, month, day, slug string) bool {
	if !ValidSlug(slug) || post.Slug != slug || normalizePostType(post.PostType) != postType {
		return false
	}
	yearNumber, yearErr := strconv.Atoi(year)
	monthNumber, monthErr := strconv.Atoi(month)
	dayNumber, dayErr := strconv.Atoi(day)
	publishedAt := post.PublishedAt
	if publishedAt == 0 {
		publishedAt = post.CreatedAt
	}
	published := time.Unix(publishedAt, 0).UTC()
	return yearErr == nil && monthErr == nil && dayErr == nil &&
		published.Year() == yearNumber &&
		int(published.Month()) == monthNumber &&
		published.Day() == dayNumber
}
