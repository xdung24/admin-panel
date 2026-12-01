// Adapted from GoBlog's blog/post.go and blog/render.go.
// Copyright the GoBlog contributors.
// Modified for the admin-panel Blog extension: encrypted JSON storage,
// administrator-only editing, app-scoped tokens, and sanitized public HTML.
// Licensed under the Apache License, Version 2.0.

package blog

import (
	"bytes"
	"fmt"
	"html/template"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

var (
	authorMarkdown = goldmark.New(goldmark.WithExtensions(extension.GFM))
	publicPolicy   = bluemonday.UGCPolicy()
	fencedCode     = regexp.MustCompile("(?s)```[^\n]*\n(.*?)```")
	inlineCode     = regexp.MustCompile("`([^`]+)`")
	images         = regexp.MustCompile(`!\[([^\]]*)\]\([^)]+\)`)
	links          = regexp.MustCompile(`\[([^\]]+)\]\([^)]+\)`)
	headings       = regexp.MustCompile(`(?m)^#{1,6}\s+`)
	bold           = regexp.MustCompile(`\*\*(.+?)\*\*`)
	italic         = regexp.MustCompile(`\*(.+?)\*`)
	underlineBold  = regexp.MustCompile(`__(.+?)__`)
	underlineStyle = regexp.MustCompile(`_(.+?)_`)
	horizontalRule = regexp.MustCompile(`(?m)^[-*_]{3,}\s*$`)
	whitespace     = regexp.MustCompile(`\s+`)
)

func renderMarkdown(source string) template.HTML {
	var output bytes.Buffer
	if err := authorMarkdown.Convert([]byte(source), &output); err != nil {
		return template.HTML(template.HTMLEscapeString(source))
	}
	return template.HTML(publicPolicy.Sanitize(output.String()))
}

func (p Post) RenderedHTML() string {
	return string(renderMarkdown(p.Content))
}

func (p Post) PlainTextPreview(length int) string {
	text := p.Content
	text = fencedCode.ReplaceAllString(text, "$1")
	text = inlineCode.ReplaceAllString(text, "$1")
	text = images.ReplaceAllString(text, "$1")
	text = links.ReplaceAllString(text, "$1")
	text = headings.ReplaceAllString(text, "")
	text = bold.ReplaceAllString(text, "$1")
	text = italic.ReplaceAllString(text, "$1")
	text = underlineBold.ReplaceAllString(text, "$1")
	text = underlineStyle.ReplaceAllString(text, "$1")
	text = horizontalRule.ReplaceAllString(text, "")
	text = whitespace.ReplaceAllString(text, " ")
	text = strings.TrimSpace(text)

	runes := []rune(text)
	if length > 0 && len(runes) > length {
		return string(runes[:length]) + "..."
	}
	return text
}

func (p Post) Permalink() string {
	postType := strings.TrimSpace(p.PostType)
	if postType == "" {
		postType = "posts"
	}
	timestamp := time.Unix(p.PublishedAt, 0).UTC()
	if p.PublishedAt == 0 {
		timestamp = time.Unix(p.CreatedAt, 0).UTC()
	}
	return fmt.Sprintf("/%s%s/%s", url.PathEscape(postType), timestamp.Format("/2006/01/02"), url.PathEscape(p.Slug))
}

func (p Post) Public() PublicPost {
	excerpt := strings.TrimSpace(p.Excerpt)
	if excerpt == "" {
		excerpt = p.PlainTextPreview(240)
	}
	return PublicPost{
		Slug:        p.Slug,
		Title:       p.Title,
		Excerpt:     excerpt,
		Content:     p.Content,
		HTML:        p.RenderedHTML(),
		Status:      p.Status,
		Author:      p.Author,
		Description: p.Description,
		Tags:        append([]string(nil), p.Tags...),
		PostType:    p.PostType,
		Permalink:   p.Permalink(),
		CreatedAt:   p.CreatedAt,
		UpdatedAt:   p.UpdatedAt,
		PublishedAt: p.PublishedAt,
		Version:     p.Version,
	}
}
