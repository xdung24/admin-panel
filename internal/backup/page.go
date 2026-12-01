package backup

import (
	"embed"
	"html/template"
	"io"
)

//go:embed backup.gohtml
var pageFiles embed.FS

var pageTemplate = template.Must(template.ParseFS(pageFiles, "backup.gohtml"))

func RenderPage(w io.Writer) error {
	return RenderPageWithOptions(w, false)
}

func RenderPageWithOptions(w io.Writer, hasOperators bool) error {
	return RenderPageWithBrand(w, hasOperators, "Admin Panel")
}

func RenderPageWithBrand(w io.Writer, hasOperators bool, appName string) error {
	return RenderPageWithBrandAndBlog(w, hasOperators, appName, false)
}

func RenderPageWithBrandAndBlog(w io.Writer, hasOperators bool, appName string, hasBlog bool) error {
	return pageTemplate.ExecuteTemplate(w, "backup.gohtml", map[string]any{
		"AppName":      appName,
		"IsAdmin":      true,
		"HasOperators": hasOperators,
		"HasBackup":    true,
		"HasBlog":      hasBlog,
	})
}
