package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static/*
var staticFS embed.FS

// RegisterRoutes mounts the embedded dashboard and public Status Page on mux.
func RegisterRoutes(mux *http.ServeMux) {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		serveFile(w, sub, "index.html", "text/html; charset=utf-8")
	})
	mux.HandleFunc("GET /status-page", func(w http.ResponseWriter, r *http.Request) {
		serveFile(w, sub, "status.html", "text/html; charset=utf-8")
	})
	mux.HandleFunc("GET /status-page/{slug}", func(w http.ResponseWriter, r *http.Request) {
		serveFile(w, sub, "status.html", "text/html; charset=utf-8")
	})
	mux.HandleFunc("GET /favicon.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		serveFile(w, sub, "favicon.svg", "image/svg+xml")
	})
	mux.HandleFunc("GET /logo.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		serveFile(w, sub, "logo.svg", "image/svg+xml")
	})
	mux.HandleFunc("GET /apple-touch-icon.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		serveFile(w, sub, "apple-touch-icon.png", "image/png")
	})
}

func serveFile(w http.ResponseWriter, fsys fs.FS, name, contentType string) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		http.Error(w, "page not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
