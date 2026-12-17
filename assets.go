package main

import (
	"embed"
	"net/http"
)

//go:embed web/*
var assets embed.FS

func serveAssets(mux *http.ServeMux) {
	for path, kind := range map[string]string{
		"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8",
		"app.css": "text/css; charset=utf-8", "logo.svg": "image/svg+xml",
	} {
		data, err := assets.ReadFile("web/" + path)
		if err != nil {
			panic(err)
		}
		if path == "index.html" {
			path = "{$}"
		}
		mux.HandleFunc("GET /"+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", kind)
			w.Write(data)
		})
	}
}
