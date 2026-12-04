// Package web serves Tailcoat's web page: a few fixed files built into the
// agent, and the API under /v1/.
//
// The page is the API's only client. It draws everything it shows with DOM
// text nodes, never as HTML, and the Content-Security-Policy below lets it
// run no script but its own file: text from logs, container names, login
// records and the like is data, and a page that interpreted it would let
// whoever wrote it act as whoever is looking.
package web

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
)

//go:embed static
var static embed.FS

// policy is the Content-Security-Policy for every response. Nothing is
// loaded from anywhere but this server, no script runs but the page's own
// file, no style is written inline, and no other site may frame the page.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; manifest-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; " +
	"frame-ancestors 'none'"

type file struct {
	body  []byte
	ctype string
	etag  string
}

// PageID identifies this build of the page: a hash of every file it is
// made of. The page compares it with the one it loaded with, to tell when
// the server is running different page code and the tab should reload.
// It changes when, and only when, the page's files do.
var PageID = sync.OnceValue(func() string {
	sub, _ := fs.Sub(static, "static")
	h := sha256.New()
	_ = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := fs.ReadFile(sub, p)
		if err != nil {
			return err
		}
		// Each name and body is preceded by its length, so that no two
		// sets of files hash alike by moving bytes from one to the next.
		fmt.Fprintf(h, "%d:%s%d:", len(p), p, len(body))
		h.Write(body)
		return nil
	})
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:12])
})

// Handler serves the page at /, its files at /static/, the service worker
// at /sw.js, and api at /v1/.
// Anything else is not found.
func Handler(api http.Handler) http.Handler {
	files := map[string]file{}
	sub, _ := fs.Sub(static, "static")
	_ = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := fs.ReadFile(sub, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		ctype := mime.TypeByExtension(path.Ext(p))
		switch path.Ext(p) {
		case ".webmanifest":
			ctype = "application/manifest+json"
		case ".js":
			ctype = "text/javascript; charset=utf-8"
		}
		if ctype == "" {
			ctype = "application/octet-stream"
		}
		files[p] = file{body: body, ctype: ctype, etag: `"` + base64.RawURLEncoding.EncodeToString(sum[:12]) + `"`}
		return nil
	})

	mux := http.NewServeMux()
	mux.Handle("/v1/", api)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		serve(w, r, files["index.html"])
	})
	// The service worker that shows notifications. A browser lets a
	// worker act for the pages at and below its own path, so it is
	// served from the top, and from there only.
	mux.HandleFunc("GET /sw.js", func(w http.ResponseWriter, r *http.Request) {
		serve(w, r, files["sw.js"])
	})
	mux.HandleFunc("GET /static/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		f, ok := files[name]
		if !ok || name == "index.html" || name == "sw.js" {
			notFound(w)
			return
		}
		serve(w, r, f)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		if _, pattern := mux.Handler(r); pattern == "" {
			if strings.HasPrefix(r.URL.Path, "/v1/") {
				api.ServeHTTP(w, r)
				return
			}
			notFound(w)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func serve(w http.ResponseWriter, r *http.Request, f file) {
	h := w.Header()
	h.Set("Content-Type", f.ctype)
	// The files change only with the agent; the browser asks each time
	// whether its copy is still current, and is told in a few bytes.
	h.Set("Cache-Control", "no-cache")
	h.Set("ETag", f.etag)
	if r.Header.Get("If-None-Match") == f.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(f.body)
}

func notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("not found\n"))
}
