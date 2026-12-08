package webui

import (
	"embed"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
)

//go:embed all:dist
var embeddedFS embed.FS

// NewHandler returns an HTTP handler that serves the web UI mounted under /ui/.
// If uiDir is non-empty, static files are read from that directory on disk;
// otherwise, the embedded dist/ assets are served.
// Missing paths under /ui/ fall back to index.html for SPA client-side routing.
func NewHandler(uiDir string) (http.Handler, error) {
	var root fs.FS
	if strings.TrimSpace(uiDir) != "" {
		info, err := os.Stat(uiDir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, errors.New("ui-dir must be a directory")
		}
		root = os.DirFS(uiDir)
	} else {
		sub, err := fs.Sub(embeddedFS, "dist")
		if err != nil {
			return nil, err
		}
		root = sub
	}

	fileServer := http.FileServer(http.FS(root))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Strip optional /ui/ prefix so handler works both standalone and behind ServeMux.
		reqPath := r.URL.Path
		if strings.HasPrefix(reqPath, "/ui/") {
			reqPath = strings.TrimPrefix(reqPath, "/ui/")
		} else if reqPath == "/ui" {
			http.Redirect(w, r, "/ui/", http.StatusMovedPermanently)
			return
		} else {
			reqPath = strings.TrimPrefix(reqPath, "/")
		}

		cleaned := path.Clean("/" + reqPath)
		rel := strings.TrimPrefix(cleaned, "/")

		if rel == "" || rel == "." {
			serveIndex(w, r, root)
			return
		}

		if info, err := fs.Stat(root, rel); err == nil && !info.IsDir() {
			if strings.HasPrefix(rel, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else if rel == "index.html" {
				w.Header().Set("Cache-Control", "no-cache")
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/" + rel
			fileServer.ServeHTTP(w, r2)
			return
		}

		// SPA fallback to index.html.
		serveIndex(w, r, root)
	}), nil
}

func serveIndex(w http.ResponseWriter, r *http.Request, root fs.FS) {
	f, err := root.Open("index.html")
	if err != nil {
		http.Error(w, "UI index.html not found", http.StatusNotFound)
		return
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		http.Error(w, "failed to read index.html", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

// Register mounts /, /ui, and /ui/ routes onto mux.
func Register(mux *http.ServeMux, uiDir string) error {
	uiHandler, err := NewHandler(uiDir)
	if err != nil {
		return err
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/ui/", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})

	mux.HandleFunc("/ui", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusMovedPermanently)
	})

	mux.Handle("/ui/", uiHandler)
	return nil
}
