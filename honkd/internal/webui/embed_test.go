package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedWebUI(t *testing.T) {
	mux := http.NewServeMux()
	if err := Register(mux, ""); err != nil {
		t.Fatalf("Register embedded webui failed: %v", err)
	}

	t.Run("root redirects to /ui/", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("expected 302, got %d", rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "/ui/" {
			t.Fatalf("expected Location /ui/, got %q", loc)
		}
	})

	t.Run("/ui redirects to /ui/ with 301", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ui", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusMovedPermanently {
			t.Fatalf("expected 301, got %d", rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "/ui/" {
			t.Fatalf("expected Location /ui/, got %q", loc)
		}
	})

	t.Run("/ui/ serves embedded index.html", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("expected text/html content-type, got %q", ct)
		}
		if !strings.Contains(rec.Body.String(), `<div id="app"></div>`) {
			t.Fatalf("expected embedded index.html body, got %q", rec.Body.String())
		}
	})

	t.Run("missing SPA route falls back to index.html", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ui/routing/rules/advanced", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 SPA fallback, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `<div id="app"></div>`) {
			t.Fatalf("expected index.html fallback, got %q", rec.Body.String())
		}
	})

	t.Run("embedded static asset served directly", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ui/icons/netflix.png", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for static icon, got %d", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "image/png") {
			t.Fatalf("expected image/png, got %q", ct)
		}
	})
}

func TestUIDirOverride(t *testing.T) {
	dir := t.TempDir()
	customHTML := "<!doctype html><html><body>custom-ui-override</body></html>"
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(customHTML), 0o644); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	if err := Register(mux, dir); err != nil {
		t.Fatalf("Register custom uiDir failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/ui/anything", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Body.String() != customHTML {
		t.Fatalf("expected custom HTML %q, got %q", customHTML, rec.Body.String())
	}
}
