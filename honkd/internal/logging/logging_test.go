package logging

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestParseLevel(t *testing.T) {
	cases := []struct {
		in      string
		want    Level
		wantErr bool
	}{
		{"", LevelInfo, false},
		{"debug", LevelDebug, false},
		{"DEBUG", LevelDebug, false},
		{"info", LevelInfo, false},
		{"warn", LevelWarn, false},
		{"warning", LevelWarn, false},
		{"error", LevelError, false},
		{"trace", LevelInfo, true},
	}
	for _, tc := range cases {
		got, err := ParseLevel(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("ParseLevel(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Fatalf("ParseLevel(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestRingBufferWrapAndConcurrency(t *testing.T) {
	rb := NewRingBuffer(5)
	for i := 1; i <= 8; i++ {
		rb.Push(fmt.Sprintf("line-%d", i))
	}
	if rb.Len() != 5 {
		t.Fatalf("expected len 5, got %d", rb.Len())
	}
	got := rb.Tail(3)
	want := []string{"line-6", "line-7", "line-8"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("Tail(3) = %v, want %v", got, want)
	}
	all := rb.Tail(20)
	if len(all) != 5 || all[0] != "line-4" || all[4] != "line-8" {
		t.Fatalf("Tail(20) unexpected: %v", all)
	}

	// Concurrent safety
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				rb.Push(fmt.Sprintf("g%d-%d", id, i))
				_ = rb.Tail(3)
			}
		}(g)
	}
	wg.Wait()
	if rb.Len() != 5 {
		t.Fatalf("expected len 5 after concurrent writes, got %d", rb.Len())
	}
}

func TestRotatingFileAndReadTail(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "honkd.log")

	rf, err := OpenRotatingFile(logPath, 60, 3)
	if err != nil {
		t.Fatalf("OpenRotatingFile failed: %v", err)
	}
	defer rf.Close()

	// Write enough lines to force multiple rotations (>3 backups).
	for i := 1; i <= 20; i++ {
		line := fmt.Sprintf("entry-%02d-payload-0123456789\n", i)
		if _, err := rf.Write([]byte(line)); err != nil {
			t.Fatalf("write %d failed: %v", i, err)
		}
	}
	if err := rf.Close(); err != nil {
		t.Fatal(err)
	}

	// Active file and backups .1, .2, .3 should exist; .4 must not exist.
	for _, name := range []string{"honkd.log", "honkd.log.1", "honkd.log.2", "honkd.log.3"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected %s to exist: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "honkd.log.4")); !os.IsNotExist(err) {
		t.Fatalf("expected honkd.log.4 not to exist (maxBackups=3)")
	}

	// ReadTailFile spans active + .1 when asking for more lines than active holds.
	lines, err := ReadTailFile(logPath, 4)
	if err != nil {
		t.Fatalf("ReadTailFile failed: %v", err)
	}
	if len(lines) < 2 || !strings.Contains(lines[len(lines)-1], "entry-20") {
		t.Fatalf("unexpected tail lines: %v", lines)
	}
}

func TestLoggerFallbackWhenFileUnopenable(t *testing.T) {
	dir := t.TempDir()
	// Make a directory at the target file path so opening it as a file fails on all OSes.
	badPath := filepath.Join(dir, "not-a-file")
	if err := os.MkdirAll(badPath, 0o755); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	l := New(Config{
		FilePath: badPath,
		Level:    LevelInfo,
		Stderr:   &stderr,
	})
	defer l.Close()

	if l.FileOpenError() == nil {
		t.Fatalf("expected FileOpenError to be non-nil")
	}
	if l.FilePath() != "" {
		t.Fatalf("expected active FilePath to be empty on open failure, got %q", l.FilePath())
	}
	if !strings.Contains(stderr.String(), "warn:") {
		t.Fatalf("expected stderr warning, got %q", stderr.String())
	}

	l.Info("hello_ring", "k", "v")
	ringLines := l.TailRing(10)
	if len(ringLines) != 1 || !strings.Contains(ringLines[0], "hello_ring") {
		t.Fatalf("expected ring buffer to capture log after file fallback, got %v", ringLines)
	}
}

func TestHTTPMiddlewareFilteringAndAudit(t *testing.T) {
	var stderr bytes.Buffer
	l := New(Config{
		Level:  LevelInfo,
		Stderr: &stderr,
	})
	defer l.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/ui/assets/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("console.log(1)"))
	})
	mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/v1/fail", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	})
	mux.HandleFunc("/sys/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/sys/tune/apply", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: ok\n\n"))
		flusher.Flush()
	})

	h := HTTPMiddleware(l, mux)

	doReq := func(method, target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		req.RemoteAddr = "192.168.0.10:12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Skipped at info level:
	doReq(http.MethodGet, "/ui/assets/app.js")
	doReq(http.MethodGet, "/api/v1/status")
	if got := l.TailRing(100); len(got) != 0 {
		t.Fatalf("expected noisy 200 requests to be skipped at info level, got %v", got)
	}

	// Always logged:
	doReq(http.MethodGet, "/sys/health")
	doReq(http.MethodPost, "/sys/tune/apply")
	doReq(http.MethodPut, "/api/v1/config")
	doReq(http.MethodGet, "/api/v1/fail")
	doReq(http.MethodGet, "/missing")

	// SSE Flusher check:
	sseRec := doReq(http.MethodGet, "/sse")
	if sseRec.Code != http.StatusOK || !sseRec.Flushed {
		t.Fatalf("expected SSE response to flush, code=%d flushed=%v", sseRec.Code, sseRec.Flushed)
	}

	lines := l.TailRing(100)
	if len(lines) != 5 {
		t.Fatalf("expected 5 logged lines, got %d: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "path=/sys/health") || strings.Contains(lines[0], "audit=true") {
		t.Fatalf("unexpected /sys/health log: %s", lines[0])
	}
	if !strings.Contains(lines[1], "path=/sys/tune/apply") || !strings.Contains(lines[1], "audit=true") {
		t.Fatalf("expected audit=true on POST /sys/tune/apply: %s", lines[1])
	}
	if !strings.Contains(lines[2], "path=/api/v1/config") || !strings.Contains(lines[2], "method=PUT") {
		t.Fatalf("expected mutating /api request logged: %s", lines[2])
	}
	if !strings.Contains(lines[3], "level=ERROR") || !strings.Contains(lines[3], "status=502") {
		t.Fatalf("expected 502 logged at ERROR: %s", lines[3])
	}
	if !strings.Contains(lines[4], "level=WARN") || !strings.Contains(lines[4], "status=404") {
		t.Fatalf("expected 404 logged at WARN: %s", lines[4])
	}

	// Debug level logs /ui/assets/* 200s as well.
	var dbgBuf bytes.Buffer
	dbgLogger := New(Config{Level: LevelDebug, Stderr: &dbgBuf})
	defer dbgLogger.Close()
	dbgH := HTTPMiddleware(dbgLogger, mux)
	req := httptest.NewRequest(http.MethodGet, "/ui/assets/app.js", nil)
	rec := httptest.NewRecorder()
	dbgH.ServeHTTP(rec, req)
	dbgLines := dbgLogger.TailRing(10)
	if len(dbgLines) != 1 || !strings.Contains(dbgLines[0], "path=/ui/assets/app.js") {
		t.Fatalf("expected /ui/assets/app.js logged at debug level, got %v", dbgLines)
	}
}
