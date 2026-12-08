package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"honkd/internal/logging"
)

func TestBuildServeHandlerMountsAllRoutesAndMiddleware(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/v1/version":
			if r.Header.Get("Authorization") != "Bearer secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"engine":{"version":"v0.1.0-test"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	var stderr bytes.Buffer
	logger := logging.New(logging.Config{
		Level:  logging.LevelInfo,
		Stderr: &stderr,
	})
	defer logger.Close()

	h, err := buildServeHandler(upstream.URL, t.TempDir(), t.TempDir(), "", "honk-core", logger)
	if err != nil {
		t.Fatalf("buildServeHandler failed: %v", err)
	}

	// Public endpoints
	for _, path := range []string{"/sys/health", "/sys/trace/healthz", "/sys/updater/healthz", "/sys/updater/ui-meta"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, rec.Code)
		}
	}

	// Auth-protected endpoints reject missing token with 401
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/sys/logs"},
		{http.MethodGet, "/sys/dns-engine"},
		{http.MethodPost, "/sys/dns-engine/enable"},
		{http.MethodPost, "/sys/dns-engine/disable"},
		{http.MethodPost, "/sys/dns-engine/config"},
		{http.MethodPost, "/sys/dns-engine/flush"},
		{http.MethodPost, "/sys/dns-engine/warmup"},
		{http.MethodPost, "/sys/dns-engine/update-cn-ip"},
		{http.MethodPost, "/sys/tune/extras"},
		{http.MethodGet, "/sys/network"},
		{http.MethodPost, "/sys/network/apply"},
		{http.MethodPost, "/sys/network/confirm"},
		{http.MethodPost, "/sys/network/rollback"},
		{http.MethodGet, "/sys/trace/devices"},
		{http.MethodGet, "/sys/trace/geo"},
		{http.MethodGet, "/sys/trace/target?node_id=1"},
		{http.MethodGet, "/sys/trace/run?target=1.1.1.1"},
		{http.MethodGet, "/sys/updater/check"},
		{http.MethodPost, "/sys/updater/ui-meta"},
		{http.MethodPost, "/sys/updater/upgrade"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without token = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// Authenticated /sys/logs returns ring buffer entries recorded by HTTPMiddleware
	req := httptest.NewRequest(http.MethodGet, "/sys/logs?source=honkd&lines=50", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sys/logs = %d, want 200", rec.Code)
	}
	var payload struct {
		Source string   `json:"source"`
		Lines  []string `json:"lines"`
		Count  int      `json:"count"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Source != "honkd" || payload.Count == 0 {
		t.Fatalf("expected non-empty honkd logs from middleware, got %+v", payload)
	}

	// Defense-in-depth: hnk1_svc_* tokens MUST be rejected with 401 on BOTH /sys/* AND /api/v1/* on :9528!
	for _, p := range []string{"/sys/components", "/api/v1/version", "/api/v1/nodes"} {
		svcReq := httptest.NewRequest(http.MethodGet, p, nil)
		svcReq.Header.Set("Authorization", "Bearer hnk1_svc_loopback_only")
		svcRec := httptest.NewRecorder()
		h.ServeHTTP(svcRec, svcReq)
		if svcRec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s with hnk1_svc_* token = %d, want 401", p, svcRec.Code)
		}
	}
}

func TestLogsCommandFileReadAndFollow(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "honkd.log")
	if err := os.WriteFile(logPath, []byte("line-1\nline-2\nline-3\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := printLogsOnce(context.Background(), &out, "honkd", 2, logPath, "honk-core"); err != nil {
		t.Fatalf("printLogsOnce failed: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "line-2\nline-3" {
		t.Fatalf("unexpected printLogsOnce output: %q", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var followOut bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- followFile(ctx, &followOut, logPath, 1, "[honkd] ")
	}()

	time.Sleep(80 * time.Millisecond)
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("line-4\n")
	_ = f.Close()

	time.Sleep(400 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("followFile error: %v", err)
	}
	got := followOut.String()
	if !strings.Contains(got, "[honkd] line-3") || !strings.Contains(got, "[honkd] line-4") {
		t.Fatalf("unexpected followFile output: %q", got)
	}
}
