package sysapi_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"honkd/internal/auth"
	"honkd/internal/kernel"
	"honkd/internal/logging"
	"honkd/internal/proxy"
	"honkd/internal/sysapi"
	"honkd/internal/tune"
)

const testValidToken = "test-valid-bearer-token-12345"

func setupTestServer(t *testing.T) (*httptest.Server, *atomic.Int32, string) {
	t.Helper()

	var authChecks atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name":"honk-core","api_version":"v1"}`))
		case "/api/v1/version":
			authChecks.Add(1)
			if r.Header.Get("Authorization") != "Bearer "+testValidToken {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"unauthorized"}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0-test"}}`))
		case "/api/v1/status":
			if r.Header.Get("Authorization") != "Bearer "+testValidToken {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"unauthorized"}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Upstream-If-Match", r.Header.Get("If-Match"))
			_, _ = w.Write([]byte(`{"status":"running","version":"1.0.0-test"}`))
		case "/api/v1/events":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("data: event-1\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
			_, _ = w.Write([]byte("data: event-2\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	cfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "config.dae"), []byte("global { log_level: info }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	apiProxy, err := proxy.New(upstream.URL)
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}
	mux.Handle("/api", apiProxy)
	mux.Handle("/api/", apiProxy)

	sys := sysapi.New(sysapi.Config{
		Upstream:       upstream.URL,
		ConfigDir:      cfgDir,
		DataDir:        t.TempDir(),
		ServiceName:    "honk-core",
		TuneConfigPath: filepath.Join(t.TempDir(), "99-honk-tcp.conf"),
		StartTime:      time.Now().Add(-5 * time.Second),
		Verifier:       auth.NewVerifier(upstream.URL, 10*time.Second),
	})
	sys.Register(mux)

	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	return ts, &authChecks, cfgDir
}

func TestProxyAndHealthAndAuth(t *testing.T) {
	ts, authChecks, _ := setupTestServer(t)

	t.Run("/api/v1/status proxying preserves headers", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/status", nil)
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		req.Header.Set("If-Match", `"rev-42"`)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if got := resp.Header.Get("X-Upstream-If-Match"); got != `"rev-42"` {
			t.Fatalf("expected preserved If-Match header, got %q", got)
		}
		body, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(body), `"running"`) {
			t.Fatalf("unexpected proxied body: %s", string(body))
		}
	})

	t.Run("/api/v1/events SSE streaming", func(t *testing.T) {
		resp, err := http.Get(ts.URL + "/api/v1/events")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
			t.Fatalf("expected text/event-stream, got %q", ct)
		}
		if buf := resp.Header.Get("X-Accel-Buffering"); buf != "no" {
			t.Fatalf("expected X-Accel-Buffering: no, got %q", buf)
		}
		body, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(body), "data: event-1") || !strings.Contains(string(body), "data: event-2") {
			t.Fatalf("unexpected SSE body: %s", string(body))
		}
	})

	t.Run("/sys/health is public", func(t *testing.T) {
		resp, err := http.Get(ts.URL + "/sys/health")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var payload struct {
			Status     string `json:"status"`
			Version    string `json:"version"`
			UptimeSec  int64  `json:"uptime_sec"`
			Upstream   string `json:"upstream"`
			UpstreamOK bool   `json:"upstream_ok"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload.Status != "ok" || !payload.UpstreamOK || payload.UptimeSec < 4 {
			t.Fatalf("unexpected health payload: %+v", payload)
		}
	})

	t.Run("/sys/doctor rejects missing and bad token with 401", func(t *testing.T) {
		// Missing token
		resp, err := http.Get(ts.URL + "/sys/doctor")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
		}

		// Invalid token
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/sys/doctor", nil)
		req.Header.Set("Authorization", "Bearer wrong-token")
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 with bad token, got %d", resp.StatusCode)
		}
	})

	t.Run("/sys/doctor succeeds with valid token and caches verification", func(t *testing.T) {
		before := authChecks.Load()

		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/sys/doctor", nil)
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var doc map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			t.Fatal(err)
		}
		if doc["os"] == "" || doc["arch"] == "" {
			t.Fatalf("expected os/arch in doctor report: %+v", doc)
		}

		// Second call via ?token= should hit cache and not increment upstream authChecks.
		resp2, err := http.Get(ts.URL + "/sys/doctor?token=" + testValidToken)
		if err != nil {
			t.Fatal(err)
		}
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 with query token, got %d", resp2.StatusCode)
		}

		after := authChecks.Load()
		if after-before != 1 {
			t.Fatalf("expected exactly 1 upstream auth check due to TTL cache, got %d", after-before)
		}
	})

	t.Run("/sys/backup downloads valid tar.gz", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/sys/backup", nil)
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/gzip" {
			t.Fatalf("expected application/gzip, got %q", ct)
		}
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			t.Fatalf("invalid gzip body: %v", err)
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		found := false
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if hdr.Name == "config.dae" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected config.dae in backup tar.gz")
		}
	})
}

func TestSubscriptionFetch(t *testing.T) {
	ts, _, _ := setupTestServer(t)

	var gotUA, gotHWID string
	subServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotHWID = r.Header.Get("X-HWID")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Subscription-Userinfo", "upload=100; download=200; total=1000; expire=1900000000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxies:\n  - name: test-node\n"))
	}))
	defer subServer.Close()

	t.Run("rejects non-http/https scheme", func(t *testing.T) {
		body := `{"url":"file:///etc/passwd"}`
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/subscription/fetch", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for file:// scheme, got %d", resp.StatusCode)
		}
	})

	t.Run("fetches subscription and forwards UA and X-HWID", func(t *testing.T) {
		reqPayload := map[string]any{
			"url":         subServer.URL + "/sub",
			"ua":          "custom-agent/2.0",
			"hwid":        "hw-abc-123",
			"timeout_sec": 10,
		}
		raw, _ := json.Marshal(reqPayload)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/subscription/fetch", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(b))
		}
		if gotUA != "custom-agent/2.0" {
			t.Fatalf("expected User-Agent custom-agent/2.0, got %q", gotUA)
		}
		if gotHWID != "hw-abc-123" {
			t.Fatalf("expected X-HWID hw-abc-123, got %q", gotHWID)
		}

		var out struct {
			StatusCode  int               `json:"status_code"`
			ContentType string            `json:"content_type"`
			Headers     map[string]string `json:"headers"`
			Body        string            `json:"body"`
			Bytes       int               `json:"bytes"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if out.StatusCode != 200 || out.Bytes != len(out.Body) {
			t.Fatalf("unexpected fetch response: %+v", out)
		}
		if out.Headers["subscription_userinfo"] != "upload=100; download=200; total=1000; expire=1900000000" {
			t.Fatalf("missing subscription_userinfo header: %+v", out.Headers)
		}
	})

	t.Run("uses default mihomo UA when ua omitted", func(t *testing.T) {
		gotUA = ""
		gotHWID = ""
		raw, _ := json.Marshal(map[string]any{"url": subServer.URL + "/default"})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/subscription/fetch", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if gotUA != "mihomo/1.19.9" {
			t.Fatalf("expected default UA mihomo/1.19.9, got %q", gotUA)
		}
		if gotHWID != "" {
			t.Fatalf("expected empty X-HWID, got %q", gotHWID)
		}
	})
}

func TestKernelAndTuneEndpoints(t *testing.T) {
	ts, _, _ := setupTestServer(t)

	t.Run("GET /sys/kernel requires auth and returns kernel status", func(t *testing.T) {
		respUnauth, err := http.Get(ts.URL + "/sys/kernel")
		if err != nil {
			t.Fatal(err)
		}
		respUnauth.Body.Close()
		if respUnauth.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without token, got %d", respUnauth.StatusCode)
		}

		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/sys/kernel", nil)
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var out struct {
			OS                 string `json:"os"`
			Arch               string `json:"arch"`
			RecommendedPackage string `json:"recommended_package"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if out.OS == "" || out.Arch == "" || out.RecommendedPackage == "" {
			t.Fatalf("unexpected /sys/kernel response: %+v", out)
		}
	})

	t.Run("GET /sys/tune requires auth and returns tune status", func(t *testing.T) {
		respUnauth, err := http.Get(ts.URL + "/sys/tune")
		if err != nil {
			t.Fatal(err)
		}
		respUnauth.Body.Close()
		if respUnauth.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without token, got %d", respUnauth.StatusCode)
		}

		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/sys/tune", nil)
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var out struct {
			CPUs               int               `json:"cpus"`
			ConfigPath         string            `json:"config_path"`
			RecommendedProfile string            `json:"recommended_profile"`
			Sysctl             map[string]string `json:"sysctl"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if out.CPUs <= 0 || out.ConfigPath == "" || out.RecommendedProfile == "" {
			t.Fatalf("unexpected /sys/tune response: %+v", out)
		}
		if _, ok := out.Sysctl["net.ipv4.tcp_congestion_control"]; !ok {
			t.Fatalf("expected sysctl map to contain tcp_congestion_control")
		}
	})

	t.Run("POST /sys/tune/apply dry_run returns rendered config and diff", func(t *testing.T) {
		payload := map[string]any{
			"profile":        "balanced",
			"bandwidth_mbps": 1000,
			"rtt_ms":         120,
			"cc":             "bbr",
			"qdisc":          "fq",
			"dry_run":        true,
		}
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/tune/apply", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(b))
		}
		var out struct {
			DryRun   bool   `json:"dry_run"`
			Applied  bool   `json:"applied"`
			Profile  string `json:"profile"`
			Rendered struct {
				Content string `json:"content"`
			} `json:"rendered"`
			Diff []map[string]string `json:"diff"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if !out.DryRun || out.Applied || out.Profile != "balanced" {
			t.Fatalf("unexpected dry_run response: %+v", out)
		}
		if !strings.Contains(out.Rendered.Content, "net.ipv4.tcp_congestion_control = bbr") {
			t.Fatalf("missing bbr in rendered content: %s", out.Rendered.Content)
		}
		if len(out.Diff) == 0 {
			t.Fatalf("expected non-empty diff")
		}
	})

	t.Run("POST /sys/tune/apply rejects invalid profile with 400", func(t *testing.T) {
		raw := []byte(`{"profile":"invalid","dry_run":true}`)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/tune/apply", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid profile, got %d", resp.StatusCode)
		}
	})

	t.Run("POST /sys/tune/rollback works cleanly", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/tune/rollback", nil)
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var out struct {
			Action string `json:"action"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if out.Action != "noop" {
			t.Fatalf("expected noop on fresh temp dir, got %q", out.Action)
		}
	})
}

func TestSysLogsEndpointAndProxyErrorLogging(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/version" && r.Header.Get("Authorization") == "Bearer "+testValidToken {
			_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0-test"}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	// 1. Log file + honk-core journalctl reader + clamping
	logFile := filepath.Join(t.TempDir(), "honkd.log")
	var stderr bytes.Buffer
	logger := logging.New(logging.Config{
		FilePath: logFile,
		Level:    logging.LevelInfo,
		Stderr:   &stderr,
	})
	defer logger.Close()
	logger.Info("boot_line_1")
	logger.Info("boot_line_2")
	logger.Info("boot_line_3")

	var gotUnit string
	var gotLines int
	mux := http.NewServeMux()
	sys := sysapi.New(sysapi.Config{
		Upstream:    upstream.URL,
		ConfigDir:   t.TempDir(),
		DataDir:     t.TempDir(),
		ServiceName: "honk-core-custom",
		Logger:      logger,
		Verifier:    auth.NewVerifier(upstream.URL, 10*time.Second),
		JournalReader: func(ctx context.Context, unit string, lines int) ([]string, error) {
			gotUnit = unit
			gotLines = lines
			return []string{"journal-1", "journal-2"}, nil
		},
	})
	sys.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Unauthenticated rejected
	resp, _ := http.Get(ts.URL + "/sys/logs")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	authedGet := func(path string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		r.Body.Close()
		return r, out
	}

	// source=honkd reads from log file
	r, out := authedGet("/sys/logs?source=honkd&lines=2")
	if r.StatusCode != 200 || out["source"] != "honkd" || out["count"] != float64(2) || out["log_file"] != logFile {
		t.Fatalf("unexpected /sys/logs honkd response: %d %+v", r.StatusCode, out)
	}
	lines := out["lines"].([]any)
	if !strings.Contains(lines[1].(string), "boot_line_3") {
		t.Fatalf("expected last line boot_line_3, got %v", lines)
	}

	// source=honk-core reads via journalctl and clamps lines to 2000
	r, out = authedGet("/sys/logs?source=honk-core&lines=99999")
	if r.StatusCode != 200 || out["source"] != "honk-core" || out["count"] != float64(2) {
		t.Fatalf("unexpected /sys/logs honk-core response: %d %+v", r.StatusCode, out)
	}
	if gotUnit != "honk-core-custom" || gotLines != 2000 {
		t.Fatalf("expected unit=honk-core-custom lines=2000, got unit=%q lines=%d", gotUnit, gotLines)
	}

	// Invalid source -> 400
	r, _ = authedGet("/sys/logs?source=invalid")
	if r.StatusCode != 400 {
		t.Fatalf("expected 400 for invalid source, got %d", r.StatusCode)
	}

	// Ring buffer fallback when log file disabled
	var rbErr bytes.Buffer
	rbLogger := logging.New(logging.Config{FilePath: "", Level: logging.LevelInfo, Stderr: &rbErr})
	defer rbLogger.Close()
	rbLogger.Info("ring_only_entry")

	mux2 := http.NewServeMux()
	sys2 := sysapi.New(sysapi.Config{
		Upstream: upstream.URL,
		Logger:   rbLogger,
		Verifier: auth.NewVerifier(upstream.URL, 10*time.Second),
	})
	sys2.Register(mux2)
	ts2 := httptest.NewServer(mux2)
	defer ts2.Close()

	req, _ := http.NewRequest(http.MethodGet, ts2.URL+"/sys/logs?source=honkd&lines=10", nil)
	req.Header.Set("Authorization", "Bearer "+testValidToken)
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out2 map[string]any
	_ = json.NewDecoder(r2.Body).Decode(&out2)
	r2.Body.Close()
	if r2.StatusCode != 200 || out2["count"] != float64(1) || out2["log_file"] != "" {
		t.Fatalf("expected ring buffer fallback response, got %d %+v", r2.StatusCode, out2)
	}

	// Proxy 502 logs upstream unreachable error
	deadServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadServer.URL
	deadServer.Close()

	var pErr bytes.Buffer
	pLogger := logging.New(logging.Config{Level: logging.LevelInfo, Stderr: &pErr})
	defer pLogger.Close()

	rp, err := proxy.NewWithLogger(deadURL, pLogger)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	rp.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 from dead upstream, got %d", rec.Code)
	}
	pLines := pLogger.TailRing(10)
	if len(pLines) == 0 || !strings.Contains(pLines[0], "proxy_upstream_error") {
		t.Fatalf("expected proxy_upstream_error logged, got %v", pLines)
	}
}

func TestKernelUpgradeEndpoint(t *testing.T) {
	ts, _, _ := setupTestServer(t)

	postUpgrade := func(serverURL string, token string, body any) (*http.Response, []byte) {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, serverURL+"/sys/kernel/upgrade", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, b
	}

	t.Run("missing auth returns 401", func(t *testing.T) {
		resp, _ := postUpgrade(ts.URL, "", map[string]any{"flavor": "debian-backports", "dry_run": true})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
		}
	})

	t.Run("dry-run returns upgrade plan", func(t *testing.T) {
		resp, body := postUpgrade(ts.URL, testValidToken, map[string]any{
			"flavor":  "debian-backports",
			"dry_run": true,
			"reboot":  false,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(body))
		}
		var out kernel.UpgradeResult
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		if !out.DryRun || out.Executed || out.Plan == nil || out.Plan.Package == "" || len(out.Plan.Commands) == 0 {
			t.Fatalf("unexpected dry-run result: %+v", out)
		}
	})

	t.Run("invalid flavor returns 400", func(t *testing.T) {
		resp, body := postUpgrade(ts.URL, testValidToken, map[string]any{
			"flavor":  "invalid-kernel",
			"dry_run": true,
		})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid flavor, got %d: %s", resp.StatusCode, string(body))
		}
		if !strings.Contains(string(body), `"invalid_kernel_upgrade_option"`) {
			t.Fatalf("expected error code invalid_kernel_upgrade_option, got: %s", string(body))
		}
	})

	t.Run("invalid branch and level return 400", func(t *testing.T) {
		resp, body := postUpgrade(ts.URL, testValidToken, map[string]any{
			"flavor":  "xanmod",
			"branch":  "nightly",
			"dry_run": true,
		})
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), `"invalid_kernel_upgrade_option"`) {
			t.Fatalf("expected 400 invalid_kernel_upgrade_option for bad branch, got %d: %s", resp.StatusCode, string(body))
		}

		resp2, body2 := postUpgrade(ts.URL, testValidToken, map[string]any{
			"flavor":  "xanmod",
			"level":   "v9",
			"dry_run": true,
		})
		if resp2.StatusCode != http.StatusBadRequest || !strings.Contains(string(body2), `"invalid_kernel_upgrade_option"`) {
			t.Fatalf("expected 400 invalid_kernel_upgrade_option for bad level, got %d: %s", resp2.StatusCode, string(body2))
		}
	})

	t.Run("non-dry-run without yes returns 400", func(t *testing.T) {
		resp, body := postUpgrade(ts.URL, testValidToken, map[string]any{
			"flavor":  "debian-backports",
			"dry_run": false,
			"yes":     false,
		})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 without yes, got %d: %s", resp.StatusCode, string(body))
		}
		if !strings.Contains(string(body), `"invalid_kernel_upgrade_option"`) {
			t.Fatalf("expected invalid_kernel_upgrade_option, got: %s", string(body))
		}
	})

	t.Run("concurrent non-dry-run upgrade returns 409 kernel_upgrade_busy", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/version" && r.Header.Get("Authorization") == "Bearer "+testValidToken {
				_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0-test"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer upstream.Close()

		started := make(chan struct{})
		release := make(chan struct{})
		mux := http.NewServeMux()
		sys := sysapi.New(sysapi.Config{
			Upstream: upstream.URL,
			Verifier: auth.NewVerifier(upstream.URL, 10*time.Second),
			KernelUpgrader: func(opts kernel.UpgradeOptions) (*kernel.UpgradeResult, error) {
				if opts.DryRun {
					return &kernel.UpgradeResult{
						DryRun: true,
						Plan:   &kernel.UpgradePlan{Package: "linux-xanmod-x64v3", Commands: []string{"apt-get update"}},
					}, nil
				}
				close(started)
				<-release
				return &kernel.UpgradeResult{
					DryRun:         false,
					Executed:       true,
					Plan:           &kernel.UpgradePlan{Flavor: opts.Flavor, Package: "linux-xanmod-x64v3"},
					Outputs:        []string{"installed ok"},
					RebootRequired: true,
					Rebooted:       opts.Reboot,
					Message:        "Installed kernel package linux-xanmod-x64v3.",
				}, nil
			},
		})
		sys.Register(mux)
		hookTS := httptest.NewServer(mux)
		defer hookTS.Close()

		firstDone := make(chan int, 1)
		go func() {
			resp, _ := postUpgrade(hookTS.URL, testValidToken, map[string]any{
				"flavor":  "xanmod",
				"branch":  "main",
				"level":   "v3",
				"dry_run": false,
				"yes":     true,
			})
			firstDone <- resp.StatusCode
		}()

		<-started

		// Second real upgrade while first is in-flight must return 409 kernel_upgrade_busy.
		busyResp, busyBody := postUpgrade(hookTS.URL, testValidToken, map[string]any{
			"flavor":  "xanmod",
			"dry_run": false,
			"yes":     true,
		})
		if busyResp.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 kernel_upgrade_busy, got %d: %s", busyResp.StatusCode, string(busyBody))
		}
		if !strings.Contains(string(busyBody), `"kernel_upgrade_busy"`) {
			t.Fatalf("expected kernel_upgrade_busy error code, got: %s", string(busyBody))
		}

		// Dry-run is still allowed while a real upgrade runs.
		dryResp, _ := postUpgrade(hookTS.URL, testValidToken, map[string]any{
			"flavor":  "xanmod",
			"dry_run": true,
		})
		if dryResp.StatusCode != http.StatusOK {
			t.Fatalf("expected dry-run to succeed concurrently, got %d", dryResp.StatusCode)
		}

		close(release)
		if code := <-firstDone; code != http.StatusOK {
			t.Fatalf("expected first upgrade to return 200, got %d", code)
		}
	})
}

func TestKernelUpgradeAsyncAndStatusEndpoint(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/version" && r.Header.Get("Authorization") == "Bearer "+testValidToken {
			_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0-test"}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	started := make(chan struct{})
	release := make(chan struct{})
	mux := http.NewServeMux()
	sys := sysapi.New(sysapi.Config{
		Upstream: upstream.URL,
		Verifier: auth.NewVerifier(upstream.URL, 10*time.Second),
		KernelUpgrader: func(opts kernel.UpgradeOptions) (*kernel.UpgradeResult, error) {
			close(started)
			<-release
			return &kernel.UpgradeResult{
				DryRun:         false,
				Executed:       true,
				Plan:           &kernel.UpgradePlan{Flavor: opts.Flavor, Package: "linux-image-amd64"},
				Outputs:        []string{"Setting up linux-image-amd64", "done"},
				RebootRequired: true,
				Message:        "Installed kernel package linux-image-amd64.",
			}, nil
		},
	})
	sys.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	getStatus := func(token string) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/sys/kernel/upgrade/status", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, body
	}

	postAsync := func(payload map[string]any) (*http.Response, []byte) {
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/kernel/upgrade", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+testValidToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, body
	}

	t.Run("status requires auth and starts idle", func(t *testing.T) {
		resp401, _ := getStatus("")
		if resp401.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without auth, got %d", resp401.StatusCode)
		}
		resp, body := getStatus(testValidToken)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(body))
		}
		var st sysapi.KernelUpgradeJobStatus
		if err := json.Unmarshal(body, &st); err != nil {
			t.Fatal(err)
		}
		if st.Running || st.Status != "idle" {
			t.Fatalf("expected idle status, got %+v", st)
		}
	})

	t.Run("async invalid option returns 400 immediately", func(t *testing.T) {
		resp, body := postAsync(map[string]any{
			"flavor": "bogus",
			"yes":    true,
			"async":  true,
		})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d: %s", resp.StatusCode, string(body))
		}
	})

	t.Run("async upgrade returns 202, reports running status, rejects concurrent with 409, and completes", func(t *testing.T) {
		resp, body := postAsync(map[string]any{
			"flavor": "debian-backports",
			"yes":    true,
			"async":  true,
		})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("expected 202 Accepted, got %d: %s", resp.StatusCode, string(body))
		}
		var accepted struct {
			Accepted bool                          `json:"accepted"`
			Job      sysapi.KernelUpgradeJobStatus `json:"job"`
		}
		if err := json.Unmarshal(body, &accepted); err != nil {
			t.Fatal(err)
		}
		if !accepted.Accepted || !accepted.Job.Running || accepted.Job.Status != "running" || accepted.Job.TotalSteps == 0 {
			t.Fatalf("unexpected 202 payload: %+v", accepted)
		}

		<-started

		// Status endpoint reports running
		stResp, stBody := getStatus(testValidToken)
		if stResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 status, got %d", stResp.StatusCode)
		}
		var runningSt sysapi.KernelUpgradeJobStatus
		if err := json.Unmarshal(stBody, &runningSt); err != nil {
			t.Fatal(err)
		}
		if !runningSt.Running || runningSt.Status != "running" {
			t.Fatalf("expected running job, got %+v", runningSt)
		}

		// Concurrent async request must return 409 kernel_upgrade_busy
		busyResp, busyBody := postAsync(map[string]any{
			"flavor": "debian-backports",
			"yes":    true,
			"async":  true,
		})
		if busyResp.StatusCode != http.StatusConflict || !strings.Contains(string(busyBody), `"kernel_upgrade_busy"`) {
			t.Fatalf("expected 409 kernel_upgrade_busy, got %d: %s", busyResp.StatusCode, string(busyBody))
		}

		close(release)

		// Poll until finished
		deadline := time.Now().Add(3 * time.Second)
		var finalSt sysapi.KernelUpgradeJobStatus
		for time.Now().Before(deadline) {
			_, b := getStatus(testValidToken)
			_ = json.Unmarshal(b, &finalSt)
			if !finalSt.Running {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if finalSt.Running || finalSt.Status != "succeeded" || finalSt.Percent != 100 {
			t.Fatalf("expected succeeded job at 100%%, got %+v", finalSt)
		}
		if finalSt.Result == nil || !finalSt.Result.Executed || len(finalSt.Logs) == 0 {
			t.Fatalf("expected populated result and logs, got %+v", finalSt)
		}
	})
}

func TestTuneProbeEndpoint(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/version" && r.Header.Get("Authorization") == "Bearer "+testValidToken {
			_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0-test"}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	mux := http.NewServeMux()
	sys := sysapi.New(sysapi.Config{
		Upstream: upstream.URL,
		Verifier: auth.NewVerifier(upstream.URL, 10*time.Second),
		TuneProber: func(ctx context.Context) tune.ProbeResult {
			return tune.ProbeResult{
				Interface:      "eth0",
				LinkSpeedMbps:  1000,
				MeasuredMbps:   485,
				MeasuredRTTMs:  38,
				BandwidthMbps:  500,
				RTTMs:          38,
				BDPBytes:       2_375_000,
				MaxBufferBytes: 8 * 1024 * 1024,
				Source:         "speedtest",
				Note:           "实测下载 485 Mbps · 延迟 38 ms · 网卡 eth0 1000 Mbps",
			}
		},
	})
	sys.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Unauthenticated -> 401
	reqUnauth, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/tune/probe", nil)
	respUnauth, err := http.DefaultClient.Do(reqUnauth)
	if err != nil {
		t.Fatal(err)
	}
	respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", respUnauth.StatusCode)
	}

	// GET -> 405
	reqGet, _ := http.NewRequest(http.MethodGet, ts.URL+"/sys/tune/probe", nil)
	reqGet.Header.Set("Authorization", "Bearer "+testValidToken)
	respGet, err := http.DefaultClient.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	respGet.Body.Close()
	if respGet.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET, got %d", respGet.StatusCode)
	}

	// POST -> 200 with ProbeResult
	reqPost, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/tune/probe", nil)
	reqPost.Header.Set("Authorization", "Bearer "+testValidToken)
	respPost, err := http.DefaultClient.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	defer respPost.Body.Close()
	if respPost.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on POST /sys/tune/probe, got %d", respPost.StatusCode)
	}
	var got tune.ProbeResult
	if err := json.NewDecoder(respPost.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Source != "speedtest" || got.BandwidthMbps != 500 || got.RTTMs != 38 || got.MeasuredMbps != 485 {
		t.Fatalf("unexpected probe result: %+v", got)
	}
}

