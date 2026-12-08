package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"honkd/internal/auth"
)

func TestSemverParseAndCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.1.0-beta.6", "v0.1.0-beta.5", 1},
		{"v0.1.0-beta.10", "v0.1.0-beta.2", 1},
		{"v0.1.0", "v0.1.0-beta.99", 1},
		{"v0.1.0-alpha.1", "v0.1.0-beta.1", -1},
		{"v0.1.0-1", "v0.1.0-alpha", -1},
		{"v0.1.0-beta", "v0.1.0-beta.1", -1},
		{"v1.2.3", "1.2.3", 0},
	}
	for _, tc := range cases {
		sa, okA := ParseSemver(tc.a)
		sb, okB := ParseSemver(tc.b)
		if !okA || !okB {
			t.Fatalf("failed to parse %q or %q", tc.a, tc.b)
		}
		if got := CompareSemver(sa, sb); got != tc.want {
			t.Fatalf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if _, ok := ParseSemver("not-a-version"); ok {
		t.Fatalf("expected invalid semver to fail parsing")
	}
}

func TestNormalizeConsoleTitleAndUIMeta(t *testing.T) {
	if got := NormalizeConsoleTitle("  \x00\n  "); got != DefaultConsoleTitle {
		t.Fatalf("expected default title, got %q", got)
	}
	// 60 Chinese runes should truncate cleanly to 48 runes without corrupting UTF-8
	longTitle := strings.Repeat("控", 60)
	norm := NormalizeConsoleTitle(longTitle)
	if len([]rune(norm)) != 48 {
		t.Fatalf("expected 48 runes, got %d (%q)", len([]rune(norm)), norm)
	}

	dataDir := t.TempDir()
	uiDir := filepath.Join(dataDir, "ui")
	if err := os.MkdirAll(uiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	idxPath := filepath.Join(uiDir, "index.html")
	if err := os.WriteFile(idxPath, []byte("<html><head><title>Old</title></head></html>"), 0o644); err != nil {
		t.Fatal(err)
	}

	h := New(Config{DataDir: dataDir})
	if got := h.ReadUIMeta()["console_title"]; got != DefaultConsoleTitle {
		t.Fatalf("expected default title before write, got %q", got)
	}

	saved, err := h.WriteUIMeta("My <Gateway> & Panel")
	if err != nil {
		t.Fatal(err)
	}
	if saved["console_title"] != "My <Gateway> & Panel" {
		t.Fatalf("unexpected saved title: %+v", saved)
	}
	if got := h.ReadUIMeta()["console_title"]; got != "My <Gateway> & Panel" {
		t.Fatalf("expected persisted title, got %q", got)
	}
	idxData, _ := os.ReadFile(idxPath)
	if !strings.Contains(string(idxData), "<title>My &lt;Gateway&gt; &amp; Panel</title>") {
		t.Fatalf("expected escaped <title> in index.html, got %s", string(idxData))
	}
}

func buildTestTarGz(t *testing.T, entries map[string][]byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for name, content := range entries {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestUpdaterEndpointsAndAtomicUpgradeRollback(t *testing.T) {
	const token = "valid-updater-token"

	dataDir := t.TempDir()
	binDir := t.TempDir()
	honkBin := filepath.Join(binDir, "honk-core")
	if err := os.WriteFile(honkBin, []byte("OLD_BINARY_v0.1.0-beta.5"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Create local geoip.dat with known content
	geoipData := []byte("geoip-v1")
	if err := os.WriteFile(filepath.Join(dataDir, "geoip.dat"), geoipData, 0o644); err != nil {
		t.Fatal(err)
	}
	geoipSum := sha256.Sum256(geoipData)
	geoipSHA := hex.EncodeToString(geoipSum[:])
	newGeositeSHA := strings.Repeat("a", 64)

	archiveBytes, archiveSHA := buildTestTarGz(t, map[string][]byte{
		"honk-core-v0.1.0-beta.6/honk-core": []byte("NEW_BINARY_v0.1.0-beta.6"),
	})
	assetName := "honk-core-v0.1.0-beta.6-x86_64-unknown-linux-gnu-full.tar.gz"

	var upstreamHealthy atomic.Bool
	upstreamHealthy.Store(true)
	var currentEngineVer atomic.Value
	currentEngineVer.Store("v0.1.0-beta.5")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			if !upstreamHealthy.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/v1/version":
			if r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"engine": map[string]any{"version": currentEngineVer.Load().(string)},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	var githubFail atomic.Bool
	var badChecksum atomic.Bool
	var ghServer *httptest.Server
	ghServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			if githubFail.Load() {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"tag_name":     "v0.2.0-draft",
					"draft":        true,
					"published_at": "2026-11-20T00:00:00Z",
				},
				{
					"tag_name":     "v0.1.0-beta.6",
					"draft":        false,
					"published_at": "2026-11-12T00:00:00Z",
					"html_url":     "https://github.com/daeuniverse/honk/releases/tag/v0.1.0-beta.6",
					"assets": []map[string]any{
						{"name": assetName, "browser_download_url": ghServer.URL + "/dl/" + assetName},
						{"name": "SHA256SUMS", "browser_download_url": ghServer.URL + "/dl/SHA256SUMS"},
					},
				},
			})
		case "/dl/SHA256SUMS":
			sha := archiveSHA
			if badChecksum.Load() {
				sha = strings.Repeat("0", 64)
			}
			_, _ = w.Write([]byte(sha + "  " + assetName + "\n"))
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		case "/geo/geoip.sha256sum":
			_, _ = w.Write([]byte(geoipSHA + "  geoip.dat\n"))
		case "/geo/geosite.sha256sum":
			_, _ = w.Write([]byte(newGeositeSHA + "  geosite.dat\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghServer.Close()

	var restartCount atomic.Int32
	h := New(Config{
		Upstream:           upstream.URL,
		DataDir:            dataDir,
		HonkBin:            honkBin,
		ServiceName:        "honk-core",
		Verifier:           auth.NewVerifier(upstream.URL, 10*time.Second),
		ReleasesAPI:        ghServer.URL + "/releases",
		Arch:               "x86_64",
		HealthWaitTimeout:  200 * time.Millisecond,
		HealthPollInterval: 20 * time.Millisecond,
		GeodataSources: map[string]GeodataSource{
			"geoip":   {Filename: "geoip.dat", SHA256URL: ghServer.URL + "/geo/geoip.sha256sum"},
			"geosite": {Filename: "geosite.dat", SHA256URL: ghServer.URL + "/geo/geosite.sha256sum"},
		},
		RunBinaryVersion: func(ctx context.Context, binPath string) (string, error) {
			data, err := os.ReadFile(binPath)
			if err != nil {
				return "", err
			}
			return string(data), nil
		},
		RestartService: func(ctx context.Context, unit string) error {
			restartCount.Add(1)
			return nil
		},
	})

	mux := http.NewServeMux()
	h.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. Public healthz & ui-meta GET
	resp, err := http.Get(ts.URL + "/sys/updater/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz failed: %v %d", err, resp.StatusCode)
	}
	resp.Body.Close()

	resp, err = http.Get(ts.URL + "/sys/updater/ui-meta")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("ui-meta GET failed: %v", err)
	}
	var meta map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&meta)
	resp.Body.Close()
	if meta["console_title"] != DefaultConsoleTitle {
		t.Fatalf("unexpected default ui-meta: %+v", meta)
	}

	// 2. POST ui-meta requires auth
	resp, _ = http.Post(ts.URL+"/sys/updater/ui-meta", "application/json", strings.NewReader(`{"console_title":"Test"}`))
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 for unauthenticated POST ui-meta, got %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/updater/ui-meta", strings.NewReader(`{"console_title":"My Honk"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = http.DefaultClient.Do(req)
	var postMeta map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&postMeta)
	resp.Body.Close()
	if resp.StatusCode != 200 || postMeta["ok"] != true || postMeta["console_title"] != "My Honk" {
		t.Fatalf("unexpected POST ui-meta: %d %+v", resp.StatusCode, postMeta)
	}

	// 3. GET /sys/updater/check (core + geodata)
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/sys/updater/check", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = http.DefaultClient.Do(req)
	var chk map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&chk)
	resp.Body.Close()
	if resp.StatusCode != 200 || chk["core_checked"] != true || chk["has_update"] != true || chk["latest"] != "v0.1.0-beta.6" {
		t.Fatalf("unexpected check payload: %d %+v", resp.StatusCode, chk)
	}
	geo := chk["geodata"].(map[string]any)
	if geo["checked"] != true || geo["has_update"] != true {
		t.Fatalf("expected geodata update (geosite missing), got %+v", geo)
	}

	// 4. GET /sys/updater/check degraded when GitHub fails but geodata succeeds
	githubFail.Store(true)
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/sys/updater/check", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = http.DefaultClient.Do(req)
	var chkDeg map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&chkDeg)
	resp.Body.Close()
	githubFail.Store(false)
	if resp.StatusCode != 200 || chkDeg["core_checked"] != false || chkDeg["latest"] != nil {
		t.Fatalf("expected degraded 200 with core_checked=false, got %d %+v", resp.StatusCode, chkDeg)
	}

	// 5. POST /sys/updater/upgrade checksum mismatch
	badChecksum.Store(true)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/sys/updater/upgrade", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = http.DefaultClient.Do(req)
	var badRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&badRes)
	resp.Body.Close()
	badChecksum.Store(false)
	if resp.StatusCode != 500 || badRes["error"] != "checksum_mismatch" {
		t.Fatalf("expected checksum_mismatch 500, got %d %+v", resp.StatusCode, badRes)
	}

	// 6. POST /sys/updater/upgrade automatic rollback on unhealthy restart
	upstreamHealthy.Store(false)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/sys/updater/upgrade", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = http.DefaultClient.Do(req)
	var rbRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&rbRes)
	resp.Body.Close()
	upstreamHealthy.Store(true)
	if resp.StatusCode != 500 || rbRes["error"] != "upgrade_rolled_back" {
		t.Fatalf("expected upgrade_rolled_back 500, got %d %+v", resp.StatusCode, rbRes)
	}
	binAfterRB, _ := os.ReadFile(honkBin)
	if string(binAfterRB) != "OLD_BINARY_v0.1.0-beta.5" {
		t.Fatalf("expected original binary restored after rollback, got %q", string(binAfterRB))
	}

	// 7. POST /sys/updater/upgrade success
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/sys/updater/upgrade", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = http.DefaultClient.Do(req)
	var okRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&okRes)
	resp.Body.Close()
	if resp.StatusCode != 200 || okRes["status"] != "upgraded" || okRes["version"] != "v0.1.0-beta.6" {
		t.Fatalf("expected upgraded 200, got %d %+v", resp.StatusCode, okRes)
	}
	binAfterUp, _ := os.ReadFile(honkBin)
	if string(binAfterUp) != "NEW_BINARY_v0.1.0-beta.6" {
		t.Fatalf("expected upgraded binary on disk, got %q", string(binAfterUp))
	}

	// 8. POST /sys/updater/upgrade already up_to_date
	currentEngineVer.Store("v0.1.0-beta.6")
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/sys/updater/upgrade", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = http.DefaultClient.Do(req)
	var upToDateRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&upToDateRes)
	resp.Body.Close()
	if resp.StatusCode != 200 || upToDateRes["status"] != "up_to_date" {
		t.Fatalf("expected up_to_date 200, got %d %+v", resp.StatusCode, upToDateRes)
	}
}

func TestExtractTarGzRejectsTraversal(t *testing.T) {
	badBytes, _ := buildTestTarGz(t, map[string][]byte{
		"../escape": []byte("evil"),
	})
	archive := filepath.Join(t.TempDir(), "bad.tar.gz")
	if err := os.WriteFile(archive, badBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := extractTarGzSafe(archive, t.TempDir())
	var uerr *UpgradeError
	if !errors.As(err, &uerr) || uerr.Code != "unsafe_archive_path" {
		t.Fatalf("expected unsafe_archive_path error, got %v", err)
	}
}

func TestUpdaterBundleManagedModeProtectsCustomCore(t *testing.T) {
	t.Setenv("HONK_RELEASES_API", "")
	const token = "bundle-token"

	dataDir := t.TempDir()
	binPath := filepath.Join(t.TempDir(), "honk-core")
	if err := os.WriteFile(binPath, []byte("CUSTOM_DUALCORE_BINARY_v0.1.0-beta.6"), 0o755); err != nil {
		t.Fatal(err)
	}

	geoSHA := strings.Repeat("b", 64)
	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(geoSHA + "  geo.dat\n"))
	}))
	defer geoSrv.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/version" && r.Header.Get("Authorization") == "Bearer "+token {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"engine": map[string]any{"version": "v0.1.0-beta.6"},
			})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	h := New(Config{
		Upstream: upstream.URL,
		DataDir:  dataDir,
		HonkBin:  binPath,
		Verifier: auth.NewVerifier(upstream.URL, 10*time.Second),
		GeodataSources: map[string]GeodataSource{
			"geoip": {Filename: "geoip.dat", SHA256URL: geoSrv.URL + "/geoip.sha256sum"},
		},
	})
	mux := http.NewServeMux()
	h.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. GET /sys/updater/check must report managed_by_bundle=true, has_update=false, status=up_to_date without touching GitHub releases.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/sys/updater/check", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var chk map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&chk)
	resp.Body.Close()
	if resp.StatusCode != 200 || chk["managed_by_bundle"] != true || chk["has_update"] != false || chk["status"] != "up_to_date" {
		t.Fatalf("unexpected bundle-managed check payload: %d %+v", resp.StatusCode, chk)
	}
	if msg, _ := chk["message"].(string); !strings.Contains(msg, "双核") {
		t.Fatalf("expected Chinese bundle message, got %q", msg)
	}

	// 2. POST /sys/updater/upgrade must NOT overwrite HonkBin and must return managed_by_bundle=true.
	reqUp, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/updater/upgrade", nil)
	reqUp.Header.Set("Authorization", "Bearer "+token)
	respUp, err := http.DefaultClient.Do(reqUp)
	if err != nil {
		t.Fatal(err)
	}
	var up map[string]any
	_ = json.NewDecoder(respUp.Body).Decode(&up)
	respUp.Body.Close()
	if respUp.StatusCode != 200 || up["managed_by_bundle"] != true || up["has_update"] != false || up["status"] != "up_to_date" {
		t.Fatalf("unexpected bundle-managed upgrade payload: %d %+v", respUp.StatusCode, up)
	}
	binBytes, _ := os.ReadFile(binPath)
	if string(binBytes) != "CUSTOM_DUALCORE_BINARY_v0.1.0-beta.6" {
		t.Fatalf("custom honk-core binary was unexpectedly modified: %q", string(binBytes))
	}
}
