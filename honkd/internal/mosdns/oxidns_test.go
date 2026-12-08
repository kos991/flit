package mosdns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"honkd/internal/service"
)

type stubOxiSvc struct {
	actions []string
}

func (s *stubOxiSvc) Do(_ context.Context, action string) (service.ActionResult, error) {
	s.actions = append(s.actions, action)
	return service.ActionResult{Action: action, OK: true}, nil
}

func TestRenderOxiDNSYAMLAndUnit(t *testing.T) {
	cacheDir := t.TempDir()
	cnIPFile := filepath.Join(cacheDir, cnIPFilename)
	if err := os.WriteFile(cnIPFile, []byte("1.0.1.0/24\n223.5.5.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Engine = EngineOxiDNS
	cfg.CNFallbackThresholdMs = 100
	cfg.CNUpstreams = []string{"223.5.5.5:53", "119.29.29.29:53"}
	cfg.RemoteUpstreams = []string{"https://dmit.jinfei.org/dq", "https://bwg.wwa.im/dq"}

	out := RenderOxiDNSYAML(cfg, cacheDir)
	cnIPSlash := path.Join(filepath.ToSlash(cacheDir), cnIPFilename)

	mustContain := []string{
		"api:\n  http:\n    listen: \"127.0.0.1:9099\"\n",
		"      cache_negative: true\n",
		"        - addr: \"https://dmit.jinfei.org/dq\"\n          bootstrap: \"223.5.5.5:53\"\n          idle_timeout: 45s\n",
		"        - addr: \"https://bwg.wwa.im/dq\"\n          bootstrap: \"223.5.5.5:53\"\n          idle_timeout: 45s\n",
		"  - tag: cn_ip\n    type: ip_set\n    args:\n      files:\n        - " + strconv.Quote(cnIPSlash) + "\n",
		"      threshold: 100\n",
		"      - exec: $fallback_cn\n",
		"      listen: \"127.0.0.1:5353\"\n",
		"      listen: \"127.0.0.1:5354\"\n",
	}
	for _, frag := range mustContain {
		if !strings.Contains(out, frag) {
			t.Errorf("RenderOxiDNSYAML missing fragment:\n%s\n--- got ---\n%s", frag, out)
		}
	}

	if strings.Contains(out, "api:\n  http: \"") {
		t.Errorf("RenderOxiDNSYAML must use nested api.http.listen, not flat api.http:\n%s", out)
	}
	if strings.Contains(out, "bootstrap: \"223.5.5.5\"\n") {
		t.Errorf("RenderOxiDNSYAML must use literal IP:port bootstrap (223.5.5.5:53):\n%s", out)
	}

	unit := RenderOxiDNSSystemdUnit("/usr/local/bin/oxidns", "/etc/honk/oxidns.yaml", "/var/lib/honk/oxidns")
	if !strings.Contains(unit, "ExecStartPre=/usr/local/bin/oxidns check -c /etc/honk/oxidns.yaml -d /var/lib/honk/oxidns") {
		t.Errorf("expected ExecStartPre check in systemd unit:\n%s", unit)
	}
	if !strings.Contains(unit, "ExecStart=/usr/local/bin/oxidns start -c /etc/honk/oxidns.yaml -d /var/lib/honk/oxidns") {
		t.Errorf("expected ExecStart in systemd unit:\n%s", unit)
	}
}

func TestOxiDNSRoutingBypassAndMetrics(t *testing.T) {
	orig := "routing {\n    dip(geoip:private) -> direct\n    fallback: Proxy\n}\n"

	withBypass, changed := EnsureRoutingBypassForEngine(orig, EngineOxiDNS)
	if !changed {
		t.Fatalf("expected bypass rule to be injected")
	}
	wantLine := "    pname(oxidns) && dport(53) -> direct(must) # managed: oxidns-backend"
	if !strings.Contains(withBypass, "routing {\n"+wantLine+"\n") {
		t.Fatalf("unexpected bypass output:\n%s", withBypass)
	}

	// Idempotent second call
	again, changed2 := EnsureRoutingBypassForEngine(withBypass, EngineOxiDNS)
	if changed2 || again != withBypass {
		t.Fatalf("expected second EnsureRoutingBypassForEngine to be no-op")
	}

	// Remove cleans it back to original
	cleaned, removed := RemoveRoutingBypassForEngine(withBypass, "")
	if !removed || cleaned != orig {
		t.Fatalf("expected RemoveRoutingBypassForEngine to restore original:\n%s", cleaned)
	}

	// Parse OxiDNS Prometheus metrics
	sampleMetrics := `# HELP cache_lookup_total Cache lookups
cache_lookup_total{plugin_tag="cache_cn"} 80
cache_hit_total{plugin_tag="cache_cn",kind="fresh"} 60
cache_hit_total{plugin_tag="cache_cn",kind="stale"} 10
cache_miss_total{plugin_tag="cache_cn"} 10
cache_lookup_total{plugin_tag="cache_remote"} 20
cache_hit_total{plugin_tag="cache_remote",kind="fresh"} 15
cache_hit_total{plugin_tag="cache_remote",kind="stale"} 0
cache_miss_total{plugin_tag="cache_remote"} 5
`
	m := parseOxiDNSMetrics(sampleMetrics)
	if m == nil {
		t.Fatalf("expected non-nil EngineMetrics")
	}
	if m.TotalLookups != 100 || m.TotalHits != 85 || m.HitRatePct != 85.0 {
		t.Fatalf("unexpected parsed metrics: %+v", m)
	}
	if m.CNStaleHits != 10 || m.RemoteMisses != 5 {
		t.Fatalf("unexpected breakdown metrics: %+v", m)
	}
}

func TestOxiDNSManagerLifecycle(t *testing.T) {
	var mu sync.Mutex
	var flushedPaths []string

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/metrics":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(`cache_lookup_total{plugin_tag="cache_cn"} 10
cache_hit_total{plugin_tag="cache_cn",kind="fresh"} 8
cache_miss_total{plugin_tag="cache_cn"} 2
`))
		case "/api/plugins/cache_cn/flush", "/api/plugins/cache_remote/flush":
			mu.Lock()
			flushedPaths = append(flushedPaths, r.URL.Path)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"cleared_entries":4}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()
	apiAddr := strings.TrimPrefix(apiSrv.URL, "http://")

	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	binPath := filepath.Join(base, "usr", "local", "bin", "oxidns")
	systemdDir := filepath.Join(base, "etc", "systemd", "system")

	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho 'oxidns 1.7.1 (full)'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Seed legacy mosdns cn_ip.txt to verify auto-migration to oxidns/
	legacyMosdnsDir := filepath.Join(dataDir, "mosdns")
	if err := os.MkdirAll(legacyMosdnsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyMosdnsDir, cnIPFilename), []byte("223.5.5.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	origDAE := "dns {\n    upstream {\n        alidns: 'udp://223.5.5.5:53'\n        cloudflare: 'https://1.1.1.1/dns-query'\n    }\n    routing {\n        request {\n            qname(geosite:cn) -> alidns\n            fallback: cloudflare\n        }\n    }\n}\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.d", "40-dns.dae"), []byte(origDAE), 0o600); err != nil {
		t.Fatal(err)
	}
	origRouting := "routing {\n    dip(geoip:private) -> direct\n    fallback: Proxy\n}\n"
	routingPath := filepath.Join(cfgDir, "config.d", "30-routing.dae")
	if err := os.WriteFile(routingPath, []byte(origRouting), 0o600); err != nil {
		t.Fatal(err)
	}

	active := false
	checkCalls := 0
	failNextCheck := false
	runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if name == binPath {
			if len(args) > 0 && args[0] == "--version" {
				return []byte("oxidns 1.7.1 (full)\n"), nil
			}
			if len(args) > 0 && args[0] == "check" {
				checkCalls++
				if failNextCheck {
					failNextCheck = false
					return []byte("invalid upstream syntax"), errors.New("exit status 1")
				}
				return []byte("Configuration is valid\n"), nil
			}
		}
		if name == "systemctl" && len(args) > 0 {
			switch args[0] {
			case "show":
				if active {
					return []byte("ActiveState=active\n"), nil
				}
				return []byte("ActiveState=inactive\n"), nil
			case "enable":
				if len(args) > 1 && args[1] == "--now" {
					active = true
				}
			case "restart":
				active = true
			case "disable":
				active = false
			}
		}
		return nil, nil
	}

	honkSvc := &stubOxiSvc{}

	mgr := NewManager(ManagerOptions{
		Engine:         EngineOxiDNS,
		ConfigDir:      cfgDir,
		DataDir:        dataDir,
		BinaryPath:     binPath,
		SystemdDir:     systemdDir,
		HonkServiceMgr: honkSvc,
		HTTPClient:     apiSrv.Client(),
		Runner:         runner,
		LookPath:       func(string) (string, error) { return "/usr/bin/systemctl", nil },
	})

	// Enable OxiDNS
	st, err := mgr.Enable(context.Background(), &Config{APIAddr: apiAddr})
	if err != nil {
		t.Fatalf("Enable OxiDNS failed: %v", err)
	}
	if st.Engine != EngineOxiDNS || !st.Enabled || !st.ServiceActive || st.Version != "1.7.1 (full)" {
		t.Fatalf("unexpected OxiDNS enabled status: %+v", st)
	}
	if st.ServiceUnit != "honk-oxidns.service" {
		t.Fatalf("expected honk-oxidns.service, got %q", st.ServiceUnit)
	}
	if st.Metrics == nil || st.Metrics.TotalLookups != 10 || st.Metrics.HitRatePct != 80.0 {
		t.Fatalf("expected live OxiDNS metrics in Status, got %+v", st.Metrics)
	}
	if !st.CNIP.Exists || !st.CNIP.GuardActive {
		t.Fatalf("expected cn_ip.txt to be auto-migrated from mosdns/ to oxidns/: %+v", st.CNIP)
	}
	if checkCalls != 1 {
		t.Fatalf("expected oxidns check to run once during Enable, got %d", checkCalls)
	}

	// Verify oxidns.yaml and honk-oxidns.service
	yamlRaw, err := os.ReadFile(filepath.Join(cfgDir, "oxidns.yaml"))
	if err != nil {
		t.Fatalf("expected oxidns.yaml: %v", err)
	}
	if !strings.Contains(string(yamlRaw), "listen: "+strconv.Quote(apiAddr)) || !strings.Contains(string(yamlRaw), "bootstrap: \"223.5.5.5:53\"") {
		t.Fatalf("unexpected oxidns.yaml:\n%s", string(yamlRaw))
	}
	unitRaw, err := os.ReadFile(filepath.Join(systemdDir, "honk-oxidns.service"))
	if err != nil {
		t.Fatalf("expected honk-oxidns.service: %v", err)
	}
	if !strings.Contains(string(unitRaw), "ExecStartPre=") {
		t.Fatalf("expected ExecStartPre in honk-oxidns.service:\n%s", string(unitRaw))
	}

	// Verify 30-routing.dae has pname(oxidns) bypass
	routingRaw, _ := os.ReadFile(routingPath)
	if !strings.Contains(string(routingRaw), "pname(oxidns) && dport(53) -> direct(must)") {
		t.Fatalf("expected oxidns bypass in 30-routing.dae:\n%s", string(routingRaw))
	}

	// Verify failing oxidns check aborts UpdateConfig without clobbering oxidns.yaml
	mu.Lock()
	failNextCheck = true
	mu.Unlock()
	if _, err := mgr.UpdateConfig(context.Background(), Config{CNFallbackThresholdMs: 222}); err == nil {
		t.Fatalf("expected UpdateConfig to fail when oxidns check fails")
	}
	yamlAfterFailed, _ := os.ReadFile(filepath.Join(cfgDir, "oxidns.yaml"))
	if string(yamlAfterFailed) != string(yamlRaw) {
		t.Fatalf("oxidns.yaml should not be modified when oxidns check fails")
	}

	// FlushCache hits /api/plugins/*/flush
	flushed, err := mgr.FlushCache(context.Background())
	if err != nil || len(flushed) != 2 {
		t.Fatalf("FlushCache failed: flushed=%v err=%v", flushed, err)
	}
	if len(flushedPaths) != 2 || flushedPaths[0] != "/api/plugins/cache_cn/flush" || flushedPaths[1] != "/api/plugins/cache_remote/flush" {
		t.Fatalf("unexpected OxiDNS flush paths: %v", flushedPaths)
	}

	// Disable restores 40-dns.dae & 30-routing.dae
	stOff, err := mgr.Disable(context.Background())
	if err != nil || stOff.Enabled || stOff.ServiceActive {
		t.Fatalf("Disable failed: st=%+v err=%v", stOff, err)
	}
	routingRestored, _ := os.ReadFile(routingPath)
	if string(routingRestored) != origRouting {
		t.Fatalf("expected 30-routing.dae restored on Disable:\n%s", string(routingRestored))
	}
}

type stubRoundTripper func(*http.Request) (*http.Response, error)

func (f stubRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpdateCNIP_FrontProxyFallbackOnDirectEOF(t *testing.T) {
	t.Setenv("HONK_GITHUB_PROXY", "")
	cfgDir := t.TempDir()
	dataDir := t.TempDir()

	var listLines []string
	for i := 0; i < 120; i++ {
		listLines = append(listLines, fmt.Sprintf("1.1.%d.0/24", i))
	}
	listBody := strings.Join(listLines, "\n") + "\n"
	sumHex := sha256Hex([]byte(listBody))

	var hostsSeen []string
	client := &http.Client{
		Transport: stubRoundTripper(func(r *http.Request) (*http.Response, error) {
			hostsSeen = append(hostsSeen, r.URL.Host)
			if r.URL.Host == "raw.githubusercontent.com" {
				return nil, io.EOF
			}
			if r.URL.Host == "gh-proxy.org" {
				body := listBody
				if strings.HasSuffix(r.URL.Path, ".sha256sum") {
					body = sumHex + "  IPchnroute\n"
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}
			return &http.Response{StatusCode: http.StatusBadGateway, Body: http.NoBody}, nil
		}),
	}

	mgr := NewManager(ManagerOptions{
		Engine:     EngineOxiDNS,
		ConfigDir:  cfgDir,
		DataDir:    dataDir,
		HTTPClient: client,
		Runner:     func(context.Context, string, ...string) ([]byte, error) { return []byte("inactive\n"), nil },
		LookPath:   func(string) (string, error) { return "/usr/bin/systemctl", nil },
	})

	res, err := mgr.UpdateCNIP(context.Background())
	if err != nil {
		t.Fatalf("UpdateCNIP expected front-proxy fallback to succeed, got err: %v", err)
	}
	if !res.Updated || res.EntryCount != 120 || res.SHA256 != sumHex {
		t.Fatalf("unexpected UpdateCNIP result: %+v", res)
	}
	if !strings.HasPrefix(res.SourceURL, "https://gh-proxy.org/") {
		t.Fatalf("expected winning front proxy URL in SourceURL, got %q", res.SourceURL)
	}
	// Checksum failed on raw.githubusercontent.com -> fell back to gh-proxy.org;
	// List download should stick directly to gh-proxy.org on its first attempt!
	if len(hostsSeen) != 3 || hostsSeen[0] != "raw.githubusercontent.com" || hostsSeen[1] != "gh-proxy.org" || hostsSeen[2] != "gh-proxy.org" {
		t.Fatalf("expected [raw.githubusercontent.com, gh-proxy.org, gh-proxy.org], got %v", hostsSeen)
	}
}
