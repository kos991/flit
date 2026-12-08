package sysapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"honkd/internal/auth"
	"honkd/internal/mosdns"
	"honkd/internal/sysapi"
	"honkd/internal/tune"
)

func TestComponentsAndDualCoreSyncEndpoints(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/v1/version":
			if r.Header.Get("Authorization") != "Bearer test-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "oxidns"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dataDir, "geosite.dat"), []byte("geo"), 0o644)
	_ = os.WriteFile(filepath.Join(dataDir, "geoip.dat"), []byte("geo"), 0o644)
	_ = os.WriteFile(filepath.Join(dataDir, "oxidns", "cn_ip.txt"), []byte("1.0.1.0/24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "10-nodes.dae"), []byte("node {\n  hy: 'hy2://pass@198.51.100.8:443/?sni=hy.example.com#hy'\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"), []byte("routing {\n  pname(oxidns) -> direct(must)\n  domain(geosite:cn) -> direct\n  fallback: Proxy\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "40-dns.dae"), []byte(mosdns.RenderDualCoreDAE()), 0o600)

	mgr := mosdns.NewManager(mosdns.ManagerOptions{
		Engine:         mosdns.EngineOxiDNS,
		ConfigDir:      cfgDir,
		DataDir:        dataDir,
		BinaryPath:     filepath.Join(base, "oxidns-missing"),
		HonkServiceMgr: &stubHonkSvc{},
		LookPath:       func(string) (string, error) { return "", os.ErrNotExist },
	})

	var capturedQuicOpts tune.StackExtrasApplyOptions
	h := sysapi.New(sysapi.Config{
		Upstream:       upstream.URL,
		ConfigDir:      cfgDir,
		DataDir:        dataDir,
		TuneConfigPath: filepath.Join(base, "99-honk-tcp.conf"),
		Verifier:       auth.NewVerifier(upstream.URL, 0),
		MosdnsMgr:      mgr,
		TuneExtrasApplier: func(_ context.Context, opts tune.StackExtrasApplyOptions) (tune.StackExtrasApplyResult, error) {
			capturedQuicOpts = opts
			return tune.StackExtrasApplyResult{Applied: true, Message: "ok"}, nil
		},
	})
	mux := http.NewServeMux()
	h.Register(mux)

	// 1. GET /sys/components
	req := httptest.NewRequest(http.MethodGet, "/sys/components", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sys/components status=%d body=%s", rec.Code, rec.Body.String())
	}
	var comp sysapi.ComponentsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &comp); err != nil {
		t.Fatal(err)
	}
	if len(comp.Components) != 8 {
		t.Fatalf("expected 8 components, got %d", len(comp.Components))
	}
	if comp.Autopilot == nil || !comp.Autopilot.Enabled || comp.Autopilot.IntervalSec != 15 {
		t.Fatalf("expected Autopilot enabled with interval_sec=15, got %+v", comp.Autopilot)
	}
	if comp.Nodes.Total != 1 || len(comp.Nodes.UDP443Hosts) != 1 || comp.Nodes.UDP443Hosts[0] != "198.51.100.8" {
		t.Fatalf("unexpected node summary: %+v", comp.Nodes)
	}

	// 2. POST /sys/components/toggle quic_reject -> auto-exempts UDP-443 node IP
	req2 := httptest.NewRequest(http.MethodPost, "/sys/components/toggle", bytes.NewBufferString(`{"feature":"quic_reject","enabled":true}`))
	req2.Header.Set("Authorization", "Bearer test-token")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("POST /sys/components/toggle status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	if capturedQuicOpts.QuicReject == nil || !*capturedQuicOpts.QuicReject {
		t.Fatalf("expected QuicReject=true, got %+v", capturedQuicOpts)
	}
	if len(capturedQuicOpts.QuicExemptIPs) != 1 || capturedQuicOpts.QuicExemptIPs[0] != "198.51.100.8" {
		t.Fatalf("expected auto-exempted UDP-443 IP 198.51.100.8, got %+v", capturedQuicOpts.QuicExemptIPs)
	}

	// 3. POST /sys/dualcore/sync-nodes
	req3 := httptest.NewRequest(http.MethodPost, "/sys/dualcore/sync-nodes", nil)
	req3.Header.Set("Authorization", "Bearer test-token")
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("POST /sys/dualcore/sync-nodes status=%d body=%s", rec3.Code, rec3.Body.String())
	}
}

func TestBuildKernelProfileDualLayerBaselineAndEnhanced(t *testing.T) {
	p7 := sysapi.BuildKernelProfile("7.3.3-x64v3-xanmod1", "amd64", true)
	if p7.Tier != "enhanced_7x" || !p7.ExitBypassGuard || !p7.QuadrantHealthLease || p7.RecommendXanMod7x {
		t.Fatalf("unexpected 7.x profile: %+v", p7)
	}

	p612x86 := sysapi.BuildKernelProfile("6.12.27-amd64", "amd64", true)
	if p612x86.Tier != "baseline_6_12_lts" || !p612x86.ExitBypassGuard || !p612x86.QuadrantHealthLease || !p612x86.RecommendXanMod7x {
		t.Fatalf("unexpected 6.12 x86_64 profile: %+v", p612x86)
	}

	p612arm := sysapi.BuildKernelProfile("6.12.27-arm64", "arm64", true)
	if p612arm.Tier != "baseline_6_12_lts" || !p612arm.ExitBypassGuard || p612arm.RecommendXanMod7x {
		t.Fatalf("unexpected 6.12 arm64 profile (must not recommend XanMod): %+v", p612arm)
	}
}
