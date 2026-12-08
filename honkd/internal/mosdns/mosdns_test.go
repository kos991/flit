package mosdns

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"honkd/internal/bundle"
	"honkd/internal/service"
)

func TestRenderYAML(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CNUpstreams = []string{
		"udp://223.5.5.5:53 -> direct",
		"'119.29.29.29'",
	}
	cfg.RemoteUpstreams = []string{
		"https://1.1.1.1/dns-query -> Proxy",
		"tls://dns.google:853",
		"quic://dns.adguard-dns.com",
		"8.8.8.8:53",
	}

	out := RenderYAML(cfg, "/var/lib/honk/mosdns")

	mustContain := []string{
		"log:\n  level: warn\n",
		"api:\n  http: \"127.0.0.1:9099\"\n",
		"  - tag: cache_cn\n    type: cache\n",
		"      size: 65536\n",
		"      lazy_cache_ttl: 86400\n",
		"      dump_file: /var/lib/honk/mosdns/cache_cn.dump\n",
		"      dump_interval: 300\n",
		"  - tag: cache_remote\n    type: cache\n",
		"      size: 131072\n",
		"      dump_file: /var/lib/honk/mosdns/cache_remote.dump\n",
		"  - tag: forward_cn\n    type: forward\n    args:\n      concurrent: 2\n",
		"        - addr: \"223.5.5.5:53\"\n        - addr: \"119.29.29.29\"\n",
		"  - tag: forward_remote\n    type: forward\n    args:\n      concurrent: 3\n",
		"        - addr: \"https://1.1.1.1/dns-query\"\n          bootstrap: \"223.5.5.5\"\n          idle_timeout: 45\n",
		"        - addr: \"tls://dns.google:853\"\n          bootstrap: \"223.5.5.5\"\n",
		"        - addr: \"quic://dns.adguard-dns.com\"\n          bootstrap: \"223.5.5.5\"\n",
		"        - addr: \"8.8.8.8:53\"\n",
		"  - tag: seq_cn\n    type: sequence\n",
		"      - exec: $cache_cn\n      - matches: has_resp\n        exec: accept\n      - exec: $forward_cn\n",
		"  - tag: seq_remote\n    type: sequence\n",
		"      - exec: $cache_remote\n      - matches: has_resp\n        exec: accept\n      - exec: $forward_remote\n",
		"  - tag: udp_cn\n    type: udp_server\n    args:\n      entry: seq_cn\n      listen: \"127.0.0.1:5353\"\n",
		"  - tag: tcp_cn\n    type: tcp_server\n    args:\n      entry: seq_cn\n      listen: \"127.0.0.1:5353\"\n",
		"  - tag: udp_remote\n    type: udp_server\n    args:\n      entry: seq_remote\n      listen: \"127.0.0.1:5354\"\n",
		"  - tag: tcp_remote\n    type: tcp_server\n    args:\n      entry: seq_remote\n      listen: \"127.0.0.1:5354\"\n",
	}

	for _, s := range mustContain {
		if !strings.Contains(out, s) {
			t.Errorf("RenderYAML missing expected fragment:\n%s\n--- got ---\n%s", s, out)
		}
	}

	// Bare IP 8.8.8.8:53 should NOT get bootstrap
	if strings.Contains(out, "- addr: \"8.8.8.8:53\"\n          bootstrap:") {
		t.Errorf("bare IP upstream should not have bootstrap:\n%s", out)
	}

	// Hostname without scheme SHOULD get bootstrap
	if !needsBootstrap("dns.alidns.com:53") {
		t.Fatalf("expected hostname upstream to require bootstrap")
	}
	if !needsBootstrap("h3://dns.google/dns-query") {
		t.Fatalf("expected h3:// upstream to require bootstrap")
	}
	if needsBootstrap("223.5.5.5") || needsBootstrap("119.29.29.29:53") {
		t.Fatalf("bare IPv4 should not require bootstrap")
	}
}

func TestRenderYAMLWithCNIPGuard(t *testing.T) {
	cacheDir := t.TempDir()
	cnIPFile := filepath.Join(cacheDir, cnIPFilename)
	if err := os.WriteFile(cnIPFile, []byte("1.0.1.0/24\n223.5.5.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.CNFallbackThresholdMs = 250
	out := RenderYAML(cfg, cacheDir)

	cnIPSlash := path.Join(filepath.ToSlash(cacheDir), cnIPFilename)
	mustContain := []string{
		"  - tag: cn_ip\n    type: ip_set\n    args:\n      files:\n        - " + strconv.Quote(cnIPSlash) + "\n",
		"      ips:\n",
		"        - \"10.0.0.0/8\"\n",
		"        - \"100.64.0.0/10\"\n",
		"        - \"127.0.0.0/8\"\n",
		"        - \"169.254.0.0/16\"\n",
		"        - \"172.16.0.0/12\"\n",
		"        - \"192.168.0.0/16\"\n",
		"  - tag: query_cn_verified\n    type: sequence\n    args:\n      - exec: $forward_cn\n      - matches: resp_ip $cn_ip\n        exec: accept\n      - exec: drop_resp\n",
		"  - tag: fallback_cn\n    type: fallback\n    args:\n      primary: query_cn_verified\n      secondary: forward_remote\n      threshold: 250\n      always_standby: false\n",
		"  - tag: seq_cn\n    type: sequence\n    args:\n      - exec: $cache_cn\n      - matches: has_resp\n        exec: accept\n      - exec: $fallback_cn\n",
	}
	for _, s := range mustContain {
		if !strings.Contains(out, s) {
			t.Errorf("guarded RenderYAML missing expected fragment:\n%s\n--- got ---\n%s", s, out)
		}
	}

	// Default threshold (150) when CNFallbackThresholdMs is unset (0).
	cfgDefaultThreshold := DefaultConfig()
	cfgDefaultThreshold.CNFallbackThresholdMs = 0
	outDefault := RenderYAML(cfgDefaultThreshold, cacheDir)
	if !strings.Contains(outDefault, "      threshold: 150\n") {
		t.Errorf("expected default threshold 150 when CNFallbackThresholdMs=0:\n%s", outDefault)
	}

	// Explicitly disabling CNIPGuard yields unguarded YAML even when cn_ip.txt exists.
	disabled := false
	cfgDisabled := DefaultConfig()
	cfgDisabled.CNIPGuard = &disabled
	outDisabled := RenderYAML(cfgDisabled, cacheDir)
	for _, forbidden := range []string{"tag: cn_ip", "tag: query_cn_verified", "tag: fallback_cn", "$fallback_cn"} {
		if strings.Contains(outDisabled, forbidden) {
			t.Errorf("disabled guard RenderYAML should not contain %q:\n%s", forbidden, outDisabled)
		}
	}
	wantUnguardedSeq := "  - tag: seq_cn\n    type: sequence\n    args:\n      - exec: $cache_cn\n      - matches: has_resp\n        exec: accept\n      - exec: $forward_cn\n"
	if !strings.Contains(outDisabled, wantUnguardedSeq) {
		t.Errorf("disabled guard RenderYAML missing unguarded seq_cn:\n%s", outDisabled)
	}

	// Missing cn_ip.txt yields unguarded YAML even when CNIPGuard is enabled.
	missingDir := t.TempDir()
	enabled := true
	cfgEnabled := DefaultConfig()
	cfgEnabled.CNIPGuard = &enabled
	outMissing := RenderYAML(cfgEnabled, missingDir)
	for _, forbidden := range []string{"tag: cn_ip", "tag: query_cn_verified", "tag: fallback_cn", "$fallback_cn"} {
		if strings.Contains(outMissing, forbidden) {
			t.Errorf("missing cn_ip.txt RenderYAML should not contain %q:\n%s", forbidden, outMissing)
		}
	}
	if !strings.Contains(outMissing, wantUnguardedSeq) {
		t.Errorf("missing cn_ip.txt RenderYAML missing unguarded seq_cn:\n%s", outMissing)
	}

	// Empty cn_ip.txt (0 bytes) also keeps guard inactive.
	emptyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(emptyDir, cnIPFilename), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	outEmpty := RenderYAML(DefaultConfig(), emptyDir)
	if strings.Contains(outEmpty, "tag: cn_ip") || !strings.Contains(outEmpty, wantUnguardedSeq) {
		t.Errorf("empty cn_ip.txt should not activate guard:\n%s", outEmpty)
	}
}

func TestCNIPGuardConfigValidationCloneAndMerge(t *testing.T) {
	// Default helper behavior
	if !DefaultConfig().CNIPGuardEnabled() {
		t.Fatalf("expected nil CNIPGuard to default to enabled")
	}
	f := false
	tr := true
	if (Config{CNIPGuard: &f}).CNIPGuardEnabled() {
		t.Fatalf("expected explicit false CNIPGuard to be disabled")
	}
	if !(Config{CNIPGuard: &tr}).CNIPGuardEnabled() {
		t.Fatalf("expected explicit true CNIPGuard to be enabled")
	}

	// Clone deep-copies CNIPGuard pointer
	origBool := true
	orig := DefaultConfig()
	orig.CNIPGuard = &origBool
	cloned := orig.Clone()
	if cloned.CNIPGuard == nil || cloned.CNIPGuard == orig.CNIPGuard || !*cloned.CNIPGuard {
		t.Fatalf("expected Clone to deep-copy CNIPGuard pointer")
	}
	*orig.CNIPGuard = false
	if !*cloned.CNIPGuard {
		t.Fatalf("mutating original CNIPGuard should not affect cloned Config")
	}

	// MergeConfig preserves base when override is nil/zero, and deep-copies non-nil override
	baseBool := true
	base := DefaultConfig()
	base.CNIPGuard = &baseBool
	base.CNFallbackThresholdMs = 200

	mergedNoOp := MergeConfig(base, Config{})
	if mergedNoOp.CNIPGuard == nil || !*mergedNoOp.CNIPGuard || mergedNoOp.CNIPGuard == base.CNIPGuard {
		t.Fatalf("expected MergeConfig with nil override to preserve deep-copied base CNIPGuard")
	}
	if mergedNoOp.CNFallbackThresholdMs != 200 {
		t.Fatalf("expected MergeConfig with zero threshold to preserve base 200, got %d", mergedNoOp.CNFallbackThresholdMs)
	}

	overrideBool := false
	mergedOverride := MergeConfig(base, Config{
		CNIPGuard:             &overrideBool,
		CNFallbackThresholdMs: 400,
	})
	if mergedOverride.CNIPGuard == nil || *mergedOverride.CNIPGuard {
		t.Fatalf("expected MergeConfig to apply false CNIPGuard override")
	}
	if mergedOverride.CNFallbackThresholdMs != 400 {
		t.Fatalf("expected MergeConfig to apply threshold 400, got %d", mergedOverride.CNFallbackThresholdMs)
	}
	overrideBool = true
	if *mergedOverride.CNIPGuard {
		t.Fatalf("mutating override CNIPGuard pointer should not affect merged Config")
	}

	// NormalizeAndValidate: 0 defaults to 150; valid bounds 30..3000; out-of-range fails
	cfgZero := DefaultConfig()
	cfgZero.CNFallbackThresholdMs = 0
	norm, err := cfgZero.NormalizeAndValidate()
	if err != nil {
		t.Fatalf("expected 0 threshold to normalize cleanly, got err: %v", err)
	}
	if norm.CNFallbackThresholdMs != DefaultCNFallbackThresholdMs {
		t.Fatalf("expected normalized threshold %d, got %d", DefaultCNFallbackThresholdMs, norm.CNFallbackThresholdMs)
	}

	for _, validThreshold := range []int{30, 150, 3000} {
		c := DefaultConfig()
		c.CNFallbackThresholdMs = validThreshold
		got, verr := c.NormalizeAndValidate()
		if verr != nil {
			t.Fatalf("expected threshold %d to be valid, got err: %v", validThreshold, verr)
		}
		if got.CNFallbackThresholdMs != validThreshold {
			t.Fatalf("expected threshold %d, got %d", validThreshold, got.CNFallbackThresholdMs)
		}
	}

	for _, invalidThreshold := range []int{-1, 1, 29, 3001, 10000} {
		c := DefaultConfig()
		c.CNFallbackThresholdMs = invalidThreshold
		_, verr := c.NormalizeAndValidate()
		if verr == nil || !errors.Is(verr, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for threshold %d, got: %v", invalidThreshold, verr)
		}
	}
}

func TestParseDAEUpstreamsAndRewrite(t *testing.T) {
	sample := `# DNS upstream and routing skeleton

dns {
    ipversion_prefer: 4
    upstream {
        alidns: 'udp://223.5.5.5:53' -> direct
        dnspod: 'udp://119.29.29.29:53'
        cloudflare: 'https://1.1.1.1/dns-query' -> Proxy
        googledns: 'tcp+udp://8.8.8.8:53'
    }
    routing {
        request {
            qtype(https) -> reject
            qname(geosite:category-ads-all) -> reject # block ads
            qname(geosite:cn) -> alidns
            qname(suffix:bilibili.com) -> dnspod
            qname(geosite:google) -> cloudflare
            fallback: googledns
        }
        response {
            upstream(googledns, cloudflare) -> accept
            ip(geoip:private) && !qname(geosite:cn) -> googledns
            fallback: accept
        }
    }
}
`

	cn, remote := ParseDAEUpstreams(sample)
	if len(cn) != 2 || cn[0] != "223.5.5.5:53" || cn[1] != "119.29.29.29:53" {
		t.Fatalf("unexpected cn upstreams: %#v", cn)
	}
	if len(remote) != 2 || remote[0] != "https://1.1.1.1/dns-query" || remote[1] != "8.8.8.8:53" {
		t.Fatalf("unexpected remote upstreams: %#v", remote)
	}

	rewritten := RewriteDAEForMosdns(sample, 5353, 5354)
	if !IsLinkedContent(rewritten) {
		t.Fatalf("expected rewritten content to be detected as linked")
	}

	mustContain := []string{
		"# mosdns-backend: enabled",
		"mosdns_cn: 'udp://127.0.0.1:5353' -> direct",
		"mosdns_remote: 'udp://127.0.0.1:5354' -> direct",
		"qtype(https) -> reject",
		"qname(geosite:category-ads-all) -> reject # block ads",
		"qname(geosite:cn) -> mosdns_cn",
		"qname(suffix:bilibili.com) -> mosdns_cn",
		"qname(geosite:google) -> mosdns_remote",
		"fallback: mosdns_remote",
		"upstream(mosdns_remote) -> accept",
		"ip(geoip:private) && !qname(geosite:cn) -> mosdns_remote",
		"fallback: accept",
	}
	for _, s := range mustContain {
		if !strings.Contains(rewritten, s) {
			t.Errorf("rewritten 40-dns.dae missing %q:\n%s", s, rewritten)
		}
	}

	if strings.Contains(rewritten, "alidns") || strings.Contains(rewritten, "googledns") || strings.Contains(rewritten, "cloudflare") {
		t.Errorf("rewritten 40-dns.dae still contains old upstream names:\n%s", rewritten)
	}

	// Rewriting an already-rewritten file with updated ports is idempotent (no duplicate marker).
	updated := RewriteDAEForMosdns(rewritten, 15353, 15354)
	if strings.Count(updated, mosdnsLinkMarker) != 1 {
		t.Fatalf("expected exactly one link marker, got:\n%s", updated)
	}
	if !strings.Contains(updated, "mosdns_cn: 'udp://127.0.0.1:15353' -> direct") ||
		!strings.Contains(updated, "mosdns_remote: 'udp://127.0.0.1:15354' -> direct") {
		t.Fatalf("expected updated ports in rewritten dae:\n%s", updated)
	}

	// ParseDAEUpstreams ignores mosdns_cn / mosdns_remote
	cn2, rem2 := ParseDAEUpstreams(updated)
	if len(cn2) != 0 || len(rem2) != 0 {
		t.Fatalf("expected ParseDAEUpstreams to ignore mosdns_cn/mosdns_remote, got cn=%v remote=%v", cn2, rem2)
	}
}

func TestEnsureAndRemoveRoutingBypassForMosdns(t *testing.T) {
	orig := `# Traffic routing rules

routing {
    pname(nexttrace, NetworkManager, systemd-resolved, dnsmasq) -> direct(must)
    dip(geoip:private) -> direct(must)
    fallback: Proxy
}
`

	// Injects rule right after routing {
	updated, changed := EnsureRoutingBypassForMosdns(orig)
	if !changed {
		t.Fatalf("expected EnsureRoutingBypassForMosdns to report changed=true")
	}
	wantLine := "    pname(mosdns) && dport(53) -> direct(must) # managed: mosdns-backend"
	wantBlock := "routing {\n" + wantLine + "\n    pname(nexttrace,"
	if !strings.Contains(updated, wantBlock) {
		t.Fatalf("expected bypass rule immediately after routing {:\n%s", updated)
	}

	// Idempotent on second call
	again, changedAgain := EnsureRoutingBypassForMosdns(updated)
	if changedAgain || again != updated {
		t.Fatalf("expected idempotent EnsureRoutingBypassForMosdns, changed=%v\n%s", changedAgain, again)
	}

	// Idempotent when content already contains pname(mosdns) in another case/form
	customExisting := "routing {\n    PNAME(mosdns) -> direct(must)\n    fallback: Proxy\n}\n"
	unchangedCustom, changedCustom := EnsureRoutingBypassForMosdns(customExisting)
	if changedCustom || unchangedCustom != customExisting {
		t.Fatalf("expected existing pname(mosdns) to be left unchanged, changed=%v\n%s", changedCustom, unchangedCustom)
	}

	// Matches 2-space indentation
	twoSpace := "routing {\n  dip(geoip:private) -> direct(must)\n  fallback: Proxy\n}\n"
	twoSpaceUpdated, changedTwo := EnsureRoutingBypassForMosdns(twoSpace)
	if !changedTwo {
		t.Fatalf("expected 2-space routing block to be updated")
	}
	if !strings.Contains(twoSpaceUpdated, "routing {\n  pname(mosdns) && dport(53) -> direct(must) # managed: mosdns-backend\n  dip(geoip:private)") {
		t.Fatalf("expected 2-space indentation to be preserved:\n%s", twoSpaceUpdated)
	}

	// Empty routing block falls back to 4 spaces
	emptyRouting := "routing {\n}\n"
	emptyUpdated, changedEmpty := EnsureRoutingBypassForMosdns(emptyRouting)
	if !changedEmpty || emptyUpdated != "routing {\n"+wantLine+"\n}\n" {
		t.Fatalf("unexpected result for empty routing block (changed=%v):\n%s", changedEmpty, emptyUpdated)
	}

	// No routing block -> unchanged
	noRouting := "# empty config\n"
	if res, ch := EnsureRoutingBypassForMosdns(noRouting); ch || res != noRouting {
		t.Fatalf("expected unchanged content when routing block is missing, changed=%v", ch)
	}

	// Remove restores exact original content
	restored, removed := RemoveRoutingBypassForMosdns(updated)
	if !removed {
		t.Fatalf("expected RemoveRoutingBypassForMosdns to report changed=true")
	}
	if restored != orig {
		t.Fatalf("expected restored routing content to match original:\n--- got ---\n%s\n--- want ---\n%s", restored, orig)
	}

	// Remove is idempotent when rule is absent
	if res, ch := RemoveRoutingBypassForMosdns(restored); ch || res != restored {
		t.Fatalf("expected idempotent RemoveRoutingBypassForMosdns, changed=%v", ch)
	}

	// Remove also strips rule without the # managed: mosdns-backend comment
	withoutComment := "routing {\n    pname(mosdns) && dport(53) -> direct(must)\n    fallback: Proxy\n}\n"
	cleaned, cleanedChanged := RemoveRoutingBypassForMosdns(withoutComment)
	if !cleanedChanged || cleaned != "routing {\n    fallback: Proxy\n}\n" {
		t.Fatalf("expected uncommented bypass rule to be removed (changed=%v):\n%s", cleanedChanged, cleaned)
	}

	// Remove does not delete unrelated custom mosdns rules
	if res, ch := RemoveRoutingBypassForMosdns(customExisting); ch || res != customExisting {
		t.Fatalf("expected unrelated mosdns rule to be preserved (changed=%v):\n%s", ch, res)
	}
}

type fakeServiceController struct {
	mu           sync.Mutex
	failReload   bool
	actions      []string
	failAll      bool
	onDo         func(action string)
}

func (f *fakeServiceController) Do(_ context.Context, action string) (service.ActionResult, error) {
	f.mu.Lock()
	f.actions = append(f.actions, action)
	cb := f.onDo
	failAll := f.failAll
	failReload := f.failReload
	f.mu.Unlock()
	if cb != nil {
		cb(action)
	}
	if failAll {
		return service.ActionResult{Action: action, OK: false}, errors.New("service failed")
	}
	if failReload && action == "reload" {
		return service.ActionResult{Action: action, OK: false}, errors.New("reload unsupported")
	}
	return service.ActionResult{Action: action, OK: true}, nil
}

func TestManagerFullLifecycle(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	binPath := filepath.Join(base, "usr", "local", "bin", "mosdns")
	systemdDir := filepath.Join(base, "etc", "systemd", "system")

	origDAE := `# original dns config
dns {
    upstream {
        alidns: 'udp://223.5.5.5:53'
        cf_doh: 'https://1.1.1.1/dns-query' -> Proxy
    }
    routing {
        request {
            qname(geosite:cn) -> alidns
            fallback: cf_doh
        }
    }
}
`
	origRouting := `# Traffic routing rules
routing {
    pname(nexttrace, NetworkManager, systemd-resolved, dnsmasq) -> direct(must)
    dip(geoip:private) -> direct(must)
    fallback: Proxy
}
`
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	daePath := filepath.Join(cfgDir, "config.d", "40-dns.dae")
	if err := os.WriteFile(daePath, []byte(origDAE), 0o600); err != nil {
		t.Fatal(err)
	}
	routingPath := filepath.Join(cfgDir, "config.d", "30-routing.dae")
	if err := os.WriteFile(routingPath, []byte(origRouting), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	serviceActive := false
	var sysctlCalls []string

	runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if name == binPath && len(args) > 0 && args[0] == "version" {
			return []byte("v5.3.4\n"), nil
		}
		if name == "systemctl" {
			cmdLine := strings.Join(args, " ")
			sysctlCalls = append(sysctlCalls, cmdLine)
			if len(args) >= 2 && args[0] == "show" {
				if serviceActive {
					return []byte("ActiveState=active\n"), nil
				}
				return []byte("ActiveState=inactive\n"), nil
			}
			if len(args) >= 2 && args[0] == "enable" && args[1] == "--now" {
				serviceActive = true
				return nil, nil
			}
			if len(args) >= 2 && args[0] == "restart" {
				serviceActive = true
				return nil, nil
			}
			if len(args) >= 2 && args[0] == "disable" {
				serviceActive = false
				return nil, nil
			}
			return nil, nil
		}
		return nil, nil
	}

	var flushedPaths []string
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		flushedPaths = append(flushedPaths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer apiServer.Close()
	apiAddr := strings.TrimPrefix(apiServer.URL, "http://")

	var routingSnapshotsOnReload []string
	honkSvc := &fakeServiceController{
		failReload: true, // exercise reload -> restart fallback
		onDo: func(action string) {
			if action == "reload" {
				if raw, rerr := os.ReadFile(routingPath); rerr == nil {
					routingSnapshotsOnReload = append(routingSnapshotsOnReload, string(raw))
				}
			}
		},
	}

	extracted := false
	mgr := NewManager(ManagerOptions{
		ConfigDir:       cfgDir,
		DataDir:         dataDir,
		BinaryPath:      binPath,
		SystemdDir:      systemdDir,
		HonkServiceMgr:  honkSvc,
		Runner:          runner,
		LookPath:        func(string) (string, error) { return "/usr/bin/systemctl", nil },
		BundleExtractor: func(opts bundle.ExtractOptions) ([]bundle.ExtractStep, error) {
			extracted = true
			if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho v5.3.4\n"), 0o755); err != nil {
				return nil, err
			}
			return []bundle.ExtractStep{{Name: "mosdns", Path: binPath, Action: "extracted"}}, nil
		},
	})

	// Initial status before enable
	st0 := mgr.Status(context.Background())
	if st0.Enabled || st0.Installed || st0.HonkLinked {
		t.Fatalf("expected disabled/uninstalled/unlinked initially, got %+v", st0)
	}
	if len(st0.Config.RemoteUpstreams) != 1 || st0.Config.RemoteUpstreams[0] != "https://1.1.1.1/dns-query" {
		t.Fatalf("expected Status to seed remote upstreams from 40-dns.dae, got %+v", st0.Config.RemoteUpstreams)
	}
	if len(st0.AvailablePacks) != 6 {
		t.Fatalf("expected 6 available warmup packs, got %d", len(st0.AvailablePacks))
	}

	// Enable with APIAddr override pointing to httptest server
	st1, err := mgr.Enable(context.Background(), &Config{APIAddr: apiAddr})
	if err != nil {
		t.Fatalf("Enable failed: %v", err)
	}
	if !extracted {
		t.Fatalf("expected Enable to extract missing mosdns binary via bundle extractor")
	}
	if !st1.Enabled || !st1.Installed || !st1.ServiceActive || !st1.HonkLinked {
		t.Fatalf("expected fully enabled status, got %+v", st1)
	}
	if st1.Version != "v5.3.4" {
		t.Fatalf("expected version v5.3.4, got %q", st1.Version)
	}

	// Check backup file was created with original content
	backupBytes, err := os.ReadFile(filepath.Join(cfgDir, "config.d", "40-dns.dae.pre-mosdns"))
	if err != nil {
		t.Fatalf("expected backup file: %v", err)
	}
	if string(backupBytes) != origDAE {
		t.Fatalf("backup content mismatch")
	}

	// Check mosdns.yaml and systemd unit were generated
	yamlBytes, err := os.ReadFile(filepath.Join(cfgDir, "mosdns.yaml"))
	if err != nil {
		t.Fatalf("expected mosdns.yaml: %v", err)
	}
	if !strings.Contains(string(yamlBytes), "https://1.1.1.1/dns-query") ||
		!strings.Contains(string(yamlBytes), "bootstrap: \"223.5.5.5\"") {
		t.Fatalf("unexpected mosdns.yaml:\n%s", string(yamlBytes))
	}

	unitBytes, err := os.ReadFile(filepath.Join(systemdDir, "honk-mosdns.service"))
	if err != nil {
		t.Fatalf("expected honk-mosdns.service: %v", err)
	}
	if !strings.Contains(string(unitBytes), "LimitNOFILE=65536") || !strings.Contains(string(unitBytes), "mosdns start -c ") {
		t.Fatalf("unexpected systemd unit:\n%s", string(unitBytes))
	}

	// Verify honk-core fell back from reload -> restart
	if len(honkSvc.actions) < 2 || honkSvc.actions[0] != "reload" || honkSvc.actions[1] != "restart" {
		t.Fatalf("expected reload then restart fallback, got %v", honkSvc.actions)
	}

	// Verify 30-routing.dae had the mosdns bypass rule injected BEFORE honk-core reload
	expectedRoutingRule := "    pname(mosdns) && dport(53) -> direct(must) # managed: mosdns-backend"
	if len(routingSnapshotsOnReload) < 1 || !strings.Contains(routingSnapshotsOnReload[0], expectedRoutingRule) {
		t.Fatalf("expected 30-routing.dae to contain bypass rule before reload, snapshots=%v", routingSnapshotsOnReload)
	}
	routingAfterEnable, err := os.ReadFile(routingPath)
	if err != nil {
		t.Fatalf("read 30-routing.dae after Enable: %v", err)
	}
	if !strings.Contains(string(routingAfterEnable), "routing {\n"+expectedRoutingRule+"\n") {
		t.Fatalf("unexpected 30-routing.dae after Enable:\n%s", string(routingAfterEnable))
	}

	// Re-enabling must NOT overwrite the pre-mosdns backup or duplicate the routing bypass rule!
	if _, err := mgr.Enable(context.Background(), nil); err != nil {
		t.Fatalf("second Enable failed: %v", err)
	}
	backupBytes2, err := os.ReadFile(filepath.Join(cfgDir, "config.d", "40-dns.dae.pre-mosdns"))
	if err != nil || string(backupBytes2) != origDAE {
		t.Fatalf("second Enable clobbered original backup!")
	}
	routingAfterSecondEnable, err := os.ReadFile(routingPath)
	if err != nil {
		t.Fatalf("read 30-routing.dae after second Enable: %v", err)
	}
	if strings.Count(string(routingAfterSecondEnable), "pname(mosdns)") != 1 {
		t.Fatalf("expected exactly one mosdns bypass rule after second Enable:\n%s", string(routingAfterSecondEnable))
	}

	// UpdateConfig with new ports should update mosdns.yaml, restart mosdns, rewrite 40-dns.dae, and reload honk-core
	st2, err := mgr.UpdateConfig(context.Background(), Config{
		CNPort:     15353,
		RemotePort: 15354,
	})
	if err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	if st2.Config.CNPort != 15353 || st2.Config.RemotePort != 15354 {
		t.Fatalf("expected updated ports in config, got %+v", st2.Config)
	}
	daeAfterPort, _ := os.ReadFile(daePath)
	if !strings.Contains(string(daeAfterPort), "127.0.0.1:15353") || !strings.Contains(string(daeAfterPort), "127.0.0.1:15354") {
		t.Fatalf("expected 40-dns.dae to reflect updated ports:\n%s", string(daeAfterPort))
	}

	// Invalid config rejected
	if _, err := mgr.UpdateConfig(context.Background(), Config{CNPort: 5353, RemotePort: 5353}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for identical ports, got %v", err)
	}

	// FlushCache hits both endpoints
	flushed, err := mgr.FlushCache(context.Background())
	if err != nil {
		t.Fatalf("FlushCache failed: %v", err)
	}
	if len(flushed) != 2 || flushed[0] != "cache_cn" || flushed[1] != "cache_remote" {
		t.Fatalf("unexpected flushed list: %v", flushed)
	}
	if len(flushedPaths) != 2 || flushedPaths[0] != "/plugins/cache_cn/flush" || flushedPaths[1] != "/plugins/cache_remote/flush" {
		t.Fatalf("unexpected flush HTTP paths: %v", flushedPaths)
	}

	// Disable restores 40-dns.dae and 30-routing.dae, removes backup, stops mosdns, reloads honk-core
	st3, err := mgr.Disable(context.Background())
	if err != nil {
		t.Fatalf("Disable failed: %v", err)
	}
	if st3.Enabled || st3.ServiceActive || st3.HonkLinked {
		t.Fatalf("expected disabled/unlinked status after Disable, got %+v", st3)
	}
	restoredDAE, err := os.ReadFile(daePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredDAE) != origDAE {
		t.Fatalf("40-dns.dae was not restored to original content:\n%s", string(restoredDAE))
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "config.d", "40-dns.dae.pre-mosdns")); !os.IsNotExist(err) {
		t.Fatalf("expected backup file to be removed after Disable")
	}
	restoredRouting, err := os.ReadFile(routingPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredRouting) != origRouting {
		t.Fatalf("30-routing.dae was not restored to original content:\n--- got ---\n%s\n--- want ---\n%s", string(restoredRouting), origRouting)
	}
	lastReloadSnapshot := routingSnapshotsOnReload[len(routingSnapshotsOnReload)-1]
	if lastReloadSnapshot != origRouting {
		t.Fatalf("expected 30-routing.dae to be restored before honk-core reload during Disable:\n%s", lastReloadSnapshot)
	}
}

func TestWarmupRawUDPDNS(t *testing.T) {
	// Start a local mock UDP DNS server that verifies RFC 1035 A queries (no EDNS)
	// and responds with 1.2.3.4 for normal domains and NXDOMAIN for "nx.invalid".
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	var seenNoEDNS int
	var mu sync.Mutex

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				continue
			}
			req := make([]byte, n)
			copy(req, buf[:n])

			arCount := binary.BigEndian.Uint16(req[10:12])
			if arCount == 0 {
				mu.Lock()
				seenNoEDNS++
				mu.Unlock()
			}

			// Extract qname to decide NOERROR vs NXDOMAIN
			qname := decodeTestQName(req)
			resp := buildMockDNSResponse(req, qname == "nx.invalid")
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	mgr := NewManager(ManagerOptions{
		ConfigDir:     t.TempDir(),
		DataDir:       t.TempDir(),
		WarmupTarget:  pc.LocalAddr().String(),
		WarmupTimeout: 2 * time.Second,
	})

	res, err := mgr.Warmup(context.Background(), []string{"github"}, []string{"nx.invalid", "github.com"})
	if err != nil {
		t.Fatalf("Warmup failed: %v", err)
	}

	// github pack has 6 domains + 1 unique custom domain ("nx.invalid"; "github.com" is deduplicated)
	if res.Total != 7 {
		t.Fatalf("expected 7 total domains, got %d (%+v)", res.Total, res.Results)
	}
	if res.Succeeded != 6 || res.Failed != 1 {
		t.Fatalf("expected 6 succeeded / 1 failed, got %d / %d (%+v)", res.Succeeded, res.Failed, res.Results)
	}

	foundOK := false
	foundNX := false
	for _, r := range res.Results {
		if r.Domain == "github.com" {
			if !r.OK || len(r.Answers) != 1 || r.Answers[0] != "1.2.3.4" {
				t.Fatalf("unexpected github.com result: %+v", r)
			}
			foundOK = true
		}
		if r.Domain == "nx.invalid" {
			if r.OK || !strings.Contains(r.Error, "NXDOMAIN") {
				t.Fatalf("unexpected nx.invalid result: %+v", r)
			}
			foundNX = true
		}
	}
	if !foundOK || !foundNX {
		t.Fatalf("missing expected domain results: foundOK=%v foundNX=%v", foundOK, foundNX)
	}

	mu.Lock()
	noEDNSCount := seenNoEDNS
	mu.Unlock()
	if noEDNSCount != 7 {
		t.Fatalf("expected all 7 DNS queries to have ARCOUNT=0 (no EDNS), got %d", noEDNSCount)
	}
}

func decodeTestQName(pkt []byte) string {
	var labels []string
	off := 12
	for off < len(pkt) {
		l := int(pkt[off])
		off++
		if l == 0 {
			break
		}
		if off+l > len(pkt) {
			break
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	return strings.Join(labels, ".")
}

func buildMockDNSResponse(req []byte, nxdomain bool) []byte {
	// Echo header + question
	off := 12
	for off < len(req) && req[off] != 0 {
		off += 1 + int(req[off])
	}
	qEnd := off + 1 + 4
	if qEnd > len(req) {
		qEnd = len(req)
	}

	resp := make([]byte, 0, qEnd+16)
	resp = append(resp, req[:qEnd]...)

	if nxdomain {
		binary.BigEndian.PutUint16(resp[2:4], 0x8183) // QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN)
		binary.BigEndian.PutUint16(resp[6:8], 0)      // ANCOUNT=0
		return resp
	}

	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1, RD=1, RA=1, RCODE=0 (NOERROR)
	binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT=1

	// Answer RR: pointer to offset 12 (0xC00C), Type A (1), Class IN (1), TTL 60, RDLEN 4, 1.2.3.4
	ans := []byte{
		0xC0, 0x0C,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x3C,
		0x00, 0x04,
		1, 2, 3, 4,
	}
	resp = append(resp, ans...)
	return resp
}
