package mosdns

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"honkd/internal/service"
)

func boolPtr(v bool) *bool { return &v }

func TestRenderOxiDNSFrontendYAML_FullAndToggles(t *testing.T) {
	cacheDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cacheDir, cnIPFilename), []byte("223.5.5.0/24\n119.29.29.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Engine = EngineOxiDNS
	cfg.Mode = ModeFrontend
	cfg.CNUpstreams = []string{"223.5.5.5:53", "119.29.29.29:53"}
	cfg.RemoteUpstreams = []string{"https://dmit.jinfei.org/dq"}
	cfg.CNFallbackThresholdMs = 150

	yamlFull := RenderEngineYAMLWithBypass(cfg, cacheDir, EngineOxiDNS, []string{"domain:jinfei.org"})
	mustContain := []string{
		"# managed: oxidns (dual-core frontend mode)",
		"tag: metrics\n    type: metrics_collector",
		"tag: recorder\n    type: query_recorder",
		"tag: custom_allow\n    type: domain_set",
		"tag: geosite_ads\n    type: geosite",
		"tag: adguard_custom\n    type: adguard_rule",
		"tag: learned_cn\n    type: dynamic_domain_set",
		"tag: learn_cn\n    type: learn_domain",
		"tag: block_ads\n    type: black_hole",
		"tag: block_nodata\n    type: black_hole",
		"tag: cn_ip_selector\n    type: ip_selector",
		"tag: main_cache\n    type: cache",
		"size: 262144",
		"tag: push_honk_projection\n    type: http_request",
		`url: "http://127.0.0.1:9526/projection"`,
		"ttl: 7200",
		"idle_timeout: 45s",
		`"domain:jinfei.org"`,
		`"domain:push.apple.com"`,
		"tag: forward_remote\n    type: forward\n    args:\n      concurrent: 2\n      response_selection: balanced",
		"min_conns: 2",
		"timeout: 2500ms",
		`addr: "https://1.1.1.1/dns-query"`,
		"qtype AAAA HTTPS SVCB",
		"tag: udp_main\n    type: udp_server\n    args:\n      entry: seq_main\n      listen: \"0.0.0.0:53\"",
		"tag: tcp_main\n    type: tcp_server\n    args:\n      entry: seq_main\n      listen: \"0.0.0.0:53\"",
		"tag: seq_promote_cn\n    type: sequence",
		"tag: seq_unknown_zero_leak\n    type: sequence",
		"      - exec: $seq_unknown_zero_leak",
	}
	for _, frag := range mustContain {
		if !strings.Contains(yamlFull, frag) {
			t.Errorf("frontend YAML missing %q\n--- got ---\n%s", frag, yamlFull)
		}
	}
	// Verify $push_honk_projection is registered ABOVE $main_cache (and AFTER $block_ads)
	// so 100% of cache hits refresh honk-core's :9526 eBPF projection while blocked queries short-circuit.
	idxAds := strings.LastIndex(yamlFull, "exec: $block_ads")
	idxProj := strings.Index(yamlFull, "exec: $push_honk_projection")
	idxCache := strings.Index(yamlFull, "exec: $main_cache")
	if !(idxAds > 0 && idxProj > idxAds && idxCache > idxProj) {
		t.Errorf("expected $block_ads (%d) < $push_honk_projection (%d) < $main_cache (%d):\n%s", idxAds, idxProj, idxCache, yamlFull)
	}
	// Duplicate unproxied OxiDNS daily_cron must be disabled by default (honkd StartCNIPAutoUpdater coordinates 04:00 updates).
	if strings.Contains(yamlFull, "tag: daily_cron") || strings.Contains(yamlFull, "tag: dl_cnip") {
		t.Errorf("frontend YAML must omit duplicate daily_cron by default:\n%s", yamlFull)
	}
	// Explicit CronCNIPSchedule still renders daily_cron cleanly when requested.
	cfgWithCron := cfg.Clone()
	cfgWithCron.CronCNIPSchedule = "0 4 * * *"
	yamlWithCron := RenderEngineYAMLWithBypass(cfgWithCron, cacheDir, EngineOxiDNS, nil)
	if !strings.Contains(yamlWithCron, `schedule: "0 4 * * *"`) || !strings.Contains(yamlWithCron, "tag: reload_cnip\n    type: reload_provider") {
		t.Errorf("explicit CronCNIPSchedule should render daily_cron:\n%s", yamlWithCron)
	}
	if strings.Contains(yamlFull, "seq_unknown_cn") || strings.Contains(yamlFull, "fallback_unknown") {
		t.Errorf("frontend YAML must NOT send unknown domains to CN DNS first:\n%s", yamlFull)
	}
	if idxGlobal, idxCN := strings.Index(yamlFull, "qname $geosite_global"), strings.Index(yamlFull, "qname $geosite_cn"); idxGlobal < 0 || idxCN < 0 || idxGlobal > idxCN {
		t.Errorf("geosite_global must be matched BEFORE geosite_cn to prevent overlap leaks (global=%d, cn=%d)", idxGlobal, idxCN)
	}

	// Multiple remote DoH upstreams must render concurrent racing so fastest upstream wins.
	cfgFailover := cfg.Clone()
	cfgFailover.RemoteUpstreams = []string{"https://dmit.jinfei.org/dq", "https://cao.wwa.im/dq"}
	yamlFailover := RenderEngineYAMLWithBypass(cfgFailover, cacheDir, EngineOxiDNS, []string{"domain:jinfei.org", "domain:wwa.im"})
	for _, frag := range []string{
		"tag: forward_remote\n    type: forward\n    args:\n      concurrent: 2\n      response_selection: balanced",
		"min_conns: 2",
		"timeout: 2500ms",
		`addr: "https://dmit.jinfei.org/dq"`,
		`addr: "https://cao.wwa.im/dq"`,
	} {
		if !strings.Contains(yamlFailover, frag) {
			t.Errorf("failover YAML missing %q:\n%s", frag, yamlFailover)
		}
	}
	if strings.Contains(yamlFull, "127.0.0.1:5353") || strings.Contains(yamlFull, "\n          cron:") {
		t.Errorf("frontend YAML must not contain legacy :5353 or invalid cron: key:\n%s", yamlFull)
	}

	// Verify disabling optional features cleanly removes plugins and references.
	cfgMin := cfg.Clone()
	cfgMin.AdblockEnabled = boolPtr(false)
	cfgMin.BlockAAAAHTTPS = boolPtr(false)
	cfgMin.IPSelectorEnabled = boolPtr(false)
	cfgMin.LearnDomainEnabled = boolPtr(false)
	cfgMin.QueryRecorderEnabled = boolPtr(false)
	cfgMin.CNIPAutoUpdate = boolPtr(false)
	cfgMin.ProjectionListen = "off"

	yamlMin := RenderEngineYAMLWithBypass(cfgMin, cacheDir, EngineOxiDNS, nil)
	for _, forbidden := range []string{
		"tag: recorder", "$recorder",
		"tag: block_ads", "$block_ads",
		"tag: block_nodata", "$block_nodata",
		"tag: cn_ip_selector", "$cn_ip_selector",
		"tag: learned_cn", "$learned_cn", "$learn_cn",
		"tag: push_honk_projection", "$push_honk_projection",
		"tag: daily_cron",
	} {
		if strings.Contains(yamlMin, forbidden) {
			t.Errorf("disabled feature token %q still present in minimal YAML:\n%s", forbidden, yamlMin)
		}
	}
}

func TestParseOxiDNSMetrics_DualCoreFull(t *testing.T) {
	raw := `
cache_lookup_total{plugin_tag="main_cache"} 2000
cache_hit_total{plugin_tag="main_cache",kind="fresh"} 1200
cache_hit_total{plugin_tag="main_cache",kind="stale"} 500
cache_miss_total{plugin_tag="main_cache"} 300
cache_entry_count{plugin_tag="main_cache"} 1293
query_total{plugin_tag="metrics",name="main"} 4000
query_error_total{plugin_tag="metrics",name="main"} 12
query_latency_count{plugin_tag="metrics",name="main"} 4000
query_latency_sum_ms{plugin_tag="metrics",name="main"} 16000
blackhole_block_total{plugin_tag="block_ads"} 42
blackhole_block_total{plugin_tag="block_nodata"} 1500
ip_selector_probe_total{plugin_tag="cn_ip_selector",method="tcp:443",result="success"} 500
ip_selector_probe_total{plugin_tag="cn_ip_selector",method="tcp:443",result="failure"} 10
ip_selector_probe_latency_count{plugin_tag="cn_ip_selector",method="tcp:443"} 500
ip_selector_probe_latency_sum_ms{plugin_tag="cn_ip_selector",method="tcp:443"} 7500
ip_selector_selected_total{plugin_tag="cn_ip_selector",source="probe"} 75
ip_selector_selected_total{plugin_tag="cn_ip_selector",source="cache"} 165
ip_selector_cache_entries{plugin_tag="cn_ip_selector"} 28
forward_query_total{plugin_tag="forward_cn"} 467
forward_query_total{plugin_tag="forward_remote"} 324
http_request_dispatch_total{plugin_tag="push_honk_projection"} 690
http_request_error_total{plugin_tag="push_honk_projection"} 0
`
	m := parseOxiDNSMetrics(raw)
	if m == nil {
		t.Fatal("expected non-nil EngineMetrics")
	}
	if m.TotalLookups != 2000 || m.TotalHits != 1700 || m.HitRatePct != 85.0 || m.MainEntries != 1293 {
		t.Fatalf("unexpected cache metrics: %+v", m)
	}
	if m.QueryTotal != 4000 || m.QueryErrors != 12 || m.AvgLatencyMs != 4.0 {
		t.Fatalf("unexpected query metrics: %+v", m)
	}
	if m.AdblockHits != 42 || m.NodataHits != 1500 {
		t.Fatalf("unexpected blackhole metrics: %+v", m)
	}
	if m.IPSelectorProbes != 510 || m.IPSelectorSelected != 240 || m.IPSelectorCacheEntries != 28 || m.IPSelectorAvgProbeMs != 15.0 {
		t.Fatalf("unexpected ip_selector metrics: %+v", m)
	}
	if m.ForwardCNQueries != 467 || m.ForwardRemoteQueries != 324 || m.ProjectionDispatched != 690 {
		t.Fatalf("unexpected forward/projection metrics: %+v", m)
	}
}

func TestDualCoreLifecycle_AutoDetectFlushRulesAndHotReloadCNIP(t *testing.T) {
	var mu sync.Mutex
	var apiHits []string
	var systemctlRestarts int

	oxiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		apiHits = append(apiHits, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/api/metrics":
			_, _ = w.Write([]byte("cache_lookup_total{plugin_tag=\"main_cache\"} 100\ncache_hit_total{plugin_tag=\"main_cache\",kind=\"fresh\"} 90\n"))
		case "/api/plugins/main_cache/flush":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/plugins/adguard_custom/reload", "/api/plugins/custom_allow/reload",
			"/api/plugins/learned_cn/reload", "/api/plugins/cn_ip/reload":
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"status":"reloaded"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer oxiSrv.Close()

	projSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stats" {
			_, _ = w.Write([]byte(`{"requests":42,"injected_ips":128,"seeded_domains":5,"seeded_ips":19,"errors":0}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer projSrv.Close()

	var cnListBuf strings.Builder
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&cnListBuf, "1.2.%d.0/24\n", i)
	}
	cnListBytes := []byte(cnListBuf.String())
	sum := sha256.Sum256(cnListBytes)
	cnSHA := hex.EncodeToString(sum[:])
	cnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha256sum") {
			_, _ = w.Write([]byte(cnSHA + "  IPchnroute\n"))
			return
		}
		_, _ = w.Write(cnListBytes)
	}))
	defer cnSrv.Close()

	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	oxiDir := filepath.Join(dataDir, "oxidns")
	binPath := filepath.Join(base, "usr", "local", "bin", "oxidns")
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(oxiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate existing live dual-core deployment WITHOUT "mode" in mosdns-engine.json!
	if err := os.WriteFile(filepath.Join(cfgDir, "config.dae"), []byte("global {\n    mux_warm_carriers: 4\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.d", "40-dns.dae"), []byte(RenderDualCoreDAE()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "oxidns.yaml"), []byte("plugins:\n  - tag: udp_main\n    args:\n      listen: \"0.0.0.0:53\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oxiDir, learnedCNFilename), []byte("domain:a.cn\ndomain:b.cn\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oxiDir, adguardCustomFilename), []byte("! comment\n||ads.example.com^\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oxiDir, customAllowFilename), []byte("# comment\ndomain:good.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	apiAddr := strings.TrimPrefix(oxiSrv.URL, "http://")
	projAddr := strings.TrimPrefix(projSrv.URL, "http://")
	if err := os.WriteFile(filepath.Join(cfgDir, engineStateFilename), []byte(fmt.Sprintf(`{
  "engine": "oxidns",
  "api_addr": %q,
  "projection_listen": %q,
  "cn_ip_url": %q,
  "cn_ip_checksum_url": %q,
  "cn_upstreams": ["223.5.5.5:53"],
  "remote_upstreams": ["https://dmit.jinfei.org/dq"]
}`, apiAddr, projAddr, cnSrv.URL+"/IPchnroute", cnSrv.URL+"/IPchnroute.sha256sum")), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(ManagerOptions{
		Engine:     EngineOxiDNS,
		ConfigDir:  cfgDir,
		DataDir:    dataDir,
		BinaryPath: binPath,
		HTTPClient: oxiSrv.Client(),
		LookPath:   func(string) (string, error) { return "/usr/bin/systemctl", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == binPath && len(args) > 0 && args[0] == "--version" {
				return []byte("oxidns 1.7.1 (full)\n"), nil
			}
			if name == binPath && len(args) > 0 && args[0] == "check" {
				return []byte("Configuration is valid\n"), nil
			}
			if name == "systemctl" && len(args) > 0 {
				if args[0] == "show" {
					return []byte("ActiveState=active\n"), nil
				}
				if args[0] == "restart" {
					mu.Lock()
					systemctlRestarts++
					mu.Unlock()
				}
			}
			return nil, nil
		},
	})

	// 1. Status auto-detects frontend mode and reports DualCore stats
	st := mgr.Status(context.Background())
	if !st.Enabled || !st.HonkLinked || !st.Config.IsFrontendMode() {
		t.Fatalf("expected auto-detected enabled frontend status, got %+v", st)
	}
	if st.DualCore == nil || !st.DualCore.DNSRedirectActive || st.DualCore.MuxWarmCarriers != 4 {
		t.Fatalf("unexpected DualCore status: %+v", st.DualCore)
	}
	if st.DualCore.ProjectionBridge == nil || !st.DualCore.ProjectionBridge.Active || st.DualCore.ProjectionBridge.InjectedIPs != 128 {
		t.Fatalf("unexpected ProjectionBridge status: %+v", st.DualCore.ProjectionBridge)
	}
	if st.DualCore.LearnedCNCount != 2 || st.DualCore.AdguardCustomCount != 1 || st.DualCore.CustomAllowCount != 1 {
		t.Fatalf("unexpected rule counts: %+v", st.DualCore)
	}

	// 2. FlushCache hits main_cache only
	flushed, err := mgr.FlushCache(context.Background())
	if err != nil || len(flushed) != 1 || flushed[0] != "main_cache" {
		t.Fatalf("expected main_cache flush, got flushed=%v err=%v", flushed, err)
	}

	// 3. SaveRules hot-reloads without restarting oxidns
	newAds := "! custom\n||tracker.test^\n||ad2.test^\n"
	newAllow := "domain:safe.test\n"
	rulesRes, err := mgr.SaveRules(context.Background(), RulesUpdateRequest{
		AdguardCustom: &newAds,
		CustomAllow:   &newAllow,
	})
	if err != nil {
		t.Fatalf("SaveRules failed: %v", err)
	}
	if rulesRes.AdguardCustomCount != 2 || rulesRes.CustomAllowCount != 1 || len(rulesRes.Reloaded) != 2 {
		t.Fatalf("unexpected SaveRules result: %+v", rulesRes)
	}

	// 4. ClearLearnedCN empties file & hot-reloads
	cleared, err := mgr.ClearLearnedCN(context.Background())
	if err != nil || cleared.LearnedCNCount != 0 || len(cleared.Reloaded) != 1 {
		t.Fatalf("unexpected ClearLearnedCN result: %+v err=%v", cleared, err)
	}

	// 5. UpdateCNIP uses zero-restart provider reload (no systemctl restart!)
	cnRes, err := mgr.UpdateCNIP(context.Background())
	if err != nil || !cnRes.Updated || cnRes.Restarted || !strings.Contains(cnRes.Message, "零中断") {
		t.Fatalf("expected zero-restart CN IP hot reload, got res=%+v err=%v", cnRes, err)
	}
	mu.Lock()
	restartsBeforeCfg := systemctlRestarts
	mu.Unlock()
	if restartsBeforeCfg != 0 {
		t.Fatalf("expected 0 restarts for hot-reloaded rules & CN IP, got %d", restartsBeforeCfg)
	}

	// 6. UpdateConfig preserves frontend oxidns.yaml AND never overwrites 40-dns.dae with legacy mosdns_cn
	stAfter, err := mgr.UpdateConfig(context.Background(), Config{CacheSizeMain: 131072})
	if err != nil || stAfter.Config.CacheSizeMain != 131072 || !stAfter.Config.IsFrontendMode() {
		t.Fatalf("UpdateConfig failed: st=%+v err=%v", stAfter, err)
	}
	yamlRaw, _ := os.ReadFile(filepath.Join(cfgDir, "oxidns.yaml"))
	if !strings.Contains(string(yamlRaw), "tag: udp_main") || !strings.Contains(string(yamlRaw), "size: 131072") {
		t.Fatalf("expected frontend oxidns.yaml preserved after UpdateConfig:\n%s", string(yamlRaw))
	}
	daeRaw, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "40-dns.dae"))
	if !IsDualCoreDAEContent(string(daeRaw)) || strings.Contains(string(daeRaw), "mosdns_cn:") {
		t.Fatalf("40-dns.dae must stay in dual-core mode:\n%s", string(daeRaw))
	}
}

func TestQueryAudit_SQLite(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	oxiDir := filepath.Join(dataDir, "oxidns")
	if err := os.MkdirAll(oxiDir, 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(ManagerOptions{
		Engine:    EngineOxiDNS,
		ConfigDir: cfgDir,
		DataDir:   dataDir,
	})

	// Missing query.db returns Available=false cleanly
	emptyRes, err := mgr.QueryAudit(context.Background(), QueryAuditOptions{})
	if err != nil || emptyRes.Available || len(emptyRes.Records) != 0 {
		t.Fatalf("expected graceful unavailable audit result, got res=%+v err=%v", emptyRes, err)
	}

	// Locate a working local python binary (skipping Windows Store AppExecutionAlias stubs)
	var pyBin string
	for _, cand := range []string{"python3", "python"} {
		p, err := exec.LookPath(cand)
		if err != nil || strings.Contains(strings.ToLower(p), "windowsapps") {
			continue
		}
		if exec.Command(p, "--version").Run() == nil {
			pyBin = p
			break
		}
	}
	if pyBin == "" {
		t.Skip("working python not installed in test environment; skipping real SQLite audit verification")
	}

	dbPath := filepath.Join(oxiDir, queryDBFilename)
	nowMs := time.Now().UnixMilli()
	seedPy := fmt.Sprintf(`
import sqlite3, json
conn = sqlite3.connect(%q)
c = conn.cursor()
c.execute("CREATE TABLE qr_test_v2_records (id INTEGER PRIMARY KEY, created_at_ms INTEGER, elapsed_ms INTEGER, request_id INTEGER, client_ip TEXT, trace_id INTEGER, question_set_id INTEGER, req_rd INTEGER, req_cd INTEGER, req_ad INTEGER, req_opcode TEXT, error TEXT, has_response INTEGER, rcode TEXT, resp_aa INTEGER, resp_tc INTEGER, resp_ra INTEGER, resp_ad INTEGER, resp_cd INTEGER, answer_count INTEGER, authority_count INTEGER, additional_count INTEGER, payload_version INTEGER, payload_codec INTEGER, payload_raw_len INTEGER, payload BLOB)")
c.execute("CREATE TABLE qr_test_v2_question_items (question_set_id INTEGER, question_index INTEGER, name_lc TEXT, qtype TEXT)")
c.execute("CREATE TABLE qr_test_v2_trace_steps (trace_id INTEGER, event_index INTEGER, sequence_tag TEXT, node_index INTEGER, kind TEXT, tag TEXT, outcome TEXT)")

# trace 1: adblock, trace 2: cache, trace 3: cn + ip_selector, trace 4: remote
c.executemany("INSERT INTO qr_test_v2_trace_steps VALUES (?, ?, 'seq_main', 0, 'executor', ?, 'stop')", [
    (1, 0, 'block_ads'),
    (2, 0, 'main_cache'),
    (3, 0, 'forward_cn'),
    (3, 1, 'cn_ip_selector'),
    (4, 0, 'forward_remote'),
])
c.executemany("INSERT INTO qr_test_v2_question_items VALUES (?, 0, ?, ?)", [
    (1, 'doubleclick.net.', 'A'),
    (2, 'www.baidu.com.', 'A'),
    (3, 'www.qq.com.', 'A'),
    (4, 'www.google.com.', 'A'),
])
p_ok = json.dumps({"answers_json": [{"payload_text": "142.251.152.120"}]}).encode()
p_cn = json.dumps({"answers_json": [{"payload_text": "110.242.68.66"}]}).encode()
now_ms = %d
rows = [
    (1, now_ms - 5000, 0, 1, '192.168.0.28', 1, 1, 1,0,0,'QUERY', None, 1, 'Non-Existent Domain', 0,0,1,0,0, 0,0,0, 1,0,2, b'{}'),
    (2, now_ms - 4000, 1, 2, '192.168.0.28', 2, 2, 1,0,0,'QUERY', None, 1, 'No Error', 0,0,1,0,0, 1,0,0, 1,0,len(p_cn), p_cn),
    (3, now_ms - 3000, 15, 3, '192.168.0.50', 3, 3, 1,0,0,'QUERY', None, 1, 'No Error', 0,0,1,0,0, 1,0,0, 1,0,len(p_cn), p_cn),
    (4, now_ms - 2000, 32, 4, '192.168.0.50', 4, 4, 1,0,0,'QUERY', None, 1, 'No Error', 0,0,1,0,0, 1,0,0, 1,0,len(p_ok), p_ok),
]
c.executemany("INSERT INTO qr_test_v2_records VALUES (" + ",".join(["?"]*26) + ")", rows)
conn.commit()
conn.close()
`, dbPath, nowMs)
	if out, err := exec.Command(pyBin, "-c", seedPy).CombinedOutput(); err != nil {
		t.Fatalf("seed sqlite failed: %v: %s", err, string(out))
	}

	res, err := mgr.QueryAudit(context.Background(), QueryAuditOptions{Limit: 10, Hours: 24})
	if err != nil {
		t.Fatalf("QueryAudit failed: %v", err)
	}
	if !res.Available || res.Summary.TotalQueries != 4 || res.Summary.AdblockCount != 1 || res.Summary.CacheHitCount != 1 || res.Summary.CNCount != 1 || res.Summary.RemoteCount != 1 {
		t.Fatalf("unexpected audit summary: %+v", res.Summary)
	}
	if res.Summary.BlockRatePct != 25.0 || res.Summary.UniqueClients != 2 || len(res.Records) != 4 {
		t.Fatalf("unexpected audit metrics/records: summary=%+v len=%d", res.Summary, len(res.Records))
	}
	if res.Records[0].Domain != "www.google.com" || res.Records[0].Action != "remote" || len(res.Records[0].Answers) != 1 || res.Records[0].Answers[0] != "142.251.152.120" {
		t.Fatalf("unexpected newest record: %+v", res.Records[0])
	}
	if res.Records[1].Domain != "www.qq.com" || !res.Records[1].IPSelect {
		t.Fatalf("expected ip_selected=true on CN record: %+v", res.Records[1])
	}

	// Verify status=adblock filter
	blockedOnly, err := mgr.QueryAudit(context.Background(), QueryAuditOptions{Status: "adblock"})
	if err != nil || len(blockedOnly.Records) != 1 || blockedOnly.Records[0].Domain != "doubleclick.net" || blockedOnly.Records[0].Action != "adblock" {
		t.Fatalf("unexpected adblock filter result: %+v err=%v", blockedOnly.Records, err)
	}
}

type noopHonkSvc struct{}

func (noopHonkSvc) Do(_ context.Context, _ string) (service.ActionResult, error) {
	return service.ActionResult{Action: "reload"}, nil
}

func TestEnableDisableFrontendProvisionsDNSRedirect(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	sysDir := filepath.Join(base, "etc", "systemd", "system")
	binPath := filepath.Join(base, "usr", "local", "bin", "oxidns")
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.dae"), []byte("global {\n    lan_interface: ens192,wt0\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.d", "40-dns.dae"), []byte("dns {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var sysCalls []string
	mgr := NewManager(ManagerOptions{
		Engine:         EngineOxiDNS,
		ConfigDir:      cfgDir,
		DataDir:        dataDir,
		SystemdDir:     sysDir,
		BinaryPath:     binPath,
		HonkServiceMgr: noopHonkSvc{},
		LookPath:       func(string) (string, error) { return "/usr/bin/systemctl", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == binPath && len(args) > 0 && args[0] == "check" {
				return []byte("ok\n"), nil
			}
			if name == "systemctl" {
				sysCalls = append(sysCalls, strings.Join(args, " "))
				if len(args) > 0 && args[0] == "show" {
					return []byte("ActiveState=active\n"), nil
				}
			}
			return nil, nil
		},
	})

	if _, err := mgr.Enable(context.Background(), &Config{Engine: EngineOxiDNS, Mode: ModeFrontend}); err != nil {
		t.Fatalf("Enable frontend failed: %v", err)
	}

	nftRaw, err := os.ReadFile(filepath.Join(cfgDir, "dns-redirect.nft"))
	if err != nil {
		t.Fatalf("expected dns-redirect.nft to be created: %v", err)
	}
	if !strings.Contains(string(nftRaw), `iifname "ens192" fib daddr type != local`) {
		t.Fatalf("unexpected dns-redirect.nft:\n%s", string(nftRaw))
	}
	if _, err := os.Stat(filepath.Join(sysDir, "honk-dns-redirect.service")); err != nil {
		t.Fatalf("expected honk-dns-redirect.service to be created: %v", err)
	}

	if _, err := mgr.Disable(context.Background()); err != nil {
		t.Fatalf("Disable frontend failed: %v", err)
	}
	joined := strings.Join(sysCalls, "\n")
	if !strings.Contains(joined, "enable --now honk-dns-redirect.service") || !strings.Contains(joined, "disable --now honk-dns-redirect.service") {
		t.Fatalf("expected honk-dns-redirect enable & disable calls, got:\n%s", joined)
	}
}

func TestZeroNodeDomesticModeAndNodeAddTransition(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	sysDir := filepath.Join(base, "etc", "systemd", "system")
	binPath := filepath.Join(base, "usr", "local", "bin", "oxidns")
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "oxidns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "oxidns", cnIPFilename), []byte("223.5.5.0/24\n119.29.29.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.dae"), []byte("global {\n    lan_interface: eth0\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nodesPath := filepath.Join(cfgDir, "config.d", "10-nodes.dae")
	routingPath := filepath.Join(cfgDir, "config.d", "30-routing.dae")
	dnsPath := filepath.Join(cfgDir, "config.d", "40-dns.dae")

	if err := os.WriteFile(nodesPath, []byte("subscription {\n}\nnode {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(routingPath, []byte("routing {\n    dip(geoip:private) -> direct(must)\n    domain(geosite:cn) -> direct\n    dip(geoip:cn) -> direct\n    fallback: direct # managed: zero-node-direct\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dnsPath, []byte("dns {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(ManagerOptions{
		Engine:         EngineOxiDNS,
		ConfigDir:      cfgDir,
		DataDir:        dataDir,
		SystemdDir:     sysDir,
		BinaryPath:     binPath,
		HonkServiceMgr: noopHonkSvc{},
		LookPath:       func(string) (string, error) { return "/usr/bin/systemctl", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == binPath && len(args) > 0 && args[0] == "check" {
				return []byte("ok\n"), nil
			}
			if name == "systemctl" && len(args) > 0 && args[0] == "show" {
				return []byte("ActiveState=active\n"), nil
			}
			return nil, nil
		},
	})

	// 1. Fresh 0-node Enable -> OxiDNS runs in zero-node domestic direct mode (no unreachable 1.1.1.1/8.8.8.8 DoH!)
	if _, err := mgr.Enable(context.Background(), &Config{Engine: EngineOxiDNS, Mode: ModeFrontend}); err != nil {
		t.Fatalf("Enable failed: %v", err)
	}
	yamlZeroBytes, err := os.ReadFile(filepath.Join(cfgDir, oxidnsYAMLFilename))
	if err != nil {
		t.Fatal(err)
	}
	yamlZero := string(yamlZeroBytes)
	if !strings.Contains(yamlZero, "zero-node domestic direct") {
		t.Fatalf("expected zero-node domestic header in oxidns.yaml:\n%s", yamlZero)
	}
	if strings.Contains(yamlZero, "forward_remote") || strings.Contains(yamlZero, "1.1.1.1") || strings.Contains(yamlZero, "seq_unknown_zero_leak") {
		t.Fatalf("zero-node oxidns.yaml must NOT query blocked overseas DoH:\n%s", yamlZero)
	}
	if !strings.Contains(yamlZero, "tag: cn_ip_selector") || !strings.Contains(yamlZero, "exec: $forward_cn") {
		t.Fatalf("zero-node oxidns.yaml should keep domestic forward_cn and cn_ip_selector:\n%s", yamlZero)
	}

	// 2. Add 1st VLESS node -> SyncDualCoreNodes upgrades routing fallback -> Proxy AND OxiDNS -> zero-leak mode!
	nodeLine := "node {\n    hk01: 'vless://11111111-1111-1111-1111-111111111111@hk.example.org:443?encryption=none&security=reality&sni=www.apple.com&fp=chrome&pbk=abc&sid=def&type=tcp&mux=xray&concurrency=8&xudpConcurrency=4&xudpProxyUDP443=skip#hk01'\n}\n"
	if err := os.WriteFile(nodesPath, []byte("subscription {\n}\n"+nodeLine), 0o600); err != nil {
		t.Fatal(err)
	}
	sync1, err := mgr.SyncDualCoreNodes(context.Background())
	if err != nil {
		t.Fatalf("SyncDualCoreNodes (after adding node) failed: %v", err)
	}
	if sync1.NodeCount != 1 || sync1.MuxNodeCount != 1 || !sync1.RoutingUpdated || !sync1.OxiDNSUpdated {
		t.Fatalf("expected node_count=1, mux=1, routing+oxidns updated, got %+v", sync1)
	}
	rtHasNodeBytes, _ := os.ReadFile(routingPath)
	if !strings.Contains(string(rtHasNodeBytes), "fallback: Proxy") || strings.Contains(string(rtHasNodeBytes), "zero-node-direct") {
		t.Fatalf("expected 30-routing.dae upgraded to fallback: Proxy:\n%s", string(rtHasNodeBytes))
	}
	yamlHasNodeBytes, _ := os.ReadFile(filepath.Join(cfgDir, oxidnsYAMLFilename))
	if !strings.Contains(string(yamlHasNodeBytes), "seq_unknown_zero_leak") || strings.Contains(string(yamlHasNodeBytes), "zero-node domestic direct") {
		t.Fatalf("expected oxidns.yaml upgraded to zero-leak mode:\n%s", string(yamlHasNodeBytes))
	}

	// 3. Delete last node -> SyncDualCoreNodes restores zero-node domestic protection automatically!
	if err := os.WriteFile(nodesPath, []byte("subscription {\n}\nnode {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sync2, err := mgr.SyncDualCoreNodes(context.Background())
	if err != nil {
		t.Fatalf("SyncDualCoreNodes (after removing last node) failed: %v", err)
	}
	if sync2.NodeCount != 0 || !sync2.RoutingUpdated || !sync2.OxiDNSUpdated {
		t.Fatalf("expected node_count=0 and routing+oxidns reverted to zero-node domestic mode, got %+v", sync2)
	}
	rtZeroAgainBytes, _ := os.ReadFile(routingPath)
	if !strings.Contains(string(rtZeroAgainBytes), "fallback: direct # managed: zero-node-direct") {
		t.Fatalf("expected 30-routing.dae reverted to zero-node direct fallback:\n%s", string(rtZeroAgainBytes))
	}
	yamlZeroAgainBytes, _ := os.ReadFile(filepath.Join(cfgDir, oxidnsYAMLFilename))
	if !strings.Contains(string(yamlZeroAgainBytes), "zero-node domestic direct") {
		t.Fatalf("expected oxidns.yaml reverted to zero-node domestic direct:\n%s", string(yamlZeroAgainBytes))
	}

	// 4. Re-add node, then trigger SetCircuitBreakerDirect(true) -> switches OxiDNS to domestic fallback,
	// and SetCircuitBreakerDirect(false) -> restores zero-leak anti-pollution!
	if err := os.WriteFile(nodesPath, []byte("subscription {\n}\n"+nodeLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SyncDualCoreNodes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := mgr.SetCircuitBreakerDirect(true); err != nil {
		t.Fatalf("SetCircuitBreakerDirect(true) failed: %v", err)
	}
	if !mgr.CircuitBreakerDirect() {
		t.Fatal("expected CircuitBreakerDirect() == true")
	}
	yamlCBOn, _ := os.ReadFile(filepath.Join(cfgDir, oxidnsYAMLFilename))
	if !strings.Contains(string(yamlCBOn), "zero-node domestic direct") || strings.Contains(string(yamlCBOn), "forward_remote") {
		t.Fatalf("expected circuit-breaker domestic fallback in oxidns.yaml:\n%s", string(yamlCBOn))
	}
	if err := mgr.SetCircuitBreakerDirect(false); err != nil {
		t.Fatalf("SetCircuitBreakerDirect(false) failed: %v", err)
	}
	if mgr.CircuitBreakerDirect() {
		t.Fatal("expected CircuitBreakerDirect() == false")
	}
	yamlCBOff, _ := os.ReadFile(filepath.Join(cfgDir, oxidnsYAMLFilename))
	if !strings.Contains(string(yamlCBOff), "seq_unknown_zero_leak") {
		t.Fatalf("expected zero-leak mode restored after circuit breaker cleared:\n%s", string(yamlCBOff))
	}

	// 5. SetProxySuspended(true) (user toggles off proxy_engine) AND explicit user `fallback: direct`
	// in 30-routing.dae (Rules.vue "全部直连") both switch OxiDNS cleanly into domestic DNS fallback!
	if err := mgr.SetProxySuspended(true); err != nil {
		t.Fatalf("SetProxySuspended(true) failed: %v", err)
	}
	yamlSuspOn, _ := os.ReadFile(filepath.Join(cfgDir, oxidnsYAMLFilename))
	if !strings.Contains(string(yamlSuspOn), "zero-node domestic direct") || strings.Contains(string(yamlSuspOn), "forward_remote") {
		t.Fatalf("expected domestic DNS fallback while proxy_engine is suspended:\n%s", string(yamlSuspOn))
	}
	if err := mgr.SetProxySuspended(false); err != nil {
		t.Fatalf("SetProxySuspended(false) failed: %v", err)
	}
	yamlSuspOff, _ := os.ReadFile(filepath.Join(cfgDir, oxidnsYAMLFilename))
	if !strings.Contains(string(yamlSuspOff), "seq_unknown_zero_leak") {
		t.Fatalf("expected zero-leak anti-pollution restored when proxy_engine resumes:\n%s", string(yamlSuspOff))
	}

	// Explicit user "全部直连" in 30-routing.dae (fallback: direct without zero-node-direct comment)
	_ = os.WriteFile(routingPath, []byte("routing {\n    pname(oxidns) && dport(53) -> direct(must)\n    dip(geoip:private) -> direct(must)\n    fallback: direct\n}\n"), 0o600)
	if _, err := mgr.SyncDualCoreNodes(context.Background()); err != nil {
		t.Fatal(err)
	}
	yamlUserDirect, _ := os.ReadFile(filepath.Join(cfgDir, oxidnsYAMLFilename))
	if !strings.Contains(string(yamlUserDirect), "zero-node domestic direct") {
		t.Fatalf("expected domestic DNS fallback when user explicitly sets routing fallback: direct:\n%s", string(yamlUserDirect))
	}

	// Steady-state EnsureDNSRedirect(ctx, false) must NOT re-execute `systemctl enable --now` when unchanged & active.
	changedRedir, err := mgr.EnsureDNSRedirect(context.Background(), false)
	if err != nil || changedRedir {
		t.Fatalf("expected steady-state EnsureDNSRedirect to be no-op (changed=%v, err=%v)", changedRedir, err)
	}
}
