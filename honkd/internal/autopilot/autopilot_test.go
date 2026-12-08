package autopilot

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"honkd/internal/mosdns"
	"honkd/internal/service"
	"honkd/internal/tune"
)

type mockServiceController struct {
	mu      sync.Mutex
	active  bool
	pid     int
	actions []string
}

func (m *mockServiceController) Do(_ context.Context, action string) (service.ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, action)
	switch action {
	case "start", "restart":
		m.active = true
		if m.pid == 0 {
			m.pid = 1001
		}
	}
	return service.ActionResult{
		Unit:   "honk-core.service",
		Action: action,
		Status: &service.Status{
			Unit:        "honk-core.service",
			Available:   true,
			ActiveState: map[bool]string{true: "active", false: "inactive"}[m.active],
			Active:      m.active,
			MainPID:     m.pid,
		},
	}, nil
}

func TestReconcileGroupsAndRoutingPreservesPolicyAndCleansDeletedGroup(t *testing.T) {
	cfgDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}

	nodesPath := filepath.Join(cfgDir, "config.d", "10-nodes.dae")
	groupsPath := filepath.Join(cfgDir, "config.d", "20-groups.dae")
	routingPath := filepath.Join(cfgDir, "config.d", "30-routing.dae")

	// Start with 2 nodes, custom policy on Proxy, and routing referencing G_old_node.
	_ = os.WriteFile(nodesPath, []byte("subscription {\n  airport_a: 'https://sub.example.com/a'\n}\nnode {\n  hk_01: 'vless://u@hk.example.com:443#hk'\n  '🇯🇵 JP Edge': 'hy2://p@198.51.100.9:443#jp'\n}\n"), 0o600)
	_ = os.WriteFile(groupsPath, []byte(`# managed: groups
group {
    Proxy {
        filter: name(old_node)
        policy: min_moving_avg
    }
    auto {
        policy: min_moving_avg
    }
    G_old_node {
        filter: name(old_node)
    }
}
`), 0o600)
	_ = os.WriteFile(routingPath, []byte("routing {\n  domain(geosite:openai) -> G_old_node\n  fallback: Proxy\n}\n"), 0o600)

	res, err := ReconcileGroupsAndRouting(cfgDir)
	if err != nil {
		t.Fatalf("ReconcileGroupsAndRouting failed: %v", err)
	}
	if !res.GroupsUpdated || !res.RoutingUpdated || res.NodeCount != 2 || res.SubtagCount != 1 {
		t.Fatalf("unexpected reconcile result: %+v", res)
	}

	grpData, _ := os.ReadFile(groupsPath)
	grpStr := string(grpData)
	for _, needle := range []string{
		"filter: name(hk_01, '🇯🇵 JP Edge')",
		"filter: subtag(airport_a)",
		"policy: min_moving_avg",
		"auto {",
		"G_hk_01 {",
		"G_jp {",
	} {
		if !strings.Contains(grpStr, needle) {
			t.Fatalf("20-groups.dae missing %q:\n%s", needle, grpStr)
		}
	}
	if strings.Contains(grpStr, "G_old_node") {
		t.Fatalf("expected stale G_old_node removed:\n%s", grpStr)
	}

	rtData, _ := os.ReadFile(routingPath)
	if !strings.Contains(string(rtData), "domain(geosite:openai) -> Proxy") {
		t.Fatalf("expected deleted G_old_node replaced with Proxy in 30-routing.dae:\n%s", string(rtData))
	}
}

func TestAutopilotSelfHealingPreservesUserPreferencesAndRespectsSuspended(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	systemdDir := filepath.Join(base, "systemd")
	binPath := filepath.Join(base, "oxidns")
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "oxidns"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(binPath, []byte("fake-oxidns"), 0o755)
	_ = os.WriteFile(filepath.Join(dataDir, "oxidns", "cn_ip.txt"), []byte("1.0.1.0/24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dataDir, "oxidns", "custom_allow.txt"), []byte("domain:allow.user.test\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dataDir, "oxidns", "adguard_custom.txt"), []byte("||ads.user.test^\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.dae"), []byte("global {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "10-nodes.dae"), []byte("node {\n  hy: 'hy2://pass@198.51.100.25:443#hy'\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "20-groups.dae"), []byte("# managed: groups\ngroup {\n    Proxy {\n        policy: selector\n    }\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"), []byte("routing {\n  fallback: Proxy\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "40-dns.dae"), []byte("dns {\n  upstream {\n    alidns: 'udp://223.5.5.5:53'\n  }\n}\n"), 0o600)

	// Persist user preferences: AdblockEnabled=false, IPSelectorEnabled=true, custom DoH upstream,
	// while simulating drifted CNIPGuard=false and disabled service!
	adblockOff := false
	ipSelOn := true
	cnGuardOff := false
	userCfg := mosdns.DefaultConfig()
	userCfg.Engine = mosdns.EngineOxiDNS
	userCfg.Mode = mosdns.ModeFrontend
	userCfg.AdblockEnabled = &adblockOff
	userCfg.IPSelectorEnabled = &ipSelOn
	userCfg.CNIPGuard = &cnGuardOff
	userCfg.RemoteUpstreams = []string{"https://doh.my-private.example/dns-query"}

	var projRequests atomic.Uint64
	var projInjected atomic.Uint64
	projSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"requests":     projRequests.Load(),
			"injected_ips": projInjected.Load(),
			"seeded_ips":   0,
			"errors":       0,
		})
	}))
	defer projSrv.Close()
	userCfg.ProjectionListen = strings.TrimPrefix(projSrv.URL, "http://")

	rawCfg, _ := json.Marshal(userCfg)
	_ = os.WriteFile(filepath.Join(cfgDir, "mosdns-engine.json"), rawCfg, 0o644)

	var (
		oxidnsActive atomic.Bool
		nftRedirOK   atomic.Bool
	)
	svcCtrl := &mockServiceController{active: false, pid: 2001}

	mosdnsMgr := mosdns.NewManager(mosdns.ManagerOptions{
		Engine:          mosdns.EngineOxiDNS,
		BinaryPath:      binPath,
		ConfigDir:       cfgDir,
		DataDir:         dataDir,
		SystemdDir:      systemdDir,
		HonkServiceMgr: svcCtrl,
		LookPath:       func(bin string) (string, error) { return "/usr/bin/" + bin, nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			baseName := strings.TrimSuffix(filepath.Base(name), ".exe")
			if baseName == "oxidns" && len(args) > 0 && args[0] == "--version" {
				return []byte("oxidns 0.2.0"), nil
			}
			if baseName == "systemctl" && len(args) >= 1 {
				joined := strings.Join(args, " ")
				switch args[0] {
				case "restart", "start", "enable":
					if strings.Contains(joined, "oxidns") {
						oxidnsActive.Store(true)
					}
					return []byte("ok"), nil
				case "show":
					if strings.Contains(joined, "oxidns") && oxidnsActive.Load() {
						return []byte("ActiveState=active\n"), nil
					}
					if strings.Contains(joined, "dns-redirect") && nftRedirOK.Load() {
						return []byte("ActiveState=active\n"), nil
					}
					return []byte("ActiveState=inactive\n"), nil
				case "is-active":
					if strings.Contains(joined, "oxidns") && oxidnsActive.Load() {
						return []byte("active\n"), nil
					}
					if strings.Contains(joined, "dns-redirect") && nftRedirOK.Load() {
						return []byte("active\n"), nil
					}
					return []byte("inactive\n"), os.ErrNotExist
				}
			}
			return []byte("ok"), nil
		},
	})

	var lifecycleState atomic.Value
	lifecycleState.Store("suspended")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/runtime") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lifecycle": map[string]any{"state": lifecycleState.Load().(string)},
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	var (
		nftQuicOK   atomic.Bool
		bbrApplied  atomic.Int32
		cakeApplied atomic.Int32
		quicApplied atomic.Int32
		warmupCalls atomic.Int32
	)
	warmupDone := make(chan struct{}, 4)

	ctrl := New(Config{
		Upstream:       upstream.URL,
		ConfigDir:      cfgDir,
		DataDir:        dataDir,
		TuneConfigPath: filepath.Join(base, "99-honk-tcp.conf"),
		ServiceMgr:     svcCtrl,
		MosdnsMgr:      mosdnsMgr,
		GOOS:           "linux",
		NftTableChecker: func(_ context.Context, _ string, table string) bool {
			if table == "honk_dns_redirect" {
				return nftRedirOK.Load()
			}
			return nftQuicOK.Load()
		},
		TuneStatusReader: func(_ string) tune.TuneStatus {
			bbrOn := bbrApplied.Load() > 0
			cakeOn := cakeApplied.Load() > 0
			return tune.TuneStatus{
				ConfigExists: bbrOn,
				BBR:          &tune.BBRStatus{Enabled: bbrOn},
				StackExtras: &tune.StackExtrasStatus{
					Cake: tune.CakeStatus{Active: cakeOn},
				},
			}
		},
		TuneApplier: func(_ tune.ApplyOptions) (*tune.ApplyResult, error) {
			bbrApplied.Add(1)
			return &tune.ApplyResult{Applied: true}, nil
		},
		TuneExtrasApplier: func(_ context.Context, opts tune.StackExtrasApplyOptions) (tune.StackExtrasApplyResult, error) {
			if opts.QuicReject != nil && *opts.QuicReject {
				quicApplied.Add(1)
				nftQuicOK.Store(true)
			}
			if opts.Cake != nil && *opts.Cake {
				cakeApplied.Add(1)
			}
			return tune.StackExtrasApplyResult{
				Applied: true,
				Status: &tune.StackExtrasStatus{
					Cake: tune.CakeStatus{Active: cakeApplied.Load() > 0},
				},
			}, nil
		},
		QuicExemptSyncer: func(_ context.Context, _ []string) (bool, error) {
			return true, nil
		},
		WarmupFunc: func(_ context.Context) error {
			warmupCalls.Add(1)
			select {
			case warmupDone <- struct{}{}:
			default:
			}
			return nil
		},
	})

	// Pass 1: lifecycle is "suspended" -> OxiDNS + nftables + BBR + CAKE + groups heal,
	// while honk-core MUST NOT be restarted while suspended!
	ctrl.PatrolOnce(context.Background())
	nftRedirOK.Store(true)

	svcCtrl.mu.Lock()
	for _, act := range svcCtrl.actions {
		if act == "restart" || act == "start" {
			svcCtrl.mu.Unlock()
			t.Fatalf("expected suspended honk-core NOT to be restarted, got actions %v", svcCtrl.actions)
		}
	}
	svcCtrl.mu.Unlock()

	afterSt := mosdnsMgr.Status(context.Background())
	if !afterSt.Enabled || !afterSt.Config.CNIPGuardEnabled() || !afterSt.Config.LearnDomainEnabledBool() || !afterSt.Config.BlockAAAAHTTPSBool() {
		t.Fatalf("expected OxiDNS foundations healed, got %+v", afterSt.Config)
	}
	if afterSt.Config.AdblockEnabledBool() != false || afterSt.Config.IPSelectorEnabledBool() != true {
		t.Fatalf("expected user preferences Adblock=false & IPSelector=true preserved, got adblock=%v ipSelector=%v",
			afterSt.Config.AdblockEnabledBool(), afterSt.Config.IPSelectorEnabledBool())
	}
	if len(afterSt.Config.RemoteUpstreams) == 0 || afterSt.Config.RemoteUpstreams[0] != "https://doh.my-private.example/dns-query" {
		t.Fatalf("expected user custom RemoteUpstreams preserved, got %v", afterSt.Config.RemoteUpstreams)
	}
	if bbrApplied.Load() != 1 || cakeApplied.Load() != 1 || quicApplied.Load() != 1 {
		t.Fatalf("expected BBR/CAKE/QUIC self-healed once, got bbr=%d cake=%d quic=%d",
			bbrApplied.Load(), cakeApplied.Load(), quicApplied.Load())
	}

	// Pass 2: User resumes proxy_engine ("running"), honk-core is currently inactive AND :9526 has 0 IPs ->
	// Autopilot restarts honk-core and triggers non-blocking Warmup re-hydration!
	lifecycleState.Store("running")
	ctrl.PatrolOnce(context.Background())

	select {
	case <-warmupDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected non-blocking projection Warmup to fire when :9526 has 0 IPs")
	}

	svcCtrl.mu.Lock()
	wasActive := svcCtrl.active
	svcCtrl.mu.Unlock()
	if !wasActive {
		t.Fatalf("expected honk-core restarted once lifecycle state is running")
	}

	// Pass 3: Simulate CLI node drift -> reconciles 20-groups.dae & 30-routing.dae automatically!
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "10-nodes.dae"), []byte("node {\n  hy: 'hy2://pass@198.51.100.25:443#hy'\n  sg_01: 'vless://u@sg.node.example:443#sg'\n}\n"), 0o600)
	projInjected.Store(42)
	projRequests.Store(10)
	ctrl.PatrolOnce(context.Background())

	rtBytes, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"))
	if !strings.Contains(string(rtBytes), "sg.node.example") || !strings.Contains(string(rtBytes), "doh.my-private.example") {
		t.Fatalf("expected drift watcher to sync node + custom DoH direct(must) into 30-routing.dae:\n%s", string(rtBytes))
	}
	grpBytes, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "20-groups.dae"))
	if !strings.Contains(string(grpBytes), "G_sg_01") {
		t.Fatalf("expected drift watcher to reconcile G_sg_01 in 20-groups.dae:\n%s", string(grpBytes))
	}

	st := ctrl.Status()
	if !st.Enabled || st.PatrolCount != 3 || st.HealedCount == 0 || st.LastHealSummary == "" {
		t.Fatalf("unexpected autopilot status telemetry: %+v", st)
	}
}

func TestReconcileGroupsPreservesSubscriptionGroupsAndCleansDeletedSubtag(t *testing.T) {
	cfgDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	nodesPath := filepath.Join(cfgDir, "config.d", "10-nodes.dae")
	groupsPath := filepath.Join(cfgDir, "config.d", "20-groups.dae")
	routingPath := filepath.Join(cfgDir, "config.d", "30-routing.dae")

	// Subscription-only setup (0 static node{} entries in 10-nodes.dae), with honk-panel's G_hk & G_us groups.
	_ = os.WriteFile(nodesPath, []byte("subscription {\n  airport_a: 'https://sub.example.com/a'\n}\nnode {\n}\n"), 0o600)
	origGroups := `# managed: groups
group {
    Proxy {
        filter: name('HK 01', 'US 01')
        filter: subtag(airport_a)
    }
    G_hk {
        filter: subtag(airport_a) && name('HK 01')
    }
    G_us {
        filter: subtag(airport_a) && name('US 01')
    }
}
`
	origRouting := "routing {\n    domain(geosite:openai) -> G_us\n    fallback: Proxy\n}\n"
	_ = os.WriteFile(groupsPath, []byte(origGroups), 0o600)
	_ = os.WriteFile(routingPath, []byte(origRouting), 0o600)

	// 1. Offline reconcile (honk-core unreachable) MUST preserve G_hk, G_us, and G_us routing!
	resOffline, err := ReconcileGroupsAndRouting(cfgDir)
	if err != nil {
		t.Fatalf("offline ReconcileGroupsAndRouting failed: %v", err)
	}
	if resOffline.GroupsUpdated || resOffline.RoutingUpdated {
		t.Fatalf("expected offline reconcile to preserve subscription G_* groups untouched, got %+v", resOffline)
	}
	rtAfterOffline, _ := os.ReadFile(routingPath)
	if !strings.Contains(string(rtAfterOffline), "-> G_us") {
		t.Fatalf("expected G_us preserved in 30-routing.dae:\n%s", string(rtAfterOffline))
	}

	// 2. Online reconcile with live /api/v1/nodes (where US 01 was replaced by SG 01 in subscription refresh)
	resOnline, err := ReconcileGroupsAndRoutingWithNodes(cfgDir, []RuntimeNodeInfo{
		{Name: "HK 01", Subtag: "airport_a"},
		{Name: "SG 01", Subtag: "airport_a"},
	}, true)
	if err != nil {
		t.Fatalf("online ReconcileGroupsAndRoutingWithNodes failed: %v", err)
	}
	if !resOnline.GroupsUpdated || !resOnline.RoutingUpdated {
		t.Fatalf("expected online reconcile to add G_sg and replace removed G_us, got %+v", resOnline)
	}
	grpOnline, _ := os.ReadFile(groupsPath)
	if !strings.Contains(string(grpOnline), "G_hk") || !strings.Contains(string(grpOnline), "G_sg") || strings.Contains(string(grpOnline), "G_us") {
		t.Fatalf("unexpected online 20-groups.dae:\n%s", string(grpOnline))
	}
	if !strings.Contains(string(grpOnline), "filter: subtag(airport_a) && name('SG 01')") {
		t.Fatalf("expected subtag && name filter on G_sg:\n%s", string(grpOnline))
	}
	rtAfterOnline, _ := os.ReadFile(routingPath)
	if !strings.Contains(string(rtAfterOnline), "domain(geosite:openai) -> Proxy") {
		t.Fatalf("expected removed G_us rewritten to Proxy in 30-routing.dae:\n%s", string(rtAfterOnline))
	}

	// 3. Removing subscription airport_a from 10-nodes.dae cleans up remaining subscription G_* groups even offline!
	_ = os.WriteFile(nodesPath, []byte("subscription {\n}\nnode {\n}\n"), 0o600)
	resEmpty, err := ReconcileGroupsAndRouting(cfgDir)
	if err != nil || !resEmpty.GroupsUpdated {
		t.Fatalf("expected empty reconcile to clean G_*, got res=%+v err=%v", resEmpty, err)
	}
	grpEmpty, _ := os.ReadFile(groupsPath)
	if strings.Contains(string(grpEmpty), "G_hk") || strings.Contains(string(grpEmpty), "G_sg") {
		t.Fatalf("expected stale subscription G_* groups removed:\n%s", string(grpEmpty))
	}
}

func TestAutopilotMutationSettleGuardAndPersistedSuspendedAcrossRestart(t *testing.T) {
	cfgDir := t.TempDir()
	dataDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "10-nodes.dae"), []byte("node {\n  hk_01: 'vless://u@hk.example.com:443#hk'\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "20-groups.dae"), []byte("# managed: groups\ngroup {\n    Proxy {\n        policy: selector\n    }\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"), []byte("routing {\n    fallback: Proxy\n}\n"), 0o600)

	svcCtrl := &mockServiceController{active: false, pid: 0}
	ctrl1 := New(Config{
		Upstream:             "http://127.0.0.1:1", // unreachable honk-core
		ConfigDir:            cfgDir,
		DataDir:              dataDir,
		MutationSettleWindow: 150 * time.Millisecond,
		ServiceMgr:           svcCtrl,
		GOOS:                 "windows",
	})

	// 1. Simulate mid-transaction UI edit (`NotifyAPIMutation`): PatrolOnce must NOT rewrite 20-groups.dae until settle window elapses!
	ctrl1.NotifyAPIMutation()
	ctrl1.PatrolOnce(context.Background())
	grpDuringMut, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "20-groups.dae"))
	if strings.Contains(string(grpDuringMut), "G_hk_01") {
		t.Fatalf("expected drift watcher deferred while API mutation settle window is active:\n%s", string(grpDuringMut))
	}

	time.Sleep(180 * time.Millisecond)
	ctrl1.SetSuspended(true) // persist suspended state to <dataDir>/state/proxy-suspended.state

	// 2. Simulate honkd restart while honk-core is unreachable & previously suspended:
	// Fresh Controller must load proxy-suspended.state and NOT restart honk-core, while reconciling settled config!
	svcCtrl2 := &mockServiceController{active: false, pid: 0}
	ctrl2 := New(Config{
		Upstream:   "http://127.0.0.1:1",
		ConfigDir:  cfgDir,
		DataDir:    dataDir,
		ServiceMgr: svcCtrl2,
		GOOS:       "windows",
	})
	ctrl2.PatrolOnce(context.Background())

	svcCtrl2.mu.Lock()
	wasRestarted := svcCtrl2.active
	svcCtrl2.mu.Unlock()
	if wasRestarted {
		t.Fatalf("expected persisted suspended state to prevent restarting stopped honk-core across honkd restart")
	}
	grpAfterSettle, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "20-groups.dae"))
	if !strings.Contains(string(grpAfterSettle), "G_hk_01") {
		t.Fatalf("expected drift watcher to reconcile G_hk_01 after settle window:\n%s", string(grpAfterSettle))
	}
}
