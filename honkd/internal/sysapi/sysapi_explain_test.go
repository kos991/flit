package sysapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"honkd/internal/auth"
	"honkd/internal/mosdns"
	"honkd/internal/sysapi"
)

func setupExplainFixture(t *testing.T, projectionURLOverride string) (*httptest.Server, *httptest.Server, *httptest.Server, *atomic.Value, string, string) {
	t.Helper()

	cfgDir := t.TempDir()
	dataDir := t.TempDir()

	// Seed a proxy node in 10-nodes.dae so HasConfiguredProxyTargets(cfgDir) is true.
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(cfgDir, "config.d", "10-nodes.dae"),
		[]byte("node {\n  'HK 01': 'vless://11111111-1111-1111-1111-111111111111@hk.node.example.net:443?security=tls'\n}\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	// Seed flat mosdns-engine.json + oxidns.yaml enabled in OxiDNS frontend mode.
	if err := os.WriteFile(
		filepath.Join(cfgDir, "mosdns-engine.json"),
		[]byte(`{"engine":"oxidns","mode":"frontend","listen_addr":"0.0.0.0:53","adblock_enabled":true,"ip_selector_enabled":true,"learn_domain_enabled":true}`),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(cfgDir, "oxidns.yaml"),
		[]byte("plugins:\n  - tag: udp_main\n    type: udp_server\n    args:\n      listen: 0.0.0.0:53\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}

	// Seed OxiDNS lists in ConfigDir/mosdns/
	mosdnsDir := filepath.Join(cfgDir, "mosdns")
	if err := os.MkdirAll(mosdnsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(mosdnsDir, "adguard_custom.txt"), []byte("||ads.tracker.test^\n@@||allow.ads.tracker.test^\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mosdnsDir, "custom_allow.txt"), []byte("vip.allow.test\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mosdnsDir, "learned_cn.txt"), []byte("baidu.com\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mosdnsDir, "cn_ip.txt"), []byte("223.5.5.0/24\n180.101.0.0/16\n"), 0o644)

	var lastTraceReq atomic.Value

	projectionSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/lookup" {
			http.NotFound(w, r)
			return
		}
		dom := r.URL.Query().Get("domain")
		ip := r.URL.Query().Get("ip")
		w.Header().Set("Content-Type", "application/json")
		if dom == "www.netflix.com" || ip == "52.10.20.30" {
			_, _ = w.Write([]byte(`{"found":true,"domain":"www.netflix.com","ips":["52.10.20.30"],"owners":["www.netflix.com"],"applied_in_ebpf":true,"remaining_ttl_secs":3540,"has_domain_bitmap":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"found":false,"domain":null,"ips":[],"owners":[],"applied_in_ebpf":false,"remaining_ttl_secs":0,"has_domain_bitmap":false}`))
	}))
	t.Cleanup(projectionSrv.Close)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if authHdr != "Bearer "+testValidToken && !strings.HasPrefix(authHdr, "Bearer hnk1_svc_") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"authentication_required"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/version":
			_, _ = w.Write([]byte(`{"engine":{"version":"v0.1.0-beta.9"}}`))
		case "/api/v1/routing/trace":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastTraceReq.Store(body)

			inputMap, _ := body["input"].(map[string]any)
			dom, _ := inputMap["domain"].(string)
			mac, _ := inputMap["mac"].(string)

			switch {
			case mac == "aa:bb:cc:dd:ee:ff":
				_, _ = w.Write([]byte(`{
					"mode":"simulation",
					"instance_id":"inst1",
					"generation_id":"inst1:3",
					"observed_at":"2026-12-06T00:00:00Z",
					"evaluations":[{
						"dst_ip":"52.10.20.30",
						"decision":"determinate",
						"outbound":"Proxy",
						"missing_inputs":[],
						"rules":[{
							"rule_id":"inst1:3:rule:0",
							"expression":"mac('aa:bb:cc:dd:ee:ff') && domain(geosite:netflix) -> Proxy",
							"result":"matched",
							"missing_inputs":[],
							"conditions":[],
							"outbound":"Proxy",
							"must":false,
							"source":{"file":"config.d/30-routing.dae","source_id":"src-routing","line":18,"column":5}
						}]
					}],
					"dns":[]
				}`))
			case dom == "ads.tracker.test":
				_, _ = w.Write([]byte(`{
					"mode":"simulation",
					"instance_id":"inst1",
					"generation_id":"inst1:3",
					"observed_at":"2026-12-06T00:00:00Z",
					"evaluations":[{
						"dst_ip":null,
						"decision":"determinate",
						"outbound":"reject(icmp)",
						"missing_inputs":[],
						"rules":[{
							"rule_id":"inst1:3:rule:1",
							"expression":"domain(suffix: tracker.test) -> reject(icmp)",
							"result":"matched",
							"missing_inputs":[],
							"conditions":[],
							"outbound":"reject(icmp)",
							"must":false,
							"source":{"file":"config.d/30-routing.dae","source_id":"src-routing","line":9,"column":5}
						}]
					}],
					"dns":[]
				}`))
			default:
				_, _ = w.Write([]byte(`{
					"mode":"simulation",
					"instance_id":"inst1",
					"generation_id":"inst1:3",
					"observed_at":"2026-12-06T00:00:00Z",
					"evaluations":[{
						"dst_ip":"180.101.49.44",
						"decision":"determinate",
						"outbound":"direct",
						"missing_inputs":[],
						"rules":[{
							"rule_id":"inst1:3:fallback",
							"expression":"fallback: direct",
							"result":"matched",
							"missing_inputs":[],
							"conditions":[],
							"outbound":"direct",
							"must":false,
							"source":{"file":"config.d/30-routing.dae","source_id":"src-routing","line":42,"column":5}
						}]
					}],
					"dns":[]
				}`))
			}
		case "/api/v1/groups":
			_, _ = w.Write([]byte(`{"groups":[
				{"id":"grp-proxy","name":"Proxy","policy":"selector","selection":{"tcp_member_id":"grp-hk","udp_member_id":"grp-hk"},"members":[{"id":"grp-hk","name":"G_hk","kind":"group"}]},
				{"id":"grp-hk","name":"G_hk","policy":"score","selection":{"tcp_member_id":"node-hk-01","udp_member_id":"node-hk-01"},"members":[{"id":"node-hk-01","name":"HK 01","kind":"node"}]}
			]}`))
		case "/api/v1/nodes":
			_, _ = w.Write([]byte(`{"nodes":[
				{"id":"node-hk-01","name":"HK 01","protocol":"vless","health":[{"purpose":"data","state":"healthy"}]}
			]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	tokenStore := auth.NewTokenStore(dataDir)
	_ = os.MkdirAll(filepath.Join(dataDir, "state"), 0o700)
	_ = os.WriteFile(filepath.Join(dataDir, "state", "guardian.token"), []byte("hnk1_svc_test_loopback_token\n"), 0o600)

	mosdnsMgr := mosdns.NewManager(mosdns.ManagerOptions{
		Engine:     mosdns.EngineOxiDNS,
		ConfigDir:  cfgDir,
		DataDir:    dataDir,
		HTTPClient: &http.Client{Timeout: 200 * time.Millisecond},
		LookPath:   func(string) (string, error) { return "/usr/bin/systemctl", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "show" {
				return []byte("ActiveState=active\n"), nil
			}
			return nil, nil
		},
	})

	projURL := projectionSrv.URL
	if projectionURLOverride != "" {
		projURL = projectionURLOverride
	}

	mux := http.NewServeMux()
	h := sysapi.New(sysapi.Config{
		Upstream:      upstream.URL,
		ConfigDir:     cfgDir,
		DataDir:       dataDir,
		Verifier:      auth.NewVerifier(upstream.URL, 5*time.Second),
		TokenStore:    tokenStore,
		MosdnsMgr:     mosdnsMgr,
		ProjectionURL: projURL,
		ExplainDNSLookup: func(_ context.Context, _ string, domain string) ([]net.IP, error) {
			switch domain {
			case "www.netflix.com":
				return []net.IP{net.ParseIP("52.10.20.30")}, nil
			case "www.baidu.com":
				return []net.IP{net.ParseIP("180.101.49.44")}, nil
			default:
				return nil, nil
			}
		},
	})
	h.Register(mux)

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, upstream, projectionSrv, &lastTraceReq, cfgDir, dataDir
}

func postExplain(t *testing.T, srvURL string, token string, payload map[string]any) (*http.Response, sysapi.ExplainResponse, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, srvURL+"/sys/explain", bytes.NewReader(raw))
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
	defer resp.Body.Close()

	var bodyBytes bytes.Buffer
	_, _ = bodyBytes.ReadFrom(resp.Body)

	var parsed sysapi.ExplainResponse
	var errMap map[string]any
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(bodyBytes.Bytes(), &parsed); err != nil {
			t.Fatalf("unmarshal ExplainResponse: %v (raw=%s)", err, bodyBytes.String())
		}
	} else {
		_ = json.Unmarshal(bodyBytes.Bytes(), &errMap)
	}
	return resp, parsed, errMap
}

func TestExplainOverseasURLAndDeviceMACWithGroupResolution(t *testing.T) {
	srv, _, _, lastTrace, _, _ := setupExplainFixture(t, "")

	resp, exp, _ := postExplain(t, srv.URL, testValidToken, map[string]any{
		"target": "https://www.netflix.com/watch?id=123",
		"mac":    "AA-BB-CC-DD-EE-FF",
		"src_ip": "192.168.1.88",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	if exp.Query.Domain != "www.netflix.com" || exp.Query.Port != 443 || exp.Query.Network != "tcp" {
		t.Fatalf("unexpected parsed query: %+v", exp.Query)
	}
	if exp.Query.MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected normalized mac aa:bb:cc:dd:ee:ff, got %q", exp.Query.MAC)
	}
	if exp.DNS.Classification != "overseas_clean" || exp.DNS.UpstreamGroup != "remote_doh" || exp.DNS.CNIPMatch {
		t.Fatalf("unexpected DNS stage: %+v", exp.DNS)
	}
	if !exp.Projection.Reachable || !exp.Projection.Found || !exp.Projection.AppliedInEBPF || !exp.Projection.HasDomainBitmap {
		t.Fatalf("unexpected Projection stage: %+v", exp.Projection)
	}
	if !exp.Routing.Reachable || exp.Routing.Outbound != "Proxy" {
		t.Fatalf("unexpected Routing stage: %+v", exp.Routing)
	}
	if exp.Routing.MatchedRule == nil || exp.Routing.MatchedRule.Source == nil || exp.Routing.MatchedRule.Source.File != "config.d/30-routing.dae" || exp.Routing.MatchedRule.Source.Line != 18 {
		t.Fatalf("expected matched rule with .dae source line 18, got %+v", exp.Routing.MatchedRule)
	}
	if exp.Routing.OutboundGroup == nil || exp.Routing.OutboundGroup.SelectedNode != "HK 01" || exp.Routing.OutboundGroup.SelectedProtocol != "vless" || exp.Routing.OutboundGroup.Alive == nil || !*exp.Routing.OutboundGroup.Alive {
		t.Fatalf("expected nested group Proxy -> G_hk -> HK 01 (vless, alive=true), got %+v", exp.Routing.OutboundGroup)
	}

	traceBody, _ := lastTrace.Load().(map[string]any)
	traceInput, _ := traceBody["input"].(map[string]any)
	if traceInput["mac"] != "aa:bb:cc:dd:ee:ff" || traceInput["dst_ip"] != "52.10.20.30" {
		t.Fatalf("unexpected trace payload sent to honk-core: %+v", traceBody)
	}
}

func TestExplainAdblockStillTracesL7RoutingRule(t *testing.T) {
	srv, _, _, lastTrace, _, _ := setupExplainFixture(t, "")

	resp, exp, _ := postExplain(t, srv.URL, testValidToken, map[string]any{
		"target":  "http://ads.tracker.test/pixel.gif",
		"network": "udp",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	if exp.Query.Port != 80 || exp.Query.Network != "udp" {
		t.Fatalf("expected http port 80 and udp, got %+v", exp.Query)
	}
	if !exp.DNS.AdblockHit || exp.DNS.Classification != "adblock" || len(exp.DNS.ResolvedIPs) != 0 {
		t.Fatalf("expected DNS adblock hit with 0 resolved IPs, got %+v", exp.DNS)
	}
	if !exp.Routing.Reachable || exp.Routing.Outbound != "reject(icmp)" || exp.Routing.OutboundKind != "builtin" {
		t.Fatalf("expected L7 routing trace to still match reject(icmp), got %+v", exp.Routing)
	}

	traceBody, _ := lastTrace.Load().(map[string]any)
	traceInput, _ := traceBody["input"].(map[string]any)
	if traceInput["domain"] != "ads.tracker.test" {
		t.Fatalf("expected domain in trace input, got %+v", traceInput)
	}
	if _, hasIP := traceInput["dst_ip"]; hasIP {
		t.Fatalf("did not expect dst_ip when adblock suppressed DNS resolution: %+v", traceInput)
	}
}

func TestExplainLearnedCNAndUnreachableProjectionNonFatal(t *testing.T) {
	// Point projection URL to an unbound loopback port to verify Stage 2 failure is non-fatal.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := "http://" + ln.Addr().String()
	_ = ln.Close()

	srv, _, _, _, _, _ := setupExplainFixture(t, closedAddr)

	resp, exp, _ := postExplain(t, srv.URL, testValidToken, map[string]any{
		"target": "www.baidu.com:8443",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK even when :9526 is unreachable, got %d", resp.StatusCode)
	}
	if exp.Query.Domain != "www.baidu.com" || exp.Query.Port != 8443 {
		t.Fatalf("unexpected query: %+v", exp.Query)
	}
	if !exp.DNS.LearnedCNHit || !exp.DNS.CNIPMatch || exp.DNS.Classification != "learned_cn" {
		t.Fatalf("expected learned_cn hit + cn_ip_match, got %+v", exp.DNS)
	}
	if exp.Projection.Reachable || exp.Projection.Error == "" {
		t.Fatalf("expected non-fatal unreachable projection stage, got %+v", exp.Projection)
	}
	if !exp.Routing.Reachable || exp.Routing.Outbound != "direct" {
		t.Fatalf("expected routing stage to succeed with direct, got %+v", exp.Routing)
	}

	// Also verify bracketed IPv6:port and bare IPv4 target parsing.
	resp6, exp6, _ := postExplain(t, srv.URL, testValidToken, map[string]any{
		"target": "[2001:4860:4860::8888]:853",
	})
	if resp6.StatusCode != http.StatusOK || exp6.Query.IsDomain || exp6.Query.IP != "2001:4860:4860::8888" || exp6.Query.Port != 853 {
		t.Fatalf("unexpected IPv6 target parse: status=%d query=%+v", resp6.StatusCode, exp6.Query)
	}

	resp4, exp4, _ := postExplain(t, srv.URL, testValidToken, map[string]any{
		"target": "223.5.5.5",
	})
	if resp4.StatusCode != http.StatusOK || exp4.Query.IsDomain || !exp4.DNS.CNIPMatch || exp4.DNS.Classification != "ip_literal" {
		t.Fatalf("unexpected CN IPv4 literal result: status=%d dns=%+v", resp4.StatusCode, exp4.DNS)
	}
}

func TestExplainRejectsInvalidInputsAndRequiresAuth(t *testing.T) {
	srv, _, _, _, _, _ := setupExplainFixture(t, "")

	unauthResp, _, _ := postExplain(t, srv.URL, "", map[string]any{"target": "example.com"})
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", unauthResp.StatusCode)
	}

	for _, bad := range []map[string]any{
		{"target": "   "},
		{"target": "example.com", "network": "icmp"},
		{"target": "example.com", "port": 70000},
		{"target": "example.com", "mac": "not-a-mac"},
		{"target": "example.com", "src_ip": "999.999.999.999"},
	} {
		r, _, _ := postExplain(t, srv.URL, testValidToken, bad)
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request for %+v, got %d", bad, r.StatusCode)
		}
	}
}

func TestExplainBypassCNGuardAndAdguardAllowException(t *testing.T) {
	srv, _, _, _, _, _ := setupExplainFixture(t, "")

	// 1. VLESS node hostname from 10-nodes.dae must hit bypass_cn_guard automatically.
	resp, exp, _ := postExplain(t, srv.URL, testValidToken, map[string]any{
		"target":       "hk.node.example.net",
		"resolve_live": false,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	if !exp.DNS.BypassCNGuardHit || exp.DNS.Classification != "bypass_cn_guard" {
		t.Fatalf("expected bypass_cn_guard hit for node hostname, got %+v", exp.DNS)
	}

	// 2. AdGuard @@||allow.ads.tracker.test^ exception must override ||ads.tracker.test^ block.
	resp2, exp2, _ := postExplain(t, srv.URL, testValidToken, map[string]any{
		"target":       "allow.ads.tracker.test",
		"resolve_live": false,
	})
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp2.StatusCode)
	}
	if exp2.DNS.AdblockHit || !exp2.DNS.CustomAllowHit {
		t.Fatalf("expected AdGuard @@ exception to set CustomAllowHit and not AdblockHit: %+v", exp2.DNS)
	}
}

