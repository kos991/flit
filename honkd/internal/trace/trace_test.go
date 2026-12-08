package trace

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"honkd/internal/auth"
)

func TestValidTarget(t *testing.T) {
	valid := []string{"1.1.1.1", "192.168.0.1", "example.com", "a.b-c.jp", "localhost"}
	for _, v := range valid {
		if !ValidTarget(v) {
			t.Fatalf("expected ValidTarget(%q) == true", v)
		}
	}
	invalid := []string{"", "2001:4860:4860::8888", "999.1.1.1", "1.2.3", "-bad.com", "bad-.com", "a..b", strings.Repeat("a", 254)}
	for _, v := range invalid {
		if ValidTarget(v) {
			t.Fatalf("expected ValidTarget(%q) == false", v)
		}
	}
}

func TestParseRawAndJSONShape(t *testing.T) {
	raw := strings.Join([]string{
		"NextTrace v1.3.5",
		"1|192.168.0.1|gw.lan|0.456||中国|广东|深圳||局域网||",
		"2|*|*|||||||||",
		"3|hidden-hop||12.345|AS4134|中国|上海|上海||中国电信||",
		"4|1.1.1.1|one.one.one.one|28.999|AS13335|美国|加利福尼亚|洛杉矶||Cloudflare||",
		"MapTrace URL: https://assets.nxtrace.org/tracemap/abc.html",
	}, "\n")

	hops, mapURL := ParseRaw(raw)
	if mapURL == nil || *mapURL != "https://assets.nxtrace.org/tracemap/abc.html" {
		t.Fatalf("unexpected mapURL: %v", mapURL)
	}
	if len(hops) != 4 {
		t.Fatalf("expected 4 hops, got %d", len(hops))
	}
	if hops[0].IP == nil || *hops[0].IP != "192.168.0.1" || hops[0].RTTMs == nil || *hops[0].RTTMs != 0.46 {
		t.Fatalf("unexpected hop 1: %+v", hops[0])
	}
	// Timeout hop must serialize strictly as {"hop":2,"ip":null}
	b, err := json.Marshal(hops[1])
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"hop":2,"ip":null}` {
		t.Fatalf("timeout hop JSON mismatch: got %s", string(b))
	}
	// Masked hop
	if !hops[2].IPMasked || hops[2].IP != nil || hops[2].AS == nil || *hops[2].AS != "AS4134" {
		t.Fatalf("unexpected masked hop 3: %+v", hops[2])
	}
	if hops[3].Owner == nil || *hops[3].Owner != "Cloudflare" || *hops[3].RTTMs != 29 {
		t.Fatalf("unexpected hop 4: %+v", hops[3])
	}
}

func TestParseNaliLineAndGeoInference(t *testing.T) {
	ip, info := ParseNaliLine("1.2.3.4 [AS4515, 中国, 香港, 葵涌, PCCW Global]")
	if ip != "1.2.3.4" || info == nil {
		t.Fatalf("failed to parse HK nali line")
	}
	if info.Flag != "hk" {
		t.Fatalf("expected flag hk, got %q", info.Flag)
	}
	if info.Country == nil || *info.Country != "中国香港" {
		t.Fatalf("expected country 中国香港, got %v", info.Country)
	}
	if info.Kind != "住宅/宽带 IP" {
		t.Fatalf("expected residential kind for PCCW, got %q", info.Kind)
	}
	if info.Lat == nil || *info.Lat != 22.3560 || info.Z != 11 {
		t.Fatalf("expected 葵涌 coords, got lat=%v lon=%v z=%d", info.Lat, info.Lon, info.Z)
	}
	if info.Region != "中国香港 · 葵涌" {
		t.Fatalf("unexpected region: %q", info.Region)
	}

	// Australia must not accidentally match "us"
	if got := InferFlag("Australia", "", ""); got != "au" {
		t.Fatalf("expected au for Australia, got %q", got)
	}

	// Datacenter IP fallback to country coords
	_, dc := ParseNaliLine("8.8.8.8 [AS15169, 美国, 未知州, 未知城, Google LLC]")
	if dc == nil || dc.Flag != "us" || dc.Kind != "机房 IP" || dc.Lat == nil || *dc.Lat != 37.7749 {
		t.Fatalf("unexpected dc geo: %+v", dc)
	}

	// Kent, Washington resolves near Seattle (not California fallback)
	_, kent := ParseNaliLine("45.1.2.3 [AS9999, 美国, 华盛顿, 肯特, Example Net]")
	if kent == nil || kent.Lat == nil || *kent.Lat < 47.0 || *kent.Lat > 48.0 {
		t.Fatalf("expected Kent WA coords near 47.38N, got %+v", kent)
	}

	// Mainland China city (Changzhou) resolves to cn flag and Changzhou coords
	_, czx := ParseNaliLine("180.115.102.190 [AS140293, 中国, 江苏省, 常州市, 电信]")
	if czx == nil || czx.Flag != "cn" || czx.Lat == nil || *czx.Lat < 31.5 || *czx.Lat > 32.1 {
		t.Fatalf("expected Changzhou coords, got %+v", czx)
	}
}

func TestGatewayWANEndpointAndCache(t *testing.T) {
	var hits atomic.Int32
	ipipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ret":"ok","data":{"ip":"180.115.102.190","location":["中国","江苏","常州","","电信"]}}`))
	}))
	defer ipipSrv.Close()

	h := New(Config{
		HTTPClient: ipipSrv.Client(),
	})
	h.wanIpipURL = ipipSrv.URL

	info, err := h.GatewayWAN(context.Background(), false)
	if err != nil || info == nil {
		t.Fatalf("GatewayWAN failed: %v", err)
	}
	if info.IP != "180.115.102.190" || info.Flag != "cn" || info.Region != "中国 · 常州" {
		t.Fatalf("unexpected gateway WAN info: %+v", info)
	}
	if info.City == nil || *info.City != "常州" || info.Owner == nil || *info.Owner != "电信" {
		t.Fatalf("unexpected city/owner: %+v", info)
	}
	if info.Lat == nil || *info.Lat < 31.5 || *info.Lat > 32.1 {
		t.Fatalf("expected Changzhou lat, got %v", info.Lat)
	}

	// Second call hits cache without extra HTTP request
	_, _ = h.GatewayWAN(context.Background(), false)
	if hits.Load() != 1 {
		t.Fatalf("expected 1 cached hit, got %d", hits.Load())
	}

	// forceRefresh bypasses cache
	_, _ = h.GatewayWAN(context.Background(), true)
	if hits.Load() != 2 {
		t.Fatalf("expected 2 hits after forceRefresh, got %d", hits.Load())
	}
}

func TestParseRawExtractsHopLatLonAndNodeRouteCaches(t *testing.T) {
	raw := strings.Join([]string{
		"1|192.168.0.254||0.34||RFC1918|||||0.0000|0.0000",
		"6|202.97.127.66||6.29|4134|中国|江苏|南京||en.chinatelecom.com.cn|32.0584|118.7965",
		"8|59.43.22.6||14.91||中国|上海|C-I||chinatelecom.cn 电信|31.2304|121.4737",
		"10|59.43.182.90||148.88||美国|加利福尼亚|洛杉矶||chinatelecom.cn 电信|34.0549|-118.2426",
		"13|179.253.226.140||137.82|906|美国|加利福尼亚州|洛杉矶||DMIT.com|34.0522|-118.2437",
	}, "\n")

	hops, _ := ParseRaw(raw)
	if len(hops) != 5 {
		t.Fatalf("expected 5 hops, got %d", len(hops))
	}
	if hops[0].Lat != nil || hops[0].Lon != nil {
		t.Fatalf("expected nil lat/lon for RFC1918 0,0 hop, got %v %v", hops[0].Lat, hops[0].Lon)
	}
	if hops[2].Lat == nil || *hops[2].Lat != 31.2304 || hops[2].Lon == nil || *hops[2].Lon != 121.4737 {
		t.Fatalf("expected Shanghai lat/lon on hop 8, got %+v", hops[2])
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes":
			_, _ = w.Write([]byte(`{"nodes":[{"id":"node:dmit","name":"dmit","protocol":"vmess","address":"179.253.226.140"}]}`))
		case "/api/v1/config":
			_, _ = w.Write([]byte(`{"sources":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	var cmdRuns atomic.Int32
	h := New(Config{
		Upstream:   upstream.URL,
		HTTPClient: upstream.Client(),
		RunCommand: func(ctx context.Context, name string, args []string, stdin []byte) CmdResult {
			cmdRuns.Add(1)
			return CmdResult{Stdout: []byte(raw), ExitCode: 0}
		},
	})

	r1, err := h.NodeRoute(context.Background(), "tok", "node:dmit", false)
	if err != nil || r1 == nil || r1.Trace == nil || len(r1.Trace.Hops) != 5 {
		t.Fatalf("NodeRoute failed: %v %+v", err, r1)
	}
	if r1.Cached {
		t.Fatalf("first NodeRoute call should not be cached")
	}

	r2, err := h.NodeRoute(context.Background(), "tok", "node:dmit", false)
	if err != nil || !r2.Cached || cmdRuns.Load() != 1 {
		t.Fatalf("second NodeRoute call should hit cache: cached=%v runs=%d", r2.Cached, cmdRuns.Load())
	}
}

func TestLinkAndSubscriptionParsing(t *testing.T) {
	// vmess
	vmessJSON := `{"ps":"US-VMess","add":"vmess.example.com","port":"443"}`
	vmessLink := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	if name, host := ExtractNameAndHostFromLink(vmessLink); name != "US-VMess" || host != "vmess.example.com" {
		t.Fatalf("vmess parse mismatch: name=%q host=%q", name, host)
	}

	// ssr
	remarks := base64.RawURLEncoding.EncodeToString([]byte("JP-SSR"))
	ssrRaw := "ssr.example.jp:8388:origin:aes-256-cfb:plain:abc/?remarks=" + remarks
	ssrLink := "ssr://" + base64.RawURLEncoding.EncodeToString([]byte(ssrRaw))
	if name, host := ExtractNameAndHostFromLink(ssrLink); name != "JP-SSR" || host != "ssr.example.jp" {
		t.Fatalf("ssr parse mismatch: name=%q host=%q", name, host)
	}

	// ss legacy base64
	ssLegacy := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pass@1.2.3.4:8388")) + "#HK%20Node"
	if name, host := ExtractNameAndHostFromLink(ssLegacy); name != "HK Node" || host != "1.2.3.4" {
		t.Fatalf("ss legacy parse mismatch: name=%q host=%q", name, host)
	}

	// vless
	if name, host := ExtractNameAndHostFromLink("vless://uuid@sg.example.org:443?security=tls#SG-01"); name != "SG-01" || host != "sg.example.org" {
		t.Fatalf("vless parse mismatch: name=%q host=%q", name, host)
	}

	// vmess with trailing ?mux=xray&concurrency=8#remark
	vmessMuxLink := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"ps":"DMIT-Mux","add":"dmit.jinfei.org","port":"443"}`)) + "?mux=xray&concurrency=8#DMIT-Mux"
	if name, host := ExtractNameAndHostFromLink(vmessMuxLink); name != "DMIT-Mux" || host != "dmit.jinfei.org" {
		t.Fatalf("vmess+mux parse mismatch: name=%q host=%q", name, host)
	}

	// hysteria2 with hop ports (:443,5000-6000)
	if name, host := ExtractNameAndHostFromLink("hy2://pass@hy.example.com:443,5000-6000/?obfs=salamander#HY2-Hop"); name != "HY2-Hop" || host != "hy.example.com" {
		t.Fatalf("hy2 hop-port parse mismatch: name=%q host=%q", name, host)
	}

	// Clash YAML (both flow and block items + escaped unicode)
	yamlBody := `
proxies:
  - { name: "\u9999\u6e2f-01", type: ss, server: hk1.example.com, port: 443 }
  - name: 'JP''s Node'
    type: trojan
    server: jp1.example.com # inline comment
    port: 443
proxy-groups:
  - name: auto
`
	hosts := ParseSubscriptionBody(yamlBody)
	if hosts["香港-01"] != "hk1.example.com" || hosts["JP's Node"] != "jp1.example.com" {
		t.Fatalf("clash YAML parse mismatch: %+v", hosts)
	}

	// Base64 URI list
	uriList := "trojan://pw@us1.example.com:443#US-1\nvless://id@de1.example.com:443#DE-1\n"
	b64Sub := base64.StdEncoding.EncodeToString([]byte(uriList))
	b64Hosts := ParseSubscriptionBody(b64Sub)
	if b64Hosts["US-1"] != "us1.example.com" || b64Hosts["DE-1"] != "de1.example.com" {
		t.Fatalf("base64 sub parse mismatch: %+v", b64Hosts)
	}

	// Sing-box JSON
	sbJSON := `{"outbounds":[{"tag":"TW-SB","server":"tw.example.com"}]}`
	sbHosts := ParseSubscriptionBody(sbJSON)
	if sbHosts["TW-SB"] != "tw.example.com" {
		t.Fatalf("sing-box JSON parse mismatch: %+v", sbHosts)
	}

	// DAE config sources
	daeCfg := `
# comment node { ignored }
node {
    'Inline HK': 'vless://id@inline.hk.example.com:443#ignored'
    'trojan://pw@bare.jp.example.com:443#Bare JP'
}
subscription {
    provider_a: {
        url: 'https://sub.example.com/clash.yaml'
        ua: 'clash-verge/2.0'
    }
    provider_b: 'https://sub.example.com/plain'
}
`
	inlineHosts, subs := ParseConfigSources([]string{daeCfg})
	if inlineHosts["Inline HK"] != "inline.hk.example.com" || inlineHosts["Bare JP"] != "bare.jp.example.com" {
		t.Fatalf("inline config parse mismatch: %+v", inlineHosts)
	}
	if len(subs) != 2 || subs[0].URL != "https://sub.example.com/clash.yaml" || subs[0].UA != "clash-verge/2.0" || subs[1].URL != "https://sub.example.com/plain" {
		t.Fatalf("subscription config parse mismatch: %+v", subs)
	}
}

func TestTraceHTTPEndpoints(t *testing.T) {
	const token = "valid-trace-token"

	var subServer *httptest.Server
	subServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxies:\n  - { name: SubNode, server: sub.example.com, port: 443 }\n"))
	}))
	defer subServer.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/version":
			_, _ = w.Write([]byte(`{"engine":{"version":"v0.1.0-test"}}`))
		case "/api/v1/nodes":
			_, _ = w.Write([]byte(`{"nodes":[
				{"id":"n1","name":"SubNode","protocol":"vless"},
				{"id":"n2","name":"DirectNode","protocol":"direct"},
				{"id":"n3","name":"AddrNode","protocol":"trojan","address":"9.9.9.9"}
			]}`))
		case "/api/v1/config":
			cfg := map[string]any{
				"sources": []map[string]any{
					{"content": "subscription {\n sub1: '" + subServer.URL + "'\n}\n"},
				},
			}
			_ = json.NewEncoder(w).Encode(cfg)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	var naliCalls atomic.Int32
	blockTrace := make(chan struct{})
	traceStarted := make(chan struct{}, 2)

	h := New(Config{
		Upstream:     upstream.URL,
		ConfigDir:    t.TempDir(),
		LanInterface: "lan0",
		NextTraceBin: "/fake/nexttrace",
		Verifier:     auth.NewVerifier(upstream.URL, 10*time.Second),
		TraceSlots:   1,
		TraceTimeout: 2 * time.Second,
		FileExists:   func(p string) bool { return p == "/fake/nexttrace" },
		ResolveIPv4: func(ctx context.Context, host string) (string, error) {
			if host == "sub.example.com" {
				return "203.0.113.10", nil
			}
			return "", context.DeadlineExceeded
		},
		RunCommand: func(ctx context.Context, name string, args []string, stdin []byte) CmdResult {
			if name == "ip" {
				// Simulate dev lan0 failing, fallback to all interfaces returning lo + eth1
				for _, a := range args {
					if a == "lan0" {
						return CmdResult{ExitCode: 1, Err: context.DeadlineExceeded}
					}
				}
				return CmdResult{Stdout: []byte(`[
					{"dst":"127.0.0.1","lladdr":"00:00:00:00:00:00","dev":"lo"},
					{"dst":"192.168.0.50","lladdr":"AA:BB:CC:DD:EE:FF","dev":"eth1"},
					{"dst":"fe80::1","lladdr":"11:22:33:44:55:66","dev":"eth1"}
				]`)}
			}
			if len(args) > 0 && args[0] == "--nali" {
				call := naliCalls.Add(1)
				in := strings.TrimSpace(string(stdin))
				if call == 1 && strings.Contains(in, "9.9.9.9") {
					// Drop 9.9.9.9 on batch to verify individual retry works!
					return CmdResult{Stdout: []byte("203.0.113.10 [AS4515, 中国, 香港, 葵涌, PCCW]\n")}
				}
				if strings.Contains(in, "9.9.9.9") {
					return CmdResult{Stdout: []byte("9.9.9.9 [AS19281, 美国, 加利福尼亚, 洛杉矶, Quad9]\n")}
				}
				return CmdResult{Stdout: []byte("203.0.113.10 [AS4515, 中国, 香港, 葵涌, PCCW]\n")}
			}
			// nexttrace run
			target := args[len(args)-1]
			if target == "10.0.0.1" {
				traceStarted <- struct{}{}
				<-blockTrace
				return CmdResult{Stdout: []byte("1|10.0.0.1||1.2|AS1|美国|加州|洛杉矶||ISP||\n")}
			}
			if target == "10.0.0.2" {
				return CmdResult{TimedOut: true, Err: context.DeadlineExceeded}
			}
			return CmdResult{Stdout: []byte("1|192.168.0.1||0.5|||||||\n2|" + target + "||15.25|AS13335|美国|加州|洛杉矶||Cloudflare||\n")}
		},
	})

	mux := http.NewServeMux()
	h.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. Public healthz
	resp, err := http.Get(ts.URL + "/sys/trace/healthz")
	if err != nil {
		t.Fatal(err)
	}
	var hz map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&hz)
	resp.Body.Close()
	if resp.StatusCode != 200 || hz["ok"] != true || hz["nexttrace"] != true {
		t.Fatalf("unexpected healthz: %d %+v", resp.StatusCode, hz)
	}

	authedGet := func(path string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		r.Body.Close()
		return r, body
	}

	// 2. Devices (fallback skipping lo and IPv6, lowercasing MAC)
	r, body := authedGet("/sys/trace/devices")
	if r.StatusCode != 200 {
		t.Fatalf("devices status %d: %+v", r.StatusCode, body)
	}
	devs := body["devices"].([]any)
	if len(devs) != 1 {
		t.Fatalf("expected 1 IPv4 non-lo device, got %+v", devs)
	}
	d0 := devs[0].(map[string]any)
	if d0["ip"] != "192.168.0.50" || d0["mac"] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected device: %+v", d0)
	}

	// 3. Target lookup (from subscription + direct address + missing)
	r, body = authedGet("/sys/trace/target?node_id=n1")
	if r.StatusCode != 200 || body["target"] != "sub.example.com" {
		t.Fatalf("unexpected target n1: %d %+v", r.StatusCode, body)
	}
	r, body = authedGet("/sys/trace/target?node_id=missing")
	if r.StatusCode != 200 || body["target"] != nil {
		t.Fatalf("expected null target for missing node, got %d %+v", r.StatusCode, body)
	}

	// 4. Geo lookup (verifies batch + retry + cache + refresh)
	r, body = authedGet("/sys/trace/geo")
	if r.StatusCode != 200 {
		t.Fatalf("geo status %d: %+v", r.StatusCode, body)
	}
	nodes := body["nodes"].(map[string]any)
	if len(nodes) != 2 || nodes["n1"] == nil || nodes["n3"] == nil || nodes["n2"] != nil {
		t.Fatalf("expected n1 and n3 (skipping direct n2), got %+v", nodes)
	}
	callsAfterFirst := naliCalls.Load()
	// Second call hits cache (no new nali calls)
	r, _ = authedGet("/sys/trace/geo")
	if r.StatusCode != 200 || naliCalls.Load() != callsAfterFirst {
		t.Fatalf("expected cached geo lookup without nali re-invocation")
	}
	// Refresh=1 bypasses cache
	r, _ = authedGet("/sys/trace/geo?refresh=1")
	if r.StatusCode != 200 || naliCalls.Load() <= callsAfterFirst {
		t.Fatalf("expected refresh=1 to bypass geo cache")
	}

	// 5. Run validation errors
	r, body = authedGet("/sys/trace/run?target=bad..host")
	if r.StatusCode != 400 || body["error"] != "invalid_target" {
		t.Fatalf("expected 400 invalid_target, got %d %+v", r.StatusCode, body)
	}
	r, body = authedGet("/sys/trace/run?target=1.1.1.1&mode=quic")
	if r.StatusCode != 400 || body["error"] != "invalid_mode" {
		t.Fatalf("expected 400 invalid_mode, got %d %+v", r.StatusCode, body)
	}
	r, body = authedGet("/sys/trace/run?target=1.1.1.1&mode=tcp")
	if r.StatusCode != 400 || body["error"] != "port_required" {
		t.Fatalf("expected 400 port_required, got %d %+v", r.StatusCode, body)
	}
	r, body = authedGet("/sys/trace/run?target=1.1.1.1&mode=tcp&port=22")
	if r.StatusCode != 400 || body["error"] != "port not allowed" {
		t.Fatalf("expected 400 port not allowed, got %d %+v", r.StatusCode, body)
	}

	// 6. Successful trace run (standard 443 + high custom proxy port 25305)
	r, body = authedGet("/sys/trace/run?target=1.1.1.1&mode=tcp&port=443&hops=15")
	if r.StatusCode != 200 || body["target"] != "1.1.1.1" || body["mode"] != "tcp" || body["port"] != float64(443) {
		t.Fatalf("unexpected trace run result: %d %+v", r.StatusCode, body)
	}
	r, body = authedGet("/sys/trace/run?target=1.1.1.1&mode=tcp&port=25305&hops=15")
	if r.StatusCode != 200 || body["port"] != float64(25305) {
		t.Fatalf("expected 200 high proxy port trace, got %d %+v", r.StatusCode, body)
	}
	stop := body["stop"].(map[string]any)
	if stop["reason"] != "destination_reached" || stop["hop"] != float64(2) {
		t.Fatalf("unexpected stop info: %+v", stop)
	}

	// 7. Timeout -> 504
	r, body = authedGet("/sys/trace/run?target=10.0.0.2&mode=icmp")
	if r.StatusCode != 504 || body["error"] != "trace_timeout" {
		t.Fatalf("expected 504 trace_timeout, got %d %+v", r.StatusCode, body)
	}

	// 8. Concurrency semaphore -> 429 trace_busy
	done := make(chan struct{})
	go func() {
		defer close(done)
		authedGet("/sys/trace/run?target=10.0.0.1&mode=icmp")
	}()
	<-traceStarted
	r, body = authedGet("/sys/trace/run?target=1.1.1.1&mode=icmp")
	close(blockTrace)
	<-done
	if r.StatusCode != 429 || body["error"] != "trace_busy" {
		t.Fatalf("expected 429 trace_busy, got %d %+v", r.StatusCode, body)
	}
}

func TestBatchLookupGeoHTTPFallbackAndCooldown(t *testing.T) {
	var naliCalls atomic.Int32
	var batchHits atomic.Int32
	var singleHits atomic.Int32

	batchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batchHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"status":"success","query":"179.253.226.140","country":"美国","countryCode":"US","regionName":"加州","city":"洛杉矶","lat":34.0515,"lon":-118.2707,"isp":"DMIT Cloud Services","org":"","as":"AS906 DMIT Cloud Services"},
			{"status":"fail","query":"104.194.84.105"}
		]`))
	}))
	defer batchSrv.Close()

	singleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		singleHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"104.194.84.105","success":true,"country":"United States","country_code":"US","region":"California","city":"Los Angeles","latitude":34.0522,"longitude":-118.2437,"connection":{"asn":25820,"isp":"IT7 Networks Inc","org":"IT7 Networks Inc"}}`))
	}))
	defer singleSrv.Close()

	h := New(Config{
		NextTraceBin: "/fake/nexttrace",
		FileExists:   func(p string) bool { return p == "/fake/nexttrace" },
		HTTPClient:   batchSrv.Client(),
		RunCommand: func(ctx context.Context, name string, args []string, stdin []byte) CmdResult {
			naliCalls.Add(1)
			return CmdResult{
				Stdout:   []byte("2026/12/02 13:18:49 IP connection has been timeout(5s), please check your network\n"),
				TimedOut: true,
				Err:      context.DeadlineExceeded,
			}
		},
	})
	h.geoBatchURL = batchSrv.URL
	h.geoSingleURL = singleSrv.URL

	res := h.BatchLookupGeo(context.Background(), []string{"179.253.226.140", "104.194.84.105"}, false)
	if len(res) != 2 {
		t.Fatalf("expected 2 resolved IPs via HTTP fallback, got %d: %+v", len(res), res)
	}
	dmit := res["179.253.226.140"]
	if dmit.Flag != "us" || dmit.Region != "美国 · 洛杉矶" || dmit.AS == nil || *dmit.AS != "AS906" || dmit.Lat == nil || *dmit.Lat < 34.0 || dmit.Source != "ip-api" {
		t.Fatalf("unexpected dmit ip-api geo: %+v", dmit)
	}
	bwg := res["104.194.84.105"]
	if bwg.Flag != "us" || bwg.AS == nil || *bwg.AS != "AS25820" || bwg.Lat == nil || *bwg.Lat < 34.0 || bwg.Source != "ipwho.is" {
		t.Fatalf("unexpected bwg ipwho.is geo: %+v", bwg)
	}
	// Timed-out nali batch must NOT perform per-IP nali retries.
	if naliCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 nali attempt before fallback, got %d", naliCalls.Load())
	}
	if batchHits.Load() != 1 || singleHits.Load() != 1 {
		t.Fatalf("expected 1 batch and 1 single HTTP fallback call, got batch=%d single=%d", batchHits.Load(), singleHits.Load())
	}

	// Next uncached IP during cooldown should skip nali entirely and go straight to HTTP fallback.
	_ = h.BatchLookupGeo(context.Background(), []string{"1.2.3.4"}, false)
	if naliCalls.Load() != 1 {
		t.Fatalf("expected cooldown to skip nali, got %d nali calls", naliCalls.Load())
	}
}
