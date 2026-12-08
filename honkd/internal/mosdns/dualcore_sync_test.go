package mosdns

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseNodeSpec_AllNineProtocols(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"dmit","add":"dmit.jinfei.org","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","tls":"tls"}`
	vmessWithMux := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON)) + "?mux=xray&concurrency=8#dmit"

	cases := []struct {
		name     string
		uri      string
		scheme   string
		host     string
		port     int
		isDomain bool
		isUDP443 bool
		hasMux   bool
		hopPorts string
	}{
		{
			name:     "vmess base64 with trailing ?mux=xray",
			uri:      vmessWithMux,
			scheme:   "vmess",
			host:     "dmit.jinfei.org",
			port:     443,
			isDomain: true,
			hasMux:   true,
		},
		{
			name:     "vless reality with mux",
			uri:      "vless://uuid@bwg.wwa.im:25305?security=reality&sni=bwg.wwa.im&type=tcp&mux=xray&concurrency=8#bwg",
			scheme:   "vless",
			host:     "bwg.wwa.im",
			port:     25305,
			isDomain: true,
			hasMux:   true,
		},
		{
			name:     "hysteria2 hop ports touching 443",
			uri:      "hy2://pass@hy.example.com:443,5000-6000/?obfs=salamander&sni=hy.example.com#hy",
			scheme:   "hysteria2",
			host:     "hy.example.com",
			port:     443,
			isDomain: true,
			isUDP443: true,
			hopPorts: "443,5000-6000",
		},
		{
			name:     "hysteria2 non-443",
			uri:      "hysteria2://pass@203.0.113.10:8443/?sni=example.com#hy2",
			scheme:   "hysteria2",
			host:     "203.0.113.10",
			port:     8443,
			isDomain: false,
			isUDP443: false,
		},
		{
			name:     "tuic udp 443",
			uri:      "tuic://uuid:pass@tuic.example.net:443?alpn=h3&congestion_control=bbr#tuic",
			scheme:   "tuic",
			host:     "tuic.example.net",
			port:     443,
			isDomain: true,
			isUDP443: true,
		},
		{
			name:     "juicity udp 443",
			uri:      "juicity://uuid:pass@198.51.100.7:443?sni=jc.example.net#jc",
			scheme:   "juicity",
			host:     "198.51.100.7",
			port:     443,
			isDomain: false,
			isUDP443: true,
		},
		{
			name:     "anytls",
			uri:      "anytls://pass@any.example.org:443?sni=any.example.org#any",
			scheme:   "anytls",
			host:     "any.example.org",
			port:     443,
			isDomain: true,
			isUDP443: false,
		},
		{
			name:     "trojan",
			uri:      "trojan://pass@tr.example.org:443?sni=tr.example.org#tr",
			scheme:   "trojan",
			host:     "tr.example.org",
			port:     443,
			isDomain: true,
		},
		{
			name:     "shadowsocks",
			uri:      "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.org:8388#ss",
			scheme:   "ss",
			host:     "ss.example.org",
			port:     8388,
			isDomain: true,
		},
		{
			name:     "socks5",
			uri:      "socks5://user:pass@10.0.0.2:1080#s5",
			scheme:   "socks5",
			host:     "10.0.0.2",
			port:     1080,
			isDomain: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseNodeSpec(tc.uri)
			if !ok {
				t.Fatalf("ParseNodeSpec failed for %s", tc.uri)
			}
			if got.Scheme != tc.scheme || got.Host != tc.host || got.Port != tc.port ||
				got.IsDomain != tc.isDomain || got.IsUDP443 != tc.isUDP443 || got.HasMux != tc.hasMux || got.HopPorts != tc.hopPorts {
				t.Fatalf("mismatch:\n got: %+v\nwant: scheme=%s host=%s port=%d dom=%v udp443=%v mux=%v hop=%s",
					got, tc.scheme, tc.host, tc.port, tc.isDomain, tc.isUDP443, tc.hasMux, tc.hopPorts)
			}
		})
	}
}

func TestEnsureRoutingNodeBypass(t *testing.T) {
	base := `# managed: routing
routing {
    pname(oxidns) -> direct(must)
    dip(geoip:private) -> direct(must)
    domain(suffix:wwa.im, suffix:jinfei.org) -> direct(must)
    domain(geosite:cn) -> direct
    dip(geoip:cn) -> direct
    fallback: Proxy
}
`
	// 1. Already covered by suffix rules -> no change
	out, changed := EnsureRoutingNodeBypass(base, []string{"dmit.jinfei.org", "bwg.wwa.im"})
	if changed || out != base {
		t.Fatalf("expected no change for already covered domains, got changed=%v:\n%s", changed, out)
	}

	// 2. Uncovered node domain -> inserted right above geosite:cn
	out2, changed2 := EnsureRoutingNodeBypass(base, []string{"dmit.jinfei.org", "edge.newproxy.io"})
	if !changed2 {
		t.Fatal("expected change for uncovered domain")
	}
	wantLine := "domain(full:edge.newproxy.io) -> direct(must) # managed: node-bypass"
	if !strings.Contains(out2, wantLine) {
		t.Fatalf("expected managed node-bypass line, got:\n%s", out2)
	}
	if strings.Index(out2, wantLine) > strings.Index(out2, "domain(geosite:cn)") {
		t.Fatalf("expected node-bypass above geosite:cn:\n%s", out2)
	}

	// 3. Idempotent re-run
	out3, changed3 := EnsureRoutingNodeBypass(out2, []string{"dmit.jinfei.org", "edge.newproxy.io"})
	if changed3 || out3 != out2 {
		t.Fatalf("expected idempotent re-run, got changed=%v", changed3)
	}

	// 4. Removing uncovered node cleans up managed line
	out4, changed4 := EnsureRoutingNodeBypass(out2, []string{"dmit.jinfei.org"})
	if !changed4 || strings.Contains(out4, nodeBypassComment) {
		t.Fatalf("expected managed line removal, got:\n%s", out4)
	}
}

func TestSyncDualCoreNodes_EndToEnd(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "etc", "honk")
	dataDir := filepath.Join(dir, "var", "lib", "honk")
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	nodesDAE := `node {
    a: 'vless://uuid@edge.freshnode.net:443?security=reality&mux=xray#a'
    b: 'hy2://pass@198.51.100.22:443,5000-5100/?sni=hy.freshnode.net#b'
}
`
	routingDAE := `routing {
    pname(oxidns) -> direct(must)
    domain(geosite:cn) -> direct
    fallback: Proxy
}
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.d", "10-nodes.dae"), []byte(nodesDAE), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"), []byte(routingDAE), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.d", "40-dns.dae"), []byte(RenderDualCoreDAE()), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(ManagerOptions{
		Engine:     EngineOxiDNS,
		ConfigDir:  cfgDir,
		DataDir:    dataDir,
		BinaryPath: filepath.Join(dir, "nonexistent-oxidns"),
		LookPath:   func(string) (string, error) { return "", os.ErrNotExist },
	})
	cfg := DefaultConfig()
	cfg.Engine = EngineOxiDNS
	cfg.Mode = ModeFrontend
	if err := mgr.saveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	res1, err := mgr.SyncDualCoreNodes(context.Background())
	if err != nil {
		t.Fatalf("SyncDualCoreNodes failed: %v", err)
	}
	if res1.NodeCount != 2 || res1.MuxNodeCount != 1 || !res1.RoutingUpdated || !res1.OxiDNSUpdated {
		t.Fatalf("unexpected sync1 result: %+v", res1)
	}
	if len(res1.UDP443ExemptIPs) != 1 || res1.UDP443ExemptIPs[0] != "198.51.100.22" {
		t.Fatalf("expected UDP443 exempt IP 198.51.100.22, got %+v", res1.UDP443ExemptIPs)
	}
	rawRouting, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"))
	if !strings.Contains(string(rawRouting), "full:edge.freshnode.net") {
		t.Fatalf("routing missing auto node bypass:\n%s", string(rawRouting))
	}
	if strings.Contains(string(rawRouting), "pname(oxidns) -> direct(must)") || !strings.Contains(string(rawRouting), "pname(oxidns) && dport(53) -> direct(must)") {
		t.Fatalf("expected bare pname(oxidns) sanitized to port-53 guarded rule:\n%s", string(rawRouting))
	}
	rawOxi, _ := os.ReadFile(filepath.Join(cfgDir, "oxidns.yaml"))
	if !strings.Contains(string(rawOxi), "full:edge.freshnode.net") {
		t.Fatalf("oxidns.yaml missing auto node bypass:\n%s", string(rawOxi))
	}

	// Second call must be completely idempotent (zero rewrites)
	res2, err := mgr.SyncDualCoreNodes(context.Background())
	if err != nil {
		t.Fatalf("SyncDualCoreNodes second call failed: %v", err)
	}
	if res2.RoutingUpdated || res2.OxiDNSUpdated {
		t.Fatalf("expected idempotent second sync, got %+v", res2)
	}
}

func TestCustomDoHDomainBypassAndSanitizeOxidnsRule(t *testing.T) {
	// 1. Verify custom vs blocked public DoH classification
	for _, blocked := range []string{
		"https://1.1.1.1/dns-query",
		"https://8.8.8.8/dns-query",
		"https://cloudflare-dns.com/dns-query",
		"https://mozilla.cloudflare-dns.com/dns-query",
		"https://one.one.one.one/dns-query",
		"https://dns.google/dns-query",
		"https://dns.quad9.net/dns-query",
		"https://doh.opendns.com/dns-query",
	} {
		if got := ExtractCustomDoHDomain(blocked); got != "" {
			t.Fatalf("expected %q to NOT be treated as custom DoH domain, got %q", blocked, got)
		}
	}
	if got := ExtractCustomDoHDomain("https://doh.selfhosted.example.org:8443/dns-query"); got != "doh.selfhosted.example.org" {
		t.Fatalf("expected custom DoH domain doh.selfhosted.example.org, got %q", got)
	}
	if got := ExtractCustomDoHDomain("tls://dot.selfhosted.example.org:853"); got != "dot.selfhosted.example.org" {
		t.Fatalf("expected custom DoT domain dot.selfhosted.example.org, got %q", got)
	}

	// 2. Verify SanitizeRoutingOxidnsBypass strips oxidns from multi-arg pname(...) while keeping dport(53),
	// deletes oxidns-only && conjunctions cleanly without leaking dport(443) -> direct(must),
	// and EnsureRoutingBypassForEngine is NOT fooled by commented-out `# pname(oxidns)`.
	legacyMulti := "routing {\n    # old rule: pname(oxidns) -> direct(must)\n    pname(oxidns) && dport(443) -> direct(must)\n    l4proto(tcp) && pname(oxidns) -> direct(must)\n    pname(nexttrace, oxidns, dnsmasq) -> direct(must)\n    fallback: Proxy\n}\n"
	sanitized, ch := EnsureRoutingBypassForEngine(legacyMulti, EngineOxiDNS)
	if !ch {
		t.Fatal("expected EnsureRoutingBypassForEngine to sanitize multi-arg pname and conjunctions")
	}
	if !strings.Contains(sanitized, "pname(oxidns) && dport(53) -> direct(must)") {
		t.Fatalf("missing dport(53) oxidns rule:\n%s", sanitized)
	}
	if strings.Contains(sanitized, "dport(443) -> direct(must)") || strings.Contains(sanitized, "l4proto(tcp) -> direct(must)") {
		t.Fatalf("oxidns-only && conjunction leaked global direct(must) rule:\n%s", sanitized)
	}
	if !strings.Contains(sanitized, "pname(nexttrace, dnsmasq) -> direct(must)") || strings.Contains(sanitized, "nexttrace, oxidns") {
		t.Fatalf("expected oxidns stripped from multi-arg pname list:\n%s", sanitized)
	}

	// 3. Verify custom DoH in mosdns-engine.json is included in ExtractNodeDomains & SyncDualCoreNodes
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "etc", "honk")
	dataDir := filepath.Join(dir, "var", "lib", "honk")
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "oxidns"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dataDir, "oxidns", cnIPFilename), []byte("223.5.5.0/24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "10-nodes.dae"), []byte("node {\n    n1: 'vless://id@198.51.100.9:443?security=reality#n1'\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"), []byte("routing {\n    domain(geosite:cn) -> direct\n    fallback: Proxy\n}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.d", "40-dns.dae"), []byte(RenderDualCoreDAE()), 0o600)

	mgr := NewManager(ManagerOptions{
		Engine:     EngineOxiDNS,
		ConfigDir:  cfgDir,
		DataDir:    dataDir,
		BinaryPath: filepath.Join(dir, "nonexistent-oxidns"),
		LookPath:   func(string) (string, error) { return "", os.ErrNotExist },
	})
	cfg := DefaultConfig()
	cfg.Engine = EngineOxiDNS
	cfg.Mode = ModeFrontend
	cfg.RemoteUpstreams = []string{"https://my-doh.private-gw.net/dns-query", "https://dns.google/dns-query"}
	if err := mgr.saveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	doms := ExtractNodeDomains(cfgDir)
	if len(doms) != 1 || doms[0] != "my-doh.private-gw.net" {
		t.Fatalf("expected ExtractNodeDomains=[my-doh.private-gw.net], got %v", doms)
	}

	syncRes, err := mgr.SyncDualCoreNodes(context.Background())
	if err != nil {
		t.Fatalf("SyncDualCoreNodes failed: %v", err)
	}
	rtBytes, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"))
	if !strings.Contains(string(rtBytes), "full:my-doh.private-gw.net") || strings.Contains(string(rtBytes), "dns.google") {
		t.Fatalf("expected custom DoH in direct(must) and public dns.google excluded:\n%s", string(rtBytes))
	}
	oxiBytes, _ := os.ReadFile(filepath.Join(cfgDir, "oxidns.yaml"))
	if !strings.Contains(string(oxiBytes), "full:my-doh.private-gw.net") || strings.Contains(string(oxiBytes), "full:dns.google") {
		t.Fatalf("expected custom DoH in bypass_cn_guard and public dns.google excluded:\n%s", string(oxiBytes))
	}
	_ = syncRes
}
