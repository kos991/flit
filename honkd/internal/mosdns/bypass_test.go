package mosdns

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestExtractCNGuardBypassExps(t *testing.T) {
	cfgDir := t.TempDir()
	confD := filepath.Join(cfgDir, "config.d")
	if err := os.MkdirAll(confD, 0o755); err != nil {
		t.Fatal(err)
	}

	vmessJSON := `{"v":"2","ps":"dmit","add":"dmit.jinfei.org","port":"443","id":"11111111-2222-3333-4444-555555555555","net":"ws","tls":"tls"}`
	vmessExtra := `{"v":"2","ps":"extra","add":"node2.example.net","port":"443","id":"11111111-2222-3333-4444-555555555555"}`
	vmessIP := `{"v":"2","ps":"ip","add":"179.253.226.140","port":"443","id":"11111111-2222-3333-4444-555555555555"}`

	nodesDAE := `node {
    Bwg-New: 'vless://abc@bwg.wwa.im:8443?security=reality#bwg'
    Dmit-vmess: 'vmess://` + base64.StdEncoding.EncodeToString([]byte(vmessJSON)) + `'
    Extra-vmess: 'vmess://` + base64.RawStdEncoding.EncodeToString([]byte(vmessExtra)) + `'
    Direct-IP: 'vmess://` + base64.StdEncoding.EncodeToString([]byte(vmessIP)) + `'
    Hy2-Node: 'hy2://pass@hy2.custom-vps.org:8443#hy2'
}
`
	dnsDAE := `# mosdns-backend: enabled
dns {
    upstream {
        mosdns_cn: 'udp://127.0.0.1:5353' -> direct
        mosdns_remote: 'udp://127.0.0.1:5354' -> direct
    }
    routing {
        request {
            qtype(AAAA, HTTPS) -> reject
            qname(suffix:wwa.im, suffix:jinfei.org) -> mosdns_cn
            qname(geosite:tencent, geosite:apple-cn, suffix:push.apple.com) -> mosdns_cn
            qname(geosite:cn) -> mosdns_cn
            qname(suffix:google.com) -> mosdns_remote
            fallback: mosdns_remote
        }
    }
}
`
	routingDAE := `routing {
    dip(geoip:private) -> direct(must)
    domain(suffix:wwa.im, suffix:jinfei.org, full:relay.direct.org) -> direct(must)
    domain(geosite:cn) -> direct
    fallback: Proxy
}
`
	if err := os.WriteFile(filepath.Join(confD, "10-nodes.dae"), []byte(nodesDAE), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confD, daeDNSFilename), []byte(dnsDAE), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confD, daeRoutingFilename), []byte(routingDAE), 0o600); err != nil {
		t.Fatal(err)
	}

	got := ExtractCNGuardBypassExps(cfgDir)
	want := []string{
		"domain:jinfei.org",
		"domain:push.apple.com",
		"domain:wwa.im",
		"full:hy2.custom-vps.org",
		"full:node2.example.net",
		"full:relay.direct.org",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtractCNGuardBypassExps mismatch:\n got: %v\nwant: %v", got, want)
	}
}

func TestRenderEngineYAMLWithBypass(t *testing.T) {
	cacheDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cacheDir, cnIPFilename), []byte("1.0.1.0/24\n223.5.5.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Engine = EngineOxiDNS
	exps := []string{"domain:jinfei.org", "domain:wwa.im", "full:extra.example.net"}

	out := RenderEngineYAMLWithBypass(cfg, cacheDir, EngineOxiDNS, exps)
	mustContain := []string{
		"  - tag: bypass_cn_guard\n    type: domain_set\n    args:\n      exps:\n        - \"domain:jinfei.org\"\n        - \"domain:wwa.im\"\n        - \"full:extra.example.net\"\n",
		"  - tag: seq_cn\n    type: sequence\n    args:\n      - exec: $cache_cn\n      - matches: has_resp\n        exec: accept\n      - matches: qname $bypass_cn_guard\n        exec: $forward_cn\n      - matches: has_resp\n        exec: accept\n      - exec: $fallback_cn\n",
	}
	for _, frag := range mustContain {
		if !strings.Contains(out, frag) {
			t.Errorf("RenderEngineYAMLWithBypass missing fragment:\n%s\n--- got ---\n%s", frag, out)
		}
	}

	// When CNIPGuard is disabled, bypass_cn_guard must not be emitted.
	disabled := false
	cfg.CNIPGuard = &disabled
	outDisabled := RenderEngineYAMLWithBypass(cfg, cacheDir, EngineOxiDNS, exps)
	if strings.Contains(outDisabled, "bypass_cn_guard") {
		t.Errorf("disabled CNIPGuard should not emit bypass_cn_guard:\n%s", outDisabled)
	}
}
