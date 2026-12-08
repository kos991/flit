package installer

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"honkd/internal/bundle"
)

func TestInstallDryRunDoesNotTouchDisk(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	sysDir := filepath.Join(base, "etc", "systemd", "system")

	res, err := Run(Options{
		DryRun:       true,
		LanInterface: "eth0",
		Listen:       ":9528",
		HonkListen:   "127.0.0.1:9527",
		ConfigDir:    cfgDir,
		DataDir:      dataDir,
		SystemdDir:   sysDir,
	})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !res.DryRun {
		t.Fatalf("expected res.DryRun == true")
	}
	if len(res.Steps) == 0 {
		t.Fatalf("expected planned steps in dry-run")
	}
	if _, err := os.Stat(cfgDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create config dir %s", cfgDir)
	}
	if _, err := os.Stat(sysDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create systemd dir %s", sysDir)
	}
}

func TestInstallWriteAndIdempotency(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	sysDir := filepath.Join(base, "etc", "systemd", "system")

	opts := Options{
		DryRun:       false,
		LanInterface: "enp1s0",
		Listen:       "0.0.0.0:9528",
		HonkListen:   "127.0.0.1:19527",
		ForceConfig:  false,
		ConfigDir:    cfgDir,
		DataDir:      dataDir,
		SystemdDir:   sysDir,
	}

	res, err := Run(opts)
	if err != nil {
		t.Fatalf("first install failed: %v", err)
	}
	if res.LanInterface != "enp1s0" {
		t.Fatalf("expected lan_interface enp1s0, got %q", res.LanInterface)
	}

	expectedFiles := []string{
		filepath.Join(cfgDir, "config.dae"),
		filepath.Join(cfgDir, "api.dae"),
		filepath.Join(cfgDir, "config.d", "10-nodes.dae"),
		filepath.Join(cfgDir, "config.d", "20-groups.dae"),
		filepath.Join(cfgDir, "config.d", "30-routing.dae"),
		filepath.Join(cfgDir, "config.d", "40-dns.dae"),
		filepath.Join(sysDir, "honk-core.service"),
		filepath.Join(sysDir, "honkd.service"),
	}
	for _, p := range expectedFiles {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected generated file %s: %v", p, err)
		}
	}

	cfgContent, _ := os.ReadFile(filepath.Join(cfgDir, "config.dae"))
	for _, needle := range []string{
		"config.d/*.dae",
		"lan_interface: enp1s0",
		"wan_interface: auto",
		"log_level: info",
		"dial_mode: domain",
		"auto_config_kernel_parameter: true",
		"bootstrap_resolver: '223.5.5.5:53'",
		"fallback_resolver: '119.29.29.29:53'",
		"preconnect_node_count: 16",
		"udp_warm_node_count: 4",
		"mux_warm_carriers: 6",
		"max_concurrent_dials: 256",
		"sniffing_timeout: 100ms",
		"external_dns_projection_seed_db: '" + filepath.ToSlash(dataDir) + "/oxidns/query.db'",
		"external_dns_projection_listen: '127.0.0.1:9526'",
	} {
		if !strings.Contains(string(cfgContent), needle) {
			t.Fatalf("config.dae missing %q:\n%s", needle, string(cfgContent))
		}
	}

	apiContent, _ := os.ReadFile(filepath.Join(cfgDir, "api.dae"))
	for _, needle := range []string{
		"experimental {",
		"native_api {",
		"enabled: true",
		"listen: '127.0.0.1:19527'",
		"password_auth: true",
		"config_write: true",
	} {
		if !strings.Contains(string(apiContent), needle) {
			t.Fatalf("api.dae missing %q:\n%s", needle, string(apiContent))
		}
	}

	groupsContent, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "20-groups.dae"))
	for _, needle := range []string{
		"Proxy {",
		"policy: selector",
	} {
		if !strings.Contains(string(groupsContent), needle) {
			t.Fatalf("20-groups.dae missing %q:\n%s", needle, string(groupsContent))
		}
	}
	if strings.Contains(string(groupsContent), "filter:") {
		t.Fatalf("20-groups.dae should not contain node/subscription filters:\n%s", string(groupsContent))
	}

	routingContent, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"))
	routingStr := string(routingContent)
	for _, needle := range []string{
		"pname(nexttrace, NetworkManager, systemd-resolved, dnsmasq) -> direct(must)",
		"dip(224.0.0.0/3, 'ff00::/8') -> direct",
		"dip(geoip:private) -> direct(must)",
		"# --- honk:devices:begin ---",
		"# --- honk:devices:end ---",
		"dport(853) -> block",
		"l4proto(udp) && dport(443) -> direct(must)",
		"domain(geosite:category-ads-all) -> block",
		"domain(geosite:cn) -> direct",
		"dip(geoip:cn) -> direct",
		"fallback: direct # managed: zero-node-direct",
	} {
		if !strings.Contains(routingStr, needle) {
			t.Fatalf("30-routing.dae missing %q:\n%s", needle, routingStr)
		}
	}
	if strings.Contains(routingStr, "-> Proxy") || strings.Contains(routingStr, "fallback: Proxy") {
		t.Fatalf("zero-node 30-routing.dae must not route domestic/fallback traffic into empty Proxy:\n%s", routingStr)
	}
	idxPrivate := strings.Index(routingStr, "dip(geoip:private) -> direct(must)")
	idxDevBegin := strings.Index(routingStr, "# --- honk:devices:begin ---")
	idxDevEnd := strings.Index(routingStr, "# --- honk:devices:end ---")
	idxBaseline := strings.Index(routingStr, "dport(853) -> block")
	if !(idxPrivate < idxDevBegin && idxDevBegin < idxDevEnd && idxDevEnd < idxBaseline) {
		t.Fatalf("30-routing.dae device region markers out of order (private=%d, begin=%d, end=%d, baseline=%d):\n%s",
			idxPrivate, idxDevBegin, idxDevEnd, idxBaseline, routingStr)
	}

	dnsContent, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "40-dns.dae"))
	for _, needle := range []string{
		"bind: 'tcp+udp://0.0.0.0:53'",
		"ipversion_prefer: 4",
		"max_cache_size: 262144",
		"optimistic_cache: true",
		"qtype(AAAA, HTTPS) -> reject",
		"qname(geosite:tencent, geosite:apple-cn, suffix:push.apple.com) -> alidns",
		"qname(geosite:category-ads-all) -> reject",
		"qname(geosite:cn) -> alidns",
		"dnspod: 'udp://119.29.29.29:53'",
		"fallback: dnspod",
	} {
		if !strings.Contains(string(dnsContent), needle) {
			t.Fatalf("40-dns.dae missing %q:\n%s", needle, string(dnsContent))
		}
	}

	forbidden := []string{"192.168.0.142", "wwa.im", "jinfei.org", "dmit", "bwg", "mistgate"}
	for _, p := range expectedFiles {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read generated file %s: %v", p, err)
		}
		lower := strings.ToLower(string(raw))
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Fatalf("generated file %s must not contain %q:\n%s", p, bad, string(raw))
			}
		}
	}

	honkSvcContent, _ := os.ReadFile(filepath.Join(sysDir, "honk-core.service"))
	for _, needle := range []string{
		"User=root",
		"WorkingDirectory=" + filepath.ToSlash(dataDir),
		"ExecStart=/usr/local/bin/honk-core --config " + filepath.ToSlash(cfgDir) + "/config.dae --disable-timestamp",
		"ExecReload=/usr/local/bin/honk-core reload",
		"TimeoutStopSec=30",
		"LimitNOFILE=1048576",
		"LimitMEMLOCK=infinity",
		"UMask=0077",
	} {
		if !strings.Contains(string(honkSvcContent), needle) {
			t.Fatalf("honk-core.service missing %q:\n%s", needle, string(honkSvcContent))
		}
	}

	// Modify an existing file and verify second run without ForceConfig preserves it.
	nodesPath := filepath.Join(cfgDir, "config.d", "10-nodes.dae")
	customMarker := "# custom user nodes\n"
	if err := os.WriteFile(nodesPath, []byte(customMarker), 0o600); err != nil {
		t.Fatal(err)
	}

	res2, err := Run(opts)
	if err != nil {
		t.Fatalf("second idempotent install failed: %v", err)
	}
	for _, step := range res2.Steps {
		if step.Action != "skipped" {
			t.Fatalf("expected all steps skipped on idempotent rerun, got %+v", step)
		}
	}
	gotNodes, _ := os.ReadFile(nodesPath)
	if string(gotNodes) != customMarker {
		t.Fatalf("expected custom 10-nodes.dae to be preserved, got %q", string(gotNodes))
	}

	// Re-run with ForceConfig=true and verify file is overwritten.
	opts.ForceConfig = true
	if _, err := Run(opts); err != nil {
		t.Fatalf("force install failed: %v", err)
	}
	gotForced, _ := os.ReadFile(nodesPath)
	if string(gotForced) == customMarker || !strings.Contains(string(gotForced), "subscription {") {
		t.Fatalf("expected 10-nodes.dae to be overwritten when ForceConfig=true, got %q", string(gotForced))
	}
}

func TestInstallLogDirServiceFlagAndBundleExtraction(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	logDir := filepath.Join(base, "var", "log", "honkd")
	sysDir := filepath.Join(base, "etc", "systemd", "system")
	binDir := filepath.Join(base, "usr", "local", "bin")
	honkBin := filepath.Join(binDir, "honk-core")

	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return b.Bytes()
	}

	fakeEntries := []bundle.Entry{
		{Asset: bundle.Asset{Name: "honk-core", DestPath: "/usr/local/bin/honk-core", Mode: 0o755}, Compressed: gz("HONK_BIN")},
		{Asset: bundle.Asset{Name: "geoip.dat", DestPath: "/var/lib/honk/geoip.dat", Mode: 0o644}, Compressed: gz("GEOIP")},
		{Asset: bundle.Asset{Name: "pkt-qos.nft", DestPath: "/etc/honk/pkt-qos.nft", Mode: 0o644}, Compressed: gz("NFT_QOS")},
	}
	extractor := func(opts bundle.ExtractOptions) ([]bundle.ExtractStep, error) {
		return bundle.ExtractEntries(fakeEntries, opts)
	}

	// Dry-run previews bundle extraction and log dir without modifying disk.
	dryRes, err := Run(Options{
		DryRun:          true,
		LanInterface:    "eth0",
		ConfigDir:       cfgDir,
		DataDir:         dataDir,
		LogDir:          logDir,
		LogFile:         "/var/log/honkd/honkd.log",
		SystemdDir:      sysDir,
		HonkBin:         honkBin,
		BinDir:          binDir,
		BundleExtractor: extractor,
	})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !dryRes.BundleEmbedded {
		t.Fatalf("expected BundleEmbedded == true")
	}
	if _, err := os.Stat(logDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create logDir")
	}
	if _, err := os.Stat(honkBin); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not extract honkBin")
	}

	// Apply extracts bundle + creates logDir + writes --log-file in honkd.service.
	opts := Options{
		LanInterface:    "eth0",
		ConfigDir:       cfgDir,
		DataDir:         dataDir,
		LogDir:          logDir,
		LogFile:         "/var/log/honkd/honkd.log",
		SystemdDir:      sysDir,
		HonkBin:         honkBin,
		BinDir:          binDir,
		BundleExtractor: extractor,
	}
	if _, err := Run(opts); err != nil {
		t.Fatalf("apply install failed: %v", err)
	}

	if info, err := os.Stat(logDir); err != nil || !info.IsDir() {
		t.Fatalf("expected logDir to be created: %v", err)
	}
	svcBytes, err := os.ReadFile(filepath.Join(sysDir, "honkd.service"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(svcBytes), "--log-file /var/log/honkd/honkd.log") {
		t.Fatalf("honkd.service missing --log-file flag:\n%s", string(svcBytes))
	}

	gotBin, err := os.ReadFile(honkBin)
	if err != nil || string(gotBin) != "HONK_BIN" {
		t.Fatalf("expected extracted honk-core, got %q err=%v", string(gotBin), err)
	}

	// Existing binary preserved without ForceBin.
	if err := os.WriteFile(honkBin, []byte("CUSTOM_BIN"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(opts); err != nil {
		t.Fatal(err)
	}
	gotBin, _ = os.ReadFile(honkBin)
	if string(gotBin) != "CUSTOM_BIN" {
		t.Fatalf("expected custom honk-core preserved without ForceBin, got %q", string(gotBin))
	}

	// Overwritten when ForceBin=true.
	opts.ForceBin = true
	if _, err := Run(opts); err != nil {
		t.Fatal(err)
	}
	gotBin, _ = os.ReadFile(honkBin)
	if string(gotBin) != "HONK_BIN" {
		t.Fatalf("expected honk-core overwritten with ForceBin=true, got %q", string(gotBin))
	}
}

