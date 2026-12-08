package bundle

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestStubDefaults(t *testing.T) {
	if Embedded() {
		t.Fatalf("expected Embedded() == false without embedbundle tag")
	}
	if Assets() != nil {
		t.Fatalf("expected Assets() == nil without embedbundle tag")
	}
}

func TestLoadFromEmbedFSAndExtract(t *testing.T) {
	fsys := fstest.MapFS{
		"assets/amd64/honk-core.gz":        {Data: gzipBytes(t, []byte("HONK_CORE_ELF"))},
		"assets/amd64/oxidns.gz":           {Data: gzipBytes(t, []byte("OXIDNS_ELF"))},
		"assets/amd64/nexttrace.gz":        {Data: gzipBytes(t, []byte("NEXTTRACE_ELF"))},
		"assets/amd64/netbird.gz":          {Data: gzipBytes(t, []byte("NETBIRD_ELF"))},
		"assets/common/tcpfit.gz":          {Data: gzipBytes(t, []byte("#!/bin/sh\necho tcpfit\n"))},
		"assets/common/geoip.dat.gz":       {Data: gzipBytes(t, []byte("GEOIP_DATA"))},
		"assets/common/geosite.dat.gz":     {Data: gzipBytes(t, []byte("GEOSITE_DATA"))},
		"assets/common/cn_ip.txt.gz":       {Data: gzipBytes(t, []byte("223.5.5.0/24\n"))},
		"assets/common/pkt-qos.nft.gz":     {Data: gzipBytes(t, []byte("table inet qos {}"))},
		"assets/common/quic-reject.nft.gz": {Data: gzipBytes(t, []byte("table inet quic {}"))},
	}

	entries := loadFromEmbedFS(fsys, "amd64")
	if len(entries) != 10 {
		t.Fatalf("expected 10 loaded entries, got %d", len(entries))
	}
	for _, e := range entries {
		if e.Asset.CompressedSize <= 0 || len(e.Asset.SHA256) != 64 {
			t.Fatalf("unexpected asset metadata: %+v", e.Asset)
		}
	}

	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	binDir := filepath.Join(base, "usr", "local", "bin")
	honkBin := filepath.Join(binDir, "honk-core")

	// 1. Dry-run should not write anything to disk.
	drySteps, err := ExtractEntries(entries, ExtractOptions{
		DryRun:    true,
		ConfigDir: cfgDir,
		DataDir:   dataDir,
		HonkBin:   honkBin,
		BinDir:    binDir,
	})
	if err != nil {
		t.Fatalf("dry-run extract failed: %v", err)
	}
	if len(drySteps) != 11 { // 10 files + 1 symlink for nexttrace
		t.Fatalf("expected 11 dry-run steps, got %d: %+v", len(drySteps), drySteps)
	}
	if _, err := os.Stat(honkBin); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create %s", honkBin)
	}

	// 2. Real extraction (note: Windows without dev-mode/admin may deny os.Symlink;
	// drop symlink on Windows if symlink creation is unsupported in this test environment).
	testEntries := entries
	if runtime.GOOS == "windows" {
		probeTarget := filepath.Join(base, "probe-target")
		probeLink := filepath.Join(base, "probe-link")
		_ = os.WriteFile(probeTarget, []byte("x"), 0o644)
		if err := os.Symlink(probeTarget, probeLink); err != nil {
			testEntries = make([]Entry, len(entries))
			copy(testEntries, entries)
			for i := range testEntries {
				testEntries[i].Asset.Symlink = ""
			}
		} else {
			_ = os.Remove(probeLink)
			_ = os.Remove(probeTarget)
		}
	}

	steps, err := ExtractEntries(testEntries, ExtractOptions{
		DryRun:    false,
		ForceBin:  false,
		ConfigDir: cfgDir,
		DataDir:   dataDir,
		HonkBin:   honkBin,
		BinDir:    binDir,
	})
	if err != nil {
		t.Fatalf("extract failed: %v", err)
	}
	if len(steps) == 0 {
		t.Fatalf("expected extract steps")
	}

	checkFile := func(p, want string) {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if string(b) != want {
			t.Fatalf("%s content = %q, want %q", p, string(b), want)
		}
	}
	checkFile(honkBin, "HONK_CORE_ELF")
	checkFile(filepath.Join(binDir, "oxidns"), "OXIDNS_ELF")
	checkFile(filepath.Join(dataDir, "tools", "nexttrace"), "NEXTTRACE_ELF")
	checkFile(filepath.Join(binDir, "tcpfit"), "#!/bin/sh\necho tcpfit\n")
	checkFile(filepath.Join(dataDir, "geoip.dat"), "GEOIP_DATA")
	checkFile(filepath.Join(dataDir, "geosite.dat"), "GEOSITE_DATA")
	checkFile(filepath.Join(dataDir, "oxidns", "cn_ip.txt"), "223.5.5.0/24\n")
	checkFile(filepath.Join(cfgDir, "pkt-qos.nft"), "table inet qos {}")
	checkFile(filepath.Join(cfgDir, "quic-reject.nft"), "table inet quic {}")

	// 3. Re-extract without ForceBin skips existing files.
	if err := os.WriteFile(honkBin, []byte("CUSTOM_HONK_CORE"), 0o755); err != nil {
		t.Fatal(err)
	}
	skipSteps, err := ExtractEntries(testEntries, ExtractOptions{
		ForceBin:  false,
		ConfigDir: cfgDir,
		DataDir:   dataDir,
		HonkBin:   honkBin,
		BinDir:    binDir,
	})
	if err != nil {
		t.Fatalf("idempotent extract failed: %v", err)
	}
	for _, s := range skipSteps {
		if s.Action != "skipped" {
			t.Fatalf("expected skipped action without ForceBin, got %+v", s)
		}
	}
	checkFile(honkBin, "CUSTOM_HONK_CORE")

	// 4. Re-extract with ForceBin overwrites existing files.
	forceSteps, err := ExtractEntries(testEntries, ExtractOptions{
		ForceBin:  true,
		ConfigDir: cfgDir,
		DataDir:   dataDir,
		HonkBin:   honkBin,
		BinDir:    binDir,
	})
	if err != nil {
		t.Fatalf("force extract failed: %v", err)
	}
	foundOverwritten := false
	for _, s := range forceSteps {
		if s.Name == "honk-core" && s.Action == "overwritten" {
			foundOverwritten = true
		}
	}
	if !foundOverwritten {
		t.Fatalf("expected honk-core overwritten step, got %+v", forceSteps)
	}
	checkFile(honkBin, "HONK_CORE_ELF")
	_ = strings.TrimSpace("")
}
