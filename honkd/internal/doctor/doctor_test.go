package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunAndFormatText(t *testing.T) {
	cfgDir := t.TempDir()
	dataDir := t.TempDir()

	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		"config.dae",
		"api.dae",
		filepath.Join("config.d", "10-nodes.dae"),
		filepath.Join("config.d", "20-groups.dae"),
		filepath.Join("config.d", "30-routing.dae"),
		filepath.Join("config.d", "40-dns.dae"),
	} {
		if err := os.WriteFile(filepath.Join(cfgDir, rel), []byte("# test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, geo := range []string{"geoip.dat", "geosite.dat"} {
		if err := os.WriteFile(filepath.Join(dataDir, geo), []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	report := Run(context.Background(), Options{
		ConfigDir:   cfgDir,
		DataDir:     dataDir,
		ServiceName: "honk-core",
	})

	if report.ConfigDir != cfgDir || report.DataDir != dataDir {
		t.Fatalf("unexpected dirs: config=%q data=%q", report.ConfigDir, report.DataDir)
	}
	if len(report.ConfigFiles) != 6 {
		t.Fatalf("expected 6 config entries, got %d", len(report.ConfigFiles))
	}
	for k, ok := range report.ConfigFiles {
		if !ok {
			t.Fatalf("expected config %s to be present", k)
		}
	}
	if !report.GeodataFiles["geoip.dat"] || !report.GeodataFiles["geosite.dat"] {
		t.Fatalf("expected geodata files present: %+v", report.GeodataFiles)
	}
	if len(report.Checks) == 0 {
		t.Fatalf("expected non-empty diagnostic checks")
	}
	text := report.FormatText()
	if !strings.Contains(text, "honkd doctor") || !strings.Contains(text, "config_files") {
		t.Fatalf("unexpected FormatText output:\n%s", text)
	}
}
