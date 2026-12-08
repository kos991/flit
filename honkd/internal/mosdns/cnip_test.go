package mosdns

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func buildTestCNIPList(n int) []byte {
	var sb strings.Builder
	sb.WriteString("# test IPchnroute\n\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "1.%d.%d.0/24\n", (i/250)+1, (i%250)+1)
	}
	return []byte(sb.String())
}

func TestConfigCNIPHelpersAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.CNIPAutoUpdateEnabled() {
		t.Fatalf("expected CNIPAutoUpdateEnabled() to default to true")
	}
	if cfg.EffectiveCNIPURL() != DefaultCNIPURL {
		t.Fatalf("EffectiveCNIPURL() = %q, want %q", cfg.EffectiveCNIPURL(), DefaultCNIPURL)
	}
	if cfg.EffectiveCNIPChecksumURL() != DefaultCNIPChecksumURL {
		t.Fatalf("EffectiveCNIPChecksumURL() = %q, want %q", cfg.EffectiveCNIPChecksumURL(), DefaultCNIPChecksumURL)
	}

	falseVal := false
	override := Config{
		CNIPAutoUpdate:  &falseVal,
		CNIPURL:         "  https://example.com/IPchnroute  ",
		CNIPChecksumURL: "  http://example.com/IPchnroute.sha256sum  ",
	}
	merged := MergeConfig(cfg, override)
	if merged.CNIPAutoUpdateEnabled() {
		t.Fatalf("expected merged CNIPAutoUpdateEnabled() == false")
	}
	if merged.EffectiveCNIPURL() != "https://example.com/IPchnroute" {
		t.Fatalf("unexpected merged CNIPURL: %q", merged.EffectiveCNIPURL())
	}
	if merged.EffectiveCNIPChecksumURL() != "http://example.com/IPchnroute.sha256sum" {
		t.Fatalf("unexpected merged CNIPChecksumURL: %q", merged.EffectiveCNIPChecksumURL())
	}

	// Verify Clone deep-copies CNIPAutoUpdate pointer.
	cloned := merged.Clone()
	*merged.CNIPAutoUpdate = true
	if cloned.CNIPAutoUpdateEnabled() {
		t.Fatalf("Clone() did not deep-copy CNIPAutoUpdate")
	}

	// Valid URLs pass NormalizeAndValidate.
	if _, err := cloned.NormalizeAndValidate(); err != nil {
		t.Fatalf("expected valid CN IP URLs to pass validation: %v", err)
	}

	// Invalid CNIPURL fails validation.
	badURL := DefaultConfig()
	badURL.CNIPURL = "ftp://example.com/IPchnroute"
	if _, err := badURL.NormalizeAndValidate(); err == nil {
		t.Fatalf("expected non-http cn_ip_url to fail validation")
	}

	// Invalid CNIPChecksumURL fails validation.
	badChecksumURL := DefaultConfig()
	badChecksumURL.CNIPChecksumURL = "/local/path.sha256sum"
	if _, err := badChecksumURL.NormalizeAndValidate(); err == nil {
		t.Fatalf("expected non-http cn_ip_checksum_url to fail validation")
	}
}

func TestUpdateCNIPAndStatus(t *testing.T) {
	listBytes := buildTestCNIPList(120)
	listSHA := sha256Hex(listBytes)

	var (
		mu             sync.Mutex
		serveChecksum  = listSHA + "  IPchnroute\n"
		serveList      = listBytes
		listFetchCount atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cs := serveChecksum
		body := serveList
		mu.Unlock()

		switch r.URL.Path {
		case "/IPchnroute.sha256sum":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(cs))
		case "/IPchnroute":
			listFetchCount.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")

	var restartCalls []string
	active := true
	mgr := NewManager(ManagerOptions{
		ConfigDir:  cfgDir,
		DataDir:    dataDir,
		HTTPClient: srv.Client(),
		LookPath:   func(string) (string, error) { return "/usr/bin/systemctl", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 {
				if args[0] == "show" {
					if active {
						return []byte("ActiveState=active\n"), nil
					}
					return []byte("ActiveState=inactive\n"), nil
				}
				if args[0] == "restart" {
					restartCalls = append(restartCalls, strings.Join(args, " "))
				}
			}
			return nil, nil
		},
	})

	// Persist custom test URLs into config.
	cfg := DefaultConfig()
	cfg.CNIPURL = srv.URL + "/IPchnroute"
	cfg.CNIPChecksumURL = srv.URL + "/IPchnroute.sha256sum"
	if err := mgr.saveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	// Initial CNIPStatus before download: missing & guard inactive.
	stBefore := mgr.Status(context.Background())
	if stBefore.CNIP.Exists || stBefore.CNIP.GuardActive || stBefore.CNIP.EntryCount != 0 {
		t.Fatalf("unexpected initial CNIP status: %+v", stBefore.CNIP)
	}
	if !strings.Contains(stBefore.FormatText(), "CN IP List:") {
		t.Fatalf("Status.FormatText() missing CN IP List line:\n%s", stBefore.FormatText())
	}

	// 1. Valid update downloads, verifies checksum, writes atomically, re-renders yaml, restarts service.
	res1, err := mgr.UpdateCNIP(context.Background())
	if err != nil {
		t.Fatalf("UpdateCNIP #1 failed: %v", err)
	}
	if !res1.Updated || res1.Unchanged || res1.EntryCount != 120 || res1.SHA256 != listSHA || !res1.Restarted {
		t.Fatalf("unexpected UpdateCNIP #1 result: %+v", res1)
	}
	if listFetchCount.Load() != 1 {
		t.Fatalf("expected 1 list fetch, got %d", listFetchCount.Load())
	}
	if len(restartCalls) != 1 {
		t.Fatalf("expected 1 systemctl restart call, got %v", restartCalls)
	}

	yamlRaw, err := os.ReadFile(mgr.yamlPath())
	if err != nil {
		t.Fatalf("expected mosdns.yaml to be re-rendered: %v", err)
	}
	if !strings.Contains(string(yamlRaw), "tag: cn_ip") {
		t.Fatalf("expected re-rendered mosdns.yaml to activate cn_ip guard:\n%s", string(yamlRaw))
	}

	// Status now reports Exists=true, GuardActive=true, EntryCount=120, matching SHA256.
	stAfter := mgr.Status(context.Background())
	if !stAfter.CNIP.Exists || !stAfter.CNIP.GuardActive || stAfter.CNIP.EntryCount != 120 || stAfter.CNIP.SHA256 != listSHA {
		t.Fatalf("unexpected CNIP status after update: %+v", stAfter.CNIP)
	}
	if !strings.Contains(stAfter.FormatText(), "120 entries") {
		t.Fatalf("Status.FormatText() missing entry count:\n%s", stAfter.FormatText())
	}

	// 2. Second update with identical checksum skips downloading list and returns Unchanged=true.
	res2, err := mgr.UpdateCNIP(context.Background())
	if err != nil {
		t.Fatalf("UpdateCNIP #2 failed: %v", err)
	}
	if res2.Updated || !res2.Unchanged || res2.Restarted || res2.EntryCount != 120 || res2.SHA256 != listSHA {
		t.Fatalf("unexpected UpdateCNIP #2 result: %+v", res2)
	}
	if res2.Message != "CN IP 列表已是最新" {
		t.Fatalf("unexpected unchanged message: %q", res2.Message)
	}
	if listFetchCount.Load() != 1 {
		t.Fatalf("expected list fetch count to stay 1 on unchanged skip, got %d", listFetchCount.Load())
	}

	// 3. Checksum mismatch returns error without modifying local file.
	mu.Lock()
	serveChecksum = strings.Repeat("a", 64) + "  IPchnroute\n"
	mu.Unlock()

	if _, err := mgr.UpdateCNIP(context.Background()); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got: %v", err)
	}
	onDisk, err := os.ReadFile(mgr.cnIPPath())
	if err != nil {
		t.Fatal(err)
	}
	if sha256Hex(onDisk) != listSHA {
		t.Fatalf("local cn_ip.txt should remain untouched after checksum mismatch")
	}

	// 4. Too few CIDR lines (< 100) rejected even when checksum matches, without touching local file.
	smallList := buildTestCNIPList(10)
	mu.Lock()
	serveList = smallList
	serveChecksum = sha256Hex(smallList) + "  IPchnroute\n"
	mu.Unlock()

	if _, err := mgr.UpdateCNIP(context.Background()); err == nil || !strings.Contains(err.Error(), "minimum 100") {
		t.Fatalf("expected minimum entries validation error, got: %v", err)
	}
	onDisk2, err := os.ReadFile(mgr.cnIPPath())
	if err != nil {
		t.Fatal(err)
	}
	if sha256Hex(onDisk2) != listSHA {
		t.Fatalf("local cn_ip.txt should remain untouched after small-list rejection")
	}

	// 5. When CNIPGuard is disabled in config, GuardActive must be false even though file exists.
	guardOff := false
	cfg.CNIPGuard = &guardOff
	if err := mgr.saveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	stGuardOff := mgr.Status(context.Background())
	if !stGuardOff.CNIP.Exists || stGuardOff.CNIP.GuardActive {
		t.Fatalf("expected Exists=true and GuardActive=false when cn_ip_guard=false, got %+v", stGuardOff.CNIP)
	}
}

func TestDefaultLinkedDAEAndFallbackRemoteNoLeak(t *testing.T) {
	defDAE := RewriteDAEForMosdns("", 5353, 5354)
	mustContain := []string{
		"max_cache_size: 262144",
		"optimistic_cache: true",
		"optimistic_cache_ttl: 86400",
		"optimistic_stale_reply_ttl: 30",
		"mosdns_cn: 'udp://127.0.0.1:5353' -> direct",
		"mosdns_remote: 'udp://127.0.0.1:5354' -> direct",
		"qtype(AAAA, HTTPS) -> reject",
		"qname(geosite:category-ads-all) -> reject",
		"qname(geosite:cn) -> mosdns_cn",
		"qname(geosite:geolocation-!cn) -> mosdns_remote",
		"fallback: mosdns_remote",
	}
	for _, needle := range mustContain {
		if !strings.Contains(defDAE, needle) {
			t.Errorf("default linked 40-dns.dae missing %q:\n%s", needle, defDAE)
		}
	}

	// Rewriting a legacy file with fallback: mosdns_cn upgrades it to fallback: mosdns_remote to prevent DNS leaks.
	legacy := strings.Replace(defDAE, "fallback: mosdns_remote", "fallback: mosdns_cn", 1)
	rewritten := RewriteDAEForMosdns(legacy, 15353, 15354)
	if !strings.Contains(rewritten, "fallback: mosdns_remote") {
		t.Fatalf("expected RewriteDAEForMosdns to upgrade fallback: mosdns_cn to fallback: mosdns_remote:\n%s", rewritten)
	}
	if !strings.Contains(rewritten, "mosdns_cn: 'udp://127.0.0.1:15353' -> direct") ||
		!strings.Contains(rewritten, "mosdns_remote: 'udp://127.0.0.1:15354' -> direct") {
		t.Fatalf("expected RewriteDAEForMosdns to update ports:\n%s", rewritten)
	}
}

func TestDurationUntilNextDailyRun(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)

	// 02:30 -> same day 04:00 (1h30m)
	before := time.Date(2026, 11, 23, 2, 30, 0, 0, loc)
	if got := durationUntilNextDailyRun(before, 4, 0); got != 90*time.Minute {
		t.Fatalf("duration before 04:00 = %v, want 1h30m", got)
	}

	// 04:00 exactly -> next day 04:00 (24h)
	exact := time.Date(2026, 11, 23, 4, 0, 0, 0, loc)
	if got := durationUntilNextDailyRun(exact, 4, 0); got != 24*time.Hour {
		t.Fatalf("duration at 04:00 = %v, want 24h", got)
	}

	// 12:00 -> next day 04:00 (16h)
	after := time.Date(2026, 11, 23, 12, 0, 0, 0, loc)
	if got := durationUntilNextDailyRun(after, 4, 0); got != 16*time.Hour {
		t.Fatalf("duration after 04:00 = %v, want 16h", got)
	}
}
