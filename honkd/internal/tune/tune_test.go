package tune

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSelectProfile(t *testing.T) {
	tests := []struct {
		name  string
		cpus  int
		memMB int
		want  string
	}{
		{"high mem and 4+ cpus -> aggressive", 4, 6144, ProfileAggressive},
		{"very high mem and 8 cpus -> aggressive", 8, 16384, ProfileAggressive},
		{"high mem but 2 cpus -> balanced", 2, 8192, ProfileBalanced},
		{"4 cpus but 4GB mem -> balanced", 4, 4096, ProfileBalanced},
		{"boundary 1536MB -> balanced", 2, 1536, ProfileBalanced},
		{"boundary 1535MB -> low-mem", 2, 1535, ProfileLowMem},
		{"1GB VPS -> low-mem", 1, 1024, ProfileLowMem},
		{"512MB VPS -> low-mem", 1, 512, ProfileLowMem},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SelectProfile(tc.cpus, tc.memMB); got != tc.want {
				t.Fatalf("SelectProfile(%d, %d) = %q, want %q", tc.cpus, tc.memMB, got, tc.want)
			}
		})
	}
}

func TestCalculateBDPBuffer(t *testing.T) {
	t.Run("default 500Mbps 150ms", func(t *testing.T) {
		bdp, maxBuf := CalculateBDPBuffer(500, 150)
		wantBDP := int64(9_375_000)
		wantMax := 2*wantBDP + 2*mib
		if bdp != wantBDP {
			t.Fatalf("bdp = %d, want %d", bdp, wantBDP)
		}
		if maxBuf != wantMax {
			t.Fatalf("maxBuf = %d, want %d", maxBuf, wantMax)
		}
	})

	t.Run("low BDP clamps to 8MiB floor", func(t *testing.T) {
		_, maxBuf := CalculateBDPBuffer(50, 20)
		if maxBuf != 8*mib {
			t.Fatalf("maxBuf = %d, want %d (8MiB)", maxBuf, 8*mib)
		}
	})

	t.Run("huge BDP clamps to 64MiB ceiling", func(t *testing.T) {
		_, maxBuf := CalculateBDPBuffer(10000, 200)
		if maxBuf != 64*mib {
			t.Fatalf("maxBuf = %d, want %d (64MiB)", maxBuf, 64*mib)
		}
	})
}

func TestRenderConfigProfiles(t *testing.T) {
	t.Run("aggressive profile", func(t *testing.T) {
		rc, err := RenderConfig(ApplyOptions{
			Profile:    ProfileAggressive,
			CC:         "bbr",
			Qdisc:      "fq",
			CPUs:       8,
			MemTotalMB: 16384,
		})
		if err != nil {
			t.Fatalf("RenderConfig failed: %v", err)
		}
		if rc.Profile != ProfileAggressive {
			t.Fatalf("Profile = %q, want aggressive", rc.Profile)
		}
		checks := map[string]string{
			"net.core.default_qdisc":            "fq",
			"net.ipv4.tcp_congestion_control":   "bbr",
			"net.core.rmem_default":             "4194304",
			"net.core.wmem_default":             "4194304",
			"net.core.rmem_max":                 "67108864",
			"net.core.wmem_max":                 "67108864",
			"net.core.netdev_max_backlog":       "65536",
			"net.core.somaxconn":                "32768",
			"net.ipv4.tcp_max_syn_backlog":      "32768",
			"net.netfilter.nf_conntrack_max":    "524288",
			"net.core.busy_read":                "50",
			"net.core.busy_poll":                "50",
			"net.ipv4.tcp_autocorking":          "0",
			"net.ipv4.tcp_notsent_lowat":        "131072",
			"net.core.optmem_max":               "262144",
			"net.ipv4.tcp_fin_timeout":          "10",
			"net.ipv4.tcp_keepalive_time":       "300",
			"net.ipv4.tcp_keepalive_intvl":      "30",
			"net.ipv4.tcp_keepalive_probes":     "5",
			"net.ipv4.tcp_tw_reuse":             "2",
			"net.ipv4.ip_forward":               "1",
			"net.ipv4.conf.all.send_redirects":  "0",
		}
		for k, want := range checks {
			if got := rc.Params[k]; got != want {
				t.Fatalf("param %s = %q, want %q", k, got, want)
			}
		}
		if !strings.Contains(rc.Content, "# profile: aggressive") {
			t.Fatalf("missing profile header in rendered config:\n%s", rc.Content)
		}
	})

	t.Run("balanced profile caps BDP at 32MiB", func(t *testing.T) {
		rc, err := RenderConfig(ApplyOptions{
			Profile:       ProfileBalanced,
			BandwidthMbps: 5000,
			RTTMs:         200,
			Qdisc:         "cake",
			CPUs:          4,
			MemTotalMB:    4096,
		})
		if err != nil {
			t.Fatalf("RenderConfig failed: %v", err)
		}
		if rc.Params["net.core.rmem_max"] != "33554432" {
			t.Fatalf("expected balanced rmem_max capped at 32MiB (33554432), got %q", rc.Params["net.core.rmem_max"])
		}
		if rc.Params["net.core.rmem_default"] != "1048576" {
			t.Fatalf("expected balanced rmem_default 1MiB, got %q", rc.Params["net.core.rmem_default"])
		}
		if rc.Params["net.core.default_qdisc"] != "cake" {
			t.Fatalf("expected cake qdisc, got %q", rc.Params["net.core.default_qdisc"])
		}
		if rc.Params["net.core.netdev_max_backlog"] != "16384" || rc.Params["net.core.somaxconn"] != "8192" {
			t.Fatalf("unexpected balanced backlog/somaxconn: %+v", rc.Params)
		}
		if rc.Params["net.ipv4.tcp_slow_start_after_idle"] != "0" || rc.Params["net.ipv4.tcp_fastopen"] != "3" || rc.Params["net.ipv4.tcp_mtu_probing"] != "0" {
			t.Fatalf("unexpected balanced tcp flags: %+v", rc.Params)
		}
		if rc.Params["net.ipv4.tcp_mem"] == "" {
			t.Fatalf("expected memory-derived tcp_mem")
		}
	})

	t.Run("low-mem profile", func(t *testing.T) {
		rc, err := RenderConfig(ApplyOptions{
			Profile:    ProfileLowMem,
			CPUs:       1,
			MemTotalMB: 1024,
		})
		if err != nil {
			t.Fatalf("RenderConfig failed: %v", err)
		}
		if rc.Params["net.core.rmem_default"] != "262144" {
			t.Fatalf("expected 256KB default, got %q", rc.Params["net.core.rmem_default"])
		}
		if rc.Params["net.core.rmem_max"] != "8388608" {
			t.Fatalf("expected 8MB max, got %q", rc.Params["net.core.rmem_max"])
		}
		if rc.Params["net.ipv4.tcp_congestion_control"] != "bbr" || rc.Params["net.core.default_qdisc"] != "fq" {
			t.Fatalf("expected bbr+fq, got cc=%q qdisc=%q", rc.Params["net.ipv4.tcp_congestion_control"], rc.Params["net.core.default_qdisc"])
		}
		if rc.Params["net.ipv4.ip_forward"] != "1" {
			t.Fatalf("expected ip_forward=1")
		}
	})

	t.Run("auto profile resolution", func(t *testing.T) {
		rc, err := RenderConfig(ApplyOptions{
			Profile:    ProfileAuto,
			CPUs:       4,
			MemTotalMB: 8192,
		})
		if err != nil {
			t.Fatalf("RenderConfig failed: %v", err)
		}
		if rc.Profile != ProfileAggressive {
			t.Fatalf("auto resolved to %q, want aggressive", rc.Profile)
		}
	})

	t.Run("validation errors", func(t *testing.T) {
		if _, err := RenderConfig(ApplyOptions{Profile: "turbo"}); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("expected ErrInvalidOption for invalid profile, got %v", err)
		}
		if _, err := RenderConfig(ApplyOptions{Qdisc: "pfifo"}); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("expected ErrInvalidOption for invalid qdisc, got %v", err)
		}
	})
}

func TestApplyDryRunRealWriteAndRollback(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "99-honk-tcp.conf")

	// 1. Dry-run should not write file
	dryRes, err := Apply(ApplyOptions{
		Profile:    ProfileBalanced,
		ConfigPath: cfgPath,
		DryRun:     true,
		CPUs:       2,
		MemTotalMB: 4096,
	})
	if err != nil {
		t.Fatalf("Apply dry-run failed: %v", err)
	}
	if !dryRes.DryRun || dryRes.Applied {
		t.Fatalf("unexpected dry-run flags: %+v", dryRes)
	}
	if len(dryRes.Diff) == 0 {
		t.Fatalf("expected non-empty diff on dry-run")
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create %s", cfgPath)
	}

	// 2. First real apply writes balanced config
	res1, err := Apply(ApplyOptions{
		Profile:       ProfileBalanced,
		BandwidthMbps: 1000,
		RTTMs:         80,
		CC:            "cubic",
		Qdisc:         "cake",
		ConfigPath:    cfgPath,
		CPUs:          2,
		MemTotalMB:    4096,
	})
	if err != nil {
		t.Fatalf("Apply #1 failed: %v", err)
	}
	if !res1.Applied || res1.BackupPath != "" {
		t.Fatalf("unexpected Apply #1 result: %+v", res1)
	}

	st := StatusWithPath(cfgPath)
	if !st.ConfigExists || st.ActiveProfile != ProfileBalanced {
		t.Fatalf("expected ConfigExists=true, ActiveProfile=balanced, got %+v", st)
	}
	if st.ActiveBandwidthMbps != 1000 || st.ActiveRTTMs != 80 || st.ActiveCC != "cubic" || st.ActiveQdisc != "cake" {
		t.Fatalf("expected saved BDP header metadata (1000/80/cubic/cake), got %+v", st)
	}

	// 3. Second real apply with aggressive profile backs up balanced config
	res2, err := Apply(ApplyOptions{
		Profile:    ProfileAggressive,
		ConfigPath: cfgPath,
		CPUs:       8,
		MemTotalMB: 16384,
	})
	if err != nil {
		t.Fatalf("Apply #2 failed: %v", err)
	}
	if res2.BackupPath == "" {
		t.Fatalf("expected backup path on overwrite")
	}
	if _, err := os.Stat(res2.BackupPath); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}

	st2 := StatusWithPath(cfgPath)
	if st2.ActiveProfile != ProfileAggressive {
		t.Fatalf("expected ActiveProfile=aggressive after Apply #2, got %q", st2.ActiveProfile)
	}

	// 4. First rollback restores balanced backup
	rb1, err := Rollback(cfgPath)
	if err != nil {
		t.Fatalf("Rollback #1 failed: %v", err)
	}
	if rb1.Action != "restored" || rb1.RestoredFrom != res2.BackupPath {
		t.Fatalf("unexpected Rollback #1 result: %+v", rb1)
	}
	st3 := StatusWithPath(cfgPath)
	if !st3.ConfigExists || st3.ActiveProfile != ProfileBalanced {
		t.Fatalf("expected restored balanced profile, got %+v", st3)
	}

	// 5. Second rollback (no backups left) removes config file
	rb2, err := Rollback(cfgPath)
	if err != nil {
		t.Fatalf("Rollback #2 failed: %v", err)
	}
	if rb2.Action != "removed" {
		t.Fatalf("expected Action=removed, got %+v", rb2)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed", cfgPath)
	}

	// 6. Third rollback is a safe noop
	rb3, err := Rollback(cfgPath)
	if err != nil {
		t.Fatalf("Rollback #3 failed: %v", err)
	}
	if rb3.Action != "noop" {
		t.Fatalf("expected Action=noop, got %+v", rb3)
	}
}

func TestParseDefaultRouteInterfaceAndBuildProbeResult(t *testing.T) {
	routeTable := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
eth0	0001A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
`
	if got := parseDefaultRouteInterface(routeTable); got != "eth0" {
		t.Fatalf("parseDefaultRouteInterface() = %q, want eth0", got)
	}
	if got := parseDefaultRouteInterface("Iface\tDestination\nlo\t0000007F\n"); got != "" {
		t.Fatalf("expected empty iface when no default route, got %q", got)
	}

	t.Run("speedtest preferred and rounded", func(t *testing.T) {
		res := buildProbeResult("ens192", 1000, 860, 12)
		if res.Source != "speedtest" {
			t.Fatalf("Source = %q, want speedtest", res.Source)
		}
		if res.BandwidthMbps != 850 || res.RTTMs != 20 {
			t.Fatalf("BandwidthMbps=%d RTTMs=%d, want 850/20", res.BandwidthMbps, res.RTTMs)
		}
		if res.BDPBytes <= 0 || res.MaxBufferBytes < 8*mib {
			t.Fatalf("unexpected BDP/MaxBuffer: %+v", res)
		}
		wantNote := "本地直连实测 860 Mbps · 本地延迟 12 ms · 网卡 ens192 1000 Mbps"
		if res.Note != wantNote {
			t.Fatalf("Note = %q, want %q", res.Note, wantNote)
		}
	})

	t.Run("measured speed capped to link speed", func(t *testing.T) {
		res := buildProbeResult("eth0", 1000, 1450, 10)
		if res.Source != "speedtest" {
			t.Fatalf("Source = %q, want speedtest", res.Source)
		}
		if res.MeasuredMbps != 1000 || res.BandwidthMbps != 1000 {
			t.Fatalf("MeasuredMbps=%d BandwidthMbps=%d, want 1000/1000", res.MeasuredMbps, res.BandwidthMbps)
		}
		if !strings.Contains(res.Note, "本地直连实测 1000 Mbps") {
			t.Fatalf("unexpected Note: %q", res.Note)
		}
	})

	t.Run("fallback to nic_link when speedtest fails", func(t *testing.T) {
		res := buildProbeResult("ens18", 2500, 0, 12)
		if res.Source != "nic_link" {
			t.Fatalf("Source = %q, want nic_link", res.Source)
		}
		if res.BandwidthMbps != 2500 {
			t.Fatalf("BandwidthMbps = %d, want 2500", res.BandwidthMbps)
		}
		if res.RTTMs != 20 { // clamped from 12 to [20, 300]
			t.Fatalf("RTTMs = %d, want 20 (clamped floor)", res.RTTMs)
		}
	})

	t.Run("fallback to default when neither speedtest nor nic_link available", func(t *testing.T) {
		res := buildProbeResult("", 0, 0, 500)
		if res.Source != "default" {
			t.Fatalf("Source = %q, want default", res.Source)
		}
		if res.BandwidthMbps != 500 || res.RTTMs != 300 {
			t.Fatalf("BandwidthMbps=%d RTTMs=%d, want 500/300", res.BandwidthMbps, res.RTTMs)
		}
	})
}

func TestMeasureDownloadMbpsFromURLs(t *testing.T) {
	chunk := make([]byte, 32*1024)
	for i := range chunk {
		chunk[i] = byte(i % 251)
	}

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "" {
			t.Errorf("expected DisableCompression (empty Accept-Encoding), got %q", r.Header.Get("Accept-Encoding"))
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 64; i++ {
			select {
			case <-r.Context().Done():
				return
			default:
			}
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(5 * time.Millisecond)
		}
	}))
	defer okSrv.Close()

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	// Verify Proxy: nil ignores HTTP_PROXY / HTTPS_PROXY environment variables.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	start := time.Now()
	mbps := measureDownloadMbpsFromURLs(
		context.Background(),
		[]string{okSrv.URL, failSrv.URL, okSrv.URL, okSrv.URL},
		200*time.Millisecond,
		2*time.Second,
	)
	elapsed := time.Since(start)

	if mbps <= 0 {
		t.Fatalf("expected measured mbps > 0, got %d", mbps)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("expected bounded active window completion, took %v", elapsed)
	}
}
