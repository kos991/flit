package sysapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"honkd/internal/auth"
)

func TestParseProcStat(t *testing.T) {
	raw := `cpu  10132153 290696 3084719 46828483 16683 0 25195 0 100 200
cpu0 1393280 32966 572056 13343292 6130 0 17875 0 0 0
intr 12345
`
	s, err := parseProcStat(raw)
	if err != nil {
		t.Fatalf("parseProcStat failed: %v", err)
	}
	// First 8 columns only (guest=100, guest_nice=200 are already included in user/nice):
	wantTotal := uint64(10132153 + 290696 + 3084719 + 46828483 + 16683 + 0 + 25195 + 0)
	wantIdle := uint64(46828483 + 16683)
	if s.total != wantTotal {
		t.Fatalf("total = %d, want %d", s.total, wantTotal)
	}
	if s.idle != wantIdle {
		t.Fatalf("idle = %d, want %d", s.idle, wantIdle)
	}

	// Minimal 4-counter line (user nice system idle)
	sMin, err := parseProcStat("cpu 100 20 30 850\n")
	if err != nil {
		t.Fatalf("parseProcStat minimal failed: %v", err)
	}
	if sMin.total != 1000 || sMin.idle != 850 {
		t.Fatalf("minimal got %+v, want total=1000 idle=850", sMin)
	}

	// Error cases
	if _, err := parseProcStat("cpu0 1 2 3 4\n"); err == nil {
		t.Fatalf("expected error when aggregate cpu line is missing")
	}
	if _, err := parseProcStat("cpu 1 2 3\n"); err == nil {
		t.Fatalf("expected error when cpu line has too few fields")
	}
	if _, err := parseProcStat("cpu 1 abc 3 4\n"); err == nil {
		t.Fatalf("expected error on non-numeric value")
	}
}

func TestCalcCPUUsagePct(t *testing.T) {
	tests := []struct {
		name string
		prev cpuSample
		curr cpuSample
		want float64
	}{
		{"12.4%", cpuSample{1000, 800}, cpuSample{2000, 1676}, 12.4},
		{"0% idle", cpuSample{1000, 800}, cpuSample{1500, 1300}, 0},
		{"100% busy", cpuSample{1000, 800}, cpuSample{1500, 800}, 100},
		{"no advance", cpuSample{1000, 800}, cpuSample{1000, 800}, 0},
		{"counter reset", cpuSample{2000, 1000}, cpuSample{1000, 500}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := calcCPUUsagePct(tc.prev, tc.curr)
			if got != tc.want {
				t.Fatalf("calcCPUUsagePct(%+v, %+v) = %.1f, want %.1f", tc.prev, tc.curr, got, tc.want)
			}
		})
	}
}

func TestParseProcLoadavg(t *testing.T) {
	l1, l5, l15, err := parseProcLoadavg("0.42 0.35 0.28 1/234 5678\n")
	if err != nil {
		t.Fatalf("parseProcLoadavg failed: %v", err)
	}
	if l1 != 0.42 || l5 != 0.35 || l15 != 0.28 {
		t.Fatalf("got (%.2f, %.2f, %.2f), want (0.42, 0.35, 0.28)", l1, l5, l15)
	}

	if _, _, _, err := parseProcLoadavg("0.42 0.35\n"); err == nil {
		t.Fatalf("expected error for too few fields")
	}
	if _, _, _, err := parseProcLoadavg("-0.1 0.2 0.3\n"); err == nil {
		t.Fatalf("expected error for negative load")
	}
	if _, _, _, err := parseProcLoadavg("bad 0.2 0.3\n"); err == nil {
		t.Fatalf("expected error for non-numeric load")
	}
}

func TestParseProcMeminfo(t *testing.T) {
	t.Run("with MemAvailable and swap", func(t *testing.T) {
		raw := `MemTotal:        4000000 kB
MemFree:         1000000 kB
MemAvailable:    2800000 kB
Buffers:          200000 kB
Cached:          1000000 kB
SwapTotal:       2000000 kB
SwapFree:        1500000 kB
`
		m, err := parseProcMeminfo(raw)
		if err != nil {
			t.Fatalf("parseProcMeminfo failed: %v", err)
		}
		if m.TotalBytes != 4000000*1024 {
			t.Fatalf("TotalBytes = %d, want %d", m.TotalBytes, 4000000*1024)
		}
		if m.AvailableBytes != 2800000*1024 {
			t.Fatalf("AvailableBytes = %d, want %d", m.AvailableBytes, 2800000*1024)
		}
		if m.UsedBytes != 1200000*1024 {
			t.Fatalf("UsedBytes = %d, want %d", m.UsedBytes, 1200000*1024)
		}
		if m.UsedPct != 30.0 {
			t.Fatalf("UsedPct = %.1f, want 30.0", m.UsedPct)
		}
		if m.SwapTotalBytes != 2000000*1024 || m.SwapUsedBytes != 500000*1024 {
			t.Fatalf("Swap got total=%d used=%d", m.SwapTotalBytes, m.SwapUsedBytes)
		}
	})

	t.Run("fallback to MemFree + Buffers + Cached", func(t *testing.T) {
		raw := `MemTotal:        1000 kB
MemFree:          100 kB
Buffers:          150 kB
Cached:           250 kB
SwapTotal:          0 kB
SwapFree:           0 kB
`
		m, err := parseProcMeminfo(raw)
		if err != nil {
			t.Fatalf("parseProcMeminfo fallback failed: %v", err)
		}
		if m.AvailableBytes != 500*1024 {
			t.Fatalf("AvailableBytes = %d, want %d", m.AvailableBytes, 500*1024)
		}
		if m.UsedBytes != 500*1024 || m.UsedPct != 50.0 {
			t.Fatalf("UsedBytes=%d UsedPct=%.1f, want %d / 50.0", m.UsedBytes, m.UsedPct, 500*1024)
		}
	})

	t.Run("missing MemTotal errors", func(t *testing.T) {
		if _, err := parseProcMeminfo("MemFree: 100 kB\n"); err == nil {
			t.Fatalf("expected error when MemTotal is missing")
		}
	})
}

func TestParseProcUptime(t *testing.T) {
	up, err := parseProcUptime("57720.89 210432.12\n")
	if err != nil {
		t.Fatalf("parseProcUptime failed: %v", err)
	}
	if up != 57720 {
		t.Fatalf("uptime = %d, want 57720", up)
	}

	if _, err := parseProcUptime(""); err == nil {
		t.Fatalf("expected error on empty uptime")
	}
	if _, err := parseProcUptime("-5.0 1.0"); err == nil {
		t.Fatalf("expected error on negative uptime")
	}
	if _, err := parseProcUptime("notanumber 1.0"); err == nil {
		t.Fatalf("expected error on invalid uptime")
	}
}

func TestParseProcCPUInfo(t *testing.T) {
	x86 := `processor	: 0
vendor_id	: GenuineIntel
model name	: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz
cpu MHz		: 2400.000
`
	if got := parseProcCPUInfo(x86); got != "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz" {
		t.Fatalf("x86 model = %q", got)
	}

	arm := `processor	: 0
Hardware	: BCM2835
Model		: Raspberry Pi 4 Model B Rev 1.4
`
	if got := parseProcCPUInfo(arm); got != "BCM2835" {
		t.Fatalf("arm fallback = %q", got)
	}
}

func TestHandleMetricsEndpoint(t *testing.T) {
	const token = "metrics-test-token"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/version" && r.Header.Get("Authorization") == "Bearer "+token {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0"}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(upstream.Close)

	fakeProc := t.TempDir()
	writeProc := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fakeProc, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeProc("stat", "cpu  1000 0 500 8500 0 0 0 0\ncpu0 500 0 250 4250 0 0 0 0\n")
	writeProc("loadavg", "0.42 0.35 0.28 1/120 4321\n")
	writeProc("meminfo", `MemTotal:        4000000 kB
MemAvailable:    2800000 kB
SwapTotal:       1000000 kB
SwapFree:        1000000 kB
`)
	writeProc("uptime", "57720.42 123456.78\n")
	writeProc("cpuinfo", "processor\t: 0\nmodel name\t: AMD EPYC 7763 64-Core Processor\n")

	h := New(Config{
		Upstream: upstream.URL,
		Verifier: auth.NewVerifier(upstream.URL, 10*time.Second),
	})
	h.procDir = fakeProc
	h.metricsSampleWait = 5 * time.Millisecond

	mux := http.NewServeMux()
	h.Register(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	t.Run("requires auth", func(t *testing.T) {
		resp, err := http.Get(ts.URL + "/sys/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without auth, got %d", resp.StatusCode)
		}
	})

	t.Run("rejects non-GET", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/sys/metrics", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for POST, got %d", resp.StatusCode)
		}
	})

	t.Run("cold then warm poll with delta and cached cpu model", func(t *testing.T) {
		// Cold first call
		req1, _ := http.NewRequest(http.MethodGet, ts.URL+"/sys/metrics", nil)
		req1.Header.Set("Authorization", "Bearer "+token)
		resp1, err := http.DefaultClient.Do(req1)
		if err != nil {
			t.Fatal(err)
		}
		defer resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp1.StatusCode)
		}

		var m1 HostMetrics
		if err := json.NewDecoder(resp1.Body).Decode(&m1); err != nil {
			t.Fatalf("decode m1 failed: %v", err)
		}
		if _, err := time.Parse(time.RFC3339, m1.Timestamp); err != nil {
			t.Fatalf("invalid RFC3339 timestamp %q: %v", m1.Timestamp, err)
		}
		if !m1.Available {
			t.Fatalf("expected available=true")
		}
		if m1.CPU.Cores != runtime.NumCPU() {
			t.Fatalf("cores = %d, want %d", m1.CPU.Cores, runtime.NumCPU())
		}
		if m1.CPU.Load1 != 0.42 || m1.CPU.Load5 != 0.35 || m1.CPU.Load15 != 0.28 {
			t.Fatalf("unexpected loadavg: %+v", m1.CPU)
		}
		if m1.CPU.Model != "AMD EPYC 7763 64-Core Processor" {
			t.Fatalf("unexpected model: %q", m1.CPU.Model)
		}
		if m1.Memory.TotalBytes != 4000000*1024 || m1.Memory.UsedBytes != 1200000*1024 || m1.Memory.AvailableBytes != 2800000*1024 || m1.Memory.UsedPct != 30.0 {
			t.Fatalf("unexpected memory: %+v", m1.Memory)
		}
		if m1.Memory.SwapTotalBytes != 1000000*1024 || m1.Memory.SwapUsedBytes != 0 {
			t.Fatalf("unexpected swap: %+v", m1.Memory)
		}
		if m1.UptimeSec != 57720 {
			t.Fatalf("uptime_sec = %d, want 57720", m1.UptimeSec)
		}

		// Update /proc/stat (+1000 total: +250 busy, +750 idle => 25.0%)
		// Also mutate /proc/cpuinfo to confirm model is cached once.
		writeProc("stat", "cpu  1200 0 550 9250 0 0 0 0\n")
		writeProc("cpuinfo", "model name\t: Should Not Replace Cached Model\n")

		req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/sys/metrics", nil)
		req2.Header.Set("Authorization", "Bearer "+token)
		resp2, err := http.DefaultClient.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		defer resp2.Body.Close()

		var m2 HostMetrics
		if err := json.NewDecoder(resp2.Body).Decode(&m2); err != nil {
			t.Fatalf("decode m2 failed: %v", err)
		}
		if m2.CPU.UsagePct != 25.0 {
			t.Fatalf("warm poll usage_pct = %.1f, want 25.0", m2.CPU.UsagePct)
		}
		if m2.CPU.Model != "AMD EPYC 7763 64-Core Processor" {
			t.Fatalf("expected cached model, got %q", m2.CPU.Model)
		}
	})

	t.Run("unavailable proc directory returns available=false", func(t *testing.T) {
		hUnavail := New(Config{
			Upstream: upstream.URL,
			Verifier: auth.NewVerifier(upstream.URL, 10*time.Second),
		})
		hUnavail.procDir = filepath.Join(t.TempDir(), "does-not-exist")

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/sys/metrics", nil)
		hUnavail.handleMetrics(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var m HostMetrics
		if err := json.NewDecoder(rec.Body).Decode(&m); err != nil {
			t.Fatalf("decode failed: %v", err)
		}
		if m.Available {
			t.Fatalf("expected available=false when /proc is missing")
		}
	})
}
