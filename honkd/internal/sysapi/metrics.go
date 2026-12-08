package sysapi

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	defaultProcDir         = "/proc"
	defaultMetricsColdWait = 100 * time.Millisecond
)

// HostMetrics represents a lightweight snapshot of Linux host resource utilization.
type HostMetrics struct {
	Timestamp string        `json:"timestamp"`
	Available bool          `json:"available"`
	CPU       CPUMetrics    `json:"cpu"`
	Memory    MemoryMetrics `json:"memory"`
	UptimeSec int64         `json:"uptime_sec"`
}

// CPUMetrics holds host CPU usage, core count, load averages, and model string.
type CPUMetrics struct {
	UsagePct float64 `json:"usage_pct"`
	Cores    int     `json:"cores"`
	Load1    float64 `json:"load1"`
	Load5    float64 `json:"load5"`
	Load15   float64 `json:"load15"`
	Model    string  `json:"model"`
}

// MemoryMetrics holds host RAM and swap usage in bytes.
type MemoryMetrics struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPct        float64 `json:"used_pct"`
	SwapTotalBytes uint64  `json:"swap_total_bytes"`
	SwapUsedBytes  uint64  `json:"swap_used_bytes"`
}

type cpuSample struct {
	total uint64
	idle  uint64
}

func (h *Handler) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}

	metrics := h.collectHostMetrics(r.Context())
	writeJSON(w, http.StatusOK, metrics)
}

func (h *Handler) procPath(name string) string {
	dir := strings.TrimSpace(h.procDir)
	if dir == "" {
		dir = defaultProcDir
	}
	return filepath.Join(dir, name)
}

func (h *Handler) collectHostMetrics(ctx context.Context) HostMetrics {
	res := HostMetrics{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		CPU: CPUMetrics{
			Cores: runtime.NumCPU(),
			Model: h.getCPUModel(),
		},
	}

	usagePct, statOK := h.sampleCPUUsage(ctx)
	if statOK {
		res.CPU.UsagePct = usagePct
	}

	var loadOK bool
	if raw, err := os.ReadFile(h.procPath("loadavg")); err == nil {
		if l1, l5, l15, err := parseProcLoadavg(string(raw)); err == nil {
			res.CPU.Load1 = l1
			res.CPU.Load5 = l5
			res.CPU.Load15 = l15
			loadOK = true
		}
	}

	var memOK bool
	if raw, err := os.ReadFile(h.procPath("meminfo")); err == nil {
		if mem, err := parseProcMeminfo(string(raw)); err == nil {
			res.Memory = mem
			memOK = true
		}
	}

	var uptimeOK bool
	if raw, err := os.ReadFile(h.procPath("uptime")); err == nil {
		if up, err := parseProcUptime(string(raw)); err == nil {
			res.UptimeSec = up
			uptimeOK = true
		}
	}

	res.Available = statOK || memOK || loadOK || uptimeOK
	return res
}

func (h *Handler) readProcStat() (cpuSample, error) {
	raw, err := os.ReadFile(h.procPath("stat"))
	if err != nil {
		return cpuSample{}, err
	}
	return parseProcStat(string(raw))
}

func (h *Handler) sampleCPUUsage(ctx context.Context) (float64, bool) {
	h.metricsMu.Lock()
	if h.hasPrevCPUSample {
		curr, err := h.readProcStat()
		if err != nil {
			h.metricsMu.Unlock()
			return 0, false
		}
		prev := h.prevCPUSample
		h.prevCPUSample = curr
		h.metricsMu.Unlock()
		return calcCPUUsagePct(prev, curr), true
	}
	h.metricsMu.Unlock()

	// Cold first call: take two samples separated by ~100ms for immediate accuracy.
	s1, err := h.readProcStat()
	if err != nil {
		return 0, false
	}

	wait := h.metricsSampleWait
	if wait <= 0 {
		wait = defaultMetricsColdWait
	}
	timer := time.NewTimer(wait)
	select {
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
	}

	s2, err := h.readProcStat()
	if err != nil {
		return 0, false
	}

	h.metricsMu.Lock()
	h.prevCPUSample = s2
	h.hasPrevCPUSample = true
	h.metricsMu.Unlock()

	return calcCPUUsagePct(s1, s2), true
}

func (h *Handler) getCPUModel() string {
	h.cpuModelOnce.Do(func() {
		raw, err := os.ReadFile(h.procPath("cpuinfo"))
		if err != nil {
			return
		}
		h.cpuModel = parseProcCPUInfo(string(raw))
	})
	return h.cpuModel
}

func calcCPUUsagePct(prev, curr cpuSample) float64 {
	if curr.total <= prev.total {
		return 0
	}
	deltaTotal := curr.total - prev.total
	var deltaIdle uint64
	if curr.idle > prev.idle {
		deltaIdle = curr.idle - prev.idle
	}
	if deltaIdle > deltaTotal {
		deltaIdle = deltaTotal
	}
	pct := float64(deltaTotal-deltaIdle) * 100.0 / float64(deltaTotal)
	pct = roundOneDecimal(pct)
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func roundOneDecimal(v float64) float64 {
	return math.Round(v*10) / 10
}

// parseProcStat parses the aggregate "cpu " line from /proc/stat into total and idle jiffies.
// Columns: cpu user nice system idle iowait irq softirq steal [guest guest_nice]
// guest and guest_nice are already accounted for in user/nice on Linux, so only the first 8 counters are summed.
func parseProcStat(data string) (cpuSample, error) {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "cpu" {
			continue
		}
		if len(fields) < 5 {
			return cpuSample{}, fmt.Errorf("proc stat cpu line has too few fields: %d", len(fields))
		}
		limit := len(fields)
		if limit > 9 {
			limit = 9
		}
		var total, idle uint64
		for i := 1; i < limit; i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return cpuSample{}, fmt.Errorf("invalid proc stat value %q: %w", fields[i], err)
			}
			total += v
			if i == 4 || i == 5 { // idle + iowait
				idle += v
			}
		}
		return cpuSample{total: total, idle: idle}, nil
	}
	return cpuSample{}, errors.New("aggregate cpu line not found in /proc/stat")
}

// parseProcLoadavg parses the 1, 5, and 15 minute load averages from /proc/loadavg.
func parseProcLoadavg(data string) (float64, float64, float64, error) {
	fields := strings.Fields(data)
	if len(fields) < 3 {
		return 0, 0, 0, fmt.Errorf("proc loadavg has too few fields: %d", len(fields))
	}
	var vals [3]float64
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return 0, 0, 0, fmt.Errorf("invalid loadavg value %q", fields[i])
		}
		vals[i] = v
	}
	return vals[0], vals[1], vals[2], nil
}

// parseProcMeminfo parses RAM and swap metrics from /proc/meminfo.
// Falls back to MemFree + Buffers + Cached if MemAvailable is not present.
func parseProcMeminfo(data string) (MemoryMetrics, error) {
	var (
		memTotal     uint64
		memAvailable uint64
		memFree      uint64
		buffers      uint64
		cached       uint64
		swapTotal    uint64
		swapFree     uint64
		hasTotal     bool
		hasAvailable bool
	)

	for _, line := range strings.Split(data, "\n") {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		valFields := strings.Fields(line[idx+1:])
		if len(valFields) == 0 {
			continue
		}
		val, err := strconv.ParseUint(valFields[0], 10, 64)
		if err != nil {
			continue
		}
		if len(valFields) >= 2 {
			switch strings.ToLower(valFields[1]) {
			case "kb":
				val *= 1024
			case "mb":
				val *= 1024 * 1024
			case "gb":
				val *= 1024 * 1024 * 1024
			}
		}

		switch key {
		case "MemTotal":
			memTotal = val
			hasTotal = true
		case "MemAvailable":
			memAvailable = val
			hasAvailable = true
		case "MemFree":
			memFree = val
		case "Buffers":
			buffers = val
		case "Cached":
			cached = val
		case "SwapTotal":
			swapTotal = val
		case "SwapFree":
			swapFree = val
		}
	}

	if !hasTotal {
		return MemoryMetrics{}, errors.New("MemTotal not found in /proc/meminfo")
	}

	available := memAvailable
	if !hasAvailable {
		available = memFree + buffers + cached
	}
	if available > memTotal {
		available = memTotal
	}
	used := memTotal - available

	var usedPct float64
	if memTotal > 0 {
		usedPct = roundOneDecimal(float64(used) * 100.0 / float64(memTotal))
	}

	var swapUsed uint64
	if swapTotal > swapFree {
		swapUsed = swapTotal - swapFree
	}

	return MemoryMetrics{
		TotalBytes:     memTotal,
		UsedBytes:      used,
		AvailableBytes: available,
		UsedPct:        usedPct,
		SwapTotalBytes: swapTotal,
		SwapUsedBytes:  swapUsed,
	}, nil
}

// parseProcUptime parses the host uptime in whole seconds from /proc/uptime.
func parseProcUptime(data string) (int64, error) {
	fields := strings.Fields(data)
	if len(fields) == 0 {
		return 0, errors.New("empty /proc/uptime")
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(secs) || math.IsInf(secs, 0) || secs < 0 {
		return 0, fmt.Errorf("invalid uptime value %q", fields[0])
	}
	return int64(secs), nil
}

// parseProcCPUInfo extracts the CPU model name from /proc/cpuinfo.
func parseProcCPUInfo(data string) string {
	var fallback string
	for _, line := range strings.Split(data, "\n") {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])
		if val == "" {
			continue
		}
		if key == "model name" {
			return val
		}
		if fallback == "" && (key == "model" || key == "hardware") {
			fallback = val
		}
	}
	return fallback
}
