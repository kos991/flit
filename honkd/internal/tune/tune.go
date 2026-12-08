package tune

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultConfigPath is the standard sysctl.d drop-in managed by honkd tune.
	DefaultConfigPath = "/etc/sysctl.d/99-honk-tcp.conf"

	ProfileAuto       = "auto"
	ProfileBalanced   = "balanced"
	ProfileAggressive = "aggressive"
	ProfileLowMem     = "low-mem"

	defaultBandwidthMbps = 500
	defaultRTTMs         = 150
	defaultCC            = "bbr"
	defaultQdisc         = "fq"

	kib = 1024
	mib = 1024 * 1024
)

// ErrInvalidOption indicates invalid user-supplied tune parameters.
var ErrInvalidOption = errors.New("invalid tune option")

// StatusSysctlKeys lists all kernel sysctl keys reported by Status().
var StatusSysctlKeys = []string{
	"net.ipv4.tcp_congestion_control",
	"net.core.default_qdisc",
	"net.ipv4.tcp_available_congestion_control",
	"net.core.rmem_default",
	"net.core.wmem_default",
	"net.core.rmem_max",
	"net.core.wmem_max",
	"net.ipv4.tcp_rmem",
	"net.ipv4.tcp_wmem",
	"net.ipv4.tcp_mem",
	"net.core.netdev_max_backlog",
	"net.core.somaxconn",
	"net.ipv4.tcp_max_syn_backlog",
	"net.netfilter.nf_conntrack_max",
	"net.ipv4.tcp_fastopen",
	"net.ipv4.tcp_mtu_probing",
	"net.ipv4.tcp_slow_start_after_idle",
	"net.ipv4.tcp_autocorking",
	"net.core.busy_read",
	"net.core.busy_poll",
	"net.ipv4.tcp_notsent_lowat",
	"net.ipv4.ip_forward",
}

// BBRStatus reports live Linux TCP BBR congestion control and qdisc capabilities.
type BBRStatus struct {
	Enabled     bool     `json:"enabled"`
	ActiveCC    string   `json:"active_cc,omitempty"`
	AvailableCC []string `json:"available_cc,omitempty"`
	BBRVersion  string   `json:"bbr_version,omitempty"`
	ActiveQdisc string   `json:"active_qdisc,omitempty"`
	CakeActive  bool     `json:"cake_active"`
	Persisted   bool     `json:"persisted"`
}

// TuneStatus reports host resources, config state, and current sysctl values.
type TuneStatus struct {
	OS                  string             `json:"os"`
	CPUs                int                `json:"cpus"`
	MemTotalMB          int                `json:"mem_total_mb"`
	ConfigPath          string             `json:"config_path"`
	ConfigExists        bool               `json:"config_exists"`
	ActiveProfile       string             `json:"active_profile,omitempty"`
	ActiveBandwidthMbps int                `json:"active_bandwidth_mbps,omitempty"`
	ActiveRTTMs         int                `json:"active_rtt_ms,omitempty"`
	ActiveCC            string             `json:"active_cc,omitempty"`
	ActiveQdisc         string             `json:"active_qdisc,omitempty"`
	RecommendedProfile  string             `json:"recommended_profile"`
	Sysctl              map[string]string  `json:"sysctl"`
	BBR                 *BBRStatus         `json:"bbr,omitempty"`
	StackExtras         *StackExtrasStatus `json:"stack_extras,omitempty"`
}

// ProbeResult reports host NIC link speed, measured RTT/throughput, and recommended BDP params.
type ProbeResult struct {
	Interface      string `json:"interface,omitempty"`
	LinkSpeedMbps  int    `json:"link_speed_mbps,omitempty"`
	MeasuredMbps   int    `json:"measured_mbps,omitempty"`
	MeasuredRTTMs  int    `json:"measured_rtt_ms,omitempty"`
	BandwidthMbps  int    `json:"bandwidth_mbps"`
	RTTMs          int    `json:"rtt_ms"`
	BDPBytes       int64  `json:"bdp_bytes"`
	MaxBufferBytes int64  `json:"max_buffer_bytes"`
	Source         string `json:"source"` // "speedtest" | "nic_link" | "default"
	Note           string `json:"note"`
}

// ApplyOptions configures TCP sysctl generation and application.
type ApplyOptions struct {
	Profile       string `json:"profile"`        // "auto" | "balanced" | "aggressive" | "low-mem"
	BandwidthMbps int    `json:"bandwidth_mbps"` // default 500
	RTTMs         int    `json:"rtt_ms"`         // default 150
	CC            string `json:"cc"`             // default "bbr"
	Qdisc         string `json:"qdisc"`          // default "fq", allowed "fq" | "cake"
	ConfigPath    string `json:"config_path"`    // default "/etc/sysctl.d/99-honk-tcp.conf"
	DryRun        bool   `json:"dry_run"`
	CPUs          int    `json:"-"` // optional override for testing
	MemTotalMB    int    `json:"-"` // optional override for testing
}

// RenderedConfig contains the rendered sysctl file content and resolved parameters.
type RenderedConfig struct {
	RequestedProfile string            `json:"requested_profile"`
	Profile          string            `json:"profile"`
	BandwidthMbps    int               `json:"bandwidth_mbps"`
	RTTMs            int               `json:"rtt_ms"`
	CC               string            `json:"cc"`
	Qdisc            string            `json:"qdisc"`
	BDPBytes         int64             `json:"bdp_bytes"`
	MaxBufferBytes   int64             `json:"max_buffer_bytes"`
	Params           map[string]string `json:"params"`
	Content          string            `json:"content"`
}

// DiffEntry records a single sysctl parameter change.
type DiffEntry struct {
	Key    string `json:"key"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// ApplyResult summarizes a dry-run or real apply operation.
type ApplyResult struct {
	DryRun        bool            `json:"dry_run"`
	Applied       bool            `json:"applied"`
	ConfigPath    string          `json:"config_path"`
	BackupPath    string          `json:"backup_path,omitempty"`
	Profile       string          `json:"profile"`
	Rendered      *RenderedConfig `json:"rendered"`
	Diff          []DiffEntry     `json:"diff"`
	SysctlApplied bool            `json:"sysctl_applied"`
	Warnings      []string        `json:"warnings,omitempty"`
	Message       string          `json:"message"`
}

// RollbackResult summarizes a rollback operation.
type RollbackResult struct {
	ConfigPath     string   `json:"config_path"`
	Action         string   `json:"action"` // "restored", "removed", "noop"
	RestoredFrom   string   `json:"restored_from,omitempty"`
	SysctlReloaded bool     `json:"sysctl_reloaded"`
	Warnings       []string `json:"warnings,omitempty"`
	Message        string   `json:"message"`
}

type kvPair struct {
	Key   string
	Value string
}

// Status reads current sysctl values and config status using DefaultConfigPath.
func Status() TuneStatus {
	return StatusWithPath(DefaultConfigPath)
}

// StatusWithPath reads current sysctl values and config status for a given config path.
func StatusWithPath(configPath string) TuneStatus {
	if strings.TrimSpace(configPath) == "" {
		configPath = DefaultConfigPath
	}

	cpus := runtime.NumCPU()
	memMB := readMemTotalMB()

	sysctls := make(map[string]string, len(StatusSysctlKeys))
	for _, k := range StatusSysctlKeys {
		sysctls[k] = readProcSysctl(k)
	}

	var exists bool
	var hdr configHeaderMeta
	if data, err := os.ReadFile(configPath); err == nil {
		exists = true
		hdr = parseConfigHeaderMeta(string(data))
	}

	extras := DetectStackExtras(context.Background())

	return TuneStatus{
		OS:                  runtime.GOOS,
		CPUs:                cpus,
		MemTotalMB:          memMB,
		ConfigPath:          configPath,
		ConfigExists:        exists,
		ActiveProfile:       hdr.Profile,
		ActiveBandwidthMbps: hdr.BandwidthMbps,
		ActiveRTTMs:         hdr.RTTMs,
		ActiveCC:            hdr.CC,
		ActiveQdisc:         hdr.Qdisc,
		RecommendedProfile:  SelectProfile(cpus, memMB),
		Sysctl:              sysctls,
		BBR:                 detectBBRStatus(sysctls, extras, exists),
		StackExtras:         extras,
	}
}

// SelectProfile resolves the "auto" profile based on CPU count and total RAM in MB.
func SelectProfile(cpus, memTotalMB int) string {
	if memTotalMB >= 6144 && cpus >= 4 {
		return ProfileAggressive
	}
	if memTotalMB < 1536 {
		return ProfileLowMem
	}
	return ProfileBalanced
}

// CalculateBDPBuffer computes the bandwidth-delay product (bytes) and
// clamped maximum socket buffer size: clamp(2*bdp + 2MiB, 8MiB..64MiB).
func CalculateBDPBuffer(bwMbps, rttMs int) (bdp int64, maxBuf int64) {
	if bwMbps <= 0 {
		bwMbps = defaultBandwidthMbps
	}
	if rttMs <= 0 {
		rttMs = defaultRTTMs
	}
	bdp = (int64(bwMbps) * 1_000_000 / 8) * int64(rttMs) / 1000
	maxBuf = 2*bdp + 2*mib
	const minBuf = 8 * mib
	const capBuf = 64 * mib
	if maxBuf < minBuf {
		maxBuf = minBuf
	}
	if maxBuf > capBuf {
		maxBuf = capBuf
	}
	return bdp, maxBuf
}

// RenderConfig validates ApplyOptions, resolves auto profile and BDP sizing,
// and renders the sysctl drop-in configuration.
func RenderConfig(opts ApplyOptions) (*RenderedConfig, error) {
	reqProfile := strings.ToLower(strings.TrimSpace(opts.Profile))
	if reqProfile == "" {
		reqProfile = ProfileAuto
	}
	switch reqProfile {
	case ProfileAuto, ProfileBalanced, ProfileAggressive, ProfileLowMem:
	default:
		return nil, fmt.Errorf("%w: unsupported profile %q (allowed: auto, balanced, aggressive, low-mem)", ErrInvalidOption, opts.Profile)
	}

	bw := opts.BandwidthMbps
	if bw <= 0 {
		bw = defaultBandwidthMbps
	}
	rtt := opts.RTTMs
	if rtt <= 0 {
		rtt = defaultRTTMs
	}

	cc := strings.ToLower(strings.TrimSpace(opts.CC))
	if cc == "" {
		cc = defaultCC
	}
	if !isSafeToken(cc) {
		return nil, fmt.Errorf("%w: invalid congestion control algorithm %q", ErrInvalidOption, opts.CC)
	}

	qdisc := strings.ToLower(strings.TrimSpace(opts.Qdisc))
	if qdisc == "" {
		qdisc = defaultQdisc
	}
	if qdisc != "fq" && qdisc != "cake" {
		return nil, fmt.Errorf("%w: unsupported qdisc %q (allowed: fq, cake)", ErrInvalidOption, opts.Qdisc)
	}

	cpus := opts.CPUs
	if cpus <= 0 {
		cpus = runtime.NumCPU()
	}
	memMB := opts.MemTotalMB
	if memMB <= 0 {
		memMB = readMemTotalMB()
	}

	profile := reqProfile
	if profile == ProfileAuto {
		profile = SelectProfile(cpus, memMB)
	}

	bdp, maxBuf := CalculateBDPBuffer(bw, rtt)
	pairs, effectiveMaxBuf := buildProfilePairs(profile, maxBuf, memMB, cc, qdisc)

	params := make(map[string]string, len(pairs))
	var sb strings.Builder
	sb.WriteString("# Managed by honkd tune\n")
	fmt.Fprintf(&sb, "# profile: %s\n", profile)
	fmt.Fprintf(&sb, "# bandwidth_mbps: %d\n", bw)
	fmt.Fprintf(&sb, "# rtt_ms: %d\n", rtt)
	fmt.Fprintf(&sb, "# cc: %s\n", cc)
	fmt.Fprintf(&sb, "# qdisc: %s\n", qdisc)
	fmt.Fprintf(&sb, "# bdp_bytes: %d\n", bdp)
	sb.WriteString("\n")

	for _, kv := range pairs {
		params[kv.Key] = kv.Value
		fmt.Fprintf(&sb, "%s = %s\n", kv.Key, kv.Value)
	}

	return &RenderedConfig{
		RequestedProfile: reqProfile,
		Profile:          profile,
		BandwidthMbps:    bw,
		RTTMs:            rtt,
		CC:               cc,
		Qdisc:            qdisc,
		BDPBytes:         bdp,
		MaxBufferBytes:   effectiveMaxBuf,
		Params:           params,
		Content:          sb.String(),
	}, nil
}

func buildProfilePairs(profile string, bdpMaxBuf int64, memMB int, cc, qdisc string) ([]kvPair, int64) {
	switch profile {
	case ProfileAggressive:
		const defBuf = 4 * mib
		const maxBuf = 64 * mib
		tcpMem := calcTCPMem(memMB, 8192, 0.20, 0.30, 0.45)
		return []kvPair{
			{"net.core.default_qdisc", qdisc},
			{"net.ipv4.tcp_congestion_control", cc},
			{"net.core.rmem_default", strconv.Itoa(defBuf)},
			{"net.core.wmem_default", strconv.Itoa(defBuf)},
			{"net.core.rmem_max", strconv.Itoa(maxBuf)},
			{"net.core.wmem_max", strconv.Itoa(maxBuf)},
			{"net.ipv4.tcp_rmem", fmt.Sprintf("4096 %d %d", defBuf, maxBuf)},
			{"net.ipv4.tcp_wmem", fmt.Sprintf("4096 %d %d", defBuf, maxBuf)},
			{"net.ipv4.tcp_mem", tcpMem},
			{"net.core.optmem_max", "262144"},
			{"net.core.netdev_max_backlog", "65536"},
			{"net.core.somaxconn", "32768"},
			{"net.ipv4.tcp_max_syn_backlog", "32768"},
			{"net.netfilter.nf_conntrack_max", "524288"},
			{"net.core.busy_read", "50"},
			{"net.core.busy_poll", "50"},
			{"net.ipv4.tcp_autocorking", "0"},
			{"net.ipv4.tcp_notsent_lowat", "131072"},
			{"net.ipv4.tcp_fin_timeout", "10"},
			{"net.ipv4.tcp_keepalive_time", "300"},
			{"net.ipv4.tcp_keepalive_intvl", "30"},
			{"net.ipv4.tcp_keepalive_probes", "5"},
			{"net.ipv4.tcp_tw_reuse", "2"},
			{"net.ipv4.tcp_slow_start_after_idle", "0"},
			{"net.ipv4.tcp_fastopen", "3"},
			{"net.ipv4.tcp_mtu_probing", "0"},
			{"net.ipv4.ip_forward", "1"},
			{"net.ipv4.conf.all.send_redirects", "0"},
			{"net.ipv4.conf.default.send_redirects", "0"},
		}, maxBuf

	case ProfileLowMem:
		const defBuf = 256 * kib
		const maxBuf = 8 * mib
		tcpMem := calcTCPMem(memMB, 1024, 0.06, 0.10, 0.15)
		return []kvPair{
			{"net.core.default_qdisc", qdisc},
			{"net.ipv4.tcp_congestion_control", cc},
			{"net.core.rmem_default", strconv.Itoa(defBuf)},
			{"net.core.wmem_default", strconv.Itoa(defBuf)},
			{"net.core.rmem_max", strconv.Itoa(maxBuf)},
			{"net.core.wmem_max", strconv.Itoa(maxBuf)},
			{"net.ipv4.tcp_rmem", fmt.Sprintf("4096 %d %d", defBuf, maxBuf)},
			{"net.ipv4.tcp_wmem", fmt.Sprintf("4096 %d %d", defBuf, maxBuf)},
			{"net.ipv4.tcp_mem", tcpMem},
			{"net.core.netdev_max_backlog", "4096"},
			{"net.core.somaxconn", "2048"},
			{"net.ipv4.tcp_slow_start_after_idle", "0"},
			{"net.ipv4.tcp_mtu_probing", "0"},
			{"net.ipv4.ip_forward", "1"},
			{"net.ipv4.conf.all.send_redirects", "0"},
			{"net.ipv4.conf.default.send_redirects", "0"},
		}, maxBuf

	default: // balanced
		const defBuf = 1 * mib
		maxBuf := bdpMaxBuf
		if maxBuf > 32*mib {
			maxBuf = 32 * mib
		}
		if maxBuf < 8*mib {
			maxBuf = 8 * mib
		}
		tcpMem := calcTCPMem(memMB, 2048, 0.12, 0.18, 0.25)
		return []kvPair{
			{"net.core.default_qdisc", qdisc},
			{"net.ipv4.tcp_congestion_control", cc},
			{"net.core.rmem_default", strconv.Itoa(defBuf)},
			{"net.core.wmem_default", strconv.Itoa(defBuf)},
			{"net.core.rmem_max", strconv.FormatInt(maxBuf, 10)},
			{"net.core.wmem_max", strconv.FormatInt(maxBuf, 10)},
			{"net.ipv4.tcp_rmem", fmt.Sprintf("4096 %d %d", defBuf, maxBuf)},
			{"net.ipv4.tcp_wmem", fmt.Sprintf("4096 %d %d", defBuf, maxBuf)},
			{"net.ipv4.tcp_mem", tcpMem},
			{"net.core.netdev_max_backlog", "16384"},
			{"net.core.somaxconn", "8192"},
			{"net.ipv4.tcp_max_syn_backlog", "8192"},
			{"net.core.busy_read", "50"},
			{"net.core.busy_poll", "50"},
			{"net.ipv4.tcp_autocorking", "0"},
			{"net.ipv4.tcp_notsent_lowat", "131072"},
			{"net.ipv4.tcp_tw_reuse", "2"},
			{"net.ipv4.tcp_slow_start_after_idle", "0"},
			{"net.ipv4.tcp_fastopen", "3"},
			{"net.ipv4.tcp_mtu_probing", "0"},
			{"net.ipv4.ip_forward", "1"},
			{"net.ipv4.conf.all.send_redirects", "0"},
			{"net.ipv4.conf.default.send_redirects", "0"},
		}, maxBuf
	}
}

func calcTCPMem(memMB, fallbackMB int, lowFrac, pressureFrac, highFrac float64) string {
	if memMB <= 0 {
		memMB = fallbackMB
	}
	// Total memory in 4 KiB kernel pages.
	totalPages := int64(memMB) * 256
	low := int64(float64(totalPages) * lowFrac)
	pressure := int64(float64(totalPages) * pressureFrac)
	high := int64(float64(totalPages) * highFrac)

	if low < 8192 {
		low = 8192
	}
	if pressure <= low {
		pressure = low + low/2
	}
	if high <= pressure {
		high = pressure + low/2
	}
	return fmt.Sprintf("%d %d %d", low, pressure, high)
}

// Apply renders and optionally writes/applies TCP sysctl tuning configuration.
func Apply(opts ApplyOptions) (*ApplyResult, error) {
	configPath := strings.TrimSpace(opts.ConfigPath)
	if configPath == "" {
		configPath = DefaultConfigPath
	}

	rendered, err := RenderConfig(opts)
	if err != nil {
		return nil, err
	}

	existingFileParams := parseSysctlFile(configPath)
	beforeVals := snapshotBefore(rendered.Params, existingFileParams)

	if opts.DryRun {
		diff := computeDiff(rendered.Params, beforeVals, rendered.Params)
		return &ApplyResult{
			DryRun:     true,
			Applied:    false,
			ConfigPath: configPath,
			Profile:    rendered.Profile,
			Rendered:   rendered,
			Diff:       diff,
			Message:    fmt.Sprintf("dry-run: would write profile %q to %s (%d changes)", rendered.Profile, configPath, len(diff)),
		}, nil
	}

	var backupPath string
	if _, err := os.Stat(configPath); err == nil {
		backupPath, err = backupExistingFile(configPath)
		if err != nil {
			return nil, fmt.Errorf("backup %s: %w", configPath, err)
		}
	}

	if err := writeFileAtomic(configPath, []byte(rendered.Content), 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", configPath, err)
	}

	var warnings []string
	sysctlApplied := false
	if runtime.GOOS == "linux" {
		warnings = append(warnings, bestEffortModprobe(rendered.CC, rendered.Qdisc)...)
		if w := persistKernelModules(rendered.CC, rendered.Qdisc); w != "" {
			warnings = append(warnings, w)
		}
		ok, warn := reloadSysctl(configPath)
		sysctlApplied = ok
		if warn != "" {
			warnings = append(warnings, warn)
		}
		if rendered.Qdisc == "cake" {
			cakeRes, cakeErr := ApplyCAKE(context.Background(), CakeApplyOptions{})
			if cakeErr != nil {
				warnings = append(warnings, fmt.Sprintf("apply CAKE on default NIC: %v", cakeErr))
			} else if cakeRes.Warning != "" {
				warnings = append(warnings, cakeRes.Warning)
			}
		}
	} else {
		warnings = append(warnings, fmt.Sprintf("sysctl reload skipped on %s (config file written)", runtime.GOOS))
	}

	afterVals := snapshotAfter(rendered.Params, sysctlApplied)
	diff := computeDiff(rendered.Params, beforeVals, afterVals)

	msg := fmt.Sprintf("applied profile %q to %s (%d changes)", rendered.Profile, configPath, len(diff))
	if backupPath != "" {
		msg += fmt.Sprintf(" (backup: %s)", backupPath)
	}

	return &ApplyResult{
		DryRun:        false,
		Applied:       true,
		ConfigPath:    configPath,
		BackupPath:    backupPath,
		Profile:       rendered.Profile,
		Rendered:      rendered,
		Diff:          diff,
		SysctlApplied: sysctlApplied,
		Warnings:      warnings,
		Message:       msg,
	}, nil
}

// Rollback restores the most recent .bak-* backup if present, or removes configPath,
// then reloads sysctl on Linux.
func Rollback(configPath string) (*RollbackResult, error) {
	if strings.TrimSpace(configPath) == "" {
		configPath = DefaultConfigPath
	}

	res := &RollbackResult{
		ConfigPath: configPath,
	}

	latestBak, err := findLatestBackup(configPath)
	if err != nil {
		return nil, err
	}

	if latestBak != "" {
		if err := os.Rename(latestBak, configPath); err != nil {
			return nil, fmt.Errorf("restore backup %s -> %s: %w", latestBak, configPath, err)
		}
		res.Action = "restored"
		res.RestoredFrom = latestBak
		res.Message = fmt.Sprintf("restored %s from backup %s", configPath, latestBak)
	} else {
		if _, err := os.Stat(configPath); err == nil {
			if err := os.Remove(configPath); err != nil {
				return nil, fmt.Errorf("remove %s: %w", configPath, err)
			}
			res.Action = "removed"
			res.Message = fmt.Sprintf("removed %s (no backup found)", configPath)
		} else if os.IsNotExist(err) {
			res.Action = "noop"
			res.Message = fmt.Sprintf("nothing to roll back: %s does not exist and no backups found", configPath)
		} else {
			return nil, err
		}
	}

	if runtime.GOOS == "linux" && res.Action != "noop" {
		ok, warn := reloadSysctlSystem()
		res.SysctlReloaded = ok
		if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
	}

	return res, nil
}

func snapshotBefore(desired, existingFile map[string]string) map[string]string {
	out := make(map[string]string, len(desired))
	for k := range desired {
		if live := readProcSysctl(k); live != "" {
			out[k] = live
		} else if prev, ok := existingFile[k]; ok {
			out[k] = prev
		} else {
			out[k] = ""
		}
	}
	return out
}

func snapshotAfter(desired map[string]string, sysctlApplied bool) map[string]string {
	out := make(map[string]string, len(desired))
	for k, want := range desired {
		if sysctlApplied {
			if live := readProcSysctl(k); live != "" {
				out[k] = live
				continue
			}
		}
		out[k] = want
	}
	return out
}

func computeDiff(desired, before, after map[string]string) []DiffEntry {
	keys := make([]string, 0, len(desired))
	for k := range desired {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var diff []DiffEntry
	for _, k := range keys {
		b := normalizeSpaces(before[k])
		a := normalizeSpaces(after[k])
		if b != a {
			diff = append(diff, DiffEntry{
				Key:    k,
				Before: b,
				After:  a,
			})
		}
	}
	return diff
}

func backupExistingFile(configPath string) (string, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return "", err
	}
	ts := time.Now().UTC().Format("20060102-150405.000")
	backupPath := fmt.Sprintf("%s.bak-%s", configPath, ts)
	// Avoid collision if called multiple times within the same millisecond.
	for i := 1; ; i++ {
		if _, err := os.Stat(backupPath); os.IsNotExist(err) {
			break
		}
		backupPath = fmt.Sprintf("%s.bak-%s-%d", configPath, ts, i)
	}
	if err := writeFileAtomic(backupPath, data, 0o644); err != nil {
		return "", err
	}
	return backupPath, nil
}

func findLatestBackup(configPath string) (string, error) {
	dir := filepath.Dir(configPath)
	prefix := filepath.Base(configPath) + ".bak-"
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}

	var matches []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasPrefix(e.Name(), prefix) {
			matches = append(matches, filepath.Join(dir, e.Name()))
		}
	}
	if len(matches) == 0 {
		return "", nil
	}
	sort.Strings(matches)
	return matches[len(matches)-1], nil
}

const modulesLoadConfPath = "/etc/modules-load.d/honk-bbr.conf"

func detectBBRStatus(sysctls map[string]string, extras *StackExtrasStatus, configExists bool) *BBRStatus {
	activeCC := strings.TrimSpace(sysctls["net.ipv4.tcp_congestion_control"])
	availRaw := strings.TrimSpace(sysctls["net.ipv4.tcp_available_congestion_control"])
	var availCC []string
	if availRaw != "" {
		availCC = strings.Fields(availRaw)
	}
	activeQdisc := strings.TrimSpace(sysctls["net.core.default_qdisc"])
	cakeActive := extras != nil && extras.Cake.Active

	bbrAvailable := strings.HasPrefix(strings.ToLower(activeCC), "bbr")
	if !bbrAvailable {
		for _, c := range availCC {
			if strings.HasPrefix(strings.ToLower(c), "bbr") {
				bbrAvailable = true
				break
			}
		}
	}

	bbrVer := detectBBRVersion(bbrAvailable)
	persisted := configExists
	if runtime.GOOS == "linux" {
		if _, err := os.Stat(modulesLoadConfPath); err == nil {
			persisted = true
		}
	}

	return &BBRStatus{
		Enabled:     strings.HasPrefix(strings.ToLower(activeCC), "bbr"),
		ActiveCC:    activeCC,
		AvailableCC: availCC,
		BBRVersion:  bbrVer,
		ActiveQdisc: activeQdisc,
		CakeActive:  cakeActive,
		Persisted:   persisted,
	}
}

func detectBBRVersion(bbrAvailable bool) string {
	if runtime.GOOS != "linux" {
		return "unavailable"
	}
	if data, err := os.ReadFile("/sys/module/tcp_bbr/version"); err == nil {
		if v := strings.TrimSpace(string(data)); v != "" {
			return v
		}
	}
	if modinfo, err := exec.LookPath("modinfo"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		out, err := exec.CommandContext(ctx, modinfo, "-F", "version", "tcp_bbr").Output()
		cancel()
		if err == nil {
			if v := strings.TrimSpace(string(out)); v != "" {
				return v
			}
		}
	}
	if bbrAvailable {
		if rel, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			low := strings.ToLower(strings.TrimSpace(string(rel)))
			if strings.Contains(low, "xanmod") {
				return "bbr3 (xanmod)"
			}
		}
		return "bbr"
	}
	return "unavailable"
}

func persistKernelModules(cc, qdisc string) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if _, err := os.Stat("/etc/modules-load.d"); err != nil {
		return ""
	}
	var lines []string
	lines = append(lines, "# Managed by honkd tune — auto-load TCP congestion control and qdisc modules at boot")
	if strings.TrimSpace(cc) != "" {
		lines = append(lines, "tcp_"+strings.TrimSpace(cc))
	}
	if strings.TrimSpace(qdisc) != "" {
		lines = append(lines, "sch_"+strings.TrimSpace(qdisc))
	}
	content := strings.Join(lines, "\n") + "\n"
	if err := writeFileAtomic(modulesLoadConfPath, []byte(content), 0o644); err != nil {
		return fmt.Sprintf("persist %s: %v", modulesLoadConfPath, err)
	}
	return ""
}

func bestEffortModprobe(cc, qdisc string) []string {
	var warnings []string
	modprobe, err := exec.LookPath("modprobe")
	if err != nil {
		return warnings
	}
	mods := []string{"tcp_" + cc, "sch_" + qdisc}
	for _, mod := range mods {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctx, modprobe, mod).CombinedOutput()
		cancel()
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("modprobe %s: %v (%s)", mod, err, strings.TrimSpace(string(out))))
		}
	}
	return warnings
}

func reloadSysctl(configPath string) (bool, string) {
	sysctlBin, err := exec.LookPath("sysctl")
	if err != nil {
		return false, "sysctl not found in PATH"
	}

	cleanDir := filepath.Clean(filepath.Dir(configPath))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// If writing into /etc/sysctl.d, run sysctl --system; otherwise load the specific file.
	if cleanDir == "/etc/sysctl.d" {
		out, err := exec.CommandContext(ctx, sysctlBin, "--system").CombinedOutput()
		if err == nil {
			return true, ""
		}
		// Fallback to applying just our file if unrelated sysctl.d files errored.
		out2, err2 := exec.CommandContext(ctx, sysctlBin, "-p", configPath).CombinedOutput()
		if err2 == nil {
			return true, fmt.Sprintf("sysctl --system returned warning (%v); applied %s directly", err, configPath)
		}
		return false, fmt.Sprintf("sysctl failed: %v (%s / %s)", err2, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
	}

	out, err := exec.CommandContext(ctx, sysctlBin, "-p", configPath).CombinedOutput()
	if err != nil {
		return false, fmt.Sprintf("sysctl -p %s failed: %v (%s)", configPath, err, strings.TrimSpace(string(out)))
	}
	return true, ""
}

func reloadSysctlSystem() (bool, string) {
	sysctlBin, err := exec.LookPath("sysctl")
	if err != nil {
		return false, "sysctl not found in PATH"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, sysctlBin, "--system").CombinedOutput()
	if err != nil {
		return false, fmt.Sprintf("sysctl --system failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return true, ""
}

func readProcSysctl(key string) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	p := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	data, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return normalizeSpaces(string(data))
}

func readMemTotalMB() int {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	return parseMemTotalMB(string(data))
}

func parseMemTotalMB(content string) int {
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.Atoi(fields[1]); err == nil && kb > 0 {
					return kb / 1024
				}
			}
		}
	}
	return 0
}

type configHeaderMeta struct {
	Profile       string
	BandwidthMbps int
	RTTMs         int
	CC            string
	Qdisc         string
}

func parseConfigHeaderMeta(content string) configHeaderMeta {
	var meta configHeaderMeta
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") {
			if trimmed != "" {
				break
			}
			continue
		}
		body := strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
		k, v, ok := strings.Cut(body, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "profile":
			meta.Profile = val
		case "bandwidth_mbps":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				meta.BandwidthMbps = n
			}
		case "rtt_ms":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				meta.RTTMs = n
			}
		case "cc":
			meta.CC = val
		case "qdisc":
			meta.Qdisc = val
		}
	}
	return meta
}

// ProbeNetwork measures host NIC link speed, TCP connect RTT, and bounded HTTP download throughput
// to recommend realistic BDP tuning parameters.
func ProbeNetwork(ctx context.Context) ProbeResult {
	if ctx == nil {
		ctx = context.Background()
	}

	iface, linkSpeed := detectDefaultLinkSpeed()
	measuredRTT := measureTCPConnectRTT(ctx)
	measuredMbps := measureDownloadMbps(ctx)

	return buildProbeResult(iface, linkSpeed, measuredMbps, measuredRTT)
}

func buildProbeResult(iface string, linkSpeedMbps, measuredMbps, measuredRTTMs int) ProbeResult {
	if linkSpeedMbps > 0 && measuredMbps > linkSpeedMbps {
		measuredMbps = linkSpeedMbps
	}

	res := ProbeResult{
		Interface:     iface,
		LinkSpeedMbps: linkSpeedMbps,
		MeasuredMbps:  measuredMbps,
		MeasuredRTTMs: measuredRTTMs,
	}

	switch {
	case measuredMbps > 0:
		bw := roundBandwidthMbps(measuredMbps)
		if linkSpeedMbps > 0 && bw > linkSpeedMbps {
			bw = linkSpeedMbps
		}
		res.BandwidthMbps = clampInt(bw, 50, 10000)
		res.Source = "speedtest"
	case linkSpeedMbps > 0 && linkSpeedMbps <= 10000:
		res.BandwidthMbps = clampInt(linkSpeedMbps, 50, 10000)
		res.Source = "nic_link"
	default:
		res.BandwidthMbps = defaultBandwidthMbps
		res.Source = "default"
	}

	if measuredRTTMs > 0 {
		res.RTTMs = clampInt(measuredRTTMs, 20, 300)
	} else {
		res.RTTMs = defaultRTTMs
	}

	res.BDPBytes, res.MaxBufferBytes = CalculateBDPBuffer(res.BandwidthMbps, res.RTTMs)

	var parts []string
	if measuredMbps > 0 {
		parts = append(parts, fmt.Sprintf("本地直连实测 %d Mbps", measuredMbps))
	}
	if measuredRTTMs > 0 {
		parts = append(parts, fmt.Sprintf("本地延迟 %d ms", measuredRTTMs))
	}
	if linkSpeedMbps > 0 {
		if iface != "" {
			parts = append(parts, fmt.Sprintf("网卡 %s %d Mbps", iface, linkSpeedMbps))
		} else {
			parts = append(parts, fmt.Sprintf("网卡 %d Mbps", linkSpeedMbps))
		}
	}
	switch res.Source {
	case "speedtest":
		res.Note = strings.Join(parts, " · ")
	case "nic_link":
		if len(parts) > 0 {
			res.Note = "本地直连测速不可用，已按网卡速率估算：" + strings.Join(parts, " · ")
		} else {
			res.Note = fmt.Sprintf("已按网卡协商速率 %d Mbps 估算", res.BandwidthMbps)
		}
	default:
		if len(parts) > 0 {
			res.Note = "本地直连测速不可用，已回退默认宽带参数（" + strings.Join(parts, " · ") + "）"
		} else {
			res.Note = fmt.Sprintf("本地直连测速不可用，已回退默认参数 %d Mbps / %d ms", res.BandwidthMbps, res.RTTMs)
		}
	}

	return res
}

func roundBandwidthMbps(mbps int) int {
	if mbps <= 0 {
		return 0
	}
	switch {
	case mbps < 100:
		return ((mbps + 5) / 10) * 10
	case mbps < 1000:
		return ((mbps + 25) / 50) * 50
	default:
		return ((mbps + 50) / 100) * 100
	}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func detectDefaultLinkSpeed() (string, int) {
	if runtime.GOOS != "linux" {
		return "", 0
	}
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return "", 0
	}
	iface := parseDefaultRouteInterface(string(data))
	if iface == "" {
		return "", 0
	}
	speedBytes, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "speed"))
	if err != nil {
		return iface, 0
	}
	speed, err := strconv.Atoi(strings.TrimSpace(string(speedBytes)))
	if err != nil || speed <= 0 {
		return iface, 0
	}
	return iface, speed
}

func parseDefaultRouteInterface(content string) string {
	lines := strings.Split(content, "\n")
	for idx, raw := range lines {
		if idx == 0 {
			continue // skip header
		}
		fields := strings.Fields(raw)
		if len(fields) < 2 {
			continue
		}
		if fields[1] == "00000000" {
			return fields[0]
		}
	}
	return ""
}

var directSpeedtestURLs = []string{
	"https://mirrors.huaweicloud.com/ubuntu/dists/noble/Contents-amd64.gz",
	"https://mirrors.tuna.tsinghua.edu.cn/ubuntu/dists/noble/Contents-amd64.gz",
	"https://mirrors.tencent.com/ubuntu/dists/noble/Contents-amd64.gz",
	"https://mirrors.aliyun.com/ubuntu/dists/noble/Contents-amd64.gz",
}

func measureTCPConnectRTT(ctx context.Context) int {
	targets := []string{"223.5.5.5:443", "119.29.29.29:443", "114.114.114.114:53"}
	dialer := &net.Dialer{Timeout: 2 * time.Second}

	for _, addr := range targets {
		var samples []int
		for i := 0; i < 3; i++ {
			if ctx.Err() != nil {
				break
			}
			dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			start := time.Now()
			conn, err := dialer.DialContext(dctx, "tcp", addr)
			elapsed := time.Since(start)
			cancel()
			if err != nil {
				if i == 0 {
					// First attempt failed; try next target without burning 6s.
					break
				}
				continue
			}
			_ = conn.Close()
			ms := int(math.Round(float64(elapsed.Microseconds()) / 1000.0))
			if ms < 1 {
				ms = 1
			}
			samples = append(samples, ms)
		}
		if len(samples) > 0 {
			sort.Ints(samples)
			return samples[len(samples)/2]
		}
	}
	return 0
}

func measureDownloadMbps(ctx context.Context) int {
	return measureDownloadMbpsFromURLs(ctx, directSpeedtestURLs, 3500*time.Millisecond, 6*time.Second)
}

func measureDownloadMbpsFromURLs(ctx context.Context, urls []string, activeWindow, hardTimeout time.Duration) int {
	const (
		minValidBytes = 64 * 1024 // 64 KiB
		numStreams    = 3
		readBufSize   = 64 * 1024
	)
	if len(urls) == 0 {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if activeWindow <= 0 {
		activeWindow = 3500 * time.Millisecond
	}
	if hardTimeout <= 0 {
		hardTimeout = 6 * time.Second
	}

	hardCtx, hardCancel := context.WithTimeout(ctx, hardTimeout)
	defer hardCancel()

	transferCtx, transferCancel := context.WithCancel(hardCtx)
	defer transferCancel()

	transport := &http.Transport{
		Proxy:                 nil,
		DisableCompression:    true,
		DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second,
		MaxIdleConnsPerHost:   numStreams,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport}

	var (
		firstByteOnce sync.Once
		firstByteMu   sync.Mutex
		firstByteAt   time.Time
		windowTimer   *time.Timer
		totalBytes    atomic.Int64
	)
	defer func() {
		firstByteMu.Lock()
		if windowTimer != nil {
			windowTimer.Stop()
		}
		firstByteMu.Unlock()
	}()

	recordBytes := func(n int) {
		if n <= 0 {
			return
		}
		firstByteOnce.Do(func() {
			firstByteMu.Lock()
			firstByteAt = time.Now()
			windowTimer = time.AfterFunc(activeWindow, transferCancel)
			firstByteMu.Unlock()
		})
		totalBytes.Add(int64(n))
	}

	streamCandidates := func(workerID int) []string {
		if len(urls) >= 4 {
			switch workerID {
			case 0:
				return []string{urls[0], urls[3], urls[0]}
			case 1:
				return []string{urls[1], urls[0], urls[3]}
			default:
				return []string{urls[2], urls[3], urls[0]}
			}
		}
		out := make([]string, len(urls))
		for i := range urls {
			out[i] = urls[(workerID+i)%len(urls)]
		}
		return out
	}

	var wg sync.WaitGroup
	for i := 0; i < numStreams; i++ {
		candidates := streamCandidates(i)
		wg.Add(1)
		go func(candURLs []string) {
			defer wg.Done()
			buf := make([]byte, readBufSize)
			maxAttempts := len(candURLs) * 2
			idx := 0
			failures := 0
			for attempts := 0; attempts < maxAttempts && transferCtx.Err() == nil; attempts++ {
				targetURL := candURLs[idx%len(candURLs)]
				req, err := http.NewRequestWithContext(transferCtx, http.MethodGet, targetURL, nil)
				if err != nil {
					idx++
					failures++
					if failures >= len(candURLs) {
						return
					}
					continue
				}
				req.Header.Set("User-Agent", "honkd-tune-probe/1.0")

				resp, err := client.Do(req)
				if err != nil {
					idx++
					failures++
					if failures >= len(candURLs) {
						return
					}
					continue
				}
				if resp.StatusCode != http.StatusOK {
					_ = resp.Body.Close()
					idx++
					failures++
					if failures >= len(candURLs) {
						return
					}
					continue
				}

				gotBytes := false
				for {
					n, rerr := resp.Body.Read(buf)
					if n > 0 {
						gotBytes = true
						recordBytes(n)
					}
					if rerr != nil {
						break
					}
				}
				_ = resp.Body.Close()

				if !gotBytes {
					idx++
					failures++
					if failures >= len(candURLs) {
						return
					}
				}
			}
		}(candidates)
	}

	wg.Wait()

	firstByteMu.Lock()
	startedAt := firstByteAt
	firstByteMu.Unlock()

	n := totalBytes.Load()
	if startedAt.IsZero() || n < minValidBytes {
		return 0
	}
	elapsed := time.Since(startedAt)
	if elapsed <= 0 {
		return 0
	}
	mbps := int(math.Round(float64(n*8) / elapsed.Seconds() / 1_000_000.0))
	if mbps < 1 {
		mbps = 1
	}
	return mbps
}

func parseSysctlFile(path string) map[string]string {
	out := make(map[string]string)
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = normalizeSpaces(v)
	}
	return out
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".honkd-tune-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

func normalizeSpaces(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return strings.Join(fields, " ")
}

func isSafeToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// FormatText formats TuneStatus as human-readable terminal output.
func (s TuneStatus) FormatText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "honkd tune status (%s, cpus=%d, mem=%dMB)\n", s.OS, s.CPUs, s.MemTotalMB)
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	fmt.Fprintf(&sb, "Config Path:         %s (exists=%v)\n", s.ConfigPath, s.ConfigExists)
	if s.ActiveProfile != "" {
		fmt.Fprintf(&sb, "Active Profile:      %s\n", s.ActiveProfile)
	}
	fmt.Fprintf(&sb, "Recommended Profile: %s\n", s.RecommendedProfile)
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	for _, k := range StatusSysctlKeys {
		v := s.Sysctl[k]
		if v == "" {
			v = "(unavailable)"
		}
		fmt.Fprintf(&sb, "%-42s = %s\n", k, v)
	}
	return sb.String()
}

// FormatText formats ApplyResult as human-readable terminal output.
func (r *ApplyResult) FormatText() string {
	var sb strings.Builder
	mode := "APPLY"
	if r.DryRun {
		mode = "DRY-RUN"
	}
	fmt.Fprintf(&sb, "honkd tune apply [%s] (profile=%s, path=%s)\n", mode, r.Profile, r.ConfigPath)
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	if r.BackupPath != "" {
		fmt.Fprintf(&sb, "Backup: %s\n", r.BackupPath)
	}
	if len(r.Diff) == 0 {
		sb.WriteString("No parameter changes.\n")
	} else {
		fmt.Fprintf(&sb, "Changes (%d):\n", len(r.Diff))
		for _, d := range r.Diff {
			before := d.Before
			if before == "" {
				before = "<unset>"
			}
			fmt.Fprintf(&sb, "  %-38s %s -> %s\n", d.Key, before, d.After)
		}
	}
	if r.DryRun && r.Rendered != nil {
		sb.WriteString(strings.Repeat("-", 60) + "\n")
		sb.WriteString(r.Rendered.Content)
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(&sb, "Warning: %s\n", w)
	}
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	fmt.Fprintf(&sb, "%s\n", r.Message)
	return sb.String()
}

// FormatText formats RollbackResult as human-readable terminal output.
func (r *RollbackResult) FormatText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "honkd tune rollback (path=%s)\n", r.ConfigPath)
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	fmt.Fprintf(&sb, "Action: %s\n", r.Action)
	if r.RestoredFrom != "" {
		fmt.Fprintf(&sb, "From:   %s\n", r.RestoredFrom)
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(&sb, "Warning: %s\n", w)
	}
	fmt.Fprintf(&sb, "%s\n", r.Message)
	return sb.String()
}
