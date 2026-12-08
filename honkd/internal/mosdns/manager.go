package mosdns

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"honkd/internal/bundle"
	"honkd/internal/doctor"
	"honkd/internal/service"
)

// Runner executes a command and returns combined stdout/stderr output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ServiceController controls a systemd service unit (satisfied by *service.Manager).
type ServiceController interface {
	Do(ctx context.Context, action string) (service.ActionResult, error)
}

// CacheFileInfo describes one persistent DNS cache dump file on disk.
type CacheFileInfo struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Exists     bool   `json:"exists"`
	SizeBytes  int64  `json:"size_bytes"`
	ModifiedAt string `json:"modified_at,omitempty"`
}

// EngineMetrics holds live cache and pipeline counters scraped from OxiDNS /api/metrics.
type EngineMetrics struct {
	CNLookups              uint64  `json:"cn_lookups"`
	CNHits                 uint64  `json:"cn_hits"`
	CNStaleHits            uint64  `json:"cn_stale_hits"`
	CNMisses               uint64  `json:"cn_misses"`
	RemoteLookups          uint64  `json:"remote_lookups"`
	RemoteHits             uint64  `json:"remote_hits"`
	RemoteStaleHits        uint64  `json:"remote_stale_hits"`
	RemoteMisses           uint64  `json:"remote_misses"`
	MainLookups            uint64  `json:"main_lookups,omitempty"`
	MainHits               uint64  `json:"main_hits,omitempty"`
	MainStaleHits          uint64  `json:"main_stale_hits,omitempty"`
	MainMisses             uint64  `json:"main_misses,omitempty"`
	MainEntries            uint64  `json:"main_entries,omitempty"`
	TotalLookups           uint64  `json:"total_lookups"`
	TotalHits              uint64  `json:"total_hits"`
	HitRatePct             float64 `json:"hit_rate_pct"`
	QueryTotal             uint64  `json:"query_total,omitempty"`
	QueryErrors            uint64  `json:"query_errors,omitempty"`
	AvgLatencyMs           float64 `json:"avg_latency_ms,omitempty"`
	AdblockHits            uint64  `json:"adblock_hits,omitempty"`
	NodataHits             uint64  `json:"nodata_hits,omitempty"`
	IPSelectorProbes       uint64  `json:"ip_selector_probes,omitempty"`
	IPSelectorSelected     uint64  `json:"ip_selector_selected,omitempty"`
	IPSelectorCacheEntries uint64  `json:"ip_selector_cache_entries,omitempty"`
	IPSelectorAvgProbeMs   float64 `json:"ip_selector_avg_probe_ms,omitempty"`
	ForwardCNQueries       uint64  `json:"forward_cn_queries,omitempty"`
	ForwardRemoteQueries   uint64  `json:"forward_remote_queries,omitempty"`
	CNGuardChecks          uint64  `json:"cn_guard_checks,omitempty"`
	CNGuardRescues         uint64  `json:"cn_guard_rescues,omitempty"`
	CacheLazyRefreshes     uint64  `json:"cache_lazy_refreshes,omitempty"`
	ProjectionDispatched   uint64  `json:"projection_dispatched,omitempty"`
	ProjectionErrors       uint64  `json:"projection_errors,omitempty"`
}

// ProjectionBridgeStats reports live counters from honk-core's loopback eBPF DNS projection bridge.
type ProjectionBridgeStats struct {
	Active        bool   `json:"active"`
	Listen        string `json:"listen"`
	Requests      uint64 `json:"requests"`
	InjectedIPs   uint64 `json:"injected_ips"`
	SeededDomains uint64 `json:"seeded_domains"`
	SeededIPs     uint64 `json:"seeded_ips"`
	Errors        uint64 `json:"errors"`
}

// AdblockSubscriptionStatus reports runtime file & rule count state for one
// OxiDNS-managed remote AdGuard filter subscription.
type AdblockSubscriptionStatus struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	Enabled   bool   `json:"enabled"`
	FilePath  string `json:"file_path,omitempty"`
	Exists    bool   `json:"exists"`
	RuleCount int    `json:"rule_count"`
	SizeBytes int64  `json:"size_bytes"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// DualCoreStatus summarizes the decoupled OxiDNS frontend + pure-eBPF honk-core architecture.
type DualCoreStatus struct {
	Mode                 string                      `json:"mode"`
	ListenAddr           string                      `json:"listen_addr"`
	DNSRedirectActive    bool                        `json:"dns_redirect_active"`
	DNSRedirectState     string                      `json:"dns_redirect_state"`
	MuxWarmCarriers      int                         `json:"mux_warm_carriers"`
	ProjectionBridge     *ProjectionBridgeStats      `json:"projection_bridge,omitempty"`
	LearnedCNCount       int                         `json:"learned_cn_count"`
	AdguardCustomCount   int                         `json:"adguard_custom_count"`
	CustomAllowCount     int                         `json:"custom_allow_count"`
	AdblockSubEnabled    int                         `json:"adblock_sub_enabled"`
	AdblockSubRules      int                         `json:"adblock_sub_rules"`
	AdblockSubscriptions []AdblockSubscriptionStatus `json:"adblock_subscriptions,omitempty"`
	QueryDBSizeBytes     int64                       `json:"query_db_size_bytes"`
}

// Status reports the full runtime and configuration state of the DNS backend engine.
type Status struct {
	Engine         string          `json:"engine"`
	ServiceUnit    string          `json:"service_unit,omitempty"`
	YAMLPath       string          `json:"yaml_path,omitempty"`
	Enabled        bool            `json:"enabled"`
	Installed      bool            `json:"installed"`
	BinaryPath     string          `json:"binary_path"`
	Version        string          `json:"version,omitempty"`
	ServiceActive  bool            `json:"service_active"`
	ServiceState   string          `json:"service_state"`
	HonkLinked     bool            `json:"honk_linked"`
	Config         Config          `json:"config"`
	CNIP           CNIPStatus      `json:"cn_ip"`
	CacheFiles     []CacheFileInfo `json:"cache_files"`
	Metrics        *EngineMetrics  `json:"metrics,omitempty"`
	DualCore       *DualCoreStatus `json:"dual_core,omitempty"`
	AvailablePacks []WarmupPack    `json:"available_packs"`
}

func engineDisplayName(engine string) string {
	if strings.EqualFold(strings.TrimSpace(engine), EngineOxiDNS) {
		return "OxiDNS"
	}
	return "mosdns"
}

// FormatText returns a concise human-readable summary of DNS engine status.
func (s Status) FormatText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s DNS Engine Status\n", engineDisplayName(s.Engine))
	sb.WriteString(strings.Repeat("-", 48) + "\n")
	fmt.Fprintf(&sb, "Engine:         %s\n", engineDisplayName(s.Engine))
	fmt.Fprintf(&sb, "Enabled:        %v\n", s.Enabled)
	fmt.Fprintf(&sb, "Installed:      %v (%s)\n", s.Installed, s.BinaryPath)
	if s.Version != "" {
		fmt.Fprintf(&sb, "Version:        %s\n", s.Version)
	}
	if s.ServiceUnit != "" {
		fmt.Fprintf(&sb, "Service:        %s -> %s (active=%v)\n", s.ServiceUnit, s.ServiceState, s.ServiceActive)
	} else {
		fmt.Fprintf(&sb, "Service:        %s (active=%v)\n", s.ServiceState, s.ServiceActive)
	}
	fmt.Fprintf(&sb, "Honk Linked:    %v\n", s.HonkLinked)
	if s.DualCore != nil {
		fmt.Fprintf(&sb, "Mode:           dual-core frontend (%s)\n", s.DualCore.ListenAddr)
	} else {
		fmt.Fprintf(&sb, "Listen Ports:   CN=127.0.0.1:%d, Remote=127.0.0.1:%d\n", s.Config.CNPort, s.Config.RemotePort)
	}
	fmt.Fprintf(&sb, "API Address:    %s\n", s.Config.APIAddr)
	fmt.Fprintf(&sb, "CN Upstreams:   %s\n", strings.Join(s.Config.CNUpstreams, ", "))
	fmt.Fprintf(&sb, "Remote Upstr.:  %s\n", strings.Join(s.Config.RemoteUpstreams, ", "))
	if s.Metrics != nil {
		fmt.Fprintf(&sb, "Cache Metrics:  %d lookups, %d hits (%.1f%% hit rate)\n",
			s.Metrics.TotalLookups, s.Metrics.TotalHits, s.Metrics.HitRatePct)
	}
	if s.CNIP.Exists {
		fmt.Fprintf(&sb, "CN IP List:     %d entries (%d bytes, guard_active=%v, updated %s)\n",
			s.CNIP.EntryCount, s.CNIP.SizeBytes, s.CNIP.GuardActive, s.CNIP.ModifiedAt)
	} else {
		fmt.Fprintf(&sb, "CN IP List:     not downloaded (guard_active=%v)\n", s.CNIP.GuardActive)
	}
	for _, cf := range s.CacheFiles {
		if cf.Exists {
			fmt.Fprintf(&sb, "Cache File:     %s (%d bytes, updated %s)\n", cf.Name, cf.SizeBytes, cf.ModifiedAt)
		} else {
			fmt.Fprintf(&sb, "Cache File:     %s (not created yet)\n", cf.Name)
		}
	}
	return sb.String()
}

// ManagerOptions configures a DNS engine lifecycle Manager.
type ManagerOptions struct {
	Engine          string
	ConfigDir       string
	DataDir         string
	BinaryPath      string
	SystemdDir      string
	ServiceName     string
	HonkServiceName string
	WarmupTarget    string
	WarmupTimeout   time.Duration
	HonkServiceMgr  ServiceController
	HTTPClient      *http.Client
	Runner          Runner
	LookPath        func(string) (string, error)
	BundleExtractor func(bundle.ExtractOptions) ([]bundle.ExtractStep, error)
}

// Manager manages mosdns v5 / OxiDNS installation, configuration, systemd lifecycle,
// 40-dns.dae integration/rollback, cache flushing, and cache warmup.
type Manager struct {
	mu                      sync.Mutex
	circuitBreakerDirect    bool
	proxySuspended          bool
	transientRestartPending bool
	explicitEngine          string
	configDir           string
	dataDir             string
	binaryPath          string
	explicitBinaryPath  bool
	systemdDir          string
	serviceUnit         string
	explicitServiceName bool
	honkServiceName     string
	warmupTarget        string
	warmupTimeout       time.Duration
	honkServiceMgr      ServiceController
	httpClient          *http.Client
	customHTTPClient    bool
	run                 Runner
	lookPath            func(string) (string, error)
	bundleExtractor     func(bundle.ExtractOptions) ([]bundle.ExtractStep, error)
}

// NewManager creates a Manager with production defaults filled in for omitted options.
func NewManager(opts ManagerOptions) *Manager {
	explicitEngine := strings.ToLower(strings.TrimSpace(opts.Engine))
	cfgDir := strings.TrimSpace(opts.ConfigDir)
	if cfgDir == "" {
		cfgDir = DefaultConfigDir
	}
	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		dataDir = DefaultDataDir
	}
	binPath := strings.TrimSpace(opts.BinaryPath)
	explicitBin := binPath != ""
	if binPath == "" {
		binPath = DefaultBinaryPath
	}
	systemdDir := strings.TrimSpace(opts.SystemdDir)
	if systemdDir == "" {
		systemdDir = DefaultSystemdDir
	}
	svcName := strings.TrimSpace(opts.ServiceName)
	explicitSvc := svcName != ""
	if svcName == "" {
		svcName = DefaultServiceName
	}
	honkSvcName := strings.TrimSpace(opts.HonkServiceName)
	if honkSvcName == "" {
		honkSvcName = DefaultHonkServiceName
	}
	warmupTarget := strings.TrimSpace(opts.WarmupTarget)
	if warmupTarget == "" {
		warmupTarget = DefaultWarmupTarget
	}
	warmupTimeout := opts.WarmupTimeout
	if warmupTimeout <= 0 {
		warmupTimeout = warmupQueryTimout
	}

	honkMgr := opts.HonkServiceMgr
	if honkMgr == nil {
		honkMgr = service.NewManager(honkSvcName)
	}
	httpClient := opts.HTTPClient
	customHTTPClient := httpClient != nil
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	runner := opts.Runner
	if runner == nil {
		runner = defaultRunner
	}
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}

	return &Manager{
		explicitEngine:      explicitEngine,
		configDir:           cfgDir,
		dataDir:             dataDir,
		binaryPath:          binPath,
		explicitBinaryPath:  explicitBin,
		systemdDir:          systemdDir,
		serviceUnit:         service.NormalizeUnit(svcName),
		explicitServiceName: explicitSvc,
		honkServiceName:     honkSvcName,
		warmupTarget:        warmupTarget,
		warmupTimeout:       warmupTimeout,
		honkServiceMgr:      honkMgr,
		httpClient:          httpClient,
		customHTTPClient:    customHTTPClient,
		run:                 runner,
		lookPath:            lookPath,
		bundleExtractor:     opts.BundleExtractor,
	}
}

func (m *Manager) activeEngine(cfg Config) string {
	if m.explicitEngine == EngineOxiDNS || m.explicitEngine == EngineMosdns {
		return m.explicitEngine
	}
	if eng := strings.ToLower(strings.TrimSpace(cfg.Engine)); eng == EngineOxiDNS || eng == EngineMosdns {
		return eng
	}
	if m.explicitBinaryPath {
		if strings.Contains(strings.ToLower(filepath.Base(m.binaryPath)), EngineOxiDNS) {
			return EngineOxiDNS
		}
		return EngineMosdns
	}
	if info, err := os.Stat(DefaultOxiDNSBinaryPath); err == nil && !info.IsDir() {
		return EngineOxiDNS
	}
	return EngineMosdns
}

func (m *Manager) binaryPathFor(engine string) string {
	if m.explicitBinaryPath {
		return m.binaryPath
	}
	if engine == EngineOxiDNS {
		return DefaultOxiDNSBinaryPath
	}
	return DefaultBinaryPath
}

func (m *Manager) serviceUnitFor(engine string) string {
	if m.explicitServiceName {
		return m.serviceUnit
	}
	if engine == EngineOxiDNS {
		return service.NormalizeUnit(DefaultOxiDNSServiceName)
	}
	return service.NormalizeUnit(DefaultServiceName)
}

func (m *Manager) yamlPathFor(engine string) string {
	if engine == EngineOxiDNS {
		return filepath.Join(m.configDir, oxidnsYAMLFilename)
	}
	return filepath.Join(m.configDir, mosdnsYAMLFilename)
}

func (m *Manager) yamlPath() string {
	return m.yamlPathFor(m.activeEngine(m.LoadConfig()))
}

func (m *Manager) statePath() string {
	return filepath.Join(m.configDir, engineStateFilename)
}

func (m *Manager) cacheDirFor(engine string) string {
	if engine == EngineOxiDNS {
		return filepath.Join(m.dataDir, "oxidns")
	}
	return filepath.Join(m.dataDir, "mosdns")
}

func (m *Manager) cacheDir() string {
	return m.cacheDirFor(m.activeEngine(m.LoadConfig()))
}

func (m *Manager) routingDAEPath() string {
	return filepath.Join(m.configDir, "config.d", daeRoutingFilename)
}

func (m *Manager) daeDNSPath() string {
	return filepath.Join(m.configDir, "config.d", daeDNSFilename)
}

func (m *Manager) daeBackupPath() string {
	return filepath.Join(m.configDir, "config.d", daeDNSBackupFilename)
}

func (m *Manager) unitPathFor(engine string) string {
	return filepath.Join(m.systemdDir, m.serviceUnitFor(engine))
}

// IsHonkLinked reports whether 40-dns.dae currently points to mosdns.
func (m *Manager) IsHonkLinked() bool {
	raw, err := os.ReadFile(m.daeDNSPath())
	if err != nil {
		return false
	}
	return IsLinkedContent(string(raw))
}

// LoadConfig returns the persisted mosdns Config if present, otherwise initializes
// defaults seeded with upstreams extracted from existing 40-dns.dae.
func (m *Manager) LoadConfig() Config {
	var cfg Config
	loaded := false
	if raw, err := os.ReadFile(m.statePath()); err == nil {
		if err := json.Unmarshal(raw, &cfg); err == nil {
			if norm, verr := cfg.NormalizeAndValidate(); verr == nil {
				cfg = norm
				loaded = true
			} else {
				// Merge over defaults if partially populated on disk.
				merged := MergeConfig(DefaultConfig(), cfg)
				if norm, verr := merged.NormalizeAndValidate(); verr == nil {
					cfg = norm
					loaded = true
				}
			}
		}
	}
	if !loaded {
		cfg = m.initDefaultConfigFromDAE()
	}
	if cfg.Mode == "" && m.detectFrontendMode(cfg) {
		cfg.Mode = ModeFrontend
	}
	return cfg
}

// detectFrontendMode inspects live oxidns.yaml / 40-dns.dae to auto-detect a
// dual-core frontend deployment when mosdns-engine.json has no explicit mode yet.
func (m *Manager) detectFrontendMode(cfg Config) bool {
	if m.activeEngine(cfg) != EngineOxiDNS {
		return false
	}
	if raw, err := os.ReadFile(m.yamlPathFor(EngineOxiDNS)); err == nil {
		s := string(raw)
		if strings.Contains(s, "tag: udp_main") && strings.Contains(s, ":53") {
			return true
		}
	}
	if raw, err := os.ReadFile(m.daeDNSPath()); err == nil {
		if IsDualCoreDAEContent(string(raw)) {
			return true
		}
	}
	return false
}

func (m *Manager) initDefaultConfigFromDAE() Config {
	cfg := DefaultConfig()
	daeContent := m.readOriginalDAEContent()
	if daeContent != "" {
		cn, remote := ParseDAEUpstreams(daeContent)
		if len(cn) > 0 {
			cfg.CNUpstreams = cn
		}
		if len(remote) > 0 {
			cfg.RemoteUpstreams = remote
		}
	}
	return cfg
}

func (m *Manager) readOriginalDAEContent() string {
	if raw, err := os.ReadFile(m.daeBackupPath()); err == nil && len(raw) > 0 {
		return string(raw)
	}
	if raw, err := os.ReadFile(m.daeDNSPath()); err == nil && len(raw) > 0 {
		s := string(raw)
		if !IsLinkedContent(s) {
			return s
		}
	}
	return ""
}

func (m *Manager) saveConfig(cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(m.statePath()), 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal mosdns config: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(m.statePath(), data, 0o644)
}

func (m *Manager) binaryInstalledFor(engine string) bool {
	info, err := os.Stat(m.binaryPathFor(engine))
	return err == nil && !info.IsDir()
}

func (m *Manager) binaryVersionFor(ctx context.Context, engine string) string {
	if !m.binaryInstalledFor(engine) {
		return ""
	}
	vctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	binPath := m.binaryPathFor(engine)
	arg := "version"
	if engine == EngineOxiDNS {
		arg = "--version"
	}
	out, err := m.run(vctx, binPath, arg)
	if err != nil && len(out) == 0 {
		return ""
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			if engine == EngineOxiDNS {
				lower := strings.ToLower(line)
				if strings.HasPrefix(lower, "oxidns ") {
					return strings.TrimSpace(line[len("oxidns "):])
				}
			}
			return line
		}
	}
	return ""
}

func (m *Manager) queryUnitActiveState(ctx context.Context, unit string) (active bool, state string) {
	if _, err := m.lookPath("systemctl"); err != nil {
		return false, "unavailable"
	}
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	out, _ := m.run(sctx, "systemctl", "show", service.NormalizeUnit(unit), "--property=ActiveState", "--no-pager")
	state = "unknown"
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && k == "ActiveState" && strings.TrimSpace(v) != "" {
			state = strings.TrimSpace(v)
			active = (state == "active")
		}
	}
	return active, state
}

func (m *Manager) queryServiceStateFor(ctx context.Context, engine string) (active bool, state string) {
	return m.queryUnitActiveState(ctx, m.serviceUnitFor(engine))
}

func (m *Manager) cacheFilesFor(engine string, cfg Config) []CacheFileInfo {
	dir := m.cacheDirFor(engine)
	names := []string{cacheCNFilename, cacheRemoteFilename}
	if engine == EngineOxiDNS && cfg.IsFrontendMode() {
		names = []string{cacheMainFilename, queryDBFilename, learnedCNFilename}
	}
	out := make([]CacheFileInfo, 0, len(names))
	for _, name := range names {
		p := filepath.Join(dir, name)
		cf := CacheFileInfo{
			Name: name,
			Path: p,
		}
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			cf.Exists = true
			cf.SizeBytes = info.Size()
			cf.ModifiedAt = info.ModTime().UTC().Format(time.RFC3339)
		}
		out = append(out, cf)
	}
	return out
}

func (m *Manager) fetchOxiDNSMetrics(ctx context.Context, apiAddr string) *EngineMetrics {
	addr := strings.TrimSpace(apiAddr)
	if addr == "" {
		addr = DefaultAPIAddr
	}
	baseURL := "http://" + strings.TrimPrefix(strings.TrimPrefix(addr, "http://"), "https://")
	baseURL = strings.TrimRight(baseURL, "/")

	mctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(mctx, http.MethodGet, baseURL+"/api/metrics", nil)
	if err != nil {
		return nil
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil
	}
	return parseOxiDNSMetrics(string(body))
}

func parseOxiDNSMetrics(raw string) *EngineMetrics {
	var m EngineMetrics
	var sawAny bool
	var queryLatCount, queryLatSum uint64
	var ipSelLatCount, ipSelLatSum uint64
	var remoteFallbackPrimary uint64

	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		spaceIdx := strings.LastIndexAny(line, " \t")
		if spaceIdx <= 0 {
			continue
		}
		metricSpec := strings.TrimSpace(line[:spaceIdx])
		valStr := strings.TrimSpace(line[spaceIdx+1:])
		valFloat, err := strconv.ParseFloat(valStr, 64)
		if err != nil || valFloat < 0 {
			continue
		}
		val := uint64(math.Round(valFloat))

		switch {
		case strings.HasPrefix(metricSpec, "cache_"):
			isCN := strings.Contains(metricSpec, `plugin_tag="cache_cn"`)
			isRemote := strings.Contains(metricSpec, `plugin_tag="cache_remote"`)
			isMain := strings.Contains(metricSpec, `plugin_tag="main_cache"`)
			if !isCN && !isRemote && !isMain {
				continue
			}
			sawAny = true
			switch {
			case strings.HasPrefix(metricSpec, "cache_lookup_total{"):
				switch {
				case isCN:
					m.CNLookups = val
				case isRemote:
					m.RemoteLookups = val
				case isMain:
					m.MainLookups = val
				}
			case strings.HasPrefix(metricSpec, "cache_hit_total{"):
				isStale := strings.Contains(metricSpec, `kind="stale"`)
				switch {
				case isCN:
					if isStale {
						m.CNStaleHits = val
					} else {
						m.CNHits = val
					}
				case isRemote:
					if isStale {
						m.RemoteStaleHits = val
					} else {
						m.RemoteHits = val
					}
				case isMain:
					if isStale {
						m.MainStaleHits = val
					} else {
						m.MainHits = val
					}
				}
			case strings.HasPrefix(metricSpec, "cache_miss_total{"):
				switch {
				case isCN:
					m.CNMisses = val
				case isRemote:
					m.RemoteMisses = val
				case isMain:
					m.MainMisses = val
				}
			case strings.HasPrefix(metricSpec, "cache_entry_count{") && isMain:
				m.MainEntries = val
			case strings.HasPrefix(metricSpec, "cache_lazy_refresh_total{") && strings.Contains(metricSpec, `result="success"`):
				m.CacheLazyRefreshes += val
			}

		case strings.HasPrefix(metricSpec, "query_total{") && strings.Contains(metricSpec, `plugin_tag="metrics"`):
			sawAny = true
			m.QueryTotal = val
		case strings.HasPrefix(metricSpec, "query_error_total{") && strings.Contains(metricSpec, `plugin_tag="metrics"`):
			sawAny = true
			m.QueryErrors = val
		case strings.HasPrefix(metricSpec, "query_latency_count{") && strings.Contains(metricSpec, `plugin_tag="metrics"`):
			queryLatCount = val
		case strings.HasPrefix(metricSpec, "query_latency_sum_ms{") && strings.Contains(metricSpec, `plugin_tag="metrics"`):
			queryLatSum = val

		case strings.HasPrefix(metricSpec, "blackhole_block_total{"):
			if strings.Contains(metricSpec, `plugin_tag="block_ads"`) {
				sawAny = true
				m.AdblockHits = val
			} else if strings.Contains(metricSpec, `plugin_tag="block_nodata"`) {
				sawAny = true
				m.NodataHits = val
			}

		case strings.HasPrefix(metricSpec, "ip_selector_probe_total{") && strings.Contains(metricSpec, `plugin_tag="cn_ip_selector"`):
			sawAny = true
			m.IPSelectorProbes += val
		case strings.HasPrefix(metricSpec, "ip_selector_selected_total{") && strings.Contains(metricSpec, `plugin_tag="cn_ip_selector"`):
			sawAny = true
			m.IPSelectorSelected += val
		case strings.HasPrefix(metricSpec, "ip_selector_cache_entries{") && strings.Contains(metricSpec, `plugin_tag="cn_ip_selector"`):
			sawAny = true
			m.IPSelectorCacheEntries = val
		case strings.HasPrefix(metricSpec, "ip_selector_probe_latency_count{") && strings.Contains(metricSpec, `plugin_tag="cn_ip_selector"`):
			ipSelLatCount += val
		case strings.HasPrefix(metricSpec, "ip_selector_probe_latency_sum_ms{") && strings.Contains(metricSpec, `plugin_tag="cn_ip_selector"`):
			ipSelLatSum += val

		case strings.HasPrefix(metricSpec, "fallback_primary_total{"):
			if strings.Contains(metricSpec, `plugin_tag="fallback_cn"`) {
				sawAny = true
				m.CNGuardChecks = val
			} else if strings.Contains(metricSpec, `plugin_tag="forward_remote"`) {
				sawAny = true
				remoteFallbackPrimary = val
			}

		case strings.HasPrefix(metricSpec, "fallback_secondary_total{"):
			if strings.Contains(metricSpec, `plugin_tag="fallback_cn"`) {
				sawAny = true
				m.CNGuardRescues = val
			}

		case strings.HasPrefix(metricSpec, "forward_query_total{"):
			if strings.Contains(metricSpec, `plugin_tag="forward_cn"`) {
				sawAny = true
				m.ForwardCNQueries = val
			} else if strings.Contains(metricSpec, `plugin_tag="forward_remote"`) ||
				strings.Contains(metricSpec, `plugin_tag="forward_remote_primary"`) ||
				strings.Contains(metricSpec, `plugin_tag="forward_remote_backup"`) {
				sawAny = true
				m.ForwardRemoteQueries += val
			}

		case strings.HasPrefix(metricSpec, "http_request_dispatch_total{") && strings.Contains(metricSpec, `plugin_tag="push_honk_projection"`):
			sawAny = true
			m.ProjectionDispatched = val
		case strings.HasPrefix(metricSpec, "http_request_error_total{") && strings.Contains(metricSpec, `plugin_tag="push_honk_projection"`):
			sawAny = true
			m.ProjectionErrors = val
		}
	}
	if remoteFallbackPrimary > 0 {
		// In always_standby dual-upstream mode, primary and backup both increment
		// forward_query_total per query; fallback_primary_total{forward_remote}
		// reflects exact logical remote DoH query count without double counting.
		m.ForwardRemoteQueries = remoteFallbackPrimary
	}
	if !sawAny {
		return nil
	}
	m.TotalLookups = m.CNLookups + m.RemoteLookups + m.MainLookups
	m.TotalHits = m.CNHits + m.CNStaleHits + m.RemoteHits + m.RemoteStaleHits + m.MainHits + m.MainStaleHits
	if m.TotalLookups > 0 {
		m.HitRatePct = math.Round((float64(m.TotalHits)*1000.0)/float64(m.TotalLookups)) / 10.0
	}
	if queryLatCount > 0 {
		m.AvgLatencyMs = math.Round((float64(queryLatSum)*10.0)/float64(queryLatCount)) / 10.0
	}
	if ipSelLatCount > 0 {
		m.IPSelectorAvgProbeMs = math.Round((float64(ipSelLatSum)*10.0)/float64(ipSelLatCount)) / 10.0
	}
	return &m
}

var reMuxWarmCarriers = regexp.MustCompile(`(?m)^\s*mux_warm_carriers\s*:\s*(\d+)`)

func (m *Manager) readMuxWarmCarriers() int {
	raw, err := os.ReadFile(filepath.Join(m.configDir, "config.dae"))
	if err != nil {
		return 0
	}
	match := reMuxWarmCarriers.FindSubmatch(raw)
	if len(match) < 2 {
		return 0
	}
	n, err := strconv.Atoi(string(match[1]))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (m *Manager) fetchProjectionBridgeStats(ctx context.Context, listen string) *ProjectionBridgeStats {
	addr := strings.TrimSpace(listen)
	if addr == "" {
		return nil
	}
	st := &ProjectionBridgeStats{Listen: addr}
	baseURL := "http://" + strings.TrimPrefix(strings.TrimPrefix(addr, "http://"), "https://")
	baseURL = strings.TrimRight(baseURL, "/")

	pctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, http.MethodGet, baseURL+"/stats", nil)
	if err != nil {
		return st
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return st
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return st
	}
	var payload struct {
		Requests      uint64 `json:"requests"`
		InjectedIPs   uint64 `json:"injected_ips"`
		SeededDomains uint64 `json:"seeded_domains"`
		SeededIPs     uint64 `json:"seeded_ips"`
		Errors        uint64 `json:"errors"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&payload); err != nil {
		return st
	}
	st.Active = true
	st.Requests = payload.Requests
	st.InjectedIPs = payload.InjectedIPs
	st.SeededDomains = payload.SeededDomains
	st.SeededIPs = payload.SeededIPs
	st.Errors = payload.Errors
	return st
}

func (m *Manager) dualCoreStatusLocked(ctx context.Context, cfg Config) *DualCoreStatus {
	redirActive, redirState := m.queryUnitActiveState(ctx, DefaultDNSRedirectService)
	dir := m.cacheDirFor(EngineOxiDNS)
	var dbSize int64
	if info, err := os.Stat(filepath.Join(dir, queryDBFilename)); err == nil && !info.IsDir() {
		dbSize = info.Size()
	}
	subs, subEnabled, subRules := inspectAdblockSubscriptions(dir, cfg)
	return &DualCoreStatus{
		Mode:                 ModeFrontend,
		ListenAddr:           cfg.EffectiveListenAddr(),
		DNSRedirectActive:    redirActive,
		DNSRedirectState:     redirState,
		MuxWarmCarriers:      m.readMuxWarmCarriers(),
		ProjectionBridge:     m.fetchProjectionBridgeStats(ctx, cfg.EffectiveProjectionListen()),
		LearnedCNCount:       countActiveRuleLinesFile(filepath.Join(dir, learnedCNFilename)),
		AdguardCustomCount:   countActiveRuleLinesFile(filepath.Join(dir, adguardCustomFilename)),
		CustomAllowCount:     countActiveRuleLinesFile(filepath.Join(dir, customAllowFilename)),
		AdblockSubEnabled:    subEnabled,
		AdblockSubRules:      subRules,
		AdblockSubscriptions: subs,
		QueryDBSizeBytes:     dbSize,
	}
}

// Status returns the current status of the configured DNS backend engine.
func (m *Manager) Status(ctx context.Context) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked(ctx)
}

func (m *Manager) statusLocked(ctx context.Context) Status {
	cfg := m.LoadConfig()
	engine := m.activeEngine(cfg)
	installed := m.binaryInstalledFor(engine)
	version := ""
	if installed {
		version = m.binaryVersionFor(ctx, engine)
	}
	active, state := m.queryServiceStateFor(ctx, engine)
	linked := m.IsHonkLinked()

	var metrics *EngineMetrics
	if engine == EngineOxiDNS && active {
		metrics = m.fetchOxiDNSMetrics(ctx, cfg.APIAddr)
	}

	var dualCore *DualCoreStatus
	if engine == EngineOxiDNS && cfg.IsFrontendMode() {
		dualCore = m.dualCoreStatusLocked(ctx, cfg)
	}

	return Status{
		Engine:         engine,
		ServiceUnit:    m.serviceUnitFor(engine),
		YAMLPath:       m.yamlPathFor(engine),
		Enabled:        active && linked,
		Installed:      installed,
		BinaryPath:     m.binaryPathFor(engine),
		Version:        version,
		ServiceActive:  active,
		ServiceState:   state,
		HonkLinked:     linked,
		Config:         cfg,
		CNIP:           m.cnIPStatusFor(cfg, engine),
		CacheFiles:     m.cacheFilesFor(engine, cfg),
		Metrics:        metrics,
		DualCore:       dualCore,
		AvailablePacks: AvailableWarmupPacks(),
	}
}

func (m *Manager) ensureBinaryFor(engine string) error {
	if m.binaryInstalledFor(engine) {
		return nil
	}

	binPath := m.binaryPathFor(engine)
	opts := bundle.ExtractOptions{
		ConfigDir: m.configDir,
		DataDir:   m.dataDir,
		BinDir:    filepath.Dir(binPath),
	}

	var extractErr error
	if m.bundleExtractor != nil {
		_, extractErr = m.bundleExtractor(opts)
	} else if engine == EngineOxiDNS && bundle.HasAsset("oxidns") {
		_, extractErr = bundle.ExtractAsset("oxidns", opts)
	} else if engine == EngineMosdns && bundle.HasAsset("mosdns") {
		_, extractErr = bundle.ExtractAsset("mosdns", opts)
	}

	if m.binaryInstalledFor(engine) {
		return nil
	}
	if extractErr != nil {
		return fmt.Errorf("%w at %s (extract failed: %v)", ErrBinaryNotFound, binPath, extractErr)
	}
	return fmt.Errorf("%w at %s", ErrBinaryNotFound, binPath)
}

func (m *Manager) migrateCNIPIfNeeded(engine string) {
	if engine != EngineOxiDNS {
		return
	}
	dst := filepath.Join(m.cacheDirFor(EngineOxiDNS), cnIPFilename)
	if info, err := os.Stat(dst); err == nil && !info.IsDir() && info.Size() > 0 {
		return
	}
	src := filepath.Join(m.cacheDirFor(EngineMosdns), cnIPFilename)
	data, err := os.ReadFile(src)
	if err != nil || len(data) == 0 {
		return
	}
	_ = writeFileAtomic(dst, data, 0o644)
}

func (m *Manager) ensureFrontendSupportFiles(cacheDir string, cfg Config) error {
	defaults := []struct {
		name    string
		content string
	}{
		{
			name:    adguardCustomFilename,
			content: "! Custom AdGuard rules for OxiDNS (supports ||domain^ block and @@||domain^ allow)\n",
		},
		{
			name:    customAllowFilename,
			content: "# Whitelisted domains bypassed before adblock (mosdns/oxidns domain_set syntax)\n",
		},
		{
			name:    learnedCNFilename,
			content: "",
		},
	}
	for _, f := range defaults {
		p := filepath.Join(cacheDir, f.name)
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if werr := writeFileAtomic(p, []byte(f.content), 0o644); werr != nil {
				return fmt.Errorf("create %s: %w", f.name, werr)
			}
		}
	}
	if cfg.AdblockEnabledBool() {
		subDir := filepath.Join(cacheDir, adblockSubDirName)
		for _, sub := range cfg.EffectiveAdblockSubscriptions() {
			if !sub.Enabled {
				continue
			}
			if err := os.MkdirAll(subDir, 0o755); err != nil {
				return fmt.Errorf("create %s dir: %w", adblockSubDirName, err)
			}
			p := filepath.Join(subDir, sub.ID+".txt")
			if _, err := os.Stat(p); os.IsNotExist(err) {
				stub := fmt.Sprintf("! Pending OxiDNS download for %s (%s)\n", sub.Name, sub.URL)
				if werr := writeFileAtomic(p, []byte(stub), 0o644); werr != nil {
					return fmt.Errorf("create adblock stub %s: %w", sub.ID, werr)
				}
			}
		}
	}
	return nil
}

func (m *Manager) runtimeConfigFor(engine string, cfg Config) Config {
	rcfg := cfg.Clone()
	if engine == EngineOxiDNS && rcfg.IsFrontendMode() {
		rcfg.ZeroNodeDomestic = !HasConfiguredProxyTargets(m.configDir) ||
			m.circuitBreakerDirect ||
			m.proxySuspended ||
			IsRoutingExplicitAllDirect(m.configDir)
	}
	return rcfg
}

// CircuitBreakerDirect reports whether all-nodes-down circuit-breaker domestic
// clean-DNS fallback is currently active.
func (m *Manager) CircuitBreakerDirect() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.circuitBreakerDirect
}

// ProxySuspended reports whether the proxy data plane is currently suspended
// (forcing OxiDNS to resolve via clean domestic DNS while direct-only).
func (m *Manager) ProxySuspended() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.proxySuspended
}

// SetCircuitBreakerDirect switches OxiDNS into temporary domestic clean-DNS
// fallback (when direct == true because all proxy nodes are down) or restores
// dual-core anti-pollution (when direct == false as soon as >=1 node recovers).
func (m *Manager) SetCircuitBreakerDirect(direct bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.circuitBreakerDirect == direct {
		return nil
	}
	m.circuitBreakerDirect = direct
	return m.reconcileTransientDirectDNSLocked()
}

// SetProxySuspended aligns OxiDNS with the user's proxy_engine master switch:
// when honk-core is suspended (all traffic direct), OxiDNS switches to domestic
// clean-DNS fallback so blocked overseas DoH never times out on direct WAN.
func (m *Manager) SetProxySuspended(suspended bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.proxySuspended == suspended {
		return nil
	}
	m.proxySuspended = suspended
	return m.reconcileTransientDirectDNSLocked()
}

func (m *Manager) reconcileTransientDirectDNSLocked() error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	cfg := m.LoadConfig()
	engine := m.activeEngine(cfg)
	if engine != EngineOxiDNS || (!m.IsHonkLinked() && !m.detectFrontendMode(cfg)) {
		return nil
	}

	yamlPath := m.yamlPathFor(engine)
	cacheDir := m.cacheDirFor(engine)
	rcfg := m.runtimeConfigFor(engine, cfg)
	bypassExps := mergeCustomDoHBypassExps(ExtractCNGuardBypassExps(m.configDir), rcfg.CNUpstreams, rcfg.RemoteUpstreams)
	desiredYAML := RenderEngineYAMLWithBypass(rcfg, cacheDir, engine, bypassExps)
	if !m.transientRestartPending {
		if curBytes, rerr := os.ReadFile(yamlPath); rerr == nil && string(curBytes) == desiredYAML {
			return nil
		}
	}
	if err := m.writeAndValidateYAML(ctx, engine, cfg); err != nil {
		m.transientRestartPending = true
		return err
	}
	active, state := m.queryServiceStateFor(ctx, engine)
	runningOrStarting := active || state == "activating" || state == "reloading"
	if runningOrStarting {
		unit := m.serviceUnitFor(engine)
		restoringAntiPollution := !m.circuitBreakerDirect && !m.proxySuspended
		// Prefer OxiDNS native POST /api/reload (serialized AppController with automatic
		// rollback on invalid config) to avoid systemd restart timeout drift.
		if active && m.reloadOxiDNSViaAPI(ctx, cfg.APIAddr, cacheDir, restoringAntiPollution) == nil {
			m.transientRestartPending = false
			return nil
		}
		if restoringAntiPollution {
			// Stop before deleting main_cache.dump so OxiDNS does not flush
			// domestic/GFW-poisoned entries back to disk on graceful shutdown.
			if _, err := m.runSystemctl(ctx, "stop", unit); err != nil {
				m.transientRestartPending = true
				return err
			}
			_ = os.Remove(filepath.Join(cacheDir, cacheMainFilename))
			if _, err := m.runSystemctl(ctx, "start", unit); err != nil {
				m.transientRestartPending = true
				return err
			}
		} else {
			if _, err := m.runSystemctl(ctx, "restart", unit); err != nil {
				m.transientRestartPending = true
				return err
			}
		}
	}
	m.transientRestartPending = false
	return nil
}

// reloadOxiDNSViaAPI triggers OxiDNS's native POST /api/reload and waits for
// /api/reload/status to reach "ok". When flushCache is true (restoring anti-pollution
// after temporary domestic DNS mode), it removes the on-disk dump and flushes main_cache.
func (m *Manager) reloadOxiDNSViaAPI(ctx context.Context, apiAddr, cacheDir string, flushCache bool) error {
	addr := strings.TrimSpace(apiAddr)
	if addr == "" {
		addr = DefaultAPIAddr
	}
	baseURL := "http://" + strings.TrimPrefix(strings.TrimPrefix(addr, "http://"), "https://")
	baseURL = strings.TrimRight(baseURL, "/")
	if baseURL == "http://" {
		return fmt.Errorf("oxidns api address empty")
	}
	if flushCache && cacheDir != "" {
		_ = os.Remove(filepath.Join(cacheDir, cacheMainFilename))
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, baseURL+"/api/reload", nil)
	if err != nil {
		cancel()
		return err
	}
	resp, err := m.httpClient.Do(req)
	cancel()
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusConflict {
		return fmt.Errorf("oxidns /api/reload returned HTTP %d", resp.StatusCode)
	}

	// Poll /api/reload/status until reload finishes cleanly or fails.
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(400 * time.Millisecond):
		}
		sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
		sreq, serr := http.NewRequestWithContext(sctx, http.MethodGet, baseURL+"/api/reload/status", nil)
		if serr != nil {
			scancel()
			continue
		}
		sresp, serr := m.httpClient.Do(sreq)
		scancel()
		if serr != nil {
			// Reload briefly restarts the API listener during rebuild; keep polling.
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(sresp.Body, 4096))
		_ = sresp.Body.Close()
		var st struct {
			Status     string `json:"status"`
			InProgress bool   `json:"in_progress"`
			Pending    bool   `json:"pending"`
			LastError  string `json:"last_error"`
		}
		if json.Unmarshal(body, &st) != nil {
			continue
		}
		if st.InProgress || st.Pending || st.Status == "pending" || st.Status == "in_progress" {
			continue
		}
		if st.Status == "failed" {
			return fmt.Errorf("oxidns reload failed: %s", st.LastError)
		}
		if st.Status == "ok" || st.Status == "idle" {
			if flushCache {
				fctx, fcancel := context.WithTimeout(ctx, 5*time.Second)
				if freq, ferr := http.NewRequestWithContext(fctx, http.MethodPost, baseURL+"/api/plugins/main_cache/flush", nil); ferr == nil {
					if fresp, fdoErr := m.httpClient.Do(freq); fdoErr == nil {
						_, _ = io.Copy(io.Discard, io.LimitReader(fresp.Body, 1024))
						_ = fresp.Body.Close()
					}
				}
				fcancel()
			}
			return nil
		}
	}
	return fmt.Errorf("oxidns /api/reload status poll timed out")
}

func (m *Manager) writeAndValidateYAML(ctx context.Context, engine string, cfg Config) error {
	cacheDir := m.cacheDirFor(engine)
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return fmt.Errorf("create %s cache dir: %w", engine, err)
	}
	if engine == EngineOxiDNS && cfg.IsFrontendMode() {
		if err := m.ensureFrontendSupportFiles(cacheDir, cfg); err != nil {
			return err
		}
	}
	rcfg := m.runtimeConfigFor(engine, cfg)
	bypassExps := mergeCustomDoHBypassExps(ExtractCNGuardBypassExps(m.configDir), rcfg.CNUpstreams, rcfg.RemoteUpstreams)
	yamlContent := RenderEngineYAMLWithBypass(rcfg, cacheDir, engine, bypassExps)
	yamlPath := m.yamlPathFor(engine)

	if engine == EngineOxiDNS && m.binaryInstalledFor(engine) {
		if err := os.MkdirAll(filepath.Dir(yamlPath), 0o755); err != nil {
			return fmt.Errorf("create config dir: %w", err)
		}
		tmp, err := os.CreateTemp(filepath.Dir(yamlPath), ".oxidns-check-*.yaml")
		if err != nil {
			return fmt.Errorf("create oxidns check temp file: %w", err)
		}
		tmpPath := tmp.Name()
		defer func() { _ = os.Remove(tmpPath) }()
		if _, err := tmp.WriteString(yamlContent); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("write oxidns check temp file: %w", err)
		}
		if err := tmp.Close(); err != nil {
			return fmt.Errorf("close oxidns check temp file: %w", err)
		}

		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		out, checkErr := m.run(cctx, m.binaryPathFor(engine), "check", "-c", tmpPath, "-d", cacheDir)
		cancel()
		if checkErr != nil {
			detail := strings.TrimSpace(string(out))
			if detail != "" {
				return fmt.Errorf("oxidns check failed: %w: %s", checkErr, detail)
			}
			return fmt.Errorf("oxidns check failed: %w", checkErr)
		}
	}

	if err := writeFileAtomic(yamlPath, []byte(yamlContent), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(yamlPath), err)
	}
	return nil
}

func (m *Manager) runSystemctl(ctx context.Context, args ...string) (string, error) {
	if _, err := m.lookPath("systemctl"); err != nil {
		return "", service.ErrSystemctlUnavailable
	}
	sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	out, err := m.run(sctx, "systemctl", args...)
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text != "" {
			return text, fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, text)
		}
		return text, fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return text, nil
}

func (m *Manager) detectPrimaryLANInterface() string {
	raw, err := os.ReadFile(filepath.Join(m.configDir, "config.dae"))
	if err == nil {
		re := regexp.MustCompile(`(?m)^\s*lan_interface\s*:\s*([^\n#]+)`)
		if match := re.FindSubmatch(raw); len(match) == 2 {
			for _, part := range strings.Split(string(match[1]), ",") {
				iface := strings.Trim(strings.TrimSpace(part), `"'`)
				if iface != "" && iface != "wt0" && iface != "auto" {
					return iface
				}
			}
		}
	}
	if detected := strings.TrimSpace(doctor.DetectPrimaryLANInterface()); detected != "" {
		return detected
	}
	return "eth0"
}

// DetectPrimaryLANInterface resolves the primary LAN interface from config.dae
// or host interface inspection, falling back to "eth0".
func (m *Manager) DetectPrimaryLANInterface() string {
	return m.detectPrimaryLANInterface()
}

// RenderDNSRedirectNft renders the table ip honk_dns_redirect ruleset for iface.
func RenderDNSRedirectNft(iface string) string {
	trimmed := strings.TrimSpace(iface)
	if trimmed == "" {
		trimmed = "eth0"
	}
	return fmt.Sprintf("table ip honk_dns_redirect {\n    chain prerouting {\n        type nat hook prerouting priority dstnat; policy accept;\n        iifname %q fib daddr type != local meta l4proto { udp, tcp } th dport 53 counter redirect to :53\n    }\n}\n", trimmed)
}

func (m *Manager) ensureDNSRedirect(ctx context.Context) {
	_, _ = m.EnsureDNSRedirectLocked(ctx, false)
}

// EnsureDNSRedirect reconciles dns-redirect.nft and honk-dns-redirect.service,
// re-applying the nftables ruleset if drifted or if forceReload is true.
func (m *Manager) EnsureDNSRedirect(ctx context.Context, forceReload bool) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.EnsureDNSRedirectLocked(ctx, forceReload)
}

// EnsureDNSRedirectLocked reconciles dns-redirect.nft while caller holds m.mu.
func (m *Manager) EnsureDNSRedirectLocked(ctx context.Context, forceReload bool) (bool, error) {
	nftPath := filepath.Join(m.configDir, "dns-redirect.nft")
	iface := m.detectPrimaryLANInterface()
	desiredNft := RenderDNSRedirectNft(iface)
	nftChanged := false

	curNft, err := os.ReadFile(nftPath)
	if err != nil || string(curNft) != desiredNft {
		if mkErr := os.MkdirAll(m.configDir, 0o755); mkErr != nil {
			return false, mkErr
		}
		if werr := writeFileAtomic(nftPath, []byte(desiredNft), 0o644); werr != nil {
			return false, werr
		}
		nftChanged = true
	}

	redirUnit := service.NormalizeUnit(DefaultDNSRedirectService)
	unitPath := filepath.Join(m.systemdDir, redirUnit)
	unitChanged := false
	if _, err := os.Stat(unitPath); os.IsNotExist(err) {
		nftSlash := filepath.ToSlash(nftPath)
		unitContent := fmt.Sprintf("[Unit]\nDescription=Redirect hardcoded LAN port-53 DNS to local OxiDNS (independent of honk-core)\nAfter=network-online.target honk-oxidns.service\nWants=network-online.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/sh -c 'nft delete table ip honk_dns_redirect 2>/dev/null || true; nft -f %s'\nExecStop=/bin/sh -c 'nft delete table ip honk_dns_redirect 2>/dev/null || true'\n\n[Install]\nWantedBy=multi-user.target\n", nftSlash)
		_ = os.MkdirAll(m.systemdDir, 0o755)
		if werr := writeFileAtomic(unitPath, []byte(unitContent), 0o644); werr == nil {
			_, _ = m.runSystemctl(ctx, "daemon-reload")
			unitChanged = true
		}
	}

	if forceReload || nftChanged {
		if _, err := m.lookPath("nft"); err == nil {
			nctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, _ = m.run(nctx, "nft", "delete", "table", "ip", "honk_dns_redirect")
			_, nerr := m.run(nctx, "nft", "-f", nftPath)
			cancel()
			if nerr == nil {
				_, _ = m.runSystemctl(ctx, "enable", "--now", redirUnit)
				return true, nil
			}
		}
		if _, rerr := m.runSystemctl(ctx, "restart", redirUnit); rerr == nil {
			_, _ = m.runSystemctl(ctx, "enable", "--now", redirUnit)
			return true, nil
		}
	}

	if unitChanged {
		_, _ = m.runSystemctl(ctx, "enable", "--now", redirUnit)
		return true, nil
	}
	if active, state := m.queryUnitActiveState(ctx, DefaultDNSRedirectService); !active && state != "unavailable" {
		_, _ = m.runSystemctl(ctx, "enable", "--now", redirUnit)
		return true, nil
	}
	return false, nil
}

func (m *Manager) reloadHonkCore(ctx context.Context) error {
	if m.honkServiceMgr == nil {
		return nil
	}
	if _, err := m.honkServiceMgr.Do(ctx, "reload"); err == nil {
		return nil
	}
	if _, err := m.honkServiceMgr.Do(ctx, "restart"); err != nil {
		return fmt.Errorf("reload/restart %s failed: %w", m.honkServiceName, err)
	}
	return nil
}

func validateNonNegativeOverride(c Config) error {
	if c.CNPort < 0 {
		return fmt.Errorf("%w: cn_port must be positive", ErrInvalidConfig)
	}
	if c.RemotePort < 0 {
		return fmt.Errorf("%w: remote_port must be positive", ErrInvalidConfig)
	}
	if c.CacheSizeCN < 0 {
		return fmt.Errorf("%w: cache_size_cn must be positive", ErrInvalidConfig)
	}
	if c.CacheSizeRemote < 0 {
		return fmt.Errorf("%w: cache_size_remote must be positive", ErrInvalidConfig)
	}
	if c.CacheSizeMain < 0 {
		return fmt.Errorf("%w: cache_size_main must be positive", ErrInvalidConfig)
	}
	if c.LazyCacheTTL < 0 {
		return fmt.Errorf("%w: lazy_cache_ttl must be non-negative", ErrInvalidConfig)
	}
	if c.QueryRetentionDays < 0 {
		return fmt.Errorf("%w: query_retention_days must be positive", ErrInvalidConfig)
	}
	return nil
}

// Enable installs/extracts the DNS engine if needed, generates its YAML config
// and systemd unit, validates config (for OxiDNS), starts the service, backs up
// and rewrites 40-dns.dae, injects the loop-prevention bypass rule into
// 30-routing.dae (if present), and reloads honk-core.
func (m *Manager) Enable(ctx context.Context, override *Config) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// 1. Load existing config or seed defaults from 40-dns.dae, merge override, and resolve engine.
	cfg := m.LoadConfig()
	if override != nil {
		if err := validateNonNegativeOverride(*override); err != nil {
			return m.statusLocked(ctx), err
		}
		cfg = MergeConfig(cfg, *override)
	}
	cfg, err := cfg.NormalizeAndValidate()
	if err != nil {
		return m.statusLocked(ctx), err
	}
	engine := m.activeEngine(cfg)
	if cfg.Engine == "" && engine == EngineOxiDNS {
		cfg.Engine = EngineOxiDNS
	}

	// 2. Ensure engine binary exists (extract from embedded bundle if needed for mosdns).
	if err := m.ensureBinaryFor(engine); err != nil {
		return m.statusLocked(ctx), err
	}

	if err := m.saveConfig(cfg); err != nil {
		return m.statusLocked(ctx), err
	}

	// 3. Migrate cn_ip.txt if switching to OxiDNS, ensure cache dir, validate & write YAML.
	m.migrateCNIPIfNeeded(engine)
	if err := m.writeAndValidateYAML(ctx, engine, cfg); err != nil {
		return m.statusLocked(ctx), err
	}

	// 4. Write systemd unit, daemon-reload, and start/restart the active engine service.
	svcUnit := m.serviceUnitFor(engine)
	if err := os.MkdirAll(m.systemdDir, 0o755); err != nil {
		return m.statusLocked(ctx), fmt.Errorf("create systemd dir: %w", err)
	}
	unitContent := RenderEngineSystemdUnit(engine, m.binaryPathFor(engine), m.yamlPathFor(engine), m.cacheDirFor(engine))
	if err := writeFileAtomic(m.unitPathFor(engine), []byte(unitContent), 0o644); err != nil {
		return m.statusLocked(ctx), fmt.Errorf("write systemd unit: %w", err)
	}
	if _, err := m.runSystemctl(ctx, "daemon-reload"); err != nil {
		return m.statusLocked(ctx), err
	}
	wasActive, _ := m.queryServiceStateFor(ctx, engine)
	if wasActive {
		if _, err := m.runSystemctl(ctx, "enable", svcUnit); err != nil {
			return m.statusLocked(ctx), err
		}
		if _, err := m.runSystemctl(ctx, "restart", svcUnit); err != nil {
			return m.statusLocked(ctx), err
		}
	} else {
		if _, err := m.runSystemctl(ctx, "enable", "--now", svcUnit); err != nil {
			return m.statusLocked(ctx), err
		}
	}

	daePath := m.daeDNSPath()
	backupPath := m.daeBackupPath()
	var (
		origExisted   bool
		origBytes     []byte
		daeMode       = os.FileMode(0o600)
		backupCreated bool
		daeWritten    bool
		bypassWritten bool
	)

	rollback := func() {
		if bypassWritten {
			_ = m.removeRoutingBypass(engine)
		}
		if daeWritten {
			if origExisted {
				_ = writeFileAtomic(daePath, origBytes, daeMode)
			} else {
				_ = os.Remove(daePath)
			}
		}
		if backupCreated {
			_ = os.Remove(backupPath)
		}
		if !wasActive {
			_, _ = m.runSystemctl(ctx, "disable", "--now", svcUnit)
		}
	}

	// 5. Backup 40-dns.dae -> 40-dns.dae.pre-mosdns if backup doesn't exist and not already linked.
	var readErr error
	origBytes, readErr = os.ReadFile(daePath)
	origContent := ""
	if readErr == nil {
		origExisted = true
		origContent = string(origBytes)
		if info, serr := os.Stat(daePath); serr == nil {
			daeMode = info.Mode().Perm()
		}
		if _, berr := os.Stat(backupPath); os.IsNotExist(berr) && !IsLinkedContent(origContent) {
			if err := writeFileAtomic(backupPath, origBytes, daeMode); err != nil {
				rollback()
				return m.statusLocked(ctx), fmt.Errorf("backup 40-dns.dae: %w", err)
			}
			backupCreated = true
		}
	} else if !os.IsNotExist(readErr) {
		rollback()
		return m.statusLocked(ctx), fmt.Errorf("read 40-dns.dae: %w", readErr)
	}

	// 6. Rewrite 40-dns.dae to point to mosdns_cn / mosdns_remote (or local_oxidns in dual-core frontend mode).
	if err := os.MkdirAll(filepath.Dir(daePath), 0o755); err != nil {
		rollback()
		return m.statusLocked(ctx), fmt.Errorf("create config.d dir: %w", err)
	}
	var rewritten string
	if engine == EngineOxiDNS && cfg.IsFrontendMode() {
		rewritten = RenderDualCoreDAE()
	} else {
		rewritten = RewriteDAEForMosdns(origContent, cfg.CNPort, cfg.RemotePort)
	}
	if err := writeFileAtomic(daePath, []byte(rewritten), daeMode); err != nil {
		rollback()
		return m.statusLocked(ctx), fmt.Errorf("write 40-dns.dae: %w", err)
	}
	daeWritten = true

	// 7. Inject engine loop-prevention bypass rule into 30-routing.dae if present.
	if err := m.ensureRoutingBypass(engine); err != nil {
		rollback()
		return m.statusLocked(ctx), err
	}
	bypassWritten = true

	// 7b. In dual-core frontend mode, ensure LAN :53 nftables redirect unit is provisioned & active.
	if engine == EngineOxiDNS && cfg.IsFrontendMode() {
		m.ensureDNSRedirect(ctx)
	}

	// 8. Reload/restart honk-core.
	if err := m.reloadHonkCore(ctx); err != nil {
		rollback()
		return m.statusLocked(ctx), err
	}

	return m.statusLocked(ctx), nil
}

// Disable restores 40-dns.dae from backup (if present), stops and disables
// the active DNS engine service, removes managed bypass rules from
// 30-routing.dae (if present), and reloads honk-core.
func (m *Manager) Disable(ctx context.Context) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg := m.LoadConfig()
	engine := m.activeEngine(cfg)
	svcUnit := m.serviceUnitFor(engine)

	// 1. Restore 40-dns.dae.pre-mosdns -> 40-dns.dae if backup exists.
	backupPath := m.daeBackupPath()
	daePath := m.daeDNSPath()
	if backupBytes, err := os.ReadFile(backupPath); err == nil {
		mode := os.FileMode(0o600)
		if info, serr := os.Stat(backupPath); serr == nil {
			mode = info.Mode().Perm()
		}
		if err := os.MkdirAll(filepath.Dir(daePath), 0o755); err != nil {
			return m.statusLocked(ctx), fmt.Errorf("create config.d dir: %w", err)
		}
		if err := writeFileAtomic(daePath, backupBytes, mode); err != nil {
			return m.statusLocked(ctx), fmt.Errorf("restore 40-dns.dae: %w", err)
		}
		if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
			return m.statusLocked(ctx), fmt.Errorf("remove 40-dns.dae backup: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return m.statusLocked(ctx), fmt.Errorf("read 40-dns.dae backup: %w", err)
	}

	// 2. Stop & disable the active DNS engine service (and LAN :53 redirect in dual-core mode).
	if engine == EngineOxiDNS && cfg.IsFrontendMode() {
		_, _ = m.runSystemctl(ctx, "disable", "--now", service.NormalizeUnit(DefaultDNSRedirectService))
	}
	if out, err := m.runSystemctl(ctx, "disable", "--now", svcUnit); err != nil {
		lout := strings.ToLower(out + " " + err.Error())
		if !strings.Contains(lout, "does not exist") &&
			!strings.Contains(lout, "not loaded") &&
			!strings.Contains(lout, "not-found") {
			return m.statusLocked(ctx), err
		}
	}

	// 3. Remove managed bypass rules from 30-routing.dae if present.
	if err := m.removeRoutingBypass(""); err != nil {
		return m.statusLocked(ctx), err
	}

	// 4. Reload/restart honk-core.
	if err := m.reloadHonkCore(ctx); err != nil {
		return m.statusLocked(ctx), err
	}

	return m.statusLocked(ctx), nil
}

func (m *Manager) ensureRoutingBypass(engine string) error {
	routingPath := m.routingDAEPath()
	raw, err := os.ReadFile(routingPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read 30-routing.dae: %w", err)
	}
	updated, changed := EnsureRoutingBypassForEngine(string(raw), engine)
	if !changed {
		return nil
	}
	mode := os.FileMode(0o600)
	if info, serr := os.Stat(routingPath); serr == nil {
		mode = info.Mode().Perm()
	}
	if err := writeFileAtomic(routingPath, []byte(updated), mode); err != nil {
		return fmt.Errorf("write 30-routing.dae: %w", err)
	}
	return nil
}

func (m *Manager) removeRoutingBypass(engine string) error {
	routingPath := m.routingDAEPath()
	raw, err := os.ReadFile(routingPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read 30-routing.dae: %w", err)
	}
	updated, changed := RemoveRoutingBypassForEngine(string(raw), engine)
	if !changed {
		return nil
	}
	mode := os.FileMode(0o600)
	if info, serr := os.Stat(routingPath); serr == nil {
		mode = info.Mode().Perm()
	}
	if err := writeFileAtomic(routingPath, []byte(updated), mode); err != nil {
		return fmt.Errorf("write 30-routing.dae: %w", err)
	}
	return nil
}

// UpdateConfig validates and persists new DNS engine settings, regenerates
// mosdns.yaml or oxidns.yaml (with pre-restart `oxidns check` validation),
// restarts the engine service if active, and updates 40-dns.dae + reloads
// honk-core if linked and listen ports changed.
func (m *Manager) UpdateConfig(ctx context.Context, incoming Config) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := validateNonNegativeOverride(incoming); err != nil {
		return m.statusLocked(ctx), err
	}

	prev := m.LoadConfig()
	merged := MergeConfig(prev, incoming)
	cfg, err := merged.NormalizeAndValidate()
	if err != nil {
		return m.statusLocked(ctx), err
	}
	engine := m.activeEngine(cfg)

	if err := m.writeAndValidateYAML(ctx, engine, cfg); err != nil {
		return m.statusLocked(ctx), err
	}

	if err := m.saveConfig(cfg); err != nil {
		return m.statusLocked(ctx), err
	}

	if active, _ := m.queryServiceStateFor(ctx, engine); active {
		if _, err := m.runSystemctl(ctx, "restart", m.serviceUnitFor(engine)); err != nil {
			return m.statusLocked(ctx), err
		}
	}

	portsChanged := prev.CNPort != cfg.CNPort || prev.RemotePort != cfg.RemotePort
	modeChanged := prev.EffectiveMode() != cfg.EffectiveMode()
	if m.IsHonkLinked() && ((!(engine == EngineOxiDNS && cfg.IsFrontendMode()) && portsChanged) || modeChanged) {
		daePath := m.daeDNSPath()
		raw, err := os.ReadFile(daePath)
		if err != nil {
			return m.statusLocked(ctx), fmt.Errorf("read 40-dns.dae: %w", err)
		}
		mode := os.FileMode(0o600)
		if info, serr := os.Stat(daePath); serr == nil {
			mode = info.Mode().Perm()
		}
		var rewritten string
		if engine == EngineOxiDNS && cfg.IsFrontendMode() {
			rewritten = RenderDualCoreDAE()
		} else {
			rewritten = RewriteDAEForMosdns(string(raw), cfg.CNPort, cfg.RemotePort)
		}
		if err := writeFileAtomic(daePath, []byte(rewritten), mode); err != nil {
			return m.statusLocked(ctx), fmt.Errorf("update 40-dns.dae: %w", err)
		}
		if err := m.reloadHonkCore(ctx); err != nil {
			return m.statusLocked(ctx), err
		}
	}

	return m.statusLocked(ctx), nil
}

// FlushCache flushes main_cache (in OxiDNS frontend mode) or cache_cn + cache_remote
// (in legacy backend mode) via the engine HTTP API.
func (m *Manager) FlushCache(ctx context.Context) ([]string, error) {
	cfg := m.LoadConfig()
	engine := m.activeEngine(cfg)
	apiAddr := strings.TrimSpace(cfg.APIAddr)
	if apiAddr == "" {
		apiAddr = DefaultAPIAddr
	}
	baseURL := "http://" + strings.TrimPrefix(strings.TrimPrefix(apiAddr, "http://"), "https://")
	baseURL = strings.TrimRight(baseURL, "/")

	pathPrefix := "/plugins"
	if engine == EngineOxiDNS {
		pathPrefix = "/api/plugins"
	}

	plugins := []string{"cache_cn", "cache_remote"}
	if engine == EngineOxiDNS && cfg.IsFrontendMode() {
		plugins = []string{"main_cache"}
	}
	var flushed []string
	var errs []string

	for _, tag := range plugins {
		url := fmt.Sprintf("%s%s/%s/flush", baseURL, pathPrefix, tag)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", tag, err))
			continue
		}
		resp, err := m.httpClient.Do(req)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", tag, err))
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg := strings.TrimSpace(string(body))
			if msg != "" {
				errs = append(errs, fmt.Sprintf("%s: HTTP %d (%s)", tag, resp.StatusCode, msg))
			} else {
				errs = append(errs, fmt.Sprintf("%s: HTTP %d", tag, resp.StatusCode))
			}
			continue
		}
		flushed = append(flushed, tag)
	}

	if len(errs) > 0 {
		return flushed, errors.New(strings.Join(errs, "; "))
	}
	return flushed, nil
}

// Warmup pre-warms DNS cache entries by sending raw UDP A-record queries to the
// local DNS endpoint (default 127.0.0.1:53). When both packs and customDomains are
// empty, the configured WarmupPacks and CustomWarmupDomains are used.
func (m *Manager) Warmup(ctx context.Context, packs []string, customDomains []string) (WarmupResult, error) {
	if len(packs) == 0 && len(customDomains) == 0 {
		cfg := m.LoadConfig()
		packs = cfg.WarmupPacks
		customDomains = cfg.CustomWarmupDomains
	}
	return runWarmup(ctx, m.warmupTarget, packs, customDomains, m.warmupTimeout)
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mosdns-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}
