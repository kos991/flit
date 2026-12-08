package netbird

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"honkd/internal/bundle"
	"honkd/internal/mosdns"
	"honkd/internal/service"
)

const (
	configFilename       = "netbird-config.json"
	daeRoutingRelPath    = "config.d/30-routing.dae"
	netbirdBypassComment = "# managed: netbird-bypass"
	wt0InterfaceName     = "wt0"
	netbirdServiceName   = "netbird"
)

var (
	ErrNotInstalled = errors.New("netbird is not installed")
	ErrInvalidInput = errors.New("invalid netbird configuration")

	reLanInterface = regexp.MustCompile(`(?m)^(\s*lan_interface\s*:\s*)(.+)$`)
	reRoutingOpen  = regexp.MustCompile(`(?i)^routing\s*\{`)
	reDirectRule   = regexp.MustCompile(`(?i)->\s*direct(?:\s*\(\s*must\s*\))?`)
)

// Runner executes a command and returns combined stdout/stderr.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ServiceController controls a systemd service unit.
type ServiceController interface {
	Do(ctx context.Context, action string) (service.ActionResult, error)
}

// Config stores persistent non-secret NetBird gateway integration preferences.
type Config struct {
	ManagementURL     string `json:"management_url"`
	Hostname          string `json:"hostname"`
	ProxyWt0          bool   `json:"proxy_wt0"`
	DisableDNS        bool   `json:"disable_dns"`
	AutoRoutingBypass bool   `json:"auto_routing_bypass"`
}

// UpRequest holds parameters for connecting NetBird on the gateway.
// SetupKey is never persisted to disk or echoed back in logs/errors.
type UpRequest struct {
	ManagementURL     string `json:"management_url"`
	SetupKey          string `json:"setup_key,omitempty"`
	Hostname          string `json:"hostname,omitempty"`
	ProxyWt0          *bool  `json:"proxy_wt0,omitempty"`
	DisableDNS        *bool  `json:"disable_dns,omitempty"`
	AutoRoutingBypass *bool  `json:"auto_routing_bypass,omitempty"`
}

// PeerInfo describes one NetBird mesh peer returned to the Web UI.
type PeerInfo struct {
	Name           string   `json:"name"`
	FQDN           string   `json:"fqdn,omitempty"`
	IP             string   `json:"ip"`
	Connected      bool     `json:"connected"`
	ConnectionType string   `json:"connection_type,omitempty"`
	LatencyMs      *float64 `json:"latency_ms,omitempty"`
}

// StatusResponse matches NetbirdDrawer.vue /sys/netbird payload contract.
type StatusResponse struct {
	Installed        bool       `json:"installed"`
	ServiceActive    bool       `json:"service_active"`
	Connected        bool       `json:"connected"`
	DaemonStatus     string     `json:"daemon_status,omitempty"`
	Version          string     `json:"version,omitempty"`
	BinaryPath       string     `json:"binary_path,omitempty"`
	BundleHasNetbird bool       `json:"bundle_has_netbird"`
	Wt0IP            string     `json:"wt0_ip,omitempty"`
	FQDN             string     `json:"fqdn,omitempty"`
	ManagementURL    string     `json:"management_url,omitempty"`
	Wt0InLan         bool       `json:"wt0_in_lan"`
	PeersConnected   int        `json:"peers_connected"`
	PeersTotal       int        `json:"peers_total"`
	Peers            []PeerInfo `json:"peers"`
	Config           Config     `json:"config"`
	Warnings         []string   `json:"warnings,omitempty"`
}

// ManagerOptions configures a NetBird gateway Manager.
type ManagerOptions struct {
	ConfigDir       string
	DataDir         string
	BinDir          string
	SystemdDir      string
	LogDir          string
	HonkServiceName string
	HonkServiceMgr  ServiceController
	MosdnsMgr       *mosdns.Manager
	Run             Runner
	LookPath        func(string) (string, error)
	ServiceActive   func(context.Context, string) bool
	IfaceExists     func(string) bool
	BundleHasAsset  func(string) bool
	BundleExtract   func(string, bundle.ExtractOptions) ([]bundle.ExtractStep, error)
	HTTPClient      *http.Client
	ReleaseAPIURL   string
	GOOS            string
	GOARCH          string
}

// Manager coordinates NetBird lifecycle and honk-core / OxiDNS linkage.
type Manager struct {
	mu              sync.Mutex
	configDir       string
	dataDir         string
	binDir          string
	systemdDir      string
	logDir          string
	honkServiceName string
	honkServiceMgr  ServiceController
	mosdnsMgr       *mosdns.Manager
	run             Runner
	lookPath        func(string) (string, error)
	serviceActive   func(context.Context, string) bool
	ifaceExists     func(string) bool
	bundleHasAsset  func(string) bool
	bundleExtract   func(string, bundle.ExtractOptions) ([]bundle.ExtractStep, error)
	httpClient      *http.Client
	releaseAPIURL   string
	goos            string
	goarch          string
}

// NewManager creates a NetBird gateway Manager with sensible host defaults.
func NewManager(opts ManagerOptions) *Manager {
	cfgDir := strings.TrimSpace(opts.ConfigDir)
	if cfgDir == "" {
		cfgDir = "/etc/honk"
	}
	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		dataDir = "/var/lib/honk"
	}
	binDir := strings.TrimSpace(opts.BinDir)
	if binDir == "" {
		binDir = "/usr/local/bin"
	}
	systemdDir := strings.TrimSpace(opts.SystemdDir)
	if systemdDir == "" {
		systemdDir = "/etc/systemd/system"
	}
	logDir := strings.TrimSpace(opts.LogDir)
	if logDir == "" {
		logDir = "/var/log/netbird"
	}
	svcName := strings.TrimSpace(opts.HonkServiceName)
	if svcName == "" {
		svcName = "honk-core"
	}
	run := opts.Run
	if run == nil {
		run = defaultRunner
	}
	look := opts.LookPath
	if look == nil {
		look = exec.LookPath
	}
	svcActive := opts.ServiceActive
	if svcActive == nil {
		svcActive = func(ctx context.Context, unit string) bool {
			out, err := run(ctx, "systemctl", "is-active", unit)
			return err == nil && strings.TrimSpace(string(out)) == "active"
		}
	}
	ifExists := opts.IfaceExists
	if ifExists == nil {
		ifExists = defaultIfaceExists
	}
	bundleHas := opts.BundleHasAsset
	if bundleHas == nil {
		bundleHas = bundle.HasAsset
	}
	bundleExt := opts.BundleExtract
	if bundleExt == nil {
		bundleExt = bundle.ExtractAsset
	}
	goos := strings.TrimSpace(opts.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.TrimSpace(opts.GOARCH)
	if goarch == "" {
		goarch = runtime.GOARCH
	}

	return &Manager{
		configDir:       cfgDir,
		dataDir:         dataDir,
		binDir:          binDir,
		systemdDir:      systemdDir,
		logDir:          logDir,
		honkServiceName: svcName,
		honkServiceMgr:  opts.HonkServiceMgr,
		mosdnsMgr:       opts.MosdnsMgr,
		run:             run,
		lookPath:        look,
		serviceActive:   svcActive,
		ifaceExists:     ifExists,
		bundleHasAsset:  bundleHas,
		bundleExtract:   bundleExt,
		httpClient:      opts.HTTPClient,
		releaseAPIURL:   strings.TrimSpace(opts.ReleaseAPIURL),
		goos:            goos,
		goarch:          goarch,
	}
}

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
}

func defaultIfaceExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

func defaultConfig() Config {
	return Config{
		ProxyWt0:          true,
		DisableDNS:        true,
		AutoRoutingBypass: true,
	}
}

func (m *Manager) configFilePath() string {
	return filepath.Join(m.dataDir, configFilename)
}

func (m *Manager) configDAEPath() string {
	return filepath.Join(m.configDir, "config.dae")
}

func (m *Manager) routingDAEPath() string {
	return filepath.Join(m.configDir, daeRoutingRelPath)
}

func (m *Manager) loadConfigLocked() Config {
	cfg := defaultConfig()
	raw, err := os.ReadFile(m.configFilePath())
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(raw, &cfg)
	cfg.ManagementURL = strings.TrimSpace(cfg.ManagementURL)
	cfg.Hostname = strings.TrimSpace(cfg.Hostname)
	return cfg
}

func (m *Manager) saveConfigLocked(cfg Config) error {
	cfg.ManagementURL = strings.TrimSpace(cfg.ManagementURL)
	cfg.Hostname = strings.TrimSpace(cfg.Hostname)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(m.configFilePath(), data, 0o600)
}

// Status returns live NetBird installation, daemon, peer, and honk-core linkage state.
func (m *Manager) Status(ctx context.Context) StatusResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	return m.collectStatusLocked(ctx, nil)
}

func (m *Manager) collectStatusLocked(ctx context.Context, warnings []string) StatusResponse {
	cfg := m.loadConfigLocked()
	res := StatusResponse{
		BundleHasNetbird: m.bundleHasAsset != nil && m.bundleHasAsset(netbirdServiceName),
		Peers:            []PeerInfo{},
		Config:           cfg,
		Warnings:         warnings,
	}

	if rawDAE, err := os.ReadFile(m.configDAEPath()); err == nil {
		res.Wt0InLan = HasConfigDAEWt0(string(rawDAE))
	}

	binPath := m.findBinaryPathLocked()
	if binPath == "" {
		return res
	}
	res.Installed = true
	res.BinaryPath = binPath
	res.ServiceActive = m.serviceActive(ctx, netbirdServiceName)

	if res.ServiceActive {
		out, err := m.run(ctx, binPath, "status", "--json")
		if err == nil {
			if parsed, perr := ParseNetbirdStatusJSON(out); perr == nil {
				res.DaemonStatus = parsed.DaemonStatus
				res.Version = parsed.Version
				res.Connected = parsed.Connected
				res.Wt0IP = parsed.Wt0IP
				res.FQDN = parsed.FQDN
				res.ManagementURL = parsed.ManagementURL
				res.PeersTotal = parsed.PeersTotal
				res.PeersConnected = parsed.PeersConnected
				res.Peers = parsed.Peers
				if res.Config.ManagementURL == "" && parsed.ManagementURL != "" && !strings.EqualFold(parsed.ManagementURL, "https://api.netbird.io:443") {
					res.Config.ManagementURL = parsed.ManagementURL
				}
			}
		} else if verOut, verr := m.run(ctx, binPath, "version"); verr == nil {
			res.Version = strings.TrimSpace(string(verOut))
		}
	} else if verOut, verr := m.run(ctx, binPath, "version"); verr == nil {
		res.Version = strings.TrimSpace(string(verOut))
	}

	if res.Wt0IP == "" {
		res.Wt0IP = liveInterfaceIPv4(wt0InterfaceName)
	}
	return res
}

func (m *Manager) findBinaryPathLocked() string {
	if p, err := m.lookPath(netbirdServiceName); err == nil && strings.TrimSpace(p) != "" {
		return p
	}
	candidate := filepath.Join(m.binDir, netbirdServiceName)
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
		return candidate
	}
	return ""
}

// UpdateConfig persists NetBird gateway linkage preferences and updates honk-core / OxiDNS rules.
func (m *Manager) UpdateConfig(ctx context.Context, next Config) (StatusResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	next.ManagementURL = strings.TrimSpace(next.ManagementURL)
	next.Hostname = strings.TrimSpace(next.Hostname)
	if next.ManagementURL != "" {
		if _, err := validateManagementURL(next.ManagementURL); err != nil {
			return StatusResponse{}, err
		}
	}
	if err := validateHostname(next.Hostname); err != nil {
		return StatusResponse{}, err
	}

	if err := m.saveConfigLocked(next); err != nil {
		return StatusResponse{}, fmt.Errorf("save netbird config: %w", err)
	}

	var warnings []string
	mgmtHost := ParseManagementHost(next.ManagementURL)
	routingChanged, err := m.syncRoutingBypassLocked(next.AutoRoutingBypass, mgmtHost)
	if err != nil {
		return StatusResponse{}, err
	}

	enableWt0 := next.ProxyWt0 && m.ifaceExists(wt0InterfaceName)
	if next.ProxyWt0 && !enableWt0 {
		warnings = append(warnings, "wt0 虚拟网卡尚未建立，已暂缓写入 config.dae，接入组网后将自动纳入 lan_interface")
	}
	daeChanged, err := m.syncConfigDAEWt0Locked(enableWt0)
	if err != nil {
		return StatusResponse{}, err
	}

	if routingChanged || daeChanged {
		if rerr := m.reloadHonkCoreLocked(ctx); rerr != nil {
			warnings = append(warnings, "重载 honk-core 失败: "+rerr.Error())
		}
	}

	if m.mosdnsMgr != nil && (routingChanged || mgmtHost != "") {
		if _, serr := m.mosdnsMgr.SyncDualCoreNodes(ctx); serr != nil {
			warnings = append(warnings, "同步 OxiDNS 保护名单失败: "+serr.Error())
		}
	}

	return m.collectStatusLocked(ctx, warnings), nil
}

// Up connects the gateway to the configured self-hosted NetBird management server.
func (m *Manager) Up(ctx context.Context, req UpRequest) (StatusResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	binPath := m.findBinaryPathLocked()
	if binPath == "" {
		return StatusResponse{}, ErrNotInstalled
	}

	cur := m.loadConfigLocked()
	next := cur
	if u := strings.TrimSpace(req.ManagementURL); u != "" {
		next.ManagementURL = u
	}
	if req.Hostname != "" {
		next.Hostname = strings.TrimSpace(req.Hostname)
	}
	if req.ProxyWt0 != nil {
		next.ProxyWt0 = *req.ProxyWt0
	}
	if req.DisableDNS != nil {
		next.DisableDNS = *req.DisableDNS
	}
	if req.AutoRoutingBypass != nil {
		next.AutoRoutingBypass = *req.AutoRoutingBypass
	}

	mgmtHost, err := validateManagementURL(next.ManagementURL)
	if err != nil {
		return StatusResponse{}, err
	}
	if err := validateHostname(next.Hostname); err != nil {
		return StatusResponse{}, err
	}
	setupKey := strings.TrimSpace(req.SetupKey)
	if containsControlOrSpace(setupKey) {
		return StatusResponse{}, fmt.Errorf("%w: setup_key contains invalid characters", ErrInvalidInput)
	}

	if err := m.saveConfigLocked(next); err != nil {
		return StatusResponse{}, fmt.Errorf("save netbird config: %w", err)
	}

	var warnings []string

	// 1. Inject 30-routing.dae direct(must) bypass rules BEFORE calling `netbird up`
	// so management/STUN/WireGuard traffic never loops into transparent proxy.
	routingChanged, err := m.syncRoutingBypassLocked(next.AutoRoutingBypass, mgmtHost)
	if err != nil {
		return StatusResponse{}, err
	}
	if routingChanged {
		if rerr := m.reloadHonkCoreLocked(ctx); rerr != nil {
			warnings = append(warnings, "预处理重载 honk-core 失败: "+rerr.Error())
		}
	}
	if m.mosdnsMgr != nil {
		if _, serr := m.mosdnsMgr.SyncDualCoreNodes(ctx); serr != nil {
			warnings = append(warnings, "同步 OxiDNS 域名保护失败: "+serr.Error())
		}
	}

	// 2. Ensure netbird daemon service is active.
	if !m.serviceActive(ctx, netbirdServiceName) {
		if out, serr := m.run(ctx, "systemctl", "enable", "--now", netbirdServiceName); serr != nil {
			msg := redactSecret(strings.TrimSpace(string(out)), setupKey)
			return StatusResponse{}, fmt.Errorf("start netbird service failed: %v (%s)", serr, msg)
		}
	}

	// 3. Execute `netbird up`.
	args := []string{
		"up",
		"--management-url", next.ManagementURL,
		"--no-browser",
		"--disable-dns=" + strconv.FormatBool(next.DisableDNS),
	}
	if setupKey != "" {
		args = append(args, "--setup-key", setupKey)
	}
	if next.Hostname != "" {
		args = append(args, "--hostname", next.Hostname)
	}

	if out, uerr := m.run(ctx, binPath, args...); uerr != nil {
		msg := redactSecret(strings.TrimSpace(string(out)), setupKey)
		if msg == "" {
			msg = redactSecret(uerr.Error(), setupKey)
		}
		return StatusResponse{}, fmt.Errorf("netbird up failed: %s", msg)
	}

	// 4. Wait briefly for wt0 netdev and couple into config.dae lan_interface if proxy_wt0 is enabled.
	if next.ProxyWt0 {
		m.waitForWt0(ctx)
		if m.ifaceExists(wt0InterfaceName) {
			daeChanged, cerr := m.syncConfigDAEWt0Locked(true)
			if cerr != nil {
				warnings = append(warnings, "写入 wt0 到 config.dae 失败: "+cerr.Error())
			} else if daeChanged {
				if rerr := m.reloadHonkCoreLocked(ctx); rerr != nil {
					warnings = append(warnings, "纳入 wt0 后重载 honk-core 失败: "+rerr.Error())
				}
			}
		} else {
			warnings = append(warnings, "NetBird 已启动但暂未检测到 wt0 网卡，请稍后刷新或重新保存策略")
		}
	}

	return m.collectStatusLocked(ctx, warnings), nil
}

// Down detaches wt0 from honk-core and disconnects the NetBird tunnel.
func (m *Manager) Down(ctx context.Context) (StatusResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	binPath := m.findBinaryPathLocked()
	if binPath == "" {
		return StatusResponse{}, ErrNotInstalled
	}

	var warnings []string

	// Detach wt0 from config.dae BEFORE `netbird down` destroys wt0 so honk-core reloads cleanly.
	daeChanged, err := m.syncConfigDAEWt0Locked(false)
	if err != nil {
		return StatusResponse{}, err
	}
	if daeChanged {
		if rerr := m.reloadHonkCoreLocked(ctx); rerr != nil {
			warnings = append(warnings, "移除 wt0 后重载 honk-core 失败: "+rerr.Error())
		}
	}

	if out, derr := m.run(ctx, binPath, "down"); derr != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = derr.Error()
		}
		return StatusResponse{}, fmt.Errorf("netbird down failed: %s", msg)
	}

	return m.collectStatusLocked(ctx, warnings), nil
}

func (m *Manager) waitForWt0(ctx context.Context) {
	if m.ifaceExists(wt0InterfaceName) {
		return
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(150 * time.Millisecond):
		}
		if m.ifaceExists(wt0InterfaceName) {
			return
		}
	}
}

func (m *Manager) syncRoutingBypassLocked(enable bool, managementHost string) (bool, error) {
	path := m.routingDAEPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	next, changed := EnsureRoutingNetbirdBypass(string(raw), enable, managementHost)
	if !changed {
		return false, nil
	}
	mode := os.FileMode(0o600)
	if info, serr := os.Stat(path); serr == nil {
		mode = info.Mode().Perm()
	}
	if err := writeFileAtomic(path, []byte(next), mode); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

func (m *Manager) syncConfigDAEWt0Locked(enable bool) (bool, error) {
	path := m.configDAEPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	next, changed := EnsureConfigDAEWt0(string(raw), enable)
	if !changed {
		return false, nil
	}
	mode := os.FileMode(0o644)
	if info, serr := os.Stat(path); serr == nil {
		mode = info.Mode().Perm()
	}
	if err := writeFileAtomic(path, []byte(next), mode); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

func (m *Manager) reloadHonkCoreLocked(ctx context.Context) error {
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

// ParseManagementHost validates a http(s) NetBird management URL and extracts its lowercased hostname.
func ParseManagementHost(rawURL string) string {
	host, err := validateManagementURL(rawURL)
	if err != nil {
		return ""
	}
	return host
}

func validateManagementURL(rawURL string) (string, error) {
	uStr := strings.TrimSpace(rawURL)
	if uStr == "" {
		return "", fmt.Errorf("%w: management_url is required", ErrInvalidInput)
	}
	if containsControlOrSpace(uStr) {
		return "", fmt.Errorf("%w: management_url contains invalid whitespace", ErrInvalidInput)
	}
	parsed, err := url.Parse(uStr)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", fmt.Errorf("%w: management_url must start with http:// or https://", ErrInvalidInput)
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if host == "" {
		return "", fmt.Errorf("%w: management_url missing host", ErrInvalidInput)
	}
	return host, nil
}

func validateHostname(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 63 || containsControlOrSpace(name) || strings.ContainsAny(name, "/\\;#{}'\"") {
		return fmt.Errorf("%w: invalid hostname", ErrInvalidInput)
	}
	return nil
}

func containsControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func redactSecret(msg, secret string) string {
	if secret == "" {
		return msg
	}
	return strings.ReplaceAll(msg, secret, "***")
}

// HasConfigDAEWt0 reports whether config.dae's lan_interface includes wt0.
func HasConfigDAEWt0(content string) bool {
	ifaces, _, ok := parseConfigDAELanInterfaces(content)
	if !ok {
		return false
	}
	for _, item := range ifaces {
		if item == wt0InterfaceName {
			return true
		}
	}
	return false
}

// EnsureConfigDAEWt0 ensures `lan_interface` in config.dae includes or excludes `wt0`.
func EnsureConfigDAEWt0(content string, enable bool) (string, bool) {
	if strings.TrimSpace(content) == "" {
		return content, false
	}
	ifaces, comment, ok := parseConfigDAELanInterfaces(content)
	if !ok || len(ifaces) == 0 {
		return content, false
	}

	nextIfaces := make([]string, 0, len(ifaces)+1)
	hasWt0 := false
	for _, iface := range ifaces {
		if iface == wt0InterfaceName {
			hasWt0 = true
			if !enable {
				continue
			}
		}
		nextIfaces = append(nextIfaces, iface)
	}
	if enable && !hasWt0 {
		nextIfaces = append(nextIfaces, wt0InterfaceName)
	}

	if hasWt0 == enable {
		return content, false
	}

	replaced := false
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if m := reLanInterface.FindStringSubmatchIndex(line); m != nil {
			prefix := line[m[2]:m[3]]
			lines[i] = prefix + strings.Join(nextIfaces, ", ") + comment
			replaced = true
			break
		}
	}
	if !replaced {
		return content, false
	}
	return strings.Join(lines, "\n"), true
}

func parseConfigDAELanInterfaces(content string) ([]string, string, bool) {
	m := reLanInterface.FindStringSubmatch(content)
	if m == nil {
		return nil, "", false
	}
	rawVal := m[2]
	comment := ""
	if idx := strings.IndexByte(rawVal, '#'); idx >= 0 {
		comment = " " + strings.TrimSpace(rawVal[idx:])
		rawVal = rawVal[:idx]
	}
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(rawVal, ",") {
		item := strings.TrimSpace(strings.Trim(strings.TrimSpace(part), `"'`))
		if item == "" {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out, comment, len(out) > 0
}

// EnsureRoutingNetbirdBypass injects or removes managed NetBird anti-loopback rules
// at the top of `routing { ... }` in 30-routing.dae without altering user rules.
func EnsureRoutingNetbirdBypass(content string, enable bool, managementHost string) (string, bool) {
	if strings.TrimSpace(content) == "" {
		return content, false
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	hadTrailingNL := strings.HasSuffix(normalized, "\n")
	lines := strings.Split(strings.TrimSuffix(normalized, "\n"), "\n")

	cleaned := make([]string, 0, len(lines))
	hasManualPname := false
	hasManualCGNAT := false
	hasManualMgmt := false
	mgmtHost := strings.ToLower(strings.TrimSpace(managementHost))

	for _, line := range lines {
		if strings.Contains(line, netbirdBypassComment) {
			continue
		}
		trimmed := strings.TrimSpace(line)
		low := strings.ToLower(trimmed)
		if reDirectRule.MatchString(low) {
			if strings.Contains(low, "pname(netbird)") {
				hasManualPname = true
			}
			if strings.Contains(low, "100.64.0.0/10") {
				hasManualCGNAT = true
			}
			if mgmtHost != "" && strings.Contains(low, mgmtHost) {
				hasManualMgmt = true
			}
		}
		cleaned = append(cleaned, line)
	}

	var desired []string
	if enable {
		if !hasManualPname {
			desired = append(desired, "    pname(netbird) -> direct(must) "+netbirdBypassComment)
		}
		if !hasManualCGNAT {
			desired = append(desired, "    dip(100.64.0.0/10) -> direct(must) "+netbirdBypassComment)
		}
		if mgmtHost != "" && !hasManualMgmt {
			if ip := net.ParseIP(mgmtHost); ip != nil {
				desired = append(desired, fmt.Sprintf("    dip(%s) -> direct(must) %s", ip.String(), netbirdBypassComment))
			} else {
				desired = append(desired, fmt.Sprintf("    domain(full:%s) -> direct(must) %s", mgmtHost, netbirdBypassComment))
			}
		}
	}

	if len(desired) > 0 {
		insertIdx := findRoutingInsertIndex(cleaned)
		if insertIdx < 0 {
			return content, false
		}
		next := make([]string, 0, len(cleaned)+len(desired))
		next = append(next, cleaned[:insertIdx]...)
		next = append(next, desired...)
		next = append(next, cleaned[insertIdx:]...)
		cleaned = next
	}

	out := strings.Join(cleaned, "\n")
	if hadTrailingNL {
		out += "\n"
	}
	if out == normalized {
		return content, false
	}
	return out, true
}

func findRoutingInsertIndex(lines []string) int {
	routingLine := -1
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if reRoutingOpen.MatchString(trimmed) {
			routingLine = i
			break
		}
	}
	if routingLine < 0 {
		return -1
	}
	insertIdx := routingLine + 1
	for i := routingLine + 1; i < len(lines); i++ {
		low := strings.ToLower(strings.TrimSpace(lines[i]))
		if low == "}" {
			break
		}
		if strings.HasPrefix(low, "pname(oxidns)") || strings.HasPrefix(low, "pname(nexttrace)") {
			insertIdx = i + 1
			continue
		}
		if low == "" || strings.HasPrefix(low, "#") {
			continue
		}
		break
	}
	return insertIdx
}

// ParsedCLIStatus holds normalized fields decoded from `netbird status --json`.
type ParsedCLIStatus struct {
	Version        string
	DaemonStatus   string
	Connected      bool
	Wt0IP          string
	FQDN           string
	ManagementURL  string
	PeersTotal     int
	PeersConnected int
	Peers          []PeerInfo
}

type rawNetbirdStatus struct {
	CLIVersion    string `json:"cliVersion"`
	DaemonVersion string `json:"daemonVersion"`
	DaemonStatus  string `json:"daemonStatus"`
	NetbirdIP     string `json:"netbirdIp"`
	FQDN          string `json:"fqdn"`
	Management    struct {
		URL       string `json:"url"`
		Connected bool   `json:"connected"`
	} `json:"management"`
	Peers struct {
		Total     int `json:"total"`
		Connected int `json:"connected"`
		Details   []struct {
			FQDN           string          `json:"fqdn"`
			NetbirdIP      string          `json:"netbirdIp"`
			Status         string          `json:"status"`
			ConnectionType string          `json:"connectionType"`
			Latency        json.RawMessage `json:"latency"`
		} `json:"details"`
	} `json:"peers"`
}

// ParseNetbirdStatusJSON parses the JSON output of `netbird status --json`.
func ParseNetbirdStatusJSON(raw []byte) (*ParsedCLIStatus, error) {
	var doc rawNetbirdStatus
	if err := json.Unmarshal(bytes.TrimSpace(raw), &doc); err != nil {
		return nil, fmt.Errorf("decode netbird status: %w", err)
	}
	ver := strings.TrimSpace(doc.DaemonVersion)
	if ver == "" {
		ver = strings.TrimSpace(doc.CLIVersion)
	}
	ip := stripCIDR(doc.NetbirdIP)
	connected := strings.EqualFold(strings.TrimSpace(doc.DaemonStatus), "Connected") || doc.Management.Connected

	peers := make([]PeerInfo, 0, len(doc.Peers.Details))
	for _, p := range doc.Peers.Details {
		fqdn := strings.TrimSpace(p.FQDN)
		name := fqdn
		if dot := strings.IndexByte(name, '.'); dot > 0 {
			name = name[:dot]
		}
		if name == "" {
			name = stripCIDR(p.NetbirdIP)
		}
		peers = append(peers, PeerInfo{
			Name:           name,
			FQDN:           fqdn,
			IP:             stripCIDR(p.NetbirdIP),
			Connected:      strings.EqualFold(strings.TrimSpace(p.Status), "Connected"),
			ConnectionType: strings.TrimSpace(p.ConnectionType),
			LatencyMs:      parseLatencyMs(p.Latency),
		})
	}

	return &ParsedCLIStatus{
		Version:        ver,
		DaemonStatus:   strings.TrimSpace(doc.DaemonStatus),
		Connected:      connected,
		Wt0IP:          ip,
		FQDN:           strings.TrimSpace(doc.FQDN),
		ManagementURL:  strings.TrimSpace(doc.Management.URL),
		PeersTotal:     doc.Peers.Total,
		PeersConnected: doc.Peers.Connected,
		Peers:          peers,
	}, nil
}

func stripCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	return s
}

func parseLatencyMs(raw json.RawMessage) *float64 {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var ns int64
	if err := json.Unmarshal(raw, &ns); err == nil {
		if ns <= 0 {
			return nil
		}
		ms := float64(ns) / float64(time.Millisecond)
		ms = float64(int(ms*10+0.5)) / 10
		return &ms
	}
	var durStr string
	if err := json.Unmarshal(raw, &durStr); err == nil {
		d, derr := time.ParseDuration(strings.TrimSpace(durStr))
		if derr == nil && d > 0 {
			ms := float64(d) / float64(time.Millisecond)
			ms = float64(int(ms*10+0.5)) / 10
			return &ms
		}
	}
	return nil
}

func liveInterfaceIPv4(ifaceName string) string {
	ifc, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return ""
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if v4 := ipNet.IP.To4(); v4 != nil {
			return v4.String()
		}
	}
	return ""
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
