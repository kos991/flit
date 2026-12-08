package mosdns

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	EngineMosdns = "mosdns"
	EngineOxiDNS = "oxidns"

	ModeBackend  = "backend"
	ModeFrontend = "frontend"

	DefaultBinaryPath         = "/usr/local/bin/mosdns"
	DefaultOxiDNSBinaryPath   = "/usr/local/bin/oxidns"
	DefaultConfigDir          = "/etc/honk"
	DefaultDataDir            = "/var/lib/honk"
	DefaultSystemdDir         = "/etc/systemd/system"
	DefaultServiceName        = "honk-mosdns"
	DefaultOxiDNSServiceName  = "honk-oxidns"
	DefaultHonkServiceName    = "honk-core"
	DefaultDNSRedirectService = "honk-dns-redirect"

	DefaultCNPort                = 5353
	DefaultRemotePort            = 5354
	DefaultFrontendListen        = "0.0.0.0:53"
	DefaultAPIAddr               = "127.0.0.1:9099"
	DefaultProjectionListen      = "127.0.0.1:9526"
	DefaultCacheSizeCN           = 65536
	DefaultCacheSizeRemote       = 131072
	DefaultCacheSizeMain         = 262144
	DefaultLazyCacheTTL          = 86400
	DefaultDumpInterval          = 300
	DefaultQueryRetentionDays    = 7
	DefaultBootstrapDNS          = "223.5.5.5"
	DefaultOxiDNSBootstrap       = "223.5.5.5:53"
	DefaultWarmupTarget          = "127.0.0.1:53"
	DefaultCNFallbackThresholdMs = 150
	DefaultCNIPURL               = "https://raw.githubusercontent.com/jacyl4/chnroute/main/IPchnroute"
	DefaultCNIPChecksumURL       = "https://raw.githubusercontent.com/jacyl4/chnroute/main/IPchnroute.sha256sum"
	DefaultCronCNIPSchedule      = "0 4 * * *"
	DefaultCronCNIPURL           = "https://cdn.jsdelivr.net/gh/jacyl4/chnroute@main/IPchnroute"

	mosdnsYAMLFilename    = "mosdns.yaml"
	oxidnsYAMLFilename    = "oxidns.yaml"
	engineStateFilename   = "mosdns-engine.json"
	daeRoutingFilename    = "30-routing.dae"
	daeDNSFilename        = "40-dns.dae"
	daeDNSBackupFilename  = "40-dns.dae.pre-mosdns"
	cacheCNFilename       = "cache_cn.dump"
	cacheRemoteFilename   = "cache_remote.dump"
	cacheMainFilename     = "main_cache.dump"
	queryDBFilename       = "query.db"
	adguardCustomFilename = "adguard_custom.txt"
	adblockSubDirName     = "adblock"
	customAllowFilename   = "custom_allow.txt"
	learnedCNFilename     = "learned_cn.txt"
	cnIPFilename          = "cn_ip.txt"
)

// ErrInvalidConfig is returned when DNS engine configuration values fail validation.
var ErrInvalidConfig = errors.New("invalid dns engine configuration")

// ErrBinaryNotFound is returned when the DNS engine binary is missing and cannot be extracted.
var ErrBinaryNotFound = errors.New("dns engine binary not found")

// AdblockSubscription describes a remote AdGuard-format filter list managed
// natively by OxiDNS's download + adguard_rule + reload_provider + cron plugins.
type AdblockSubscription struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	URL     string `json:"url"`
	Enabled bool   `json:"enabled"`
}

// DefaultAdblockSubscriptions returns curated OxiDNS-native AdGuard filter subscriptions.
func DefaultAdblockSubscriptions() []AdblockSubscription {
	return []AdblockSubscription{
		{
			ID:      "anti_ad",
			Name:    "anti-AD（国内+海外综合）",
			URL:     "https://anti-ad.net/adguard.txt",
			Enabled: true,
		},
		{
			ID:      "adguard_dns",
			Name:    "AdGuard DNS Filter（官方）",
			URL:     "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
			Enabled: false,
		},
		{
			ID:      "adblock_dns",
			Name:    "AdBlock DNS Filters",
			URL:     "https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblockdns.txt",
			Enabled: false,
		},
	}
}

// Config holds persisted DNS engine settings (supports mosdns v5 and OxiDNS,
// in both legacy backend mode and dual-core frontend :53 mode).
type Config struct {
	Engine                string                `json:"engine,omitempty"`
	Mode                  string                `json:"mode,omitempty"`
	ListenAddr            string                `json:"listen_addr,omitempty"`
	CNPort                int                   `json:"cn_port"`
	RemotePort            int                   `json:"remote_port"`
	APIAddr               string                `json:"api_addr"`
	CacheSizeCN           int                   `json:"cache_size_cn"`
	CacheSizeRemote       int                   `json:"cache_size_remote"`
	CacheSizeMain         int                   `json:"cache_size_main,omitempty"`
	LazyCacheTTL          int                   `json:"lazy_cache_ttl"`
	CNIPGuard             *bool                 `json:"cn_ip_guard,omitempty"`
	CNFallbackThresholdMs int                   `json:"cn_fallback_threshold_ms,omitempty"`
	CNIPAutoUpdate        *bool                 `json:"cn_ip_auto_update,omitempty"`
	CNIPURL               string                `json:"cn_ip_url,omitempty"`
	CNIPChecksumURL       string                `json:"cn_ip_checksum_url,omitempty"`
	GitHubProxy           string                `json:"github_proxy,omitempty"`
	AdblockEnabled        *bool                 `json:"adblock_enabled,omitempty"`
	AdblockSubscriptions  []AdblockSubscription `json:"adblock_subscriptions,omitempty"`
	BlockAAAAHTTPS        *bool    `json:"block_aaaa_https,omitempty"`
	IPSelectorEnabled     *bool    `json:"ip_selector_enabled,omitempty"`
	LearnDomainEnabled    *bool    `json:"learn_domain_enabled,omitempty"`
	QueryRecorderEnabled  *bool    `json:"query_recorder_enabled,omitempty"`
	QueryRetentionDays    int      `json:"query_retention_days,omitempty"`
	ProjectionListen      string   `json:"projection_listen,omitempty"`
	CronCNIPSchedule      string   `json:"cron_cnip_schedule,omitempty"`
	CronCNIPURL           string   `json:"cron_cnip_url,omitempty"`
	CNUpstreams           []string `json:"cn_upstreams"`
	RemoteUpstreams       []string `json:"remote_upstreams"`
	WarmupPacks           []string `json:"warmup_packs"`
	CustomWarmupDomains   []string `json:"custom_warmup_domains"`

	// ZeroNodeDomestic is a transient runtime flag (not persisted in mosdns-engine.json).
	// When true in OxiDNS frontend mode (0 proxy nodes & 0 subscriptions configured),
	// OxiDNS resolves all domains via domestic CN upstreams instead of unreachable overseas DoH.
	ZeroNodeDomestic bool `json:"-"`
}

// IsFrontendMode reports whether OxiDNS is configured in dual-core frontend (:53) mode.
func (c Config) IsFrontendMode() bool {
	return strings.EqualFold(strings.TrimSpace(c.Mode), ModeFrontend)
}

// EffectiveMode returns "frontend" or "backend".
func (c Config) EffectiveMode() string {
	if c.IsFrontendMode() {
		return ModeFrontend
	}
	return ModeBackend
}

// EffectiveListenAddr returns the frontend listen address or DefaultFrontendListen.
func (c Config) EffectiveListenAddr() string {
	if addr := strings.TrimSpace(c.ListenAddr); addr != "" {
		return addr
	}
	return DefaultFrontendListen
}

// EffectiveCacheSizeMain returns the unified main_cache capacity or DefaultCacheSizeMain.
func (c Config) EffectiveCacheSizeMain() int {
	if c.CacheSizeMain > 0 {
		return c.CacheSizeMain
	}
	return DefaultCacheSizeMain
}

// AdblockEnabledBool reports whether built-in geosite + custom AdGuard adblocking is enabled (default true).
func (c Config) AdblockEnabledBool() bool {
	return c.AdblockEnabled == nil || *c.AdblockEnabled
}

// EffectiveAdblockSubscriptions returns the normalized OxiDNS remote AdGuard rule subscriptions,
// falling back to DefaultAdblockSubscriptions when unset.
func (c Config) EffectiveAdblockSubscriptions() []AdblockSubscription {
	src := c.AdblockSubscriptions
	if src == nil {
		src = DefaultAdblockSubscriptions()
	}
	return SanitizeAdblockSubscriptions(src)
}

// SanitizeAdblockSubscriptions normalizes IDs, names, and HTTP(S) URLs for OxiDNS download+adguard_rule.
func SanitizeAdblockSubscriptions(in []AdblockSubscription) []AdblockSubscription {
	out := make([]AdblockSubscription, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for i, s := range in {
		u := strings.TrimSpace(s.URL)
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			continue
		}
		id := sanitizeSubID(s.ID)
		if id == "" {
			id = fmt.Sprintf("sub_%d", i+1)
		}
		baseID := id
		for suffix := 2; ; suffix++ {
			if _, dup := seen[id]; !dup {
				break
			}
			id = fmt.Sprintf("%s_%d", baseID, suffix)
		}
		seen[id] = struct{}{}
		name := strings.TrimSpace(s.Name)
		if name == "" {
			name = id
		}
		out = append(out, AdblockSubscription{
			ID:      id,
			Name:    name,
			URL:     u,
			Enabled: s.Enabled,
		})
	}
	return out
}

func sanitizeSubID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else if b.Len() > 0 {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), "_-")
	if len(res) > 40 {
		res = res[:40]
	}
	return res
}

// BlockAAAAHTTPSBool reports whether AAAA/HTTPS NODATA filtering is enabled (default true).
func (c Config) BlockAAAAHTTPSBool() bool {
	return c.BlockAAAAHTTPS == nil || *c.BlockAAAAHTTPS
}

// IPSelectorEnabledBool reports whether CN edge TCP:443 ip_selector probing is enabled (default true).
func (c Config) IPSelectorEnabledBool() bool {
	return c.IPSelectorEnabled == nil || *c.IPSelectorEnabled
}

// LearnDomainEnabledBool reports whether dynamic CN domain learning is enabled (default true).
func (c Config) LearnDomainEnabledBool() bool {
	return c.LearnDomainEnabled == nil || *c.LearnDomainEnabled
}

// QueryRecorderEnabledBool reports whether SQLite query audit recording is enabled (default true).
func (c Config) QueryRecorderEnabledBool() bool {
	return c.QueryRecorderEnabled == nil || *c.QueryRecorderEnabled
}

// EffectiveQueryRetentionDays returns SQLite audit log retention days (default 7 / 168h).
func (c Config) EffectiveQueryRetentionDays() int {
	if c.QueryRetentionDays > 0 {
		return c.QueryRetentionDays
	}
	return DefaultQueryRetentionDays
}

// EffectiveProjectionListen returns the loopback honk-core eBPF projection bridge address.
// Returns "" if explicitly disabled ("off" or "disabled").
func (c Config) EffectiveProjectionListen() string {
	v := strings.TrimSpace(c.ProjectionListen)
	if strings.EqualFold(v, "off") || strings.EqualFold(v, "disabled") {
		return ""
	}
	if v != "" {
		return v
	}
	return DefaultProjectionListen
}

// EffectiveCronCNIPSchedule returns the OxiDNS built-in cron schedule for CN IP refresh.
func (c Config) EffectiveCronCNIPSchedule() string {
	if s := strings.TrimSpace(c.CronCNIPSchedule); s != "" {
		return s
	}
	return DefaultCronCNIPSchedule
}

// EffectiveCronCNIPURL returns the OxiDNS built-in download URL for CN IP refresh.
func (c Config) EffectiveCronCNIPURL() string {
	if u := strings.TrimSpace(c.CronCNIPURL); u != "" {
		return u
	}
	return DefaultCronCNIPURL
}

// CNIPGuardEnabled reports whether the CN IP anti-pollution guard is enabled.
// It defaults to true when CNIPGuard is nil.
func (c Config) CNIPGuardEnabled() bool {
	return c.CNIPGuard == nil || *c.CNIPGuard
}

// CNIPAutoUpdateEnabled reports whether automatic CN IP list updates are enabled.
// It defaults to true when CNIPAutoUpdate is nil.
func (c Config) CNIPAutoUpdateEnabled() bool {
	return c.CNIPAutoUpdate == nil || *c.CNIPAutoUpdate
}

// EffectiveCNIPURL returns the configured CN IP list URL or DefaultCNIPURL.
func (c Config) EffectiveCNIPURL() string {
	if u := strings.TrimSpace(c.CNIPURL); u != "" {
		return u
	}
	return DefaultCNIPURL
}

// EffectiveCNIPChecksumURL returns the configured CN IP checksum URL or DefaultCNIPChecksumURL.
func (c Config) EffectiveCNIPChecksumURL() string {
	if u := strings.TrimSpace(c.CNIPChecksumURL); u != "" {
		return u
	}
	return DefaultCNIPChecksumURL
}

// DefaultConfig returns production default mosdns engine settings.
func DefaultConfig() Config {
	return Config{
		CNPort:                DefaultCNPort,
		RemotePort:            DefaultRemotePort,
		APIAddr:               DefaultAPIAddr,
		CacheSizeCN:           DefaultCacheSizeCN,
		CacheSizeRemote:       DefaultCacheSizeRemote,
		LazyCacheTTL:          DefaultLazyCacheTTL,
		CNFallbackThresholdMs: DefaultCNFallbackThresholdMs,
		CNUpstreams: []string{
			"223.5.5.5",
			"119.29.29.29",
		},
		RemoteUpstreams: []string{
			"https://1.1.1.1/dns-query",
			"https://8.8.8.8/dns-query",
		},
		WarmupPacks: []string{
			"youtube",
			"google",
			"ai",
			"github",
		},
		CustomWarmupDomains: []string{},
	}
}

// Clone returns a deep copy of Config.
func (c Config) Clone() Config {
	out := c
	if c.CNIPGuard != nil {
		v := *c.CNIPGuard
		out.CNIPGuard = &v
	}
	if c.CNIPAutoUpdate != nil {
		v := *c.CNIPAutoUpdate
		out.CNIPAutoUpdate = &v
	}
	if c.AdblockEnabled != nil {
		v := *c.AdblockEnabled
		out.AdblockEnabled = &v
	}
	if c.BlockAAAAHTTPS != nil {
		v := *c.BlockAAAAHTTPS
		out.BlockAAAAHTTPS = &v
	}
	if c.IPSelectorEnabled != nil {
		v := *c.IPSelectorEnabled
		out.IPSelectorEnabled = &v
	}
	if c.LearnDomainEnabled != nil {
		v := *c.LearnDomainEnabled
		out.LearnDomainEnabled = &v
	}
	if c.QueryRecorderEnabled != nil {
		v := *c.QueryRecorderEnabled
		out.QueryRecorderEnabled = &v
	}
	out.CNUpstreams = cloneStrings(c.CNUpstreams)
	out.RemoteUpstreams = cloneStrings(c.RemoteUpstreams)
	out.WarmupPacks = cloneStrings(c.WarmupPacks)
	out.CustomWarmupDomains = cloneStrings(c.CustomWarmupDomains)
	if c.AdblockSubscriptions != nil {
		out.AdblockSubscriptions = make([]AdblockSubscription, len(c.AdblockSubscriptions))
		copy(out.AdblockSubscriptions, c.AdblockSubscriptions)
	}
	return out
}

func cloneStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// MergeConfig overlays non-zero / non-nil fields of override onto base.
func MergeConfig(base, override Config) Config {
	out := base.Clone()
	if eng := strings.ToLower(strings.TrimSpace(override.Engine)); eng != "" {
		out.Engine = eng
	}
	if mode := strings.ToLower(strings.TrimSpace(override.Mode)); mode != "" {
		out.Mode = mode
	}
	if strings.TrimSpace(override.ListenAddr) != "" {
		out.ListenAddr = strings.TrimSpace(override.ListenAddr)
	}
	if override.CNPort != 0 {
		out.CNPort = override.CNPort
	}
	if override.RemotePort != 0 {
		out.RemotePort = override.RemotePort
	}
	if strings.TrimSpace(override.APIAddr) != "" {
		out.APIAddr = strings.TrimSpace(override.APIAddr)
	}
	if override.CacheSizeCN != 0 {
		out.CacheSizeCN = override.CacheSizeCN
	}
	if override.CacheSizeRemote != 0 {
		out.CacheSizeRemote = override.CacheSizeRemote
	}
	if override.CacheSizeMain != 0 {
		out.CacheSizeMain = override.CacheSizeMain
	}
	if override.LazyCacheTTL != 0 {
		out.LazyCacheTTL = override.LazyCacheTTL
	}
	if override.CNIPGuard != nil {
		v := *override.CNIPGuard
		out.CNIPGuard = &v
	}
	if override.CNFallbackThresholdMs != 0 {
		out.CNFallbackThresholdMs = override.CNFallbackThresholdMs
	}
	if override.CNIPAutoUpdate != nil {
		v := *override.CNIPAutoUpdate
		out.CNIPAutoUpdate = &v
	}
	if strings.TrimSpace(override.CNIPURL) != "" {
		out.CNIPURL = strings.TrimSpace(override.CNIPURL)
	}
	if strings.TrimSpace(override.CNIPChecksumURL) != "" {
		out.CNIPChecksumURL = strings.TrimSpace(override.CNIPChecksumURL)
	}
	if strings.TrimSpace(override.GitHubProxy) != "" {
		out.GitHubProxy = strings.TrimSpace(override.GitHubProxy)
	}
	if override.AdblockEnabled != nil {
		v := *override.AdblockEnabled
		out.AdblockEnabled = &v
	}
	if override.AdblockSubscriptions != nil {
		out.AdblockSubscriptions = SanitizeAdblockSubscriptions(override.AdblockSubscriptions)
	}
	if override.BlockAAAAHTTPS != nil {
		v := *override.BlockAAAAHTTPS
		out.BlockAAAAHTTPS = &v
	}
	if override.IPSelectorEnabled != nil {
		v := *override.IPSelectorEnabled
		out.IPSelectorEnabled = &v
	}
	if override.LearnDomainEnabled != nil {
		v := *override.LearnDomainEnabled
		out.LearnDomainEnabled = &v
	}
	if override.QueryRecorderEnabled != nil {
		v := *override.QueryRecorderEnabled
		out.QueryRecorderEnabled = &v
	}
	if override.QueryRetentionDays != 0 {
		out.QueryRetentionDays = override.QueryRetentionDays
	}
	if strings.TrimSpace(override.ProjectionListen) != "" {
		out.ProjectionListen = strings.TrimSpace(override.ProjectionListen)
	}
	if strings.TrimSpace(override.CronCNIPSchedule) != "" {
		out.CronCNIPSchedule = strings.TrimSpace(override.CronCNIPSchedule)
	}
	if strings.TrimSpace(override.CronCNIPURL) != "" {
		out.CronCNIPURL = strings.TrimSpace(override.CronCNIPURL)
	}
	if override.CNUpstreams != nil {
		out.CNUpstreams = cloneStrings(override.CNUpstreams)
	}
	if override.RemoteUpstreams != nil {
		out.RemoteUpstreams = cloneStrings(override.RemoteUpstreams)
	}
	if override.WarmupPacks != nil {
		out.WarmupPacks = cloneStrings(override.WarmupPacks)
	}
	if override.CustomWarmupDomains != nil {
		out.CustomWarmupDomains = cloneStrings(override.CustomWarmupDomains)
	}
	return out
}

// NormalizeAndValidate fills missing defaults where safe, normalizes upstreams
// and domain lists, and validates all fields.
func (c Config) NormalizeAndValidate() (Config, error) {
	def := DefaultConfig()
	out := c.Clone()

	out.Engine = strings.ToLower(strings.TrimSpace(out.Engine))
	if out.Engine != "" && out.Engine != EngineMosdns && out.Engine != EngineOxiDNS {
		return out, fmt.Errorf("%w: unsupported engine %q (expected %q or %q)", ErrInvalidConfig, out.Engine, EngineMosdns, EngineOxiDNS)
	}

	out.Mode = strings.ToLower(strings.TrimSpace(out.Mode))
	if out.Mode != "" && out.Mode != ModeBackend && out.Mode != ModeFrontend {
		return out, fmt.Errorf("%w: unsupported mode %q (expected %q or %q)", ErrInvalidConfig, out.Mode, ModeBackend, ModeFrontend)
	}

	out.ListenAddr = strings.TrimSpace(out.ListenAddr)
	if out.ListenAddr != "" {
		lhost, lportStr, lerr := net.SplitHostPort(out.ListenAddr)
		if lerr != nil || strings.TrimSpace(lhost) == "" {
			return out, fmt.Errorf("%w: invalid listen_addr %q (expected host:port)", ErrInvalidConfig, out.ListenAddr)
		}
		lport, lerr := strconv.Atoi(lportStr)
		if lerr != nil || lport < 1 || lport > 65535 {
			return out, fmt.Errorf("%w: invalid listen_addr port %q", ErrInvalidConfig, out.ListenAddr)
		}
	}

	if out.CNPort == 0 {
		out.CNPort = def.CNPort
	}
	if out.RemotePort == 0 {
		out.RemotePort = def.RemotePort
	}
	if out.CNPort < 1 || out.CNPort > 65535 {
		return out, fmt.Errorf("%w: cn_port %d must be between 1 and 65535", ErrInvalidConfig, out.CNPort)
	}
	if out.RemotePort < 1 || out.RemotePort > 65535 {
		return out, fmt.Errorf("%w: remote_port %d must be between 1 and 65535", ErrInvalidConfig, out.RemotePort)
	}
	if out.CNPort == out.RemotePort {
		return out, fmt.Errorf("%w: cn_port and remote_port must differ (%d)", ErrInvalidConfig, out.CNPort)
	}

	out.APIAddr = strings.TrimSpace(out.APIAddr)
	if out.APIAddr == "" {
		out.APIAddr = def.APIAddr
	}
	host, portStr, err := net.SplitHostPort(out.APIAddr)
	if err != nil || strings.TrimSpace(host) == "" {
		return out, fmt.Errorf("%w: invalid api_addr %q (expected host:port)", ErrInvalidConfig, out.APIAddr)
	}
	apiPort, err := strconv.Atoi(portStr)
	if err != nil || apiPort < 1 || apiPort > 65535 {
		return out, fmt.Errorf("%w: invalid api_addr port %q", ErrInvalidConfig, out.APIAddr)
	}

	if out.CacheSizeCN == 0 {
		out.CacheSizeCN = def.CacheSizeCN
	}
	if out.CacheSizeRemote == 0 {
		out.CacheSizeRemote = def.CacheSizeRemote
	}
	if out.CacheSizeCN < 64 || out.CacheSizeCN > 1048576 {
		return out, fmt.Errorf("%w: cache_size_cn %d must be between 64 and 1048576", ErrInvalidConfig, out.CacheSizeCN)
	}
	if out.CacheSizeRemote < 64 || out.CacheSizeRemote > 1048576 {
		return out, fmt.Errorf("%w: cache_size_remote %d must be between 64 and 1048576", ErrInvalidConfig, out.CacheSizeRemote)
	}
	if out.CacheSizeMain != 0 && (out.CacheSizeMain < 64 || out.CacheSizeMain > 1048576) {
		return out, fmt.Errorf("%w: cache_size_main %d must be between 64 and 1048576", ErrInvalidConfig, out.CacheSizeMain)
	}
	if out.LazyCacheTTL < 0 || out.LazyCacheTTL > 604800 {
		return out, fmt.Errorf("%w: lazy_cache_ttl %d must be between 0 and 604800", ErrInvalidConfig, out.LazyCacheTTL)
	}
	if out.CNFallbackThresholdMs == 0 {
		out.CNFallbackThresholdMs = DefaultCNFallbackThresholdMs
	}
	if out.CNFallbackThresholdMs < 30 || out.CNFallbackThresholdMs > 3000 {
		return out, fmt.Errorf("%w: cn_fallback_threshold_ms %d must be between 30 and 3000", ErrInvalidConfig, out.CNFallbackThresholdMs)
	}
	if out.QueryRetentionDays != 0 && (out.QueryRetentionDays < 1 || out.QueryRetentionDays > 30) {
		return out, fmt.Errorf("%w: query_retention_days %d must be between 1 and 30", ErrInvalidConfig, out.QueryRetentionDays)
	}

	out.ProjectionListen = strings.TrimSpace(out.ProjectionListen)
	if out.ProjectionListen != "" && !strings.EqualFold(out.ProjectionListen, "off") && !strings.EqualFold(out.ProjectionListen, "disabled") {
		phost, pportStr, perr := net.SplitHostPort(out.ProjectionListen)
		if perr != nil || strings.TrimSpace(phost) == "" {
			return out, fmt.Errorf("%w: invalid projection_listen %q (expected host:port or off)", ErrInvalidConfig, out.ProjectionListen)
		}
		pport, perr := strconv.Atoi(pportStr)
		if perr != nil || pport < 1 || pport > 65535 {
			return out, fmt.Errorf("%w: invalid projection_listen port %q", ErrInvalidConfig, out.ProjectionListen)
		}
	}

	out.CNIPURL = strings.TrimSpace(out.CNIPURL)
	if out.CNIPURL != "" && !isHTTPURL(out.CNIPURL) {
		return out, fmt.Errorf("%w: cn_ip_url %q must start with http:// or https://", ErrInvalidConfig, out.CNIPURL)
	}
	out.CNIPChecksumURL = strings.TrimSpace(out.CNIPChecksumURL)
	if out.CNIPChecksumURL != "" && !isHTTPURL(out.CNIPChecksumURL) {
		return out, fmt.Errorf("%w: cn_ip_checksum_url %q must start with http:// or https://", ErrInvalidConfig, out.CNIPChecksumURL)
	}
	out.CronCNIPSchedule = strings.TrimSpace(out.CronCNIPSchedule)
	out.CronCNIPURL = strings.TrimSpace(out.CronCNIPURL)
	if out.CronCNIPURL != "" && !isHTTPURL(out.CronCNIPURL) {
		return out, fmt.Errorf("%w: cron_cnip_url %q must start with http:// or https://", ErrInvalidConfig, out.CronCNIPURL)
	}

	out.CNUpstreams = sanitizeUpstreams(out.CNUpstreams)
	out.RemoteUpstreams = sanitizeUpstreams(out.RemoteUpstreams)
	if len(out.CNUpstreams) == 0 {
		return out, fmt.Errorf("%w: cn_upstreams must contain at least one upstream", ErrInvalidConfig)
	}
	if len(out.RemoteUpstreams) == 0 {
		return out, fmt.Errorf("%w: remote_upstreams must contain at least one upstream", ErrInvalidConfig)
	}

	out.WarmupPacks = sanitizePackIDs(out.WarmupPacks)
	for _, id := range out.WarmupPacks {
		if _, ok := builtinWarmupPackMap[id]; !ok {
			return out, fmt.Errorf("%w: unknown warmup pack %q", ErrInvalidConfig, id)
		}
	}
	out.CustomWarmupDomains = sanitizeDomains(out.CustomWarmupDomains)

	return out, nil
}

func isHTTPURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// NormalizeUpstream strips any trailing dae outbound suffix ("-> direct", "-> Proxy"),
// quotes, whitespace, and dae-only schemes ("tcp+udp://", "udp://").
func NormalizeUpstream(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "->"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	s = strings.Trim(s, `"'`)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}

	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "tcp+udp://"):
		s = s[len("tcp+udp://"):]
	case strings.HasPrefix(lower, "udp://"):
		s = s[len("udp://"):]
	case strings.HasPrefix(lower, "http3://"):
		s = "h3://" + s[len("http3://"):]
	}

	return strings.TrimSpace(s)
}

func sanitizeUpstreams(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		u := NormalizeUpstream(item)
		if u == "" {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

func sanitizePackIDs(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		id := strings.ToLower(strings.TrimSpace(item))
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func sanitizeDomains(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		d := normalizeDomain(item)
		if d == "" {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

func normalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.Trim(d, `"'`)
	d = strings.TrimSuffix(d, ".")
	return strings.TrimSpace(d)
}

// needsBootstrap returns true for any DoH/DoT/DoQ/H3 upstream or any upstream
// containing a hostname rather than a bare IP address, preventing mosdns from
// falling back to /etc/resolv.conf and causing a resolution loop.
func needsBootstrap(addr string) bool {
	s := strings.TrimSpace(addr)
	lower := strings.ToLower(s)
	for _, prefix := range []string{"https://", "tls://", "quic://", "h3://"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}

	// Strip optional scheme like tcp:// or udp://
	rest := s
	if idx := strings.Index(rest, "://"); idx >= 0 {
		rest = rest[idx+3:]
	}
	// Strip path if any
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		rest = rest[:idx]
	}

	host := rest
	if h, _, err := net.SplitHostPort(rest); err == nil {
		host = h
	} else {
		host = strings.TrimPrefix(strings.TrimSuffix(rest, "]"), "[")
	}

	return net.ParseIP(host) == nil
}

// RenderYAML renders a valid mosdns v5.3.4 YAML configuration.
func RenderYAML(cfg Config, cacheDir string) string {
	return renderEngineYAML(cfg, cacheDir, EngineMosdns, nil)
}

// RenderOxiDNSYAML renders a valid OxiDNS v1.7+ YAML configuration with
// nested api.http.listen, cache_negative, literal IP:port bootstrap, and
// humantime idle_timeout.
func RenderOxiDNSYAML(cfg Config, cacheDir string) string {
	return renderEngineYAML(cfg, cacheDir, EngineOxiDNS, nil)
}

// RenderEngineYAML dispatches YAML rendering for either mosdns or oxidns.
func RenderEngineYAML(cfg Config, cacheDir, engine string) string {
	return RenderEngineYAMLWithBypass(cfg, cacheDir, engine, nil)
}

// RenderEngineYAMLWithBypass renders mosdns or oxidns YAML with an optional
// list of domain_set expressions (e.g. "domain:example.com", "full:node.example.com")
// that bypass the CN IP anti-pollution guard in seq_cn to prevent proxy
// bootstrap deadlocks.
func RenderEngineYAMLWithBypass(cfg Config, cacheDir, engine string, bypassExps []string) string {
	if strings.EqualFold(strings.TrimSpace(engine), EngineOxiDNS) {
		return renderEngineYAML(cfg, cacheDir, EngineOxiDNS, bypassExps)
	}
	return renderEngineYAML(cfg, cacheDir, EngineMosdns, bypassExps)
}

func renderEngineYAML(cfg Config, cacheDir, engine string, bypassExps []string) string {
	isOxiDNS := strings.EqualFold(strings.TrimSpace(engine), EngineOxiDNS)
	def := DefaultConfig()
	if cfg.CNPort <= 0 {
		cfg.CNPort = def.CNPort
	}
	if cfg.RemotePort <= 0 {
		cfg.RemotePort = def.RemotePort
	}
	if strings.TrimSpace(cfg.APIAddr) == "" {
		cfg.APIAddr = def.APIAddr
	}
	if cfg.CacheSizeCN <= 0 {
		cfg.CacheSizeCN = def.CacheSizeCN
	}
	if cfg.CacheSizeRemote <= 0 {
		cfg.CacheSizeRemote = def.CacheSizeRemote
	}
	if cfg.LazyCacheTTL < 0 {
		cfg.LazyCacheTTL = def.LazyCacheTTL
	}

	cnUpstreams := sanitizeUpstreams(cfg.CNUpstreams)
	if len(cnUpstreams) == 0 {
		cnUpstreams = def.CNUpstreams
	}
	remoteUpstreams := sanitizeUpstreams(cfg.RemoteUpstreams)
	if len(remoteUpstreams) == 0 {
		remoteUpstreams = def.RemoteUpstreams
	}

	rawCacheDir := strings.TrimSpace(cacheDir)
	if rawCacheDir == "" {
		sub := "mosdns"
		if isOxiDNS {
			sub = "oxidns"
		}
		rawCacheDir = filepath.Join(DefaultDataDir, sub)
	}
	cdir := filepath.ToSlash(rawCacheDir)
	cnDump := path.Join(cdir, cacheCNFilename)
	remoteDump := path.Join(cdir, cacheRemoteFilename)
	cnIPPath := path.Join(cdir, cnIPFilename)

	cnGuardActive := false
	if cfg.CNIPGuardEnabled() {
		if info, err := os.Stat(filepath.Join(rawCacheDir, cnIPFilename)); err == nil && !info.IsDir() && info.Size() > 0 {
			cnGuardActive = true
		}
	}

	threshold := cfg.CNFallbackThresholdMs
	if threshold <= 0 {
		threshold = DefaultCNFallbackThresholdMs
	}

	cnConcurrent := forwardConcurrent(len(cnUpstreams))
	remoteConcurrent := forwardConcurrent(len(remoteUpstreams))

	if isOxiDNS && cfg.IsFrontendMode() {
		return renderOxiDNSFrontendYAML(cfg, rawCacheDir, cdir, cnUpstreams, remoteUpstreams, cnGuardActive, threshold, bypassExps)
	}

	var sb strings.Builder
	sb.WriteString("log:\n")
	sb.WriteString("  level: warn\n")
	sb.WriteString("api:\n")
	if isOxiDNS {
		sb.WriteString("  http:\n")
		fmt.Fprintf(&sb, "    listen: %s\n", strconv.Quote(strings.TrimSpace(cfg.APIAddr)))
	} else {
		fmt.Fprintf(&sb, "  http: %s\n", strconv.Quote(strings.TrimSpace(cfg.APIAddr)))
	}
	sb.WriteString("plugins:\n")

	// cache_cn
	sb.WriteString("  - tag: cache_cn\n")
	sb.WriteString("    type: cache\n")
	sb.WriteString("    args:\n")
	fmt.Fprintf(&sb, "      size: %d\n", cfg.CacheSizeCN)
	fmt.Fprintf(&sb, "      lazy_cache_ttl: %d\n", cfg.LazyCacheTTL)
	fmt.Fprintf(&sb, "      dump_file: %s\n", cnDump)
	fmt.Fprintf(&sb, "      dump_interval: %d\n", DefaultDumpInterval)
	if isOxiDNS {
		sb.WriteString("      cache_negative: true\n")
	}

	// cache_remote
	sb.WriteString("  - tag: cache_remote\n")
	sb.WriteString("    type: cache\n")
	sb.WriteString("    args:\n")
	fmt.Fprintf(&sb, "      size: %d\n", cfg.CacheSizeRemote)
	fmt.Fprintf(&sb, "      lazy_cache_ttl: %d\n", cfg.LazyCacheTTL)
	fmt.Fprintf(&sb, "      dump_file: %s\n", remoteDump)
	fmt.Fprintf(&sb, "      dump_interval: %d\n", DefaultDumpInterval)
	if isOxiDNS {
		sb.WriteString("      cache_negative: true\n")
	}

	// forward_cn
	writeForwardPlugin(&sb, "forward_cn", cnConcurrent, cnUpstreams, isOxiDNS)

	// forward_remote
	writeForwardPlugin(&sb, "forward_remote", remoteConcurrent, remoteUpstreams, isOxiDNS)

	if cnGuardActive {
		// cn_ip: China IP list + private/reserved IPv4 CIDRs for anti-pollution verification
		sb.WriteString("  - tag: cn_ip\n")
		sb.WriteString("    type: ip_set\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      files:\n")
		fmt.Fprintf(&sb, "        - %s\n", strconv.Quote(cnIPPath))
		sb.WriteString("      ips:\n")
		for _, cidr := range []string{
			"10.0.0.0/8",
			"100.64.0.0/10",
			"127.0.0.0/8",
			"169.254.0.0/16",
			"172.16.0.0/12",
			"192.168.0.0/16",
		} {
			fmt.Fprintf(&sb, "        - %s\n", strconv.Quote(cidr))
		}

		// query_cn_verified: accept CN response only when resp_ip matches cn_ip; otherwise drop_resp
		sb.WriteString("  - tag: query_cn_verified\n")
		sb.WriteString("    type: sequence\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      - exec: $forward_cn\n")
		sb.WriteString("      - matches: resp_ip $cn_ip\n")
		sb.WriteString("        exec: accept\n")
		sb.WriteString("      - exec: drop_resp\n")

		// fallback_cn: fall back to forward_remote when CN response is polluted or exceeds threshold
		sb.WriteString("  - tag: fallback_cn\n")
		sb.WriteString("    type: fallback\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      primary: query_cn_verified\n")
		sb.WriteString("      secondary: forward_remote\n")
		fmt.Fprintf(&sb, "      threshold: %d\n", threshold)
		sb.WriteString("      always_standby: false\n")

		if len(bypassExps) > 0 {
			// bypass_cn_guard: proxy node & explicit direct CN domains whose legitimate IPs may be overseas
			sb.WriteString("  - tag: bypass_cn_guard\n")
			sb.WriteString("    type: domain_set\n")
			sb.WriteString("    args:\n")
			sb.WriteString("      exps:\n")
			for _, exp := range bypassExps {
				fmt.Fprintf(&sb, "        - %s\n", strconv.Quote(exp))
			}
		}
	}

	// seq_cn
	sb.WriteString("  - tag: seq_cn\n")
	sb.WriteString("    type: sequence\n")
	sb.WriteString("    args:\n")
	sb.WriteString("      - exec: $cache_cn\n")
	sb.WriteString("      - matches: has_resp\n")
	sb.WriteString("        exec: accept\n")
	if cnGuardActive {
		if len(bypassExps) > 0 {
			sb.WriteString("      - matches: qname $bypass_cn_guard\n")
			sb.WriteString("        exec: $forward_cn\n")
			sb.WriteString("      - matches: has_resp\n")
			sb.WriteString("        exec: accept\n")
		}
		sb.WriteString("      - exec: $fallback_cn\n")
	} else {
		sb.WriteString("      - exec: $forward_cn\n")
	}

	// seq_remote
	sb.WriteString("  - tag: seq_remote\n")
	sb.WriteString("    type: sequence\n")
	sb.WriteString("    args:\n")
	sb.WriteString("      - exec: $cache_remote\n")
	sb.WriteString("      - matches: has_resp\n")
	sb.WriteString("        exec: accept\n")
	sb.WriteString("      - exec: $forward_remote\n")

	// servers
	cnListen := fmt.Sprintf("127.0.0.1:%d", cfg.CNPort)
	remoteListen := fmt.Sprintf("127.0.0.1:%d", cfg.RemotePort)

	writeServerPlugin(&sb, "udp_cn", "udp_server", "seq_cn", cnListen)
	writeServerPlugin(&sb, "tcp_cn", "tcp_server", "seq_cn", cnListen)
	writeServerPlugin(&sb, "udp_remote", "udp_server", "seq_remote", remoteListen)
	writeServerPlugin(&sb, "tcp_remote", "tcp_server", "seq_remote", remoteListen)

	return sb.String()
}

func renderOxiDNSFrontendYAML(
	cfg Config,
	rawCacheDir string,
	cdir string,
	cnUpstreams []string,
	remoteUpstreams []string,
	cnGuardActive bool,
	threshold int,
	bypassExps []string,
) string {
	dataDirSlash := path.Dir(cdir)
	if dataDirSlash == "." || dataDirSlash == "/" {
		dataDirSlash = filepath.ToSlash(DefaultDataDir)
	}
	geositePath := path.Join(dataDirSlash, "geosite.dat")
	mainDump := path.Join(cdir, cacheMainFilename)
	queryDBPath := path.Join(cdir, queryDBFilename)
	customAllowPath := path.Join(cdir, customAllowFilename)
	adguardCustomPath := path.Join(cdir, adguardCustomFilename)
	learnedCNPath := path.Join(cdir, learnedCNFilename)
	cnIPPath := path.Join(cdir, cnIPFilename)

	adblockOn := cfg.AdblockEnabledBool()
	blockAAAAOn := cfg.BlockAAAAHTTPSBool()
	ipSelectorOn := cfg.IPSelectorEnabledBool() && cnGuardActive
	learnOn := cfg.LearnDomainEnabledBool() && cnGuardActive && !cfg.ZeroNodeDomestic
	recorderOn := cfg.QueryRecorderEnabledBool()
	retentionDays := cfg.EffectiveQueryRetentionDays()
	projListen := cfg.EffectiveProjectionListen()
	listenAddr := cfg.EffectiveListenAddr()
	mainCacheSize := cfg.EffectiveCacheSizeMain()
	hasExplicitCron := strings.TrimSpace(cfg.CronCNIPSchedule) != "" || strings.TrimSpace(cfg.CronCNIPURL) != ""
	cronAutoOn := cnGuardActive && cfg.CNIPAutoUpdateEnabled() && hasExplicitCron

	// Ensure custom non-public DoH domains and push.apple.com are covered in bypass_cn_guard in frontend mode.
	mergedBypass := mergeCustomDoHBypassExps(bypassExps, cnUpstreams, remoteUpstreams)
	effectiveBypass := make([]string, 0, len(mergedBypass)+1)
	hasPushApple := false
	for _, exp := range mergedBypass {
		effectiveBypass = append(effectiveBypass, exp)
		if strings.EqualFold(exp, "domain:push.apple.com") || strings.EqualFold(exp, "full:push.apple.com") {
			hasPushApple = true
		}
	}
	if !hasPushApple {
		effectiveBypass = append(effectiveBypass, "domain:push.apple.com")
	}

	effectiveRemote := append([]string(nil), remoteUpstreams...)
	if !cfg.ZeroNodeDomestic && len(effectiveRemote) == 1 && shouldAppendCloudflareBackup(effectiveRemote[0]) {
		effectiveRemote = append(effectiveRemote, "https://1.1.1.1/dns-query")
	}

	cnConcurrent := forwardConcurrent(len(cnUpstreams))

	var sb strings.Builder
	if cfg.ZeroNodeDomestic {
		sb.WriteString("# managed: oxidns (dual-core frontend mode; zero-node domestic direct)\n")
	} else {
		sb.WriteString("# managed: oxidns (dual-core frontend mode)\n")
	}
	sb.WriteString("log:\n")
	sb.WriteString("  level: warn\n\n")
	sb.WriteString("api:\n")
	sb.WriteString("  http:\n")
	fmt.Fprintf(&sb, "    listen: %s\n\n", strconv.Quote(strings.TrimSpace(cfg.APIAddr)))
	sb.WriteString("plugins:\n")

	// Observability & Audit
	sb.WriteString("  - tag: metrics\n")
	sb.WriteString("    type: metrics_collector\n")
	sb.WriteString("    args:\n")
	sb.WriteString("      name: main\n\n")

	if recorderOn {
		sb.WriteString("  - tag: recorder\n")
		sb.WriteString("    type: query_recorder\n")
		sb.WriteString("    args:\n")
		fmt.Fprintf(&sb, "      path: %s\n", queryDBPath)
		sb.WriteString("      queue_size: 8192\n")
		sb.WriteString("      batch_size: 256\n")
		sb.WriteString("      flush_interval_ms: 500\n")
		sb.WriteString("      memory_tail: 1024\n")
		fmt.Fprintf(&sb, "      retention_days: %d\n", retentionDays)
		sb.WriteString("      cleanup_interval_hours: 1\n\n")
	}

	// Rule Providers
	if adblockOn {
		sb.WriteString("  - tag: custom_allow\n")
		sb.WriteString("    type: domain_set\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      files:\n")
		fmt.Fprintf(&sb, "        - %s\n\n", customAllowPath)

		sb.WriteString("  - tag: geosite_ads\n")
		sb.WriteString("    type: geosite\n")
		sb.WriteString("    args:\n")
		fmt.Fprintf(&sb, "      file: %s\n", geositePath)
		sb.WriteString("      selectors:\n")
		sb.WriteString("        - category-ads-all\n\n")

		sb.WriteString("  - tag: adguard_custom\n")
		sb.WriteString("    type: adguard_rule\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      files:\n")
		fmt.Fprintf(&sb, "        - %s\n", adguardCustomPath)
		enabledSubs := make([]AdblockSubscription, 0)
		for _, sub := range cfg.EffectiveAdblockSubscriptions() {
			if sub.Enabled {
				enabledSubs = append(enabledSubs, sub)
				fmt.Fprintf(&sb, "        - %s\n", path.Join(cdir, adblockSubDirName, sub.ID+".txt"))
			}
		}
		sb.WriteString("\n")

		if len(enabledSubs) > 0 {
			subDir := path.Join(cdir, adblockSubDirName)
			sb.WriteString("  - tag: download_adblock_rules\n")
			sb.WriteString("    type: download\n")
			sb.WriteString("    args:\n")
			sb.WriteString("      timeout: 60s\n")
			sb.WriteString("      startup_if_missing: true\n")
			sb.WriteString("      downloads:\n")
			for _, sub := range enabledSubs {
				fmt.Fprintf(&sb, "        - url: %s\n", strconv.Quote(sub.URL))
				fmt.Fprintf(&sb, "          dir: %s\n", subDir)
				fmt.Fprintf(&sb, "          filename: %s.txt\n", sub.ID)
			}
			sb.WriteString("\n")

			sb.WriteString("  - tag: reload_adblock_rules\n")
			sb.WriteString("    type: reload_provider\n")
			sb.WriteString("    args:\n")
			sb.WriteString("      - $adguard_custom\n\n")

			sb.WriteString("  - tag: adblock_cron\n")
			sb.WriteString("    type: cron\n")
			sb.WriteString("    args:\n")
			sb.WriteString("      timezone: Asia/Shanghai\n")
			sb.WriteString("      jobs:\n")
			sb.WriteString("        - name: refresh_adblock_rules\n")
			sb.WriteString("          interval: 24h\n")
			sb.WriteString("          executors:\n")
			sb.WriteString("            - $download_adblock_rules\n")
			sb.WriteString("            - $reload_adblock_rules\n\n")
		}
	}

	if !cfg.ZeroNodeDomestic {
		sb.WriteString("  - tag: geosite_cn\n")
		sb.WriteString("    type: geosite\n")
		sb.WriteString("    args:\n")
		fmt.Fprintf(&sb, "      file: %s\n", geositePath)
		sb.WriteString("      selectors:\n")
		sb.WriteString("        - cn\n")
		sb.WriteString("        - apple-cn\n")
		sb.WriteString("        - tencent\n\n")

		sb.WriteString("  - tag: geosite_global\n")
		sb.WriteString("    type: geosite\n")
		sb.WriteString("    args:\n")
		fmt.Fprintf(&sb, "      file: %s\n", geositePath)
		sb.WriteString("      selectors:\n")
		sb.WriteString("        - geolocation-!cn\n\n")

		if len(effectiveBypass) > 0 {
			sb.WriteString("  - tag: bypass_cn_guard\n")
			sb.WriteString("    type: domain_set\n")
			sb.WriteString("    args:\n")
			sb.WriteString("      exps:\n")
			for _, exp := range effectiveBypass {
				fmt.Fprintf(&sb, "        - %s\n", strconv.Quote(exp))
			}
			sb.WriteString("\n")
		}
	}

	if cnGuardActive {
		sb.WriteString("  - tag: cn_ip\n")
		sb.WriteString("    type: ip_set\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      files:\n")
		fmt.Fprintf(&sb, "        - %s\n", cnIPPath)
		sb.WriteString("      ips:\n")
		for _, cidr := range []string{
			"10.0.0.0/8",
			"100.64.0.0/10",
			"127.0.0.0/8",
			"169.254.0.0/16",
			"172.16.0.0/12",
			"192.168.0.0/16",
		} {
			fmt.Fprintf(&sb, "        - %s\n", strconv.Quote(cidr))
		}
		sb.WriteString("\n")
	}

	if learnOn {
		sb.WriteString("  - tag: learned_cn\n")
		sb.WriteString("    type: dynamic_domain_set\n")
		sb.WriteString("    args:\n")
		fmt.Fprintf(&sb, "      path: %s\n\n", learnedCNPath)

		sb.WriteString("  - tag: learn_cn\n")
		sb.WriteString("    type: learn_domain\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      provider: learned_cn\n")
		sb.WriteString("      phase: after\n")
		sb.WriteString("      questions: first\n")
		sb.WriteString("      qtypes:\n")
		sb.WriteString("        - A\n")
		sb.WriteString("      success_only: true\n")
		sb.WriteString("      answer_required: true\n")
		sb.WriteString("      rule_kind: domain\n")
		sb.WriteString("      error_mode: continue\n\n")
	}

	// Actions & Unified Cache
	if adblockOn {
		sb.WriteString("  - tag: block_ads\n")
		sb.WriteString("    type: black_hole\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      mode: nxdomain\n")
		sb.WriteString("      short_circuit: true\n\n")
	}

	if blockAAAAOn {
		sb.WriteString("  - tag: block_nodata\n")
		sb.WriteString("    type: black_hole\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      mode: nodata\n")
		sb.WriteString("      short_circuit: true\n\n")
	}

	if ipSelectorOn {
		sb.WriteString("  - tag: cn_ip_selector\n")
		sb.WriteString("    type: ip_selector\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      selection_mode: best_within_budget\n")
		sb.WriteString("      probe_methods:\n")
		sb.WriteString("        - tcp:443\n")
		sb.WriteString("      cache:\n")
		sb.WriteString("        enabled: true\n\n")
	}

	sb.WriteString("  - tag: main_cache\n")
	sb.WriteString("    type: cache\n")
	sb.WriteString("    args:\n")
	fmt.Fprintf(&sb, "      size: %d\n", mainCacheSize)
	fmt.Fprintf(&sb, "      lazy_cache_ttl: %d\n", cfg.LazyCacheTTL)
	fmt.Fprintf(&sb, "      dump_file: %s\n", mainDump)
	fmt.Fprintf(&sb, "      dump_interval: %d\n", DefaultDumpInterval)
	sb.WriteString("      cache_negative: true\n\n")

	if projListen != "" {
		projURL := "http://" + strings.TrimPrefix(strings.TrimPrefix(projListen, "http://"), "https://")
		projURL = strings.TrimRight(projURL, "/") + "/projection"
		sb.WriteString("  - tag: push_honk_projection\n")
		sb.WriteString("    type: http_request\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      method: POST\n")
		fmt.Fprintf(&sb, "      url: %s\n", strconv.Quote(projURL))
		sb.WriteString("      phase: after\n")
		sb.WriteString("      async: true\n")
		sb.WriteString("      timeout: 150ms\n")
		sb.WriteString("      error_mode: continue\n")
		sb.WriteString("      json:\n")
		sb.WriteString("        qname: \"${qname}\"\n")
		sb.WriteString("        resp_ip: \"${resp_ip}\"\n")
		sb.WriteString("        rcode: \"${rcode_name}\"\n")
		sb.WriteString("        qtype: \"${qtype_name}\"\n")
		sb.WriteString("        ttl: 7200\n\n")
	}

	// Upstreams
	writeForwardPlugin(&sb, "forward_cn", cnConcurrent, cnUpstreams, true)
	sb.WriteString("\n")
	if !cfg.ZeroNodeDomestic {
		// Race all configured remote DoH upstreams concurrently (fastest clean upstream wins;
		// eliminates waiting 450ms for a slower primary when a faster regional DoH already replied).
		remoteConcurrent := len(effectiveRemote)
		if remoteConcurrent < 1 {
			remoteConcurrent = 1
		}
		if remoteConcurrent > 3 {
			remoteConcurrent = 3
		}
		writeForwardPlugin(&sb, "forward_remote", remoteConcurrent, effectiveRemote, true)
		sb.WriteString("\n")
	}

	// Pipelines
	if !cfg.ZeroNodeDomestic && cnGuardActive {
		sb.WriteString("  - tag: seq_cn_verified\n")
		sb.WriteString("    type: sequence\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      - exec: $forward_cn\n")
		if ipSelectorOn {
			sb.WriteString("      - matches: resp_ip $cn_ip\n")
			sb.WriteString("        exec: $cn_ip_selector\n")
		}
		sb.WriteString("      - matches: resp_ip $cn_ip\n")
		sb.WriteString("        exec: accept\n")
		sb.WriteString("      - exec: drop_resp\n\n")

		sb.WriteString("  - tag: fallback_cn\n")
		sb.WriteString("    type: fallback\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      primary: seq_cn_verified\n")
		sb.WriteString("      secondary: forward_remote\n")
		fmt.Fprintf(&sb, "      threshold: %d\n", threshold)
		sb.WriteString("      always_standby: false\n\n")

		// Zero-leak CN promotion: only invoked AFTER overseas DoH proves the answer IP is in cn_ip.
		sb.WriteString("  - tag: seq_promote_cn\n")
		sb.WriteString("    type: sequence\n")
		sb.WriteString("    args:\n")
		if learnOn {
			sb.WriteString("      - exec: $learn_cn\n")
		}
		sb.WriteString("      - exec: $forward_cn\n")
		if ipSelectorOn {
			sb.WriteString("      - matches: resp_ip $cn_ip\n")
			sb.WriteString("        exec: $cn_ip_selector\n")
		}
		sb.WriteString("      - exec: accept\n\n")

		// Zero-leak unknown-domain pipeline: ALWAYS query encrypted overseas DoH first so unknown /
		// DNS-leak-test domains NEVER touch Chinese domestic resolvers.
		sb.WriteString("  - tag: seq_unknown_zero_leak\n")
		sb.WriteString("    type: sequence\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      - exec: $forward_remote\n")
		sb.WriteString("      - matches: resp_ip $cn_ip\n")
		sb.WriteString("        exec: $seq_promote_cn\n")
		sb.WriteString("      - exec: accept\n\n")
	}

	// Main entry pipeline
	sb.WriteString("  - tag: seq_main\n")
	sb.WriteString("    type: sequence\n")
	sb.WriteString("    args:\n")
	sb.WriteString("      - exec: $metrics\n")
	if recorderOn {
		sb.WriteString("      - exec: $recorder\n")
	}
	if blockAAAAOn {
		sb.WriteString("      - matches: qtype AAAA HTTPS SVCB\n")
		sb.WriteString("        exec: $block_nodata\n")
	}
	if adblockOn {
		sb.WriteString("      - matches:\n")
		sb.WriteString("          - \"!qname $custom_allow\"\n")
		sb.WriteString("          - qname $geosite_ads\n")
		sb.WriteString("        exec: $block_ads\n")
		sb.WriteString("      - matches:\n")
		sb.WriteString("          - \"!qname $custom_allow\"\n")
		sb.WriteString("          - qname $adguard_custom\n")
		sb.WriteString("        exec: $block_ads\n")
	}
	if projListen != "" {
		sb.WriteString("      - exec: $push_honk_projection\n")
	}
	sb.WriteString("      - exec: $main_cache\n")
	sb.WriteString("      - matches: has_resp\n")
	sb.WriteString("        exec: accept\n")
	if cfg.ZeroNodeDomestic {
		sb.WriteString("      - exec: $forward_cn\n")
		if ipSelectorOn {
			sb.WriteString("      - matches: resp_ip $cn_ip\n")
			sb.WriteString("        exec: $cn_ip_selector\n")
		}
		sb.WriteString("      - exec: accept\n\n")
	} else {
		if len(effectiveBypass) > 0 {
			sb.WriteString("      - matches: qname $bypass_cn_guard\n")
			sb.WriteString("        exec: $forward_cn\n")
			sb.WriteString("      - matches: has_resp\n")
			sb.WriteString("        exec: accept\n")
		}
		// Match geosite_global (geolocation-!cn) BEFORE geosite_cn so overlapping domains
		// (e.g. browserleaks.com present in both lists) never leak to domestic CN DNS.
		sb.WriteString("      - matches: qname $geosite_global\n")
		sb.WriteString("        exec: $forward_remote\n")
		sb.WriteString("      - matches: has_resp\n")
		sb.WriteString("        exec: accept\n")
		cnTarget := "$forward_cn"
		if cnGuardActive {
			cnTarget = "$fallback_cn"
		}
		if learnOn {
			sb.WriteString("      - matches: qname $learned_cn\n")
			fmt.Fprintf(&sb, "        exec: %s\n", cnTarget)
			sb.WriteString("      - matches: has_resp\n")
			sb.WriteString("        exec: accept\n")
		}
		sb.WriteString("      - matches: qname $geosite_cn\n")
		fmt.Fprintf(&sb, "        exec: %s\n", cnTarget)
		sb.WriteString("      - matches: has_resp\n")
		sb.WriteString("        exec: accept\n")
		if cnGuardActive {
			sb.WriteString("      - exec: $seq_unknown_zero_leak\n\n")
		} else {
			sb.WriteString("      - exec: $forward_remote\n\n")
		}
	}

	// Unified LAN Entry (:53 UDP + TCP)
	writeServerPlugin(&sb, "udp_main", "udp_server", "seq_main", listenAddr)
	sb.WriteString("\n")
	writeServerPlugin(&sb, "tcp_main", "tcp_server", "seq_main", listenAddr)

	// Zero-Restart Daily Auto-Update for CN IP List
	if cronAutoOn {
		sb.WriteString("\n")
		sb.WriteString("  - tag: dl_cnip\n")
		sb.WriteString("    type: download\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      timeout: 30s\n")
		sb.WriteString("      startup_if_missing: false\n")
		sb.WriteString("      downloads:\n")
		fmt.Fprintf(&sb, "        - url: %s\n", strconv.Quote(cfg.EffectiveCronCNIPURL()))
		fmt.Fprintf(&sb, "          dir: %s\n", strconv.Quote(cdir))
		fmt.Fprintf(&sb, "          filename: %s\n\n", strconv.Quote(cnIPFilename))

		sb.WriteString("  - tag: reload_cnip\n")
		sb.WriteString("    type: reload_provider\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      - \"$cn_ip\"\n\n")

		sb.WriteString("  - tag: seq_update_cnip\n")
		sb.WriteString("    type: sequence\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      - exec: \"$dl_cnip\"\n")
		sb.WriteString("      - exec: \"$reload_cnip\"\n\n")

		sb.WriteString("  - tag: daily_cron\n")
		sb.WriteString("    type: cron\n")
		sb.WriteString("    args:\n")
		sb.WriteString("      timezone: \"Asia/Shanghai\"\n")
		sb.WriteString("      jobs:\n")
		sb.WriteString("        - name: refresh_cn_ip\n")
		fmt.Fprintf(&sb, "          schedule: %s\n", strconv.Quote(cfg.EffectiveCronCNIPSchedule()))
		sb.WriteString("          executors:\n")
		sb.WriteString("            - \"$seq_update_cnip\"\n")
	}

	_ = rawCacheDir
	return sb.String()
}

func shouldAppendCloudflareBackup(raw string) bool {
	u := NormalizeUpstream(raw)
	lower := strings.ToLower(u)
	if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "h3://") {
		return false
	}
	if ExtractCustomDoHDomain(u) != "" {
		return true
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(parsed.Hostname()))
	if ip == nil {
		return false
	}
	switch ip.String() {
	case "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220":
		return false
	default:
		return true
	}
}

func forwardConcurrent(n int) int {
	if n < 1 {
		return 1
	}
	if n > 3 {
		return 3
	}
	return n
}

func writeForwardPlugin(sb *strings.Builder, tag string, concurrent int, upstreams []string, isOxiDNS bool) {
	fmt.Fprintf(sb, "  - tag: %s\n", tag)
	sb.WriteString("    type: forward\n")
	sb.WriteString("    args:\n")
	fmt.Fprintf(sb, "      concurrent: %d\n", concurrent)
	if isOxiDNS && concurrent > 1 {
		sb.WriteString("      response_selection: balanced\n")
	}
	sb.WriteString("      upstreams:\n")
	for _, u := range upstreams {
		fmt.Fprintf(sb, "        - addr: %s\n", strconv.Quote(u))
		if needsBootstrap(u) {
			if isOxiDNS {
				fmt.Fprintf(sb, "          bootstrap: %s\n", strconv.Quote(DefaultOxiDNSBootstrap))
			} else {
				fmt.Fprintf(sb, "          bootstrap: %s\n", strconv.Quote(DefaultBootstrapDNS))
			}
		}
		lowerU := strings.ToLower(u)
		if strings.HasPrefix(lowerU, "https://") || strings.HasPrefix(lowerU, "h3://") {
			if isOxiDNS {
				sb.WriteString("          idle_timeout: 45s\n")
				sb.WriteString("          min_conns: 2\n")
				sb.WriteString("          timeout: 2500ms\n")
			} else {
				sb.WriteString("          idle_timeout: 45\n")
			}
		}
	}
}

func writeServerPlugin(sb *strings.Builder, tag, pluginType, entry, listen string) {
	fmt.Fprintf(sb, "  - tag: %s\n", tag)
	fmt.Fprintf(sb, "    type: %s\n", pluginType)
	sb.WriteString("    args:\n")
	fmt.Fprintf(sb, "      entry: %s\n", entry)
	fmt.Fprintf(sb, "      listen: %s\n", strconv.Quote(listen))
}

// RenderSystemdUnit renders the systemd service unit for honk-mosdns.
func RenderSystemdUnit(binaryPath, yamlPath, cacheDir string) string {
	return fmt.Sprintf(`[Unit]
Description=honk mosdns v5 local DNS cache engine
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s start -c %s -d %s
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, filepath.ToSlash(binaryPath), filepath.ToSlash(yamlPath), filepath.ToSlash(cacheDir))
}

// RenderOxiDNSSystemdUnit renders the systemd service unit for honk-oxidns
// including ExecStartPre config validation via `oxidns check`.
func RenderOxiDNSSystemdUnit(binaryPath, yamlPath, cacheDir string) string {
	bin := filepath.ToSlash(binaryPath)
	yml := filepath.ToSlash(yamlPath)
	dir := filepath.ToSlash(cacheDir)
	return fmt.Sprintf(`[Unit]
Description=honk OxiDNS local DNS cache engine (Rust)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=%s check -c %s -d %s
ExecStart=%s start -c %s -d %s
Restart=on-failure
RestartSec=2s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, bin, yml, dir, bin, yml, dir)
}

// RenderEngineSystemdUnit dispatches systemd unit rendering for mosdns or oxidns.
func RenderEngineSystemdUnit(engine, binaryPath, yamlPath, cacheDir string) string {
	if strings.EqualFold(strings.TrimSpace(engine), EngineOxiDNS) {
		return RenderOxiDNSSystemdUnit(binaryPath, yamlPath, cacheDir)
	}
	return RenderSystemdUnit(binaryPath, yamlPath, cacheDir)
}
