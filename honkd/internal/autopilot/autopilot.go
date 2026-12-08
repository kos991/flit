package autopilot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"honkd/internal/logging"
	"honkd/internal/mosdns"
	"honkd/internal/service"
	"honkd/internal/tune"
)

const (
	// DefaultInterval is the autonomous patrol cadence (15 seconds).
	DefaultInterval = 15 * time.Second
	// DefaultInitialDelay is the short startup grace period before the first patrol.
	DefaultInitialDelay = 2 * time.Second
	// DefaultMutationSettleWindow defers config-drift reconciliation briefly while
	// multi-step UI API writes (e.g. 30-routing -> 20-groups -> 10-nodes) are in flight.
	DefaultMutationSettleWindow = 3 * time.Second

	defaultHTTPTimeout     = 4 * time.Second
	suspendedStateFilename = "proxy-suspended.state"
)

// ServiceController controls a systemd unit (satisfied by *service.Manager).
type ServiceController interface {
	Do(ctx context.Context, action string) (service.ActionResult, error)
}

// Status exposes live telemetry of the autonomous self-healing supervisor.
type Status struct {
	Enabled         bool   `json:"enabled"`
	IntervalSec     int    `json:"interval_sec"`
	PatrolCount     uint64 `json:"patrol_count"`
	LastPatrolAt    string `json:"last_patrol_at,omitempty"`
	HealedCount     uint64 `json:"healed_count"`
	LastHealedAt    string `json:"last_healed_at,omitempty"`
	LastHealSummary string `json:"last_heal_summary,omitempty"`
}

// Config configures the 15-second autonomous self-healing controller.
type Config struct {
	Upstream       string
	ConfigDir      string
	DataDir        string
	TuneConfigPath string
	Interval             time.Duration
	InitialDelay         time.Duration
	MutationSettleWindow time.Duration
	TokenProvider        func() string
	OnTokenRejected      func(token string)
	ServiceMgr           ServiceController
	MosdnsMgr      *mosdns.Manager
	HTTPClient     *http.Client
	Logger         *logging.Logger

	// Optional dependency overrides for cross-platform unit tests.
	GOOS              string
	NftTableChecker   func(ctx context.Context, family, table string) bool
	TuneStatusReader  func(configPath string) tune.TuneStatus
	TuneApplier       func(opts tune.ApplyOptions) (*tune.ApplyResult, error)
	TuneExtrasApplier func(ctx context.Context, opts tune.StackExtrasApplyOptions) (tune.StackExtrasApplyResult, error)
	QuicExemptSyncer  func(ctx context.Context, exemptIPs []string) (bool, error)
	WarmupFunc        func(ctx context.Context) error
}

// Controller continuously patrols and heals the dual-core gateway foundations.
type Controller struct {
	upstream       string
	configDir      string
	dataDir        string
	tuneConfigPath string
	interval             time.Duration
	initialDelay         time.Duration
	mutationSettleWindow time.Duration
	tokenProvider        func() string
	onTokenRejected      func(token string)
	serviceMgr           ServiceController
	mosdnsMgr      *mosdns.Manager
	client         *http.Client
	logger         *logging.Logger

	goos              string
	nftTableChecker   func(ctx context.Context, family, table string) bool
	tuneStatusReader  func(configPath string) tune.TuneStatus
	tuneApplier       func(opts tune.ApplyOptions) (*tune.ApplyResult, error)
	tuneExtrasApplier func(ctx context.Context, opts tune.StackExtrasApplyOptions) (tune.StackExtrasApplyResult, error)
	quicExemptSyncer  func(ctx context.Context, exemptIPs []string) (bool, error)
	warmupFunc        func(ctx context.Context) error

	runMu sync.Mutex

	stateMu                       sync.Mutex
	status                        Status
	lastKnownSuspended            bool
	lastMutationAt                time.Time
	bbrUnsupported                bool
	cakeUnsupported               bool
	hasInitialFingerprint         bool
	lastConfigFingerprint         string
	lastSeenHonkPID               int
	lastProjectionRequests        uint64
	projectionHydratedForInstance bool

	warmupInFlight atomic.Bool
}

// New creates a new autonomous self-healing Controller.
func New(cfg Config) *Controller {
	interval := cfg.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	initDelay := cfg.InitialDelay
	if initDelay <= 0 {
		initDelay = DefaultInitialDelay
	}
	settleWin := cfg.MutationSettleWindow
	if settleWin <= 0 {
		settleWin = DefaultMutationSettleWindow
	}
	tunePath := strings.TrimSpace(cfg.TuneConfigPath)
	if tunePath == "" {
		tunePath = tune.DefaultConfigPath
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = logging.Default()
	}
	goos := strings.TrimSpace(cfg.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}

	nftChecker := cfg.NftTableChecker
	if nftChecker == nil {
		nftChecker = defaultNftTableExists
	}
	tuneReader := cfg.TuneStatusReader
	if tuneReader == nil {
		tuneReader = tune.StatusWithPath
	}
	tuneApply := cfg.TuneApplier
	if tuneApply == nil {
		tuneApply = tune.Apply
	}
	extrasApply := cfg.TuneExtrasApplier
	if extrasApply == nil {
		extrasApply = tune.ApplyStackExtras
	}
	quicSync := cfg.QuicExemptSyncer
	if quicSync == nil {
		quicSync = tune.SyncQuicRejectExemptIPs
	}

	intervalSec := int(interval / time.Second)
	if intervalSec <= 0 {
		intervalSec = 1
	}

	c := &Controller{
		upstream:             strings.TrimRight(strings.TrimSpace(cfg.Upstream), "/"),
		configDir:            strings.TrimSpace(cfg.ConfigDir),
		dataDir:              strings.TrimSpace(cfg.DataDir),
		tuneConfigPath:       tunePath,
		interval:             interval,
		initialDelay:         initDelay,
		mutationSettleWindow: settleWin,
		tokenProvider:        cfg.TokenProvider,
		onTokenRejected:      cfg.OnTokenRejected,
		serviceMgr:           cfg.ServiceMgr,
		mosdnsMgr:            cfg.MosdnsMgr,
		client:               client,
		logger:               logger,
		goos:                 goos,
		nftTableChecker:      nftChecker,
		tuneStatusReader:     tuneReader,
		tuneApplier:          tuneApply,
		tuneExtrasApplier:    extrasApply,
		quicExemptSyncer:     quicSync,
		warmupFunc:           cfg.WarmupFunc,
		lastKnownSuspended:   readPersistedSuspended(cfg.DataDir),
		status: Status{
			Enabled:     true,
			IntervalSec: intervalSec,
		},
	}
	if c.lastKnownSuspended && c.mosdnsMgr != nil {
		_ = c.mosdnsMgr.SetProxySuspended(true)
	}
	if c.warmupFunc == nil && c.mosdnsMgr != nil {
		c.warmupFunc = func(ctx context.Context) error {
			_, err := c.mosdnsMgr.Warmup(ctx, nil, nil)
			return err
		}
	}
	return c
}

// Start launches the autonomous patrol loop in a background goroutine.
func (c *Controller) Start(ctx context.Context) {
	if c == nil {
		return
	}
	go c.Run(ctx)
}

// Run executes an initial patrol shortly after startup and then every Interval until ctx is canceled.
func (c *Controller) Run(ctx context.Context) {
	if c == nil {
		return
	}
	initTimer := time.NewTimer(c.initialDelay)
	select {
	case <-ctx.Done():
		initTimer.Stop()
		return
	case <-initTimer.C:
		c.PatrolOnce(ctx)
	}

	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.PatrolOnce(ctx)
		}
	}
}

// Status returns a thread-safe snapshot of autonomous patrol telemetry.
func (c *Controller) Status() Status {
	if c == nil {
		return Status{Enabled: true, IntervalSec: int(DefaultInterval / time.Second)}
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.status
}

// NotifyAPIMutation records that an upstream config/node API write occurred so
// PatrolOnce defers file-drift reconciliation until multi-file edits settle.
func (c *Controller) NotifyAPIMutation() {
	if c == nil {
		return
	}
	c.stateMu.Lock()
	c.lastMutationAt = time.Now()
	c.stateMu.Unlock()
}

// SetSuspended records an explicit suspend/resume lifecycle transition, persists
// it across restarts, and aligns OxiDNS domestic fallback immediately.
func (c *Controller) SetSuspended(suspended bool) {
	if c == nil {
		return
	}
	c.stateMu.Lock()
	changed := c.lastKnownSuspended != suspended
	c.lastKnownSuspended = suspended
	dataDir := c.dataDir
	c.stateMu.Unlock()

	if changed {
		persistSuspendedState(dataDir, suspended)
	}
	if c.mosdnsMgr != nil {
		_ = c.mosdnsMgr.SetProxySuspended(suspended)
	}
}

// PatrolOnce runs a single end-to-end self-healing and drift-reconciliation pass.
func (c *Controller) PatrolOnce(ctx context.Context) {
	if c == nil || ctx.Err() != nil {
		return
	}

	c.runMu.Lock()
	defer c.runMu.Unlock()

	pctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()

	var healed []string

	// 1. Ensure OxiDNS dual-core foundation is active while preserving user preferences
	// (AdblockEnabled, IPSelectorEnabled, CustomAllow, AdguardCustom, custom RemoteUpstreams).
	var dnsSt mosdns.Status
	hasDNSStatus := false
	if c.mosdnsMgr != nil {
		dnsSt = c.mosdnsMgr.Status(pctx)
		hasDNSStatus = true
		if dnsSt.Installed {
			patch := mosdns.Config{
				Engine:               mosdns.EngineOxiDNS,
				Mode:                 mosdns.ModeFrontend,
				CNIPGuard:            boolPtr(true),
				LearnDomainEnabled:   boolPtr(true),
				BlockAAAAHTTPS:       boolPtr(true),
				QueryRecorderEnabled: boolPtr(true),
				CNIPAutoUpdate:       boolPtr(true),
			}
			needsEnable := !dnsSt.Enabled || !dnsSt.ServiceActive || dnsSt.Engine != mosdns.EngineOxiDNS || !dnsSt.Config.IsFrontendMode()
			needsFlags := !dnsSt.Config.CNIPGuardEnabled() ||
				!dnsSt.Config.LearnDomainEnabledBool() ||
				!dnsSt.Config.BlockAAAAHTTPSBool() ||
				!dnsSt.Config.QueryRecorderEnabledBool() ||
				!dnsSt.Config.CNIPAutoUpdateEnabled()

			if needsEnable {
				if updated, err := c.mosdnsMgr.Enable(pctx, &patch); err == nil {
					dnsSt = updated
					healed = append(healed, "自愈拉起 OxiDNS 双核底座")
				} else if c.logger != nil {
					c.logger.Warn("autopilot_oxidns_heal_failed", "error", err.Error())
				}
			} else if needsFlags {
				if updated, err := c.mosdnsMgr.UpdateConfig(pctx, patch); err == nil {
					dnsSt = updated
					healed = append(healed, "自愈校准 OxiDNS 防污染底座")
				} else if c.logger != nil {
					c.logger.Warn("autopilot_oxidns_flags_heal_failed", "error", err.Error())
				}
			}
		}
	}

	// 2. Ensure honk-core is running UNLESS lifecycle state is explicitly "suspended".
	lifecycleState, upstreamReachable := c.fetchLifecycleState(pctx)
	var persistSusp *bool
	c.stateMu.Lock()
	if upstreamReachable && lifecycleState != "" {
		nextSusp := strings.EqualFold(lifecycleState, "suspended")
		if nextSusp != c.lastKnownSuspended {
			c.lastKnownSuspended = nextSusp
			persistSusp = &nextSusp
		}
	}
	isSuspended := strings.EqualFold(lifecycleState, "suspended") || (!upstreamReachable && c.lastKnownSuspended)
	c.stateMu.Unlock()

	if persistSusp != nil {
		persistSuspendedState(c.dataDir, *persistSusp)
	}
	if c.mosdnsMgr != nil {
		_ = c.mosdnsMgr.SetProxySuspended(isSuspended)
	}

	honkPID := 0
	if c.serviceMgr != nil {
		if sr, err := c.serviceMgr.Do(pctx, "status"); err == nil && sr.Status != nil && sr.Status.Available {
			honkPID = sr.Status.MainPID
			if !isSuspended && !sr.Status.Active {
				if _, rerr := c.serviceMgr.Do(pctx, "restart"); rerr == nil {
					healed = append(healed, "自愈重启 honk-core 数据面")
					if sr2, err2 := c.serviceMgr.Do(pctx, "status"); err2 == nil && sr2.Status != nil {
						honkPID = sr2.Status.MainPID
					}
					if c.mosdnsMgr != nil {
						dnsSt = c.mosdnsMgr.Status(pctx)
					}
				} else if c.logger != nil {
					c.logger.Warn("autopilot_honk_restart_failed", "error", rerr.Error())
				}
			}
		}
	}

	// 3. Host firewall (nftables) & kernel acceleration (BBR + CAKE) self-healing on Linux.
	if c.goos == "linux" {
		if c.mosdnsMgr != nil && hasDNSStatus && dnsSt.Enabled && dnsSt.Engine == mosdns.EngineOxiDNS && dnsSt.Config.IsFrontendMode() {
			redirTableOK := c.nftTableChecker(pctx, "ip", "honk_dns_redirect")
			if changed, rerr := c.mosdnsMgr.EnsureDNSRedirect(pctx, !redirTableOK); rerr == nil && changed {
				healed = append(healed, "自愈恢复局域网 :53 劫持规则")
			}
		}

		if !c.nftTableChecker(pctx, "inet", "honk_quic_reject") {
			t := true
			exemptIPs := c.resolveUDP443ExemptIPs(pctx)
			if _, qerr := c.tuneExtrasApplier(pctx, tune.StackExtrasApplyOptions{
				QuicReject:    &t,
				QuicExemptIPs: exemptIPs,
			}); qerr == nil {
				healed = append(healed, "自愈恢复 QUIC 智能避让规则")
			}
		} else if c.hasDomainUDP443Nodes() {
			exemptIPs := c.resolveUDP443ExemptIPs(pctx)
			if qUpdated, qerr := c.quicExemptSyncer(pctx, exemptIPs); qerr == nil && qUpdated {
				healed = append(healed, "自愈同步 UDP-443 节点动态 IP 放行列表")
			}
		}

		ts := c.tuneStatusReader(c.tuneConfigPath)
		bbrOK := ts.BBR != nil && ts.BBR.Enabled && ts.ConfigExists
		c.stateMu.Lock()
		tryBBR := !bbrOK && !c.bbrUnsupported
		c.stateMu.Unlock()
		if tryBBR {
			if res, berr := c.tuneApplier(tune.ApplyOptions{
				Profile:    tune.ProfileAuto,
				CC:         "bbr",
				Qdisc:      "cake",
				ConfigPath: c.tuneConfigPath,
			}); berr == nil && res != nil && res.Applied {
				healed = append(healed, "自愈应用 BBR 内核调优")
			} else if berr != nil {
				c.stateMu.Lock()
				c.bbrUnsupported = true
				c.stateMu.Unlock()
			}
		}

		cakeOK := ts.StackExtras != nil && ts.StackExtras.Cake.Active
		c.stateMu.Lock()
		tryCAKE := !cakeOK && !c.cakeUnsupported
		c.stateMu.Unlock()
		if tryCAKE {
			t := true
			if res, cerr := c.tuneExtrasApplier(pctx, tune.StackExtrasApplyOptions{Cake: &t}); cerr == nil {
				if res.Status != nil && res.Status.Cake.Active {
					healed = append(healed, "自愈启用 CAKE 队列")
				} else {
					c.stateMu.Lock()
					c.cakeUnsupported = true
					c.stateMu.Unlock()
				}
			} else {
				c.stateMu.Lock()
				c.cakeUnsupported = true
				c.stateMu.Unlock()
			}
		}
	}

	// 4. Automatic Config & Node Drift Watcher (config.dae + config.d/*.dae + mosdns-engine.json).
	if c.configDir != "" && !c.isMutatingRecently() {
		fp := computeConfigFingerprint(c.configDir)
		c.stateMu.Lock()
		prevFP := c.lastConfigFingerprint
		hadInitial := c.hasInitialFingerprint
		c.stateMu.Unlock()

		if fp != "" && fp != prevFP {
			runtimeNodes, hasRuntimeNodes := c.fetchRuntimeNodes(pctx)
			grpRes, gerr := ReconcileGroupsAndRoutingWithNodes(c.configDir, runtimeNodes, hasRuntimeNodes)
			if gerr != nil && c.logger != nil {
				c.logger.Warn("autopilot_reconcile_groups_failed", "error", gerr.Error())
			}

			var syncRes mosdns.DualCoreSyncResult
			if c.mosdnsMgr != nil {
				var serr error
				syncRes, serr = c.mosdnsMgr.SyncDualCoreNodes(pctx)
				if serr != nil && c.logger != nil {
					c.logger.Warn("autopilot_sync_dualcore_failed", "error", serr.Error())
				}
			}
			quicUpdated, _ := c.quicExemptSyncer(pctx, syncRes.UDP443ExemptIPs)

			if (grpRes.GroupsUpdated || grpRes.RoutingUpdated) && !syncRes.RoutingUpdated && !isSuspended && c.serviceMgr != nil {
				_, _ = c.serviceMgr.Do(pctx, "reload")
			}

			newFP := computeConfigFingerprint(c.configDir)
			c.stateMu.Lock()
			c.lastConfigFingerprint = newFP
			c.hasInitialFingerprint = true
			c.stateMu.Unlock()

			if hadInitial && (grpRes.GroupsUpdated || grpRes.RoutingUpdated || syncRes.RoutingUpdated || syncRes.OxiDNSUpdated || quicUpdated) {
				healed = append(healed, "感知节点或配置变更，已自动对齐分组与双核规则")
			}
		}
	}

	// 5. eBPF Projection Re-Hydration on honk-core restart (0 injected/seeded IPs while OxiDNS active).
	if !isSuspended && hasDNSStatus && dnsSt.Enabled && dnsSt.ServiceActive &&
		dnsSt.Engine == mosdns.EngineOxiDNS && dnsSt.DualCore != nil && dnsSt.DualCore.ProjectionBridge != nil {
		pb := dnsSt.DualCore.ProjectionBridge
		if pb.Active {
			c.stateMu.Lock()
			restarted := (honkPID > 0 && c.lastSeenHonkPID > 0 && honkPID != c.lastSeenHonkPID) ||
				(pb.Requests < c.lastProjectionRequests)
			if restarted {
				c.projectionHydratedForInstance = false
			}
			if honkPID > 0 {
				c.lastSeenHonkPID = honkPID
			}
			c.lastProjectionRequests = pb.Requests

			needWarmup := pb.InjectedIPs == 0 && pb.SeededIPs == 0 && !c.projectionHydratedForInstance
			if needWarmup {
				c.projectionHydratedForInstance = true
			} else if pb.InjectedIPs > 0 || pb.SeededIPs > 0 {
				c.projectionHydratedForInstance = true
			}
			c.stateMu.Unlock()

			if needWarmup && c.warmupFunc != nil {
				c.triggerWarmupAsync(ctx)
				healed = append(healed, "检测到 eBPF 投影表为空，已触发双核预热回灌")
			}
		}
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	c.stateMu.Lock()
	c.status.PatrolCount++
	c.status.LastPatrolAt = nowStr
	if len(healed) > 0 {
		c.status.HealedCount += uint64(len(healed))
		c.status.LastHealedAt = nowStr
		c.status.LastHealSummary = strings.Join(healed, "；")
	}
	c.stateMu.Unlock()

	if len(healed) > 0 && c.logger != nil {
		c.logger.Info("autopilot_healed", "actions", strings.Join(healed, " | "), "count", len(healed))
	}
}

func (c *Controller) triggerWarmupAsync(parentCtx context.Context) {
	if c.warmupFunc == nil {
		return
	}
	if !c.warmupInFlight.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer c.warmupInFlight.Store(false)
		wctx, cancel := context.WithTimeout(parentCtx, 35*time.Second)
		defer cancel()
		if err := c.warmupFunc(wctx); err != nil && c.logger != nil {
			c.logger.Warn("autopilot_projection_warmup_failed", "error", err.Error())
		}
	}()
}

func (c *Controller) isMutatingRecently() bool {
	c.stateMu.Lock()
	last := c.lastMutationAt
	win := c.mutationSettleWindow
	c.stateMu.Unlock()
	return !last.IsZero() && time.Since(last) < win
}

func (c *Controller) currentToken() string {
	if c.tokenProvider == nil {
		return ""
	}
	return strings.TrimSpace(c.tokenProvider())
}

func (c *Controller) doUpstreamGet(ctx context.Context, path string) (*http.Response, error) {
	firstTok := c.currentToken()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.upstream+path, nil)
	if err != nil {
		return nil, err
	}
	if firstTok != "" {
		req.Header.Set("Authorization", "Bearer "+firstTok)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && firstTok != "" && c.onTokenRejected != nil {
		c.onTokenRejected(firstTok)
		if fallbackTok := c.currentToken(); fallbackTok != "" && fallbackTok != firstTok {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			retryReq, rerr := http.NewRequestWithContext(ctx, http.MethodGet, c.upstream+path, nil)
			if rerr != nil {
				return nil, rerr
			}
			retryReq.Header.Set("Authorization", "Bearer "+fallbackTok)
			retryReq.Header.Set("Accept", "application/json")
			return c.client.Do(retryReq)
		}
	}
	return resp, nil
}

func (c *Controller) fetchLifecycleState(ctx context.Context) (state string, reachable bool) {
	if c.upstream == "" {
		return "", false
	}
	rctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	resp, err := c.doUpstreamGet(rctx, "/api/v1/runtime?detail=summary")
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", resp.StatusCode < 500
	}

	var payload struct {
		Lifecycle *struct {
			State string `json:"state"`
		} `json:"lifecycle"`
		State string `json:"state"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		return "", true
	}
	if payload.Lifecycle != nil && strings.TrimSpace(payload.Lifecycle.State) != "" {
		return strings.TrimSpace(payload.Lifecycle.State), true
	}
	return strings.TrimSpace(payload.State), true
}

func (c *Controller) fetchRuntimeNodes(ctx context.Context) ([]RuntimeNodeInfo, bool) {
	if c.upstream == "" {
		return nil, false
	}
	nctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	resp, err := c.doUpstreamGet(nctx, "/api/v1/nodes")
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, false
	}

	type rawNode struct {
		Name            string `json:"name"`
		Protocol        string `json:"protocol"`
		SubscriptionTag string `json:"subscription_tag"`
	}
	var wrapped struct {
		Nodes []rawNode `json:"nodes"`
	}
	var list []rawNode
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Nodes != nil {
		list = wrapped.Nodes
	} else if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return nil, false
	}

	out := make([]RuntimeNodeInfo, 0, len(list))
	for _, n := range list {
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		if proto == "direct" || proto == "block" || proto == "reject" {
			continue
		}
		if name := strings.TrimSpace(n.Name); name != "" {
			out = append(out, RuntimeNodeInfo{
				Name:   name,
				Subtag: strings.TrimSpace(n.SubscriptionTag),
			})
		}
	}
	return out, true
}

func (c *Controller) hasDomainUDP443Nodes() bool {
	if c.configDir == "" {
		return false
	}
	for _, s := range mosdns.ExtractNodeSpecs(c.configDir) {
		if s.IsUDP443 && s.IsDomain {
			return true
		}
	}
	return false
}

func readPersistedSuspended(dataDir string) bool {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(trimmed, "state", suspendedStateFilename))
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(string(raw)), "suspended")
}

func persistSuspendedState(dataDir string, suspended bool) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return
	}
	p := filepath.Join(trimmed, "state", suspendedStateFilename)
	if suspended {
		_ = writeFileAtomic(p, []byte("suspended\n"), 0o600)
	} else {
		_ = os.Remove(p)
	}
}

func (c *Controller) resolveUDP443ExemptIPs(ctx context.Context) []string {
	if c.configDir == "" {
		return nil
	}
	hosts := mosdns.ExtractUDP443NodeHosts(c.configDir)
	if len(hosts) == 0 {
		return nil
	}
	set := make(map[string]struct{})
	resolver := &net.Resolver{}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			set[ip.String()] = struct{}{}
			continue
		}
		lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		addrs, err := resolver.LookupIPAddr(lctx, host)
		cancel()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a.IP != nil {
				set[a.IP.String()] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(set))
	for ip := range set {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func computeConfigFingerprint(configDir string) string {
	if strings.TrimSpace(configDir) == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(configDir, "config.dae"),
		filepath.Join(configDir, "mosdns-engine.json"),
	}
	if matches, err := filepath.Glob(filepath.Join(configDir, "config.d", "*.dae")); err == nil {
		sort.Strings(matches)
		candidates = append(candidates, matches...)
	}

	hasher := sha256.New()
	foundAny := false
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		foundAny = true
		_, _ = hasher.Write([]byte(filepath.Base(p)))
		_, _ = hasher.Write([]byte{0})
		_, _ = hasher.Write(raw)
		_, _ = hasher.Write([]byte{0})
	}
	if !foundAny {
		return ""
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func defaultNftTableExists(ctx context.Context, family, table string) bool {
	if _, err := exec.LookPath("nft"); err != nil {
		return false
	}
	nctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(nctx, "nft", "list", "table", family, table)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	return cmd.Run() == nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".autopilot-*")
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
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(path)
		if err2 := os.Rename(tmpName, path); err2 != nil {
			return fmt.Errorf("rename %s: %w", path, err)
		}
	}
	cleanup = false
	return nil
}

func boolPtr(v bool) *bool { return &v }
