package sysapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"honkd/internal/auth"
	"honkd/internal/autopilot"
	"honkd/internal/backup"
	"honkd/internal/doctor"
	"honkd/internal/kernel"
	"honkd/internal/logging"
	"honkd/internal/mosdns"
	"honkd/internal/netbird"
	"honkd/internal/network"
	"honkd/internal/service"
	"honkd/internal/tune"
	"honkd/internal/version"
)

const (
	defaultSubUA         = "mihomo/1.19.9"
	defaultSubTimeoutSec = 15
	maxSubTimeoutSec     = 30
	maxSubBodyBytes      = 10 * 1024 * 1024 // 10 MiB
	maxFetchReqBytes     = 64 * 1024        // 64 KiB JSON request body
	maxKernelJobLogLines = 200
)

// KernelUpgradeJobStatus reports live progress for an async kernel upgrade job.
type KernelUpgradeJobStatus struct {
	ID         string                `json:"id,omitempty"`
	Running    bool                  `json:"running"`
	Status     string                `json:"status"` // "idle" | "running" | "succeeded" | "failed"
	Package    string                `json:"package,omitempty"`
	StepIndex  int                   `json:"step_index"`
	TotalSteps int                   `json:"total_steps"`
	StepAction string                `json:"step_action,omitempty"`
	StepLabel  string                `json:"step_label,omitempty"`
	Percent    int                   `json:"percent"`
	Steps      []kernel.PlanStep     `json:"steps,omitempty"`
	Logs       []string              `json:"logs,omitempty"`
	StartedAt  string                `json:"started_at,omitempty"`
	FinishedAt string                `json:"finished_at,omitempty"`
	Error      string                `json:"error,omitempty"`
	Result     *kernel.UpgradeResult `json:"result,omitempty"`
}

// Config configures the /sys/* API handlers.
type Config struct {
	Upstream       string
	ConfigDir      string
	DataDir        string
	ServiceName    string
	TuneConfigPath string
	LogFile        string
	Logger         *logging.Logger
	JournalReader  func(ctx context.Context, unit string, lines int) ([]string, error)
	StartTime      time.Time
	Verifier       *auth.Verifier
	TokenStore     *auth.TokenStore
	ServiceMgr     *service.Manager
	MosdnsMgr         *mosdns.Manager
	NetbirdMgr        *netbird.Manager
	NetworkMgr        *network.Manager
	Autopilot         *autopilot.Controller
	FetchClient       *http.Client // optional custom transport/client for subscription fetch
	ExplainHTTPClient *http.Client // optional custom HTTP client for /sys/explain upstream & projection calls
	ProjectionURL     string       // optional override for honk-core :9526 projection HTTP base URL
	ExplainDNSLookup  ExplainDNSLookupFunc
	KernelUpgrader    func(kernel.UpgradeOptions) (*kernel.UpgradeResult, error)
	TuneProber        func(context.Context) tune.ProbeResult
	TuneExtrasApplier func(context.Context, tune.StackExtrasApplyOptions) (tune.StackExtrasApplyResult, error)
}

// Handler serves /sys/health (public) and auth-protected /sys/* endpoints.
type Handler struct {
	cfg                     Config
	healthClient            *http.Client
	kernelUpgradeMu         sync.Mutex
	kernelJobMu             sync.Mutex
	kernelUpgradeJob        KernelUpgradeJobStatus
	hasCustomKernelUpgrader bool

	metricsMu         sync.Mutex
	hasPrevCPUSample  bool
	prevCPUSample     cpuSample
	cpuModelOnce      sync.Once
	cpuModel          string
	procDir           string
	metricsSampleWait time.Duration
}

// New creates a new sysapi Handler.
func New(cfg Config) *Handler {
	if cfg.StartTime.IsZero() {
		cfg.StartTime = time.Now()
	}
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		cfg.ConfigDir = "/etc/honk"
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		cfg.DataDir = "/var/lib/honk"
	}
	if strings.TrimSpace(cfg.ServiceName) == "" {
		cfg.ServiceName = "honk-core"
	}
	if strings.TrimSpace(cfg.TuneConfigPath) == "" {
		cfg.TuneConfigPath = tune.DefaultConfigPath
	}
	cfg.Upstream = strings.TrimRight(strings.TrimSpace(cfg.Upstream), "/")
	if cfg.Verifier == nil {
		cfg.Verifier = auth.NewVerifier(cfg.Upstream, 10*time.Second)
	}
	if cfg.ServiceMgr == nil {
		cfg.ServiceMgr = service.NewManager(cfg.ServiceName)
	}
	if cfg.MosdnsMgr == nil {
		cfg.MosdnsMgr = mosdns.NewManager(mosdns.ManagerOptions{
			ConfigDir:       cfg.ConfigDir,
			DataDir:         cfg.DataDir,
			HonkServiceName: cfg.ServiceName,
			HonkServiceMgr:  cfg.ServiceMgr,
		})
	}
	if cfg.NetbirdMgr == nil {
		cfg.NetbirdMgr = netbird.NewManager(netbird.ManagerOptions{
			ConfigDir:       cfg.ConfigDir,
			DataDir:         cfg.DataDir,
			HonkServiceName: cfg.ServiceName,
			HonkServiceMgr:  cfg.ServiceMgr,
			MosdnsMgr:       cfg.MosdnsMgr,
		})
	}
	if cfg.NetworkMgr == nil {
		cfg.NetworkMgr = network.NewManager(network.ManagerOptions{
			ConfigDir:       cfg.ConfigDir,
			DataDir:         cfg.DataDir,
			HonkServiceName: cfg.ServiceName,
			HonkServiceMgr:  cfg.ServiceMgr,
			Logger:          cfg.Logger,
		})
	}
	if cfg.JournalReader == nil {
		cfg.JournalReader = logging.ReadJournald
	}
	hasCustomUpgrader := cfg.KernelUpgrader != nil
	if cfg.KernelUpgrader == nil {
		cfg.KernelUpgrader = kernel.Upgrade
	}
	if cfg.TuneProber == nil {
		cfg.TuneProber = tune.ProbeNetwork
	}
	if cfg.TuneExtrasApplier == nil {
		cfg.TuneExtrasApplier = tune.ApplyStackExtras
	}
	if strings.TrimSpace(cfg.LogFile) == "" && cfg.Logger != nil {
		cfg.LogFile = cfg.Logger.FilePath()
	}

	return &Handler{
		cfg:                     cfg,
		healthClient:            &http.Client{Timeout: 3 * time.Second},
		kernelUpgradeJob:        KernelUpgradeJobStatus{Status: "idle"},
		hasCustomKernelUpgrader: hasCustomUpgrader,
	}
}

// Register mounts all /sys/* routes onto mux.
func (h *Handler) Register(mux *http.ServeMux) {
	protect := h.cfg.Verifier.Middleware

	mux.HandleFunc("/sys/health", h.handleHealth)
	mux.Handle("/sys/metrics", protect(http.HandlerFunc(h.handleMetrics)))
	mux.Handle("/sys/doctor", protect(http.HandlerFunc(h.handleDoctor)))
	mux.Handle("/sys/interfaces", protect(http.HandlerFunc(h.handleInterfaces)))
	mux.Handle("/sys/service/", protect(http.HandlerFunc(h.handleService)))
	mux.Handle("/sys/subscription/fetch", protect(http.HandlerFunc(h.handleSubscriptionFetch)))
	mux.Handle("/sys/backup", protect(http.HandlerFunc(h.handleBackup)))
	mux.Handle("/sys/kernel", protect(http.HandlerFunc(h.handleKernel)))
	mux.Handle("/sys/kernel/upgrade", protect(http.HandlerFunc(h.handleKernelUpgrade)))
	mux.Handle("/sys/kernel/upgrade/status", protect(http.HandlerFunc(h.handleKernelUpgradeStatus)))
	mux.Handle("/sys/tune", protect(http.HandlerFunc(h.handleTuneStatus)))
	mux.Handle("/sys/tune/apply", protect(http.HandlerFunc(h.handleTuneApply)))
	mux.Handle("/sys/tune/rollback", protect(http.HandlerFunc(h.handleTuneRollback)))
	mux.Handle("/sys/tune/probe", protect(http.HandlerFunc(h.handleTuneProbe)))
	mux.Handle("/sys/tune/extras", protect(http.HandlerFunc(h.handleTuneExtras)))
	mux.Handle("/sys/logs", protect(http.HandlerFunc(h.handleLogs)))
	mux.Handle("/sys/dns-engine", protect(http.HandlerFunc(h.handleDNSEngineStatus)))
	mux.Handle("/sys/dns-engine/enable", protect(http.HandlerFunc(h.handleDNSEngineEnable)))
	mux.Handle("/sys/dns-engine/disable", protect(http.HandlerFunc(h.handleDNSEngineDisable)))
	mux.Handle("/sys/dns-engine/config", protect(http.HandlerFunc(h.handleDNSEngineConfig)))
	mux.Handle("/sys/dns-engine/flush", protect(http.HandlerFunc(h.handleDNSEngineFlush)))
	mux.Handle("/sys/dns-engine/warmup", protect(http.HandlerFunc(h.handleDNSEngineWarmup)))
	mux.Handle("/sys/dns-engine/update-cn-ip", protect(http.HandlerFunc(h.handleDNSEngineUpdateCNIP)))
	mux.Handle("/sys/dns-engine/audit", protect(http.HandlerFunc(h.handleDNSEngineAudit)))
	mux.Handle("/sys/dns-engine/rules", protect(http.HandlerFunc(h.handleDNSEngineRules)))
	mux.Handle("/sys/dns-engine/adblock-subscriptions", protect(http.HandlerFunc(h.handleDNSEngineAdblockSubscriptions)))
	mux.Handle("/sys/dns-engine/adblock-subscriptions/refresh", protect(http.HandlerFunc(h.handleDNSEngineRefreshAdblockSubscriptions)))
	mux.Handle("/sys/dns-engine/learned/clear", protect(http.HandlerFunc(h.handleDNSEngineClearLearned)))
	mux.Handle("/sys/network", protect(http.HandlerFunc(h.handleNetworkStatus)))
	mux.Handle("/sys/network/apply", protect(http.HandlerFunc(h.handleNetworkApply)))
	mux.HandleFunc("/sys/network/confirm", h.handleNetworkConfirm)
	mux.Handle("/sys/network/rollback", protect(http.HandlerFunc(h.handleNetworkRollback)))
	mux.Handle("/sys/components", protect(http.HandlerFunc(h.handleComponents)))
	mux.Handle("/sys/components/toggle", protect(http.HandlerFunc(h.handleComponentsToggle)))
	mux.Handle("/sys/components/repair", protect(http.HandlerFunc(h.handleComponentsRepair)))
	mux.Handle("/sys/dualcore/sync-nodes", protect(http.HandlerFunc(h.handleDualCoreSyncNodes)))
	mux.Handle("/sys/explain", protect(http.HandlerFunc(h.handleExplain)))
	mux.Handle("/sys/netbird", protect(http.HandlerFunc(h.handleNetbirdStatus)))
	mux.Handle("/sys/netbird/install", protect(http.HandlerFunc(h.handleNetbirdInstall)))
	mux.Handle("/sys/netbird/up", protect(http.HandlerFunc(h.handleNetbirdUp)))
	mux.Handle("/sys/netbird/down", protect(http.HandlerFunc(h.handleNetbirdDown)))
	mux.Handle("/sys/netbird/config", protect(http.HandlerFunc(h.handleNetbirdConfig)))
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}

	upstreamOK := h.probeUpstream(r.Context())
	uptime := int64(time.Since(h.cfg.StartTime).Seconds())
	if uptime < 0 {
		uptime = 0
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"version":     version.Version,
		"uptime_sec":  uptime,
		"upstream":    h.cfg.Upstream,
		"upstream_ok": upstreamOK,
	})
}

func (h *Handler) probeUpstream(ctx context.Context) bool {
	if h.cfg.Upstream == "" {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, http.MethodGet, h.cfg.Upstream+"/api", nil)
	if err != nil {
		return false
	}
	resp, err := h.healthClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode < 500
}

func (h *Handler) handleDoctor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}

	report := doctor.Run(r.Context(), doctor.Options{
		ConfigDir:   h.cfg.ConfigDir,
		DataDir:     h.cfg.DataDir,
		ServiceName: h.cfg.ServiceName,
	})
	writeJSON(w, http.StatusOK, report)
}

func (h *Handler) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}

	ifaces, err := doctor.ListInterfaces()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "interfaces_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"interfaces": ifaces,
	})
}

func (h *Handler) handleService(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimPrefix(r.URL.Path, "/sys/service/")
	action = strings.Trim(action, "/")
	if action == "" || strings.Contains(action, "/") {
		writeError(w, http.StatusBadRequest, "invalid_action", "expected /sys/service/{status|start|stop|restart|reload}")
		return
	}

	if !service.IsValidAction(action) {
		writeError(w, http.StatusBadRequest, "invalid_action",
			fmt.Sprintf("unsupported service action %q (allowed: %s)", action, strings.Join(service.AllowedActions, ", ")))
		return
	}

	if action == "status" {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "status requires GET or POST")
			return
		}
	} else {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "mutating service actions require POST")
			return
		}
	}

	res, err := h.cfg.ServiceMgr.Do(r.Context(), action)
	if err != nil {
		if errors.Is(err, service.ErrSystemctlUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, res)
			return
		}
		writeJSON(w, http.StatusInternalServerError, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type subscriptionFetchRequest struct {
	URL        string `json:"url"`
	UA         string `json:"ua"`
	HWID       string `json:"hwid"`
	TimeoutSec int    `json:"timeout_sec"`
}

func (h *Handler) handleSubscriptionFetch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var reqBody subscriptionFetchRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&reqBody); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	rawURL := strings.TrimSpace(reqBody.URL)
	if rawURL == "" {
		writeError(w, http.StatusBadRequest, "invalid_url", "url is required")
		return
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_url", "malformed url: "+err.Error())
		return
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		writeError(w, http.StatusBadRequest, "invalid_scheme", "only http and https URLs are allowed")
		return
	}
	if parsed.Host == "" {
		writeError(w, http.StatusBadRequest, "invalid_url", "url must include host")
		return
	}

	timeoutSec := reqBody.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = defaultSubTimeoutSec
	}
	if timeoutSec > maxSubTimeoutSec {
		timeoutSec = maxSubTimeoutSec
	}

	ua := strings.TrimSpace(reqBody.UA)
	if ua == "" {
		ua = defaultSubUA
	}

	fctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutSec)*time.Second)
	defer cancel()

	outReq, err := http.NewRequestWithContext(fctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, "request_error", err.Error())
		return
	}
	outReq.Header.Set("User-Agent", ua)
	if hwid := strings.TrimSpace(reqBody.HWID); hwid != "" {
		outReq.Header.Set("X-HWID", hwid)
	}

	client := h.cfg.FetchClient
	if client == nil {
		client = &http.Client{Timeout: time.Duration(timeoutSec) * time.Second}
	}

	resp, err := client.Do(outReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, "fetch_failed", err.Error())
		return
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSubBodyBytes+1))
	if err != nil {
		writeError(w, http.StatusBadGateway, "read_failed", err.Error())
		return
	}
	if len(data) > maxSubBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "body_too_large",
			fmt.Sprintf("subscription body exceeds max limit of %d bytes", maxSubBodyBytes))
		return
	}

	headers := map[string]string{
		"subscription_userinfo": resp.Header.Get("Subscription-Userinfo"),
	}
	if v := resp.Header.Get("Profile-Update-Interval"); v != "" {
		headers["profile_update_interval"] = v
	}
	if v := resp.Header.Get("Content-Disposition"); v != "" {
		headers["content_disposition"] = v
	}
	if v := resp.Header.Get("Profile-Web-Page-Url"); v != "" {
		headers["profile_web_page_url"] = v
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status_code":  resp.StatusCode,
		"content_type": resp.Header.Get("Content-Type"),
		"headers":      headers,
		"body":         string(data),
		"bytes":        len(data),
	})
}

func (h *Handler) handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET or POST is allowed")
		return
	}

	if _, err := os.Stat(h.cfg.ConfigDir); err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, "config_dir_not_found",
				fmt.Sprintf("config directory %q does not exist", h.cfg.ConfigDir))
			return
		}
		writeError(w, http.StatusInternalServerError, "stat_failed", err.Error())
		return
	}

	var buf bytes.Buffer
	if _, err := backup.WriteArchive(h.cfg.ConfigDir, &buf); err != nil {
		writeError(w, http.StatusInternalServerError, "backup_failed", err.Error())
		return
	}

	filename := fmt.Sprintf("honk-backup-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) handleKernel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}
	writeJSON(w, http.StatusOK, kernel.Status())
}

type kernelUpgradeRequest struct {
	Flavor string `json:"flavor"`
	Branch string `json:"branch"`
	Level  string `json:"level"`
	DryRun bool   `json:"dry_run"`
	Yes    bool   `json:"yes"`
	Reboot bool   `json:"reboot"`
	Async  bool   `json:"async"`
}

func appendCappedLogs(logs []string, lines ...string) []string {
	for _, raw := range lines {
		for _, line := range strings.Split(raw, "\n") {
			trimmed := strings.TrimRight(line, "\r")
			if strings.TrimSpace(trimmed) == "" {
				continue
			}
			logs = append(logs, trimmed)
		}
	}
	if len(logs) > maxKernelJobLogLines {
		logs = append([]string(nil), logs[len(logs)-maxKernelJobLogLines:]...)
	}
	return logs
}

func (h *Handler) kernelUpgradeJobSnapshot() KernelUpgradeJobStatus {
	h.kernelJobMu.Lock()
	defer h.kernelJobMu.Unlock()

	snap := h.kernelUpgradeJob
	if snap.Status == "" {
		snap.Status = "idle"
	}
	if len(h.kernelUpgradeJob.Steps) > 0 {
		snap.Steps = make([]kernel.PlanStep, len(h.kernelUpgradeJob.Steps))
		copy(snap.Steps, h.kernelUpgradeJob.Steps)
	}
	if len(h.kernelUpgradeJob.Logs) > 0 {
		snap.Logs = make([]string, len(h.kernelUpgradeJob.Logs))
		copy(snap.Logs, h.kernelUpgradeJob.Logs)
	}
	return snap
}

func (h *Handler) handleKernelUpgradeStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}
	writeJSON(w, http.StatusOK, h.kernelUpgradeJobSnapshot())
}

func validateKernelUpgradeRequest(req kernelUpgradeRequest) error {
	flavor := strings.ToLower(strings.TrimSpace(req.Flavor))
	if flavor != "" && flavor != "xanmod" && flavor != "debian-backports" {
		return fmt.Errorf("unsupported kernel flavor %q (allowed: xanmod, debian-backports)", flavor)
	}
	branch := strings.ToLower(strings.TrimSpace(req.Branch))
	if branch != "" && branch != "main" && branch != "lts" && branch != "edge" {
		return fmt.Errorf("unsupported xanmod branch %q (allowed: main, lts, edge)", branch)
	}
	level := strings.ToLower(strings.TrimSpace(req.Level))
	if level != "" && level != "auto" && level != "v1" && level != "v2" && level != "v3" && level != "v4" {
		return fmt.Errorf("unsupported x86-64 psABI level %q (allowed: auto, v1, v2, v3, v4)", level)
	}
	if !req.DryRun && !req.Yes {
		return errors.New("kernel upgrade requires yes=true confirmation (or set dry_run=true to preview)")
	}
	return nil
}

func (h *Handler) handleKernelUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var reqBody kernelUpgradeRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&reqBody); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	if err := validateKernelUpgradeRequest(reqBody); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_kernel_upgrade_option", err.Error())
		return
	}

	opts := kernel.UpgradeOptions{
		Flavor: strings.TrimSpace(reqBody.Flavor),
		Branch: strings.TrimSpace(reqBody.Branch),
		Level:  strings.TrimSpace(reqBody.Level),
		DryRun: reqBody.DryRun,
		Yes:    reqBody.Yes,
		Reboot: reqBody.Reboot,
	}

	if !opts.DryRun && reqBody.Async {
		plan, err := kernel.PlanUpgrade(opts)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_kernel_upgrade_option", err.Error())
			return
		}
		if !h.kernelUpgradeMu.TryLock() {
			writeError(w, http.StatusConflict, "kernel_upgrade_busy", "another kernel upgrade is already in progress")
			return
		}

		stepsCopy := make([]kernel.PlanStep, len(plan.Steps))
		copy(stepsCopy, plan.Steps)
		nowStr := time.Now().UTC().Format(time.RFC3339)

		h.kernelJobMu.Lock()
		h.kernelUpgradeJob = KernelUpgradeJobStatus{
			ID:         fmt.Sprintf("ku-%d", time.Now().UnixNano()),
			Running:    true,
			Status:     "running",
			Package:    plan.Package,
			StepIndex:  0,
			TotalSteps: len(stepsCopy),
			StepAction: "init",
			StepLabel:  "准备执行内核升级",
			Percent:    5,
			Steps:      stepsCopy,
			Logs:       []string{fmt.Sprintf("开始升级宿主机内核：%s（共 %d 个步骤）", plan.Package, len(stepsCopy))},
			StartedAt:  nowStr,
		}
		h.kernelJobMu.Unlock()

		snap := h.kernelUpgradeJobSnapshot()

		go func() {
			defer h.kernelUpgradeMu.Unlock()

			var (
				res *kernel.UpgradeResult
				err error
			)
			if h.hasCustomKernelUpgrader {
				res, err = h.cfg.KernelUpgrader(opts)
			} else {
				res, err = kernel.UpgradeWithProgress(context.Background(), opts, func(ev kernel.ProgressEvent) {
					h.kernelJobMu.Lock()
					if ev.StepIndex > 0 {
						h.kernelUpgradeJob.StepIndex = ev.StepIndex
					}
					if ev.TotalSteps > 0 {
						h.kernelUpgradeJob.TotalSteps = ev.TotalSteps
					}
					if ev.StepAction != "" {
						h.kernelUpgradeJob.StepAction = ev.StepAction
					}
					if ev.StepLabel != "" {
						h.kernelUpgradeJob.StepLabel = ev.StepLabel
					}
					if ev.Percent > h.kernelUpgradeJob.Percent {
						h.kernelUpgradeJob.Percent = ev.Percent
					}
					if ev.LogLine != "" {
						h.kernelUpgradeJob.Logs = appendCappedLogs(h.kernelUpgradeJob.Logs, ev.LogLine)
					}
					h.kernelJobMu.Unlock()
				})
			}

			finishedAt := time.Now().UTC().Format(time.RFC3339)
			h.kernelJobMu.Lock()
			h.kernelUpgradeJob.Running = false
			h.kernelUpgradeJob.FinishedAt = finishedAt
			h.kernelUpgradeJob.Result = res
			if h.hasCustomKernelUpgrader && res != nil && len(res.Outputs) > 0 {
				h.kernelUpgradeJob.Logs = appendCappedLogs(h.kernelUpgradeJob.Logs, res.Outputs...)
			}
			if err != nil {
				h.kernelUpgradeJob.Status = "failed"
				h.kernelUpgradeJob.Error = err.Error()
				h.kernelUpgradeJob.StepLabel = "内核升级失败"
				h.kernelUpgradeJob.Logs = appendCappedLogs(h.kernelUpgradeJob.Logs, "ERROR: "+err.Error())
			} else {
				h.kernelUpgradeJob.Status = "succeeded"
				h.kernelUpgradeJob.Percent = 100
				if h.kernelUpgradeJob.TotalSteps > 0 {
					h.kernelUpgradeJob.StepIndex = h.kernelUpgradeJob.TotalSteps
				}
				h.kernelUpgradeJob.StepAction = "done"
				h.kernelUpgradeJob.StepLabel = "内核升级完成"
				if res != nil && res.Message != "" {
					if len(h.kernelUpgradeJob.Logs) == 0 || h.kernelUpgradeJob.Logs[len(h.kernelUpgradeJob.Logs)-1] != res.Message {
						h.kernelUpgradeJob.Logs = appendCappedLogs(h.kernelUpgradeJob.Logs, res.Message)
					}
				}
			}
			h.kernelJobMu.Unlock()
		}()

		writeJSON(w, http.StatusAccepted, map[string]any{
			"accepted": true,
			"job":      snap,
		})
		return
	}

	if !opts.DryRun {
		if !h.kernelUpgradeMu.TryLock() {
			writeError(w, http.StatusConflict, "kernel_upgrade_busy", "another kernel upgrade is already in progress")
			return
		}
		defer h.kernelUpgradeMu.Unlock()
	}

	res, err := h.cfg.KernelUpgrader(opts)
	if err != nil {
		errMsg := err.Error()
		if strings.Contains(errMsg, "unsupported ") || strings.Contains(errMsg, "only supported on amd64") {
			writeError(w, http.StatusBadRequest, "invalid_kernel_upgrade_option", errMsg)
			return
		}
		writeError(w, http.StatusInternalServerError, "kernel_upgrade_failed", errMsg)
		return
	}

	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleTuneStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}
	writeJSON(w, http.StatusOK, tune.StatusWithPath(h.cfg.TuneConfigPath))
}

type tuneApplyRequest struct {
	Profile       string `json:"profile"`
	BandwidthMbps int    `json:"bandwidth_mbps"`
	RTTMs         int    `json:"rtt_ms"`
	CC            string `json:"cc"`
	Qdisc         string `json:"qdisc"`
	DryRun        bool   `json:"dry_run"`
}

func (h *Handler) handleTuneApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var reqBody tuneApplyRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&reqBody); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	res, err := tune.Apply(tune.ApplyOptions{
		Profile:       reqBody.Profile,
		BandwidthMbps: reqBody.BandwidthMbps,
		RTTMs:         reqBody.RTTMs,
		CC:            reqBody.CC,
		Qdisc:         reqBody.Qdisc,
		ConfigPath:    h.cfg.TuneConfigPath,
		DryRun:        reqBody.DryRun,
	})
	if err != nil {
		if errors.Is(err, tune.ErrInvalidOption) {
			writeError(w, http.StatusBadRequest, "invalid_tune_option", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "tune_apply_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleTuneRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	res, err := tune.Rollback(h.cfg.TuneConfigPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "tune_rollback_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleTuneProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	pctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, h.cfg.TuneProber(pctx))
}

func (h *Handler) handleTuneExtras(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var opts tune.StackExtrasApplyOptions
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&opts); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	ectx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	if opts.QuicReject != nil && *opts.QuicReject && len(opts.QuicExemptIPs) == 0 {
		opts.QuicExemptIPs = h.resolveUDP443ExemptIPs(ectx)
	}

	res, err := h.cfg.TuneExtrasApplier(ectx, opts)
	if err != nil {
		if errors.Is(err, tune.ErrInvalidOption) {
			writeError(w, http.StatusBadRequest, "invalid_tune_extras_option", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "tune_extras_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}

	q := r.URL.Query()
	source := strings.TrimSpace(q.Get("source"))
	if source == "" {
		source = "honkd"
	}
	if source != "honkd" && source != "honk-core" && source != "core7" && source != "honk-oxidns" {
		writeError(w, http.StatusBadRequest, "invalid_source", "source must be 'honkd', 'core7', 'honk-core', or 'honk-oxidns'")
		return
	}

	linesReq := logging.DefaultTailLines
	if rawLines := strings.TrimSpace(q.Get("lines")); rawLines != "" {
		parsed, err := strconv.Atoi(rawLines)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_lines", "lines must be an integer")
			return
		}
		if parsed < logging.MinTailLines {
			parsed = logging.MinTailLines
		} else if parsed > logging.MaxTailLines {
			parsed = logging.MaxTailLines
		}
		linesReq = parsed
	}

	var (
		lines       []string
		logFilePath string
	)

	switch source {
	case "honkd":
		logFilePath = strings.TrimSpace(h.cfg.LogFile)
		if logFilePath == "" && h.cfg.Logger != nil {
			logFilePath = h.cfg.Logger.FilePath()
		}

		loaded := false
		if logFilePath != "" {
			if fileLines, err := logging.ReadTailFile(logFilePath, linesReq); err == nil {
				lines = fileLines
				loaded = true
			}
		}
		if !loaded && h.cfg.Logger != nil {
			ringLines := h.cfg.Logger.TailRing(linesReq)
			if len(ringLines) > 0 {
				lines = ringLines
				loaded = true
			}
		}
		if !loaded {
			jctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			if jLines, err := h.cfg.JournalReader(jctx, "honkd", linesReq); err == nil {
				lines = jLines
				loaded = true
			}
		}
		if !loaded {
			lines = []string{}
		}

	case "honk-core", "core7":
		jctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		unit := h.cfg.ServiceName
		if source == "core7" {
			unit = "core7"
		}
		jLines, err := h.cfg.JournalReader(jctx, unit, linesReq)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "logs_read_failed", err.Error())
			return
		}
		lines = jLines

	case "honk-oxidns":
		jctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		jLines, err := h.cfg.JournalReader(jctx, "honk-oxidns", linesReq)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "logs_read_failed", err.Error())
			return
		}
		lines = jLines
	}

	if lines == nil {
		lines = []string{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"source":   source,
		"lines":    lines,
		"count":    len(lines),
		"log_file": logFilePath,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
}
