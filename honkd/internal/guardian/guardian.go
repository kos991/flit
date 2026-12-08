package guardian

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"honkd/internal/logging"
)

const (
	// DefaultInterval is the default periodic health-check interval.
	DefaultInterval = 15 * time.Second
	// DefaultFailureThreshold is the default number of consecutive failures
	// required before triggering fallback or circuit-breaker degradation.
	DefaultFailureThreshold = 3
	// DefaultRecoveryThreshold is the default number of consecutive healthy
	// checks required to restore runtime mode from direct back to rule.
	DefaultRecoveryThreshold = 1
	// DefaultPrimaryRecoveryThreshold is the default number of consecutive
	// healthy checks required before auto-restoring a failed-over manual primary node.
	DefaultPrimaryRecoveryThreshold = 3
	// DefaultProxyGroupName is the default user-facing proxy group name.
	DefaultProxyGroupName = "Proxy"
	// DefaultAutoGroupName is the default automatic best-node group name.
	DefaultAutoGroupName = "auto"

	defaultHTTPTimeout = 5 * time.Second
	maxRespBytes       = 4 << 20 // 4 MiB
)

// Config configures the health guardian / circuit breaker.
type Config struct {
	Upstream                 string
	Interval                 time.Duration
	FailureThreshold         int
	RecoveryThreshold        int
	PrimaryRecoveryThreshold int
	ProxyGroupName           string
	AutoGroupName            string
	Token                    string
	TokenProvider            func() string
	OnTokenRejected          func(token string)
	OnDegradedChange         func(degraded bool)
	HTTPClient               *http.Client
	Logger                   *logging.Logger
}

// Status is a thread-safe snapshot of the guardian's runtime state.
type Status struct {
	DegradedToDirect      bool   `json:"degraded_to_direct"`
	AllDownStreak         int    `json:"all_down_streak"`
	ManualFailStreak      int    `json:"manual_fail_streak"`
	LastManualNodeID      string `json:"last_manual_node_id,omitempty"`
	FailedOverNodeID      string `json:"failed_over_node_id,omitempty"`
	BackupNodeID          string `json:"backup_node_id,omitempty"`
	PrimaryRecoveryStreak int    `json:"primary_recovery_streak"`
	TotalNodes            int    `json:"total_nodes"`
	HealthyNodes          int    `json:"healthy_nodes"`
	UnhealthyNodes        int    `json:"unhealthy_nodes"`
}

// Guardian periodically monitors upstream honk-core node and group health to:
//  1. Fall back a manually-selected unhealthy node in Proxy to automatic selection
//     (or healthiest lowest-RTT real node in selector groups) and smoothly fail back
//     once the primary node stays healthy for PrimaryRecoveryThreshold checks.
//  2. Degrade runtime mode to "direct" if all proxy nodes stay unhealthy for
//     FailureThreshold consecutive checks (notifying OnDegradedChange).
//  3. Automatically restore runtime mode to "rule" once at least one proxy node
//     recovers (notifying OnDegradedChange).
type Guardian struct {
	upstream                 string
	interval                 time.Duration
	failureThreshold         int
	recoveryThreshold        int
	primaryRecoveryThreshold int
	proxyGroupName           string
	autoGroupName            string
	token                    string
	tokenProvider            func() string
	onTokenRejected          func(token string)
	onDegradedChange         func(degraded bool)
	client                   *http.Client
	logger                   *logging.Logger

	mu                    sync.Mutex
	degradedToDirect      bool
	allDownStreak         int
	recoveryStreak        int
	manualFailStreak      int
	lastManualNodeID      string
	failedOverNodeID      string
	currentBackupNodeID   string
	primaryRecoveryStreak int
	totalNodes            int
	healthyNodes          int
	unhealthyNodes        int
}

// New creates a new Guardian with sensible defaults.
func New(cfg Config) *Guardian {
	interval := cfg.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	failThresh := cfg.FailureThreshold
	if failThresh <= 0 {
		failThresh = DefaultFailureThreshold
	}
	recThresh := cfg.RecoveryThreshold
	if recThresh <= 0 {
		recThresh = DefaultRecoveryThreshold
	}
	primaryRecThresh := cfg.PrimaryRecoveryThreshold
	if primaryRecThresh <= 0 {
		primaryRecThresh = DefaultPrimaryRecoveryThreshold
	}
	proxyGroup := strings.TrimSpace(cfg.ProxyGroupName)
	if proxyGroup == "" {
		proxyGroup = DefaultProxyGroupName
	}
	autoGroup := strings.TrimSpace(cfg.AutoGroupName)
	if autoGroup == "" {
		autoGroup = DefaultAutoGroupName
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = logging.Default()
	}

	return &Guardian{
		upstream:                 strings.TrimRight(strings.TrimSpace(cfg.Upstream), "/"),
		interval:                 interval,
		failureThreshold:         failThresh,
		recoveryThreshold:        recThresh,
		primaryRecoveryThreshold: primaryRecThresh,
		proxyGroupName:           proxyGroup,
		autoGroupName:            autoGroup,
		token:                    strings.TrimSpace(cfg.Token),
		tokenProvider:            cfg.TokenProvider,
		onTokenRejected:          cfg.OnTokenRejected,
		onDegradedChange:         cfg.OnDegradedChange,
		client:                   client,
		logger:                   logger,
	}
}

// Start launches the guardian polling loop in a background goroutine that exits
// cleanly when ctx is canceled.
func (g *Guardian) Start(ctx context.Context) {
	if g == nil || g.upstream == "" {
		return
	}
	go g.Run(ctx)
}

// Run executes the guardian polling loop synchronously until ctx is canceled.
func (g *Guardian) Run(ctx context.Context) {
	if g == nil || g.upstream == "" {
		return
	}
	ticker := time.NewTicker(g.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.CheckOnce(ctx)
		}
	}
}

// Status returns a snapshot of the guardian's current counters and state.
func (g *Guardian) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	return Status{
		DegradedToDirect:      g.degradedToDirect,
		AllDownStreak:         g.allDownStreak,
		ManualFailStreak:      g.manualFailStreak,
		LastManualNodeID:      g.lastManualNodeID,
		FailedOverNodeID:      g.failedOverNodeID,
		BackupNodeID:          g.currentBackupNodeID,
		PrimaryRecoveryStreak: g.primaryRecoveryStreak,
		TotalNodes:            g.totalNodes,
		HealthyNodes:          g.healthyNodes,
		UnhealthyNodes:        g.unhealthyNodes,
	}
}

type healthState int

const (
	healthUnknown healthState = iota
	healthHealthy
	healthUnhealthy
)

// CheckOnce runs a single health-evaluation cycle against upstream honk-core.
// It is designed as a safe no-op whenever upstream is unreachable, rejects
// authentication, or does not support an optional endpoint.
func (g *Guardian) CheckOnce(ctx context.Context) {
	if g == nil || g.upstream == "" {
		return
	}
	if ctx.Err() != nil {
		return
	}

	nodes, ok := g.fetchNodes(ctx)
	if !ok {
		return
	}

	realNodes := make([]nodeRecord, 0, len(nodes))
	healthByKey := make(map[string]healthState, len(nodes)*2)
	healthyCount := 0
	unhealthyCount := 0

	for _, n := range nodes {
		if isBuiltinPseudoNode(n) {
			continue
		}
		realNodes = append(realNodes, n)
		hs := classifyNodeHealth(n)
		switch hs {
		case healthHealthy:
			healthyCount++
		case healthUnhealthy:
			unhealthyCount++
		}
		if id := strings.TrimSpace(n.ID); id != "" {
			healthByKey[id] = hs
			if trimmed := strings.TrimPrefix(id, "node:"); trimmed != id {
				healthByKey[trimmed] = hs
			}
		}
		if name := strings.TrimSpace(n.Name); name != "" {
			healthByKey[name] = hs
		}
	}

	totalReal := len(realNodes)

	g.mu.Lock()
	g.totalNodes = totalReal
	g.healthyNodes = healthyCount
	g.unhealthyNodes = unhealthyCount
	if totalReal == 0 {
		wasDegraded := g.degradedToDirect
		g.degradedToDirect = false
		g.allDownStreak = 0
		g.recoveryStreak = 0
		g.manualFailStreak = 0
		g.lastManualNodeID = ""
		g.failedOverNodeID = ""
		g.currentBackupNodeID = ""
		g.primaryRecoveryStreak = 0
		g.mu.Unlock()
		if wasDegraded {
			g.notifyDegradedChange(false)
		}
		return
	}

	// Case 1: ALL real proxy nodes are confirmed unhealthy.
	if unhealthyCount == totalReal {
		g.allDownStreak++
		g.recoveryStreak = 0
		g.manualFailStreak = 0
		g.lastManualNodeID = ""
		g.primaryRecoveryStreak = 0
		shouldDegrade := !g.degradedToDirect && g.allDownStreak >= g.failureThreshold
		streak := g.allDownStreak
		g.mu.Unlock()

		if shouldDegrade {
			g.degradeToDirect(ctx, totalReal, streak)
		}
		return
	}

	// Case 2: No healthy nodes yet, but at least one node is still unknown/unprobed.
	if healthyCount == 0 {
		g.allDownStreak = 0
		g.recoveryStreak = 0
		g.manualFailStreak = 0
		g.lastManualNodeID = ""
		g.primaryRecoveryStreak = 0
		g.mu.Unlock()
		return
	}

	// Case 3: At least one proxy node is healthy.
	g.allDownStreak = 0
	shouldRestore := false
	if g.degradedToDirect {
		g.recoveryStreak++
		if g.recoveryStreak >= g.recoveryThreshold {
			shouldRestore = true
		}
	} else {
		g.recoveryStreak = 0
	}
	g.mu.Unlock()

	// Reconcile smart primary-standby failover BEFORE restoring runtime mode from
	// all-nodes-down "direct" back to "rule" so if only a backup node recovered while
	// the manual primary is still dead, traffic switches to the healthy backup with
	// zero blackhole window.
	g.checkProxyManualFallback(ctx, realNodes, healthByKey, healthyCount, shouldRestore)

	if shouldRestore {
		g.restoreToRule(ctx, healthyCount, totalReal)
	}
}

func (g *Guardian) notifyDegradedChange(degraded bool) {
	if g != nil && g.onDegradedChange != nil {
		g.onDegradedChange(degraded)
	}
}

func (g *Guardian) degradeToDirect(ctx context.Context, totalNodes, streak int) {
	mode, supported, ok := g.fetchRuntimeMode(ctx)
	if !ok || !supported {
		return
	}
	// Do not claim ownership if the user already manually switched to direct.
	if strings.EqualFold(mode, "direct") {
		return
	}
	if !g.setRuntimeMode(ctx, "direct") {
		return
	}

	g.mu.Lock()
	changed := !g.degradedToDirect
	g.degradedToDirect = true
	g.recoveryStreak = 0
	g.mu.Unlock()

	if changed {
		g.notifyDegradedChange(true)
	}

	if g.logger != nil {
		g.logger.Warn("guardian_degraded_to_direct",
			"total_nodes", totalNodes,
			"consecutive_failures", streak,
			"previous_mode", mode,
		)
	}
}

func (g *Guardian) restoreToRule(ctx context.Context, healthyNodes, totalNodes int) {
	if !g.setRuntimeMode(ctx, "rule") {
		return
	}

	g.mu.Lock()
	changed := g.degradedToDirect
	g.degradedToDirect = false
	g.recoveryStreak = 0
	g.mu.Unlock()

	if changed {
		g.notifyDegradedChange(false)
	}

	if g.logger != nil {
		g.logger.Info("guardian_restored_to_rule",
			"healthy_nodes", healthyNodes,
			"total_nodes", totalNodes,
		)
	}
}

func (g *Guardian) checkProxyManualFallback(ctx context.Context, realNodes []nodeRecord, healthByKey map[string]healthState, healthyCount int, immediateFailover bool) {
	groups, ok := g.fetchGroups(ctx)
	if !ok || len(groups) == 0 {
		return
	}

	augmentSubgroupHealth(groups, g.proxyGroupName, g.autoGroupName, healthByKey)

	proxyGroup := findGroup(groups, g.proxyGroupName)
	if proxyGroup == nil {
		g.resetManualStreak()
		return
	}

	proxyID := strings.TrimSpace(proxyGroup.ID)
	if proxyID == "" {
		proxyID = strings.TrimSpace(proxyGroup.Name)
	}

	selectedID, isManual := inspectManualSelection(*proxyGroup)

	// Step 1: Smooth Auto-Failback if we previously failed over from a manual primary node.
	g.mu.Lock()
	failedOverID := g.failedOverNodeID
	backupID := g.currentBackupNodeID
	g.mu.Unlock()

	if failedOverID != "" {
		switch {
		case isManual && selectedID != "" && sameMemberRef(selectedID, failedOverID):
			// User manually switched back to the original primary node.
			if lookupNodeHealth(healthByKey, failedOverID) == healthHealthy {
				g.mu.Lock()
				g.failedOverNodeID = ""
				g.currentBackupNodeID = ""
				g.primaryRecoveryStreak = 0
				g.manualFailStreak = 0
				g.lastManualNodeID = ""
				g.mu.Unlock()
				return
			}
			g.mu.Lock()
			g.primaryRecoveryStreak = 0
			g.mu.Unlock()

		case isManual && selectedID != "" &&
			!sameMemberRef(selectedID, g.autoGroupName) &&
			!sameMemberRef(selectedID, backupID) &&
			!sameMemberRef(selectedID, failedOverID):
			// User manually chose a different real node: respect the new choice and clear failback state.
			g.mu.Lock()
			g.failedOverNodeID = ""
			g.currentBackupNodeID = ""
			g.primaryRecoveryStreak = 0
			g.mu.Unlock()

		default:
			// Proxy is still on auto / cleared selection / currentBackupNodeID.
			if lookupNodeHealth(healthByKey, failedOverID) == healthHealthy {
				g.mu.Lock()
				g.primaryRecoveryStreak++
				recStreak := g.primaryRecoveryStreak
				shouldRecover := recStreak >= g.primaryRecoveryThreshold
				g.mu.Unlock()

				if shouldRecover && proxyID != "" {
					restoreRef := failedOverID
					if memberRef, hasRef := findMemberRef(*proxyGroup, failedOverID); hasRef {
						restoreRef = memberRef
					}
					if g.selectGroupMember(ctx, proxyID, restoreRef) {
						g.mu.Lock()
						g.failedOverNodeID = ""
						g.currentBackupNodeID = ""
						g.primaryRecoveryStreak = 0
						g.manualFailStreak = 0
						g.lastManualNodeID = ""
						g.mu.Unlock()
						if g.logger != nil {
							g.logger.Info("guardian_restored_manual_node",
								"group", proxyID,
								"node", restoreRef,
								"consecutive_healthy", recStreak,
							)
						}
						return
					}
				}
			} else {
				g.mu.Lock()
				g.primaryRecoveryStreak = 0
				g.mu.Unlock()
			}
		}
	}

	// Step 2: Primary-Standby Failover when Proxy's active manual/selector node is unhealthy.
	if !isManual || selectedID == "" {
		g.resetManualStreak()
		return
	}

	// Ignore if Proxy is already pointing to the auto group itself.
	if sameMemberRef(selectedID, g.autoGroupName) {
		g.resetManualStreak()
		return
	}

	selectedHealth := lookupNodeHealth(healthByKey, selectedID)
	if selectedHealth != healthUnhealthy {
		g.resetManualStreak()
		return
	}

	autoMemberID, hasAutoMember := findMemberRef(*proxyGroup, g.autoGroupName)
	selectorMode := isSelectorGroup(*proxyGroup)
	autoGroup := findGroup(groups, g.autoGroupName)

	bestBackupID := ""
	if hasAutoMember {
		if !autoGroupHasHealthyNode(autoGroup, healthByKey, healthyCount) {
			g.resetManualStreak()
			return
		}
	} else if selectorMode {
		bestBackupID = pickBestHealthyBackupMember(*proxyGroup, realNodes, selectedID)
		if bestBackupID == "" {
			g.resetManualStreak()
			return
		}
	} else {
		if !autoGroupHasHealthyNode(autoGroup, healthByKey, healthyCount) {
			g.resetManualStreak()
			return
		}
	}

	g.mu.Lock()
	if g.lastManualNodeID != selectedID {
		g.lastManualNodeID = selectedID
		g.manualFailStreak = 0
	}
	g.manualFailStreak++
	if immediateFailover && g.manualFailStreak < g.failureThreshold {
		g.manualFailStreak = g.failureThreshold
	}
	shouldFallback := g.manualFailStreak >= g.failureThreshold
	streak := g.manualFailStreak
	g.mu.Unlock()

	if !shouldFallback || proxyID == "" {
		return
	}

	var fallbackOK bool
	var fallbackMethod string
	var nextBackupID string
	switch {
	case hasAutoMember:
		fallbackOK = g.selectGroupMember(ctx, proxyID, autoMemberID)
		fallbackMethod = "select_auto_member"
		nextBackupID = autoMemberID
	case selectorMode:
		fallbackOK = g.selectGroupMember(ctx, proxyID, bestBackupID)
		fallbackMethod = "select_best_healthy_node"
		nextBackupID = bestBackupID
	default:
		fallbackOK = g.clearGroupSelection(ctx, proxyID)
		fallbackMethod = "clear_manual_selection"
		nextBackupID = ""
	}

	if !fallbackOK {
		return
	}

	g.mu.Lock()
	if g.failedOverNodeID == "" {
		g.failedOverNodeID = selectedID
		g.primaryRecoveryStreak = 0
	}
	g.currentBackupNodeID = nextBackupID
	g.manualFailStreak = 0
	g.lastManualNodeID = ""
	g.mu.Unlock()

	if g.logger != nil {
		g.logger.Warn("guardian_proxy_fallback_to_auto",
			"group", proxyID,
			"unhealthy_node", selectedID,
			"backup_target", nextBackupID,
			"consecutive_failures", streak,
			"method", fallbackMethod,
		)
	}
}

func (g *Guardian) resetManualStreak() {
	g.mu.Lock()
	g.manualFailStreak = 0
	g.lastManualNodeID = ""
	g.mu.Unlock()
}

func (g *Guardian) currentToken() string {
	if g.tokenProvider != nil {
		if tok := strings.TrimSpace(g.tokenProvider()); tok != "" {
			return tok
		}
	}
	return g.token
}

func (g *Guardian) doRequest(ctx context.Context, method, path string, bodyBytes []byte) (*http.Response, error) {
	firstTok := g.currentToken()
	req, err := g.newRequestWithToken(ctx, method, path, bodyBytes, firstTok)
	if err != nil {
		return nil, err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && firstTok != "" && g.onTokenRejected != nil {
		g.onTokenRejected(firstTok)
		if fallbackTok := g.currentToken(); fallbackTok != "" && fallbackTok != firstTok {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			retryReq, rerr := g.newRequestWithToken(ctx, method, path, bodyBytes, fallbackTok)
			if rerr != nil {
				return nil, rerr
			}
			return g.client.Do(retryReq)
		}
	}
	return resp, nil
}

func (g *Guardian) newRequestWithToken(ctx context.Context, method, path string, bodyBytes []byte, tok string) (*http.Request, error) {
	var body io.Reader
	if bodyBytes != nil {
		body = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.upstream+path, body)
	if err != nil {
		return nil, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Accept", "application/json")
	if bodyBytes != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

type healthObservation struct {
	Purpose    string   `json:"purpose"`
	Warmth     string   `json:"warmth"`
	State      string   `json:"state"`
	LatencyMs  *float64 `json:"latency_ms"`
	Error      string   `json:"error"`
	ObservedAt string   `json:"observed_at"`
}

type nodeRecord struct {
	ID       string              `json:"id"`
	Name     string              `json:"name"`
	Protocol string              `json:"protocol"`
	Health   []healthObservation `json:"health"`
	Healthy  *bool               `json:"healthy"`
	Alive    *bool               `json:"alive"`
	Status   string              `json:"status"`
	State    string              `json:"state"`
}

func (g *Guardian) fetchNodes(ctx context.Context) ([]nodeRecord, bool) {
	resp, err := g.doRequest(ctx, http.MethodGet, "/api/v1/nodes", nil)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, false
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes))
	if err != nil {
		return nil, false
	}

	var wrapped struct {
		Nodes []nodeRecord `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Nodes != nil {
		return wrapped.Nodes, true
	}

	var list []nodeRecord
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, true
	}
	return nil, false
}

type transportSelection struct {
	MemberID string `json:"member_id"`
	Mode     string `json:"mode"`
	Source   string `json:"source"`
	Manual   bool   `json:"manual"`
	Pinned   bool   `json:"pinned"`
	Override bool   `json:"override"`
}

type groupSelection struct {
	Mode              string              `json:"mode"`
	Source            string              `json:"source"`
	Manual            bool                `json:"manual"`
	IsManual          bool                `json:"is_manual"`
	Pinned            bool                `json:"pinned"`
	Override          bool                `json:"override"`
	MemberID          string              `json:"member_id"`
	TCPMemberID       string              `json:"tcp_member_id"`
	UDPMemberID       string              `json:"udp_member_id"`
	ManualTCPMemberID string              `json:"manual_tcp_member_id"`
	ManualUDPMemberID string              `json:"manual_udp_member_id"`
	TCPMode           string              `json:"tcp_mode"`
	TCPSource         string              `json:"tcp_source"`
	TCPManual         bool                `json:"tcp_manual"`
	TCPPinned         bool                `json:"tcp_pinned"`
	TCPOverride       bool                `json:"tcp_override"`
	UDPMode           string              `json:"udp_mode"`
	UDPSource         string              `json:"udp_source"`
	UDPManual         bool                `json:"udp_manual"`
	UDPPinned         bool                `json:"udp_pinned"`
	UDPOverride       bool                `json:"udp_override"`
	TCP               *transportSelection `json:"tcp"`
	UDP               *transportSelection `json:"udp"`
}

type groupConfig struct {
	Policy json.RawMessage `json:"policy"`
}

type groupRecord struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Policy    json.RawMessage   `json:"policy"`
	Config    *groupConfig      `json:"config"`
	Members   []json.RawMessage `json:"members"`
	Selection *groupSelection   `json:"selection"`
}

func (g *Guardian) fetchGroups(ctx context.Context) ([]groupRecord, bool) {
	resp, err := g.doRequest(ctx, http.MethodGet, "/api/v1/groups", nil)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, false
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes))
	if err != nil {
		return nil, false
	}

	var wrapped struct {
		Groups []groupRecord `json:"groups"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Groups != nil {
		return wrapped.Groups, true
	}

	var list []groupRecord
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, true
	}
	return nil, false
}

func (g *Guardian) clearGroupSelection(ctx context.Context, groupID string) bool {
	path := "/api/v1/groups/" + url.PathEscape(groupID) + "/selection?network=both"
	resp, err := g.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (g *Guardian) selectGroupMember(ctx context.Context, groupID, memberID string) bool {
	payload, err := json.Marshal(map[string]string{
		"member_id": memberID,
		"network":   "both",
	})
	if err != nil {
		return false
	}
	path := "/api/v1/groups/" + url.PathEscape(groupID) + "/selection"
	resp, err := g.doRequest(ctx, http.MethodPut, path, payload)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (g *Guardian) fetchRuntimeMode(ctx context.Context) (mode string, supported bool, ok bool) {
	resp, err := g.doRequest(ctx, http.MethodGet, "/api/v1/x-honk/runtime/mode", nil)
	if err != nil {
		return "", false, false
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotImplemented {
		_, _ = io.Copy(io.Discard, resp.Body)
		return "", false, true
	}
	if resp.StatusCode == http.StatusMethodNotAllowed {
		_, _ = io.Copy(io.Discard, resp.Body)
		return "", true, true
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return "", false, false
	}

	var payload struct {
		Mode        string `json:"mode"`
		Current     string `json:"current"`
		RuntimeMode string `json:"runtime_mode"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		return "", false, false
	}
	for _, candidate := range []string{payload.Mode, payload.Current, payload.RuntimeMode} {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			return trimmed, true, true
		}
	}
	return "", true, true
}

func (g *Guardian) setRuntimeMode(ctx context.Context, mode string) bool {
	payload, err := json.Marshal(map[string]string{"mode": mode})
	if err != nil {
		return false
	}
	resp, err := g.doRequest(ctx, http.MethodPut, "/api/v1/x-honk/runtime/mode", payload)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func isBuiltinPseudoNode(n nodeRecord) bool {
	proto := strings.ToLower(strings.TrimSpace(n.Protocol))
	name := strings.ToLower(strings.TrimSpace(n.Name))
	if proto == "direct" || proto == "block" {
		return true
	}
	if name == "direct" || name == "block" {
		return true
	}
	return false
}

func classifyNodeHealth(n nodeRecord) healthState {
	var (
		hasLatest bool
		latest    healthObservation
		latestTS  time.Time
	)
	for _, h := range n.Health {
		purpose := strings.ToLower(strings.TrimSpace(h.Purpose))
		if purpose != "" && purpose != "data" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(h.Warmth), "cold") {
			continue
		}
		ts := parseObsTime(h.ObservedAt)
		if !hasLatest || (!ts.IsZero() && (latestTS.IsZero() || !ts.Before(latestTS))) || (ts.IsZero() && latestTS.IsZero()) {
			latest = h
			latestTS = ts
			hasLatest = true
		}
	}

	if hasLatest {
		st := strings.ToLower(strings.TrimSpace(latest.State))
		if st == "healthy" && strings.TrimSpace(latest.Error) == "" && (latest.LatencyMs == nil || *latest.LatencyMs >= 0) {
			return healthHealthy
		}
		if strings.TrimSpace(latest.Error) != "" || isUnhealthyToken(st) {
			return healthUnhealthy
		}
	}

	if n.Healthy != nil {
		if *n.Healthy {
			return healthHealthy
		}
		return healthUnhealthy
	}
	if n.Alive != nil {
		if *n.Alive {
			return healthHealthy
		}
		return healthUnhealthy
	}
	for _, raw := range []string{n.State, n.Status} {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			continue
		}
		if tok == "healthy" || tok == "ok" || tok == "up" || tok == "alive" {
			return healthHealthy
		}
		if isUnhealthyToken(tok) {
			return healthUnhealthy
		}
	}
	return healthUnknown
}

func isUnhealthyToken(tok string) bool {
	switch tok {
	case "unhealthy", "unavailable", "failed", "down", "dead", "timeout", "error":
		return true
	default:
		return false
	}
}

func parseObsTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Time{}
}

func findGroup(groups []groupRecord, targetName string) *groupRecord {
	for i := range groups {
		if groups[i].Name == targetName || groups[i].ID == targetName {
			return &groups[i]
		}
	}
	for i := range groups {
		if strings.EqualFold(groups[i].Name, targetName) ||
			strings.EqualFold(groups[i].ID, targetName) ||
			strings.EqualFold(strings.TrimPrefix(groups[i].ID, "group:"), targetName) {
			return &groups[i]
		}
	}
	return nil
}

func extractPolicyName(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		Kind  string `json:"kind"`
		Type  string `json:"type"`
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		for _, v := range []string{obj.Kind, obj.Type, obj.Name, obj.Value} {
			if t := strings.TrimSpace(v); t != "" {
				return t
			}
		}
	}
	return ""
}

func inspectManualSelection(g groupRecord) (selectedID string, isManual bool) {
	sel := g.Selection
	if sel == nil {
		return "", false
	}

	selectedID = firstNonEmpty(
		sel.ManualTCPMemberID,
		sel.TCPMemberID,
		func() string {
			if sel.TCP != nil {
				return sel.TCP.MemberID
			}
			return ""
		}(),
		sel.MemberID,
		sel.ManualUDPMemberID,
		sel.UDPMemberID,
		func() string {
			if sel.UDP != nil {
				return sel.UDP.MemberID
			}
			return ""
		}(),
	)

	if selectedID == "" {
		return "", false
	}

	if sel.Manual || sel.IsManual || sel.Pinned || sel.Override ||
		sel.TCPManual || sel.TCPPinned || sel.TCPOverride ||
		sel.UDPManual || sel.UDPPinned || sel.UDPOverride ||
		sel.ManualTCPMemberID != "" || sel.ManualUDPMemberID != "" {
		return selectedID, true
	}
	if sel.TCP != nil && (sel.TCP.Manual || sel.TCP.Pinned || sel.TCP.Override) {
		return selectedID, true
	}
	if sel.UDP != nil && (sel.UDP.Manual || sel.UDP.Pinned || sel.UDP.Override) {
		return selectedID, true
	}

	modeTokens := []string{sel.Mode, sel.Source, sel.TCPMode, sel.TCPSource, sel.UDPMode, sel.UDPSource}
	if sel.TCP != nil {
		modeTokens = append(modeTokens, sel.TCP.Mode, sel.TCP.Source)
	}
	if sel.UDP != nil {
		modeTokens = append(modeTokens, sel.UDP.Mode, sel.UDP.Source)
	}
	for _, tok := range modeTokens {
		switch strings.ToLower(strings.TrimSpace(tok)) {
		case "manual", "pinned", "override", "locked":
			return selectedID, true
		}
	}

	if isSelectorGroup(g) {
		return selectedID, true
	}

	return selectedID, false
}

func isSelectorGroup(g groupRecord) bool {
	policy := extractPolicyName(g.Policy)
	if policy == "" && g.Config != nil {
		policy = extractPolicyName(g.Config.Policy)
	}
	return strings.EqualFold(policy, "select") || strings.EqualFold(policy, "selector")
}

func normalizeMemberKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(s), "node:") {
		return strings.TrimSpace(s[5:])
	}
	if strings.HasPrefix(strings.ToLower(s), "group:") {
		return strings.TrimSpace(s[6:])
	}
	return s
}

func sameMemberRef(a, b string) bool {
	ta := strings.TrimSpace(a)
	tb := strings.TrimSpace(b)
	if ta == "" || tb == "" {
		return false
	}
	if strings.EqualFold(ta, tb) {
		return true
	}
	na := normalizeMemberKey(ta)
	nb := normalizeMemberKey(tb)
	return na != "" && strings.EqualFold(na, nb)
}

func lookupNodeHealth(healthByKey map[string]healthState, ref string) healthState {
	key := strings.TrimSpace(ref)
	if key == "" {
		return healthUnknown
	}
	if hs, ok := healthByKey[key]; ok {
		return hs
	}
	if trimmed := normalizeMemberKey(key); trimmed != key {
		if hs, ok := healthByKey[trimmed]; ok {
			return hs
		}
	}
	return healthUnknown
}

func augmentSubgroupHealth(groups []groupRecord, proxyGroupName, autoGroupName string, healthByKey map[string]healthState) {
	for _, grp := range groups {
		name := strings.TrimSpace(grp.Name)
		id := strings.TrimSpace(grp.ID)
		if sameMemberRef(name, proxyGroupName) || sameMemberRef(id, proxyGroupName) ||
			sameMemberRef(name, autoGroupName) || sameMemberRef(id, autoGroupName) {
			continue
		}
		members := extractGroupMembers(grp)
		if len(members) == 0 {
			continue
		}
		hasHealthy := false
		hasUnhealthy := false
		hasUnknown := false
		for _, m := range members {
			switch lookupNodeHealth(healthByKey, m) {
			case healthHealthy:
				hasHealthy = true
			case healthUnhealthy:
				hasUnhealthy = true
			default:
				hasUnknown = true
			}
		}
		var state healthState
		switch {
		case hasHealthy:
			state = healthHealthy
		case hasUnhealthy && !hasUnknown:
			state = healthUnhealthy
		default:
			continue
		}
		if id != "" {
			if _, exists := healthByKey[id]; !exists {
				healthByKey[id] = state
			}
		}
		if name != "" {
			if _, exists := healthByKey[name]; !exists {
				healthByKey[name] = state
			}
		}
	}
}

func latestHealthyLatencyMs(n nodeRecord) float64 {
	var (
		hasLatest bool
		latest    healthObservation
		latestTS  time.Time
	)
	for _, h := range n.Health {
		purpose := strings.ToLower(strings.TrimSpace(h.Purpose))
		if purpose != "" && purpose != "data" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(h.Warmth), "cold") {
			continue
		}
		ts := parseObsTime(h.ObservedAt)
		if !hasLatest || (!ts.IsZero() && (latestTS.IsZero() || !ts.Before(latestTS))) || (ts.IsZero() && latestTS.IsZero()) {
			latest = h
			latestTS = ts
			hasLatest = true
		}
	}
	if hasLatest && latest.LatencyMs != nil && *latest.LatencyMs >= 0 && !math.IsNaN(*latest.LatencyMs) && !math.IsInf(*latest.LatencyMs, 0) {
		return *latest.LatencyMs
	}
	return math.MaxFloat64
}

func pickBestHealthyBackupMember(proxyGroup groupRecord, realNodes []nodeRecord, excludeRef string) string {
	hasExplicitMembers := len(proxyGroup.Members) > 0
	bestRef := ""
	bestRTT := math.MaxFloat64

	for _, n := range realNodes {
		if classifyNodeHealth(n) != healthHealthy {
			continue
		}
		if sameMemberRef(n.ID, excludeRef) || sameMemberRef(n.Name, excludeRef) {
			continue
		}
		candidateRef := firstNonEmpty(n.ID, n.Name)
		if candidateRef == "" {
			continue
		}
		if hasExplicitMembers {
			if mref, ok := findMemberRef(proxyGroup, n.ID); ok {
				candidateRef = mref
			} else if mref, ok := findMemberRef(proxyGroup, n.Name); ok {
				candidateRef = mref
			} else {
				continue
			}
		}
		rtt := latestHealthyLatencyMs(n)
		if bestRef == "" || rtt < bestRTT {
			bestRef = candidateRef
			bestRTT = rtt
		}
	}
	return bestRef
}

func extractGroupMembers(g groupRecord) []string {
	if len(g.Members) == 0 {
		return nil
	}
	var out []string
	for _, raw := range g.Members {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			if t := strings.TrimSpace(s); t != "" {
				out = append(out, t)
			}
			continue
		}
		var obj struct {
			ID       string `json:"id"`
			MemberID string `json:"member_id"`
			Name     string `json:"name"`
		}
		if json.Unmarshal(raw, &obj) == nil {
			if t := firstNonEmpty(obj.ID, obj.MemberID, obj.Name); t != "" {
				out = append(out, t)
			}
			if n := strings.TrimSpace(obj.Name); n != "" && n != obj.ID && n != obj.MemberID {
				out = append(out, n)
			}
		}
	}
	return out
}

func findMemberRef(g groupRecord, targetName string) (string, bool) {
	for _, raw := range g.Members {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			s = strings.TrimSpace(s)
			if sameMemberRef(s, targetName) {
				return s, true
			}
			continue
		}
		var obj struct {
			ID       string `json:"id"`
			MemberID string `json:"member_id"`
			Name     string `json:"name"`
		}
		if json.Unmarshal(raw, &obj) == nil {
			ref := firstNonEmpty(obj.ID, obj.MemberID, obj.Name)
			if sameMemberRef(obj.Name, targetName) ||
				sameMemberRef(obj.ID, targetName) ||
				sameMemberRef(obj.MemberID, targetName) {
				return ref, true
			}
		}
	}
	return "", false
}

func autoGroupHasHealthyNode(autoGroup *groupRecord, healthByKey map[string]healthState, totalHealthy int) bool {
	if totalHealthy <= 0 {
		return false
	}
	if autoGroup == nil {
		return true
	}
	members := extractGroupMembers(*autoGroup)
	if len(members) == 0 {
		// No explicit filter/member list means auto includes all nodes.
		return true
	}
	for _, m := range members {
		if lookupNodeHealth(healthByKey, m) == healthHealthy {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
