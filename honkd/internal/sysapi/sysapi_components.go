package sysapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"honkd/internal/autopilot"
	"honkd/internal/mosdns"
	"honkd/internal/tune"
)

// AutopilotStatus aliases autopilot.Status for ComponentsResponse JSON serialization.
type AutopilotStatus = autopilot.Status

// ComponentItem describes one gateway subsystem for the unified status strip.
type ComponentItem struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Status       string `json:"status"` // "ok" | "warn" | "bad" | "off"
	Summary      string `json:"summary"`
	Detail       string `json:"detail,omitempty"`
	RepairAction string `json:"repair_action,omitempty"`
}

// FeatureToggles exposes pure on/off states for the zero-knob settings console.
type FeatureToggles struct {
	OxiDNSEnabled      bool `json:"oxidns_enabled"`
	AdblockEnabled     bool `json:"adblock_enabled"`
	CNIPGuard          bool `json:"cn_ip_guard"`
	IPSelectorEnabled  bool `json:"ip_selector_enabled"`
	LearnDomainEnabled bool `json:"learn_domain_enabled"`
	BlockAAAAHTTPS     bool `json:"block_aaaa_https"`
	CNIPAutoUpdate     bool `json:"cn_ip_auto_update"`
	QuicRejectEnabled  bool `json:"quic_reject_enabled"`
	KernelNetEnabled   bool `json:"kernel_net_enabled"`
}

// NodeOverviewSummary summarizes discovered multi-protocol nodes for dual-engine coupling.
type NodeOverviewSummary struct {
	Total       int      `json:"total"`
	Domains     []string `json:"domains"`
	UDP443Hosts []string `json:"udp443_hosts"`
	MuxNodes    int      `json:"mux_nodes"`
	Protocols   []string `json:"protocols"`
}

// KernelProfile summarizes dual-layer kernel capabilities (`6.12 LTS` floor +
// `6.13+/7.x` enhanced tier) and non-blocking x86_64 XanMod 7.x upgrade advice.
type KernelProfile struct {
	Release             string `json:"release"`
	Arch                string `json:"arch"`
	Tier                string `json:"tier"` // "enhanced_7x" | "enhanced_6_13_plus" | "baseline_6_12_lts" | "legacy"
	BTFAvailable        bool   `json:"btf_available"`
	ExitBypassGuard     bool   `json:"exit_bypass_guard"`
	QuadrantHealthLease bool   `json:"quadrant_health_lease"`
	RecommendXanMod7x   bool   `json:"recommend_xanmod_7x"`
	RecommendationNote  string `json:"recommendation_note,omitempty"`
}

// Core7Stats holds live Linux 7.x eBPF dataplane counters from core7's local stats endpoint.
type Core7Stats struct {
	Active               bool   `json:"active"`
	ActiveNode           string `json:"active_node,omitempty"`
	DatapathReady        bool   `json:"datapath_ready"`
	TxBytes              uint64 `json:"tx_bytes"`
	RxBytes              uint64 `json:"rx_bytes"`
	ActiveConns          uint64 `json:"active_conns"`
	TotalConns           uint64 `json:"total_conns"`
	CgroupDirectBypasses uint64 `json:"cgroup_direct_bypasses"`
	CgroupProxyRedirects uint64 `json:"cgroup_proxy_redirects"`
	CNLPMHits            uint64 `json:"cn_lpm_hits"`
	ProjHits             uint64 `json:"proj_hits"`
	DNSL1Hits            uint64 `json:"dns_l1_hits"`
	NetkitDNSL1Replies   uint64 `json:"netkit_dns_l1_replies"`
	LANTProxyMarks       uint64 `json:"lan_tproxy_marks"`
	SkLookupAssigns      uint64 `json:"sk_lookup_assigns"`
}

// NFTCounterStats holds live packet/byte counters parsed from honk nftables tables.
type NFTCounterStats struct {
	QuicRejectPackets  uint64 `json:"quic_reject_packets"`
	QuicRejectBytes    uint64 `json:"quic_reject_bytes"`
	DNSRedirectPackets uint64 `json:"dns_redirect_packets"`
	DNSRedirectBytes   uint64 `json:"dns_redirect_bytes"`
}

// ComponentsResponse is the unified health + toggle payload returned by GET /sys/components.
type ComponentsResponse struct {
	Overall       string                 `json:"overall"` // "ok" | "warn" | "bad"
	HealthyCount  int                    `json:"healthy_count"`
	ActiveCount   int                    `json:"active_count"`
	TotalCount    int                    `json:"total_count"`
	CheckedAt     string                 `json:"checked_at"`
	Components    []ComponentItem        `json:"components"`
	Toggles       FeatureToggles         `json:"toggles"`
	Nodes         NodeOverviewSummary    `json:"nodes"`
	Autopilot     *AutopilotStatus       `json:"autopilot,omitempty"`
	DualCore      *mosdns.DualCoreStatus `json:"dual_core,omitempty"`
	Metrics       *mosdns.EngineMetrics  `json:"metrics,omitempty"`
	KernelProfile *KernelProfile         `json:"kernel_profile,omitempty"`
	Core7         *Core7Stats            `json:"core7,omitempty"`
	NFTCounters   *NFTCounterStats       `json:"nft_counters,omitempty"`
}

func (h *Handler) handleComponents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}
	writeJSON(w, http.StatusOK, h.collectComponentsStatus(r.Context()))
}

func (h *Handler) handleDualCoreSyncNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	sctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	res, err := h.syncDualCoreAll(sctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dualcore_sync_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type componentRepairRequest struct {
	ID string `json:"id"`
}

func (h *Handler) handleComponentsRepair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	var req componentRepairRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	rctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()

	var msg string
	switch strings.TrimSpace(req.ID) {
	case "restart_honk", "honk-core":
		if _, err := h.cfg.ServiceMgr.Do(rctx, "restart"); err != nil {
			writeError(w, http.StatusInternalServerError, "repair_failed", "重启 honk-core 失败: "+err.Error())
			return
		}
		msg = "已重启代理数据面 (honk-core)"
	case "restart_oxidns", "honk-oxidns":
		if _, err := h.cfg.MosdnsMgr.Enable(rctx, nil); err != nil {
			writeError(w, http.StatusInternalServerError, "repair_failed", "重启 OxiDNS 失败: "+err.Error())
			return
		}
		msg = "已重新校验并恢复 OxiDNS 引擎"
	case "dns-redirect":
		_, _ = h.cfg.MosdnsMgr.Enable(rctx, nil)
		syncRes, err := h.syncDualCoreAll(rctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "repair_failed", "修复 :53 劫持失败: "+err.Error())
			return
		}
		msg = "已恢复局域网 :53 劫持并同步双核规则（" + syncRes.Summary + "）"
	case "sync_dualcore", "ebpf-projection", "quic-reject", "nexttrace":
		syncRes, err := h.syncDualCoreAll(rctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "repair_failed", "双核同步修复失败: "+err.Error())
			return
		}
		msg = syncRes.Summary
	case "enable_kernel_net", "kernel-net":
		if _, err := tune.Apply(tune.ApplyOptions{
			Profile:    tune.ProfileAuto,
			CC:         "bbr",
			Qdisc:      "cake",
			ConfigPath: h.cfg.TuneConfigPath,
		}); err != nil {
			writeError(w, http.StatusInternalServerError, "repair_failed", "启用 BBR 调优失败: "+err.Error())
			return
		}
		t := true
		if _, err := h.cfg.TuneExtrasApplier(rctx, tune.StackExtrasApplyOptions{Cake: &t}); err != nil {
			writeError(w, http.StatusInternalServerError, "repair_failed", "启用 CAKE 队列失败: "+err.Error())
			return
		}
		msg = "已自动应用最优 BBR + CAKE 网络加速"
	case "update_cn_ip", "rules-data":
		res, err := h.cfg.MosdnsMgr.UpdateCNIP(rctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "repair_failed", "更新 CN IP 规则失败: "+err.Error())
			return
		}
		msg = fmt.Sprintf("CN IP 规则已更新（%d 条）", res.EntryCount)
	default:
		writeError(w, http.StatusBadRequest, "invalid_repair_id", "unsupported component repair target")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"message":    msg,
		"components": h.collectComponentsStatus(rctx),
	})
}

type componentToggleRequest struct {
	Feature string `json:"feature"`
	Enabled bool   `json:"enabled"`
}

func (h *Handler) handleComponentsToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}
	var req componentToggleRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	tctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()

	enabled := req.Enabled
	feat := strings.TrimSpace(req.Feature)
	var msg string

	switch feat {
	case "oxidns":
		if enabled {
			var ov *mosdns.Config
			cur := h.cfg.MosdnsMgr.Status(tctx)
			if cur.Engine == mosdns.EngineOxiDNS && cur.Config.Mode == "" {
				ov = &mosdns.Config{Engine: mosdns.EngineOxiDNS, Mode: mosdns.ModeFrontend}
			}
			if _, err := h.cfg.MosdnsMgr.Enable(tctx, ov); err != nil {
				writeError(w, http.StatusInternalServerError, "toggle_failed", "开启 OxiDNS 失败: "+err.Error())
				return
			}
			msg = "已开启 OxiDNS 双核 DNS 引擎"
		} else {
			if _, err := h.cfg.MosdnsMgr.Disable(tctx); err != nil {
				writeError(w, http.StatusInternalServerError, "toggle_failed", "关闭 OxiDNS 失败: "+err.Error())
				return
			}
			msg = "已关闭 OxiDNS 双核 DNS 引擎"
		}
	case "adblock":
		cur := h.cfg.MosdnsMgr.Status(tctx)
		if !cur.Enabled && cur.Installed {
			ov := mosdns.Config{Engine: mosdns.EngineOxiDNS, Mode: mosdns.ModeFrontend, AdblockEnabled: &enabled}
			if _, err := h.cfg.MosdnsMgr.Enable(tctx, &ov); err != nil {
				writeError(w, http.StatusInternalServerError, "toggle_failed", "切换去广告拦截失败: "+err.Error())
				return
			}
		} else if _, err := h.cfg.MosdnsMgr.UpdateConfig(tctx, mosdns.Config{AdblockEnabled: &enabled}); err != nil {
			writeError(w, http.StatusInternalServerError, "toggle_failed", "切换去广告拦截失败: "+err.Error())
			return
		}
		msg = boolLabel(enabled, "已开启全局去广告拦截", "已关闭全局去广告拦截")
	case "cn_ip_guard":
		if _, err := h.cfg.MosdnsMgr.UpdateConfig(tctx, mosdns.Config{CNIPGuard: &enabled}); err != nil {
			writeError(w, http.StatusInternalServerError, "toggle_failed", "切换 CN IP 防污染失败: "+err.Error())
			return
		}
		msg = boolLabel(enabled, "已开启 CN IP 防污染保护", "已关闭 CN IP 防污染保护")
	case "ip_selector":
		cur := h.cfg.MosdnsMgr.Status(tctx)
		if !cur.Enabled && cur.Installed {
			ov := mosdns.Config{Engine: mosdns.EngineOxiDNS, Mode: mosdns.ModeFrontend, IPSelectorEnabled: &enabled}
			if _, err := h.cfg.MosdnsMgr.Enable(tctx, &ov); err != nil {
				writeError(w, http.StatusInternalServerError, "toggle_failed", "切换国内 IP 优选失败: "+err.Error())
				return
			}
		} else if _, err := h.cfg.MosdnsMgr.UpdateConfig(tctx, mosdns.Config{IPSelectorEnabled: &enabled}); err != nil {
			writeError(w, http.StatusInternalServerError, "toggle_failed", "切换国内 IP 优选失败: "+err.Error())
			return
		}
		msg = boolLabel(enabled, "已开启国内边缘 IP 自动优选", "已关闭国内边缘 IP 自动优选")
	case "learn_domain":
		if _, err := h.cfg.MosdnsMgr.UpdateConfig(tctx, mosdns.Config{LearnDomainEnabled: &enabled}); err != nil {
			writeError(w, http.StatusInternalServerError, "toggle_failed", "切换未知域名自学习失败: "+err.Error())
			return
		}
		msg = boolLabel(enabled, "已开启未知国内域名自学习", "已关闭未知国内域名自学习")
	case "block_aaaa_https":
		if _, err := h.cfg.MosdnsMgr.UpdateConfig(tctx, mosdns.Config{BlockAAAAHTTPS: &enabled}); err != nil {
			writeError(w, http.StatusInternalServerError, "toggle_failed", "切换 IPv6/HTTPS 屏蔽失败: "+err.Error())
			return
		}
		msg = boolLabel(enabled, "已开启 AAAA / HTTPS 记录屏蔽提速", "已关闭 AAAA / HTTPS 记录屏蔽")
	case "cn_ip_auto_update":
		if _, err := h.cfg.MosdnsMgr.UpdateConfig(tctx, mosdns.Config{CNIPAutoUpdate: &enabled}); err != nil {
			writeError(w, http.StatusInternalServerError, "toggle_failed", "切换规则自动更新失败: "+err.Error())
			return
		}
		msg = boolLabel(enabled, "已开启每日 04:00 规则自动更新", "已关闭规则自动更新")
	case "quic_reject":
		opts := tune.StackExtrasApplyOptions{QuicReject: &enabled}
		if enabled {
			opts.QuicExemptIPs = h.resolveUDP443ExemptIPs(tctx)
		}
		if _, err := h.cfg.TuneExtrasApplier(tctx, opts); err != nil {
			writeError(w, http.StatusInternalServerError, "toggle_failed", "切换 QUIC 阻断失败: "+err.Error())
			return
		}
		if enabled && len(opts.QuicExemptIPs) > 0 {
			msg = fmt.Sprintf("已开启 QUIC 阻断提速（已自动放行 %d 个 UDP-443 代理节点 IP）", len(opts.QuicExemptIPs))
		} else {
			msg = boolLabel(enabled, "已开启 QUIC 阻断提速", "已关闭 QUIC 阻断")
		}
	case "kernel_net":
		if enabled {
			if _, err := tune.Apply(tune.ApplyOptions{
				Profile:    tune.ProfileAuto,
				CC:         "bbr",
				Qdisc:      "cake",
				ConfigPath: h.cfg.TuneConfigPath,
			}); err != nil {
				writeError(w, http.StatusInternalServerError, "toggle_failed", "启用内核加速失败: "+err.Error())
				return
			}
			t := true
			if _, err := h.cfg.TuneExtrasApplier(tctx, tune.StackExtrasApplyOptions{Cake: &t}); err != nil {
				writeError(w, http.StatusInternalServerError, "toggle_failed", "启用 CAKE 队列失败: "+err.Error())
				return
			}
			msg = "已自动开启 BBR + CAKE 极限网络加速"
		} else {
			f := false
			_, _ = h.cfg.TuneExtrasApplier(tctx, tune.StackExtrasApplyOptions{Cake: &f})
			if _, err := tune.Rollback(h.cfg.TuneConfigPath); err != nil {
				writeError(w, http.StatusInternalServerError, "toggle_failed", "关闭内核加速失败: "+err.Error())
				return
			}
			msg = "已恢复系统默认网络队列与内核参数"
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid_feature", "unsupported toggle feature: "+feat)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"feature":    feat,
		"enabled":    enabled,
		"message":    msg,
		"components": h.collectComponentsStatus(tctx),
	})
}

func (h *Handler) syncDualCoreAll(ctx context.Context) (mosdns.DualCoreSyncResult, error) {
	res, err := h.cfg.MosdnsMgr.SyncDualCoreNodes(ctx)
	if err != nil {
		return res, err
	}
	quicUpdated, qerr := tune.SyncQuicRejectExemptIPs(ctx, res.UDP443ExemptIPs)
	if qerr != nil {
		res.Warnings = append(res.Warnings, "更新 QUIC 阻断放行列表失败: "+qerr.Error())
	} else if quicUpdated {
		res.QuicUpdated = true
		if res.Summary != "" {
			res.Summary += "；已同步 QUIC 阻断节点放行列表"
		} else {
			res.Summary = "已同步 QUIC 阻断节点放行列表"
		}
	}
	return res, nil
}

func (h *Handler) resolveUDP443ExemptIPs(ctx context.Context) []string {
	hosts := mosdns.ExtractUDP443NodeHosts(h.cfg.ConfigDir)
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
	return out
}

func (h *Handler) collectComponentsStatus(ctx context.Context) ComponentsResponse {
	now := time.Now().UTC().Format(time.RFC3339)

	// 1. Upstream honk-core API + systemd status
	upstreamOK := h.probeUpstream(ctx)
	honkActive := upstreamOK
	honkPID := 0
	if h.cfg.ServiceMgr != nil {
		if sr, err := h.cfg.ServiceMgr.Do(ctx, "status"); err == nil && sr.Status != nil && sr.Status.Available {
			honkActive = sr.Status.Active
			honkPID = sr.Status.MainPID
		}
	}
	honkRSS := readPIDRSSMB(honkPID)
	if honkRSS == 0 && honkActive {
		honkRSS = readUnitRSSMB(ctx, h.cfg.ServiceName)
	}

	// 2. OxiDNS / mosdns engine status
	dnsSt := h.cfg.MosdnsMgr.Status(ctx)
	oxidnsRSS := 0.0
	if dnsSt.ServiceActive && dnsSt.ServiceUnit != "" {
		oxidnsRSS = readUnitRSSMB(ctx, dnsSt.ServiceUnit)
	}

	// 3. Tune & stack extras status
	tuneSt := tune.StatusWithPath(h.cfg.TuneConfigPath)
	bbrActive := tuneSt.BBR != nil && tuneSt.BBR.Enabled
	cakeActive := tuneSt.StackExtras != nil && tuneSt.StackExtras.Cake.Active
	quicActive := tuneSt.StackExtras != nil && tuneSt.StackExtras.QuicReject.Active

	// 4. Node specs summary
	specs := mosdns.ExtractNodeSpecs(h.cfg.ConfigDir)
	protoSet := make(map[string]struct{})
	domainSet := make(map[string]struct{})
	udp443Set := make(map[string]struct{})
	muxNodes := 0
	for _, s := range specs {
		if s.Scheme != "" {
			protoSet[s.Scheme] = struct{}{}
		}
		if s.IsDomain {
			domainSet[s.Host] = struct{}{}
		}
		if s.IsUDP443 {
			udp443Set[s.Host] = struct{}{}
		}
		if s.HasMux {
			muxNodes++
		}
	}

	// 5. Live core7 Linux 7.x dataplane telemetry & nftables packet counters
	kp := detectKernelProfile()
	c7 := scrapeCore7Stats(ctx)
	nftCounters := scrapeNFTCounters(ctx)
	isCore7 := c7 != nil && c7.Active
	l1Total := uint64(0)
	if isCore7 {
		l1Total = c7.DNSL1Hits + c7.NetkitDNSL1Replies
	}

	var components []ComponentItem

	// Component 1: core7 Linux 7.x dataplane (or legacy honk-core)
	{
		st := "bad"
		name := "代理数据面"
		summary := "未运行"
		detail := fmt.Sprintf("服务 %s · 接口 %s", h.cfg.ServiceName, boolLabel(upstreamOK, "正常", "不可达"))
		repair := "restart_honk"
		if isCore7 {
			name = "core7 7.x 数据面"
		}
		if upstreamOK && honkActive {
			st = "ok"
			repair = ""
			if isCore7 {
				proxyCnt := c7.CgroupProxyRedirects + c7.LANTProxyMarks
				summary = fmt.Sprintf("直通 %s · 代理 %s", formatCompactCount(c7.CgroupDirectBypasses), formatCompactCount(proxyCnt))
				if honkRSS > 0 {
					summary += fmt.Sprintf(" · %.1f MB", honkRSS)
				}
				detail = fmt.Sprintf("零 iptables (cgroup/TCX/sk_lookup) · CN LPM %s · 活跃 %d 连接 · 出口 %s",
					formatCompactCount(c7.CNLPMHits), c7.ActiveConns, nonEmptyOr(c7.ActiveNode, "-"))
			} else {
				summary = "运行正常"
				if honkRSS > 0 {
					summary = fmt.Sprintf("运行正常 · %.1f MB", honkRSS)
				}
			}
		} else if upstreamOK || honkActive {
			st = "warn"
			summary = "状态异常"
		}
		components = append(components, ComponentItem{
			ID:           "honk-core",
			Name:         name,
			Status:       st,
			Summary:      summary,
			Detail:       detail,
			RepairAction: repair,
		})
	}

	// Component 2: OxiDNS + L1 kernel cache
	{
		st := "off"
		name := "OxiDNS 引擎"
		if isCore7 {
			name = "OxiDNS + L1 缓存"
		}
		summary := "已关闭"
		repair := ""
		if dnsSt.Enabled {
			if dnsSt.ServiceActive {
				st = "ok"
				summary = "运行正常"
				if dnsSt.Metrics != nil && (dnsSt.Metrics.TotalLookups > 0 || dnsSt.Metrics.QueryTotal > 0) {
					qTotal := dnsSt.Metrics.QueryTotal
					if qTotal == 0 {
						qTotal = dnsSt.Metrics.TotalLookups
					}
					summary = fmt.Sprintf("命中 %.1f%% · 总查 %s", dnsSt.Metrics.HitRatePct, formatCompactCount(qTotal))
				}
				if oxidnsRSS > 0 {
					summary += fmt.Sprintf(" · %.1f MB", oxidnsRSS)
				}
			} else {
				st = "bad"
				summary = "服务中断"
				repair = "restart_oxidns"
			}
		}
		detail := fmt.Sprintf("引擎 %s %s", dnsSt.Engine, dnsSt.Version)
		if dnsSt.Metrics != nil {
			parts := make([]string, 0, 4)
			if dnsSt.Metrics.MainEntries > 0 {
				parts = append(parts, fmt.Sprintf("缓存 %s 条", formatCompactCount(dnsSt.Metrics.MainEntries)))
			}
			if dnsSt.Metrics.AvgLatencyMs > 0 {
				parts = append(parts, fmt.Sprintf("均耗 %.1fms", dnsSt.Metrics.AvgLatencyMs))
			}
			if dnsSt.Metrics.AdblockHits > 0 {
				parts = append(parts, fmt.Sprintf("广告拦截 %s", formatCompactCount(dnsSt.Metrics.AdblockHits)))
			}
			if isCore7 {
				parts = append(parts, fmt.Sprintf("L1 内核 %s", formatCompactCount(l1Total)))
			}
			if len(parts) > 0 {
				detail = strings.Join(parts, " · ")
			}
		}
		components = append(components, ComponentItem{
			ID:           "honk-oxidns",
			Name:         name,
			Status:       st,
			Summary:      summary,
			Detail:       strings.TrimSpace(detail),
			RepairAction: repair,
		})
	}

	// Component 3: bpf_arena zero-copy projection (or legacy eBPF projection bridge)
	{
		st := "off"
		name := "eBPF 投影桥"
		if isCore7 {
			name = "bpf_arena 零拷贝投影"
		}
		summary := "未启用"
		detail := "双核前置模式未启用"
		repair := ""
		if dnsSt.DualCore != nil && dnsSt.DualCore.ProjectionBridge != nil {
			pb := dnsSt.DualCore.ProjectionBridge
			if pb.Active {
				if pb.Errors > 0 {
					st = "warn"
					summary = fmt.Sprintf("已注入 %s IP（%d 错误）", formatCompactCount(pb.InjectedIPs), pb.Errors)
				} else if isCore7 {
					st = "ok"
					summary = fmt.Sprintf("已注入 %s IP · 命中 %s 次", formatCompactCount(pb.InjectedIPs), formatCompactCount(c7.ProjHits))
				} else {
					st = "ok"
					summary = fmt.Sprintf("已注入 %s IP", formatCompactCount(pb.InjectedIPs))
				}
				if isCore7 {
					detail = fmt.Sprintf("BPF_MAP_TYPE_ARENA 0-syscall · 推送 %s 次 · %d 错误", formatCompactCount(pb.Requests), pb.Errors)
				} else {
					detail = fmt.Sprintf("监听 %s · 推送 %s 次 · %d 错误", pb.Listen, formatCompactCount(pb.Requests), pb.Errors)
				}
			} else {
				st = "warn"
				summary = "桥接未连通"
				detail = fmt.Sprintf("未检测到 %s 响应", pb.Listen)
				repair = "restart_honk"
			}
		}
		components = append(components, ComponentItem{
			ID:           "ebpf-projection",
			Name:         name,
			Status:       st,
			Summary:      summary,
			Detail:       detail,
			RepairAction: repair,
		})
	}

	// Component 4: LAN :53 redirect & takeover
	{
		st := "off"
		summary := "未启用"
		detail := "仅双核前置模式需要"
		repair := ""
		if dnsSt.DualCore != nil {
			if dnsSt.DualCore.DNSRedirectActive {
				st = "ok"
				redirPkts := uint64(0)
				if nftCounters != nil {
					redirPkts = nftCounters.DNSRedirectPackets
				}
				qTotal := uint64(0)
				if dnsSt.Metrics != nil {
					qTotal = dnsSt.Metrics.QueryTotal
				}
				if redirPkts > 0 {
					summary = fmt.Sprintf("已重定向 %s 包 · 生效中", formatCompactCount(redirPkts))
				} else if qTotal > 0 {
					summary = fmt.Sprintf("已服务 %s 查 · 重定向就绪", formatCompactCount(qTotal))
				} else {
					summary = "生效中"
				}
				if isCore7 {
					detail = fmt.Sprintf("局域网强制接管 :53 → L1 内核 / OxiDNS · nft 拦截 %s 包", formatCompactCount(redirPkts))
				} else {
					detail = fmt.Sprintf("局域网强制劫持 :53 至 OxiDNS · nft 拦截 %s 包", formatCompactCount(redirPkts))
				}
			} else {
				st = "warn"
				summary = "未激活"
				detail = "部分硬编码 DNS 终端可能绕过 OxiDNS"
				repair = "restart_oxidns"
			}
		}
		components = append(components, ComponentItem{
			ID:           "dns-redirect",
			Name:         "局域网 :53 接管",
			Status:       st,
			Summary:      summary,
			Detail:       detail,
			RepairAction: repair,
		})
	}

	// Component 5: Kernel BBR + CAKE & Linux 7.x capabilities
	{
		st := "off"
		summary := "默认队列"
		repair := ""
		if bbrActive && cakeActive {
			st = "ok"
			summary = "BBR + CAKE"
		} else if bbrActive {
			st = "ok"
			summary = "BBR 已开启"
		} else if tuneSt.ConfigExists {
			st = "warn"
			summary = "配置未完全生效"
			repair = "enable_kernel_net"
		}
		if st == "ok" && kp != nil && kp.Release != "" {
			summary = fmt.Sprintf("%s · Linux %s", summary, shortKernelRelease(kp.Release))
		}
		detail := fmt.Sprintf("拥塞控制 %s · 队列 %s", nonEmptyOr(tuneSt.ActiveCC, "default"), nonEmptyOr(tuneSt.ActiveQdisc, "default"))
		if isCore7 {
			detail += " · SOCKHASH / bpf_qdisc / 进程退出自愈就绪"
		}
		components = append(components, ComponentItem{
			ID:           "kernel-net",
			Name:         "内核加速 & 队列",
			Status:       st,
			Summary:      summary,
			Detail:       detail,
			RepairAction: repair,
		})
	}

	// Component 6: QUIC Reject
	{
		st := "off"
		summary := "已关闭"
		detail := "浏览器允许使用 HTTP/3 (QUIC)"
		repair := ""
		if quicActive {
			st = "ok"
			if nftCounters != nil && nftCounters.QuicRejectPackets > 0 {
				summary = fmt.Sprintf("已阻断 %s 包 (%s)", formatCompactCount(nftCounters.QuicRejectPackets), formatCompactBytes(nftCounters.QuicRejectBytes))
			} else {
				summary = "生效中 · 0 包阻断"
			}
			if len(udp443Set) > 0 {
				detail = fmt.Sprintf("强制浏览器回落 TCP/HTTP2 · 已自动避让 %d 个 UDP-443 代理节点", len(udp443Set))
			} else {
				detail = "强制局域网浏览器回落 TCP/HTTP2 提速 · nft 规则生效中"
			}
		}
		components = append(components, ComponentItem{
			ID:           "quic-reject",
			Name:         "QUIC 阻断提速",
			Status:       st,
			Summary:      summary,
			Detail:       detail,
			RepairAction: repair,
		})
	}

	// Component 7: CN-IP Anti-Pollution & Self-Learning
	{
		geositeOK := fileNonEmpty(filepath.Join(h.cfg.DataDir, "geosite.dat"))
		geoipOK := fileNonEmpty(filepath.Join(h.cfg.DataDir, "geoip.dat"))
		cnipOK := dnsSt.CNIP.Exists && dnsSt.CNIP.EntryCount > 0

		st := "ok"
		readyCnt := 0
		if geositeOK {
			readyCnt++
		}
		if geoipOK {
			readyCnt++
		}
		if cnipOK {
			readyCnt++
		}
		learnedCnt := 0
		if dnsSt.DualCore != nil {
			learnedCnt = dnsSt.DualCore.LearnedCNCount
		}
		summary := fmt.Sprintf("CN-IP %d 段", dnsSt.CNIP.EntryCount)
		if dnsSt.Metrics != nil && (dnsSt.Metrics.ForwardRemoteQueries > 0 || learnedCnt > 0) {
			summary = fmt.Sprintf("自学习 %d 域 · 防污染 %s 次", learnedCnt, formatCompactCount(dnsSt.Metrics.ForwardRemoteQueries))
		} else if learnedCnt > 0 {
			summary = fmt.Sprintf("自学习 %d 域 · CN-IP %d 段", learnedCnt, dnsSt.CNIP.EntryCount)
		}
		repair := ""
		if !geositeOK || !geoipOK {
			st = "bad"
			summary = "缺少基础规则库"
		} else if !cnipOK && dnsSt.Config.CNIPGuardEnabled() {
			st = "warn"
			summary = "缺少 CN-IP 列表"
			repair = "update_cn_ip"
		}
		detail := fmt.Sprintf("geosite/geoip/cn_ip 就绪 %d/3 · 自学习 %d 域名", readyCnt, learnedCnt)
		if dnsSt.Metrics != nil && (dnsSt.Metrics.ForwardCNQueries > 0 || dnsSt.Metrics.ForwardRemoteQueries > 0) {
			detail = fmt.Sprintf("国内直析 %s · 纠偏 %s · CN-IP %d 段 · CDN优选 %s",
				formatCompactCount(dnsSt.Metrics.ForwardCNQueries),
				formatCompactCount(dnsSt.Metrics.CNGuardRescues),
				dnsSt.CNIP.EntryCount,
				formatCompactCount(dnsSt.Metrics.IPSelectorSelected))
		}
		components = append(components, ComponentItem{
			ID:           "rules-data",
			Name:         "CN-IP 防污染与自学习",
			Status:       st,
			Summary:      summary,
			Detail:       detail,
			RepairAction: repair,
		})
	}

	// Component 8: NextTrace route & GeoIP engine
	{
		ntBin := findNextTraceBinary(h.cfg.DataDir)
		ntRuleOK := hasNextTraceDirectRule(h.cfg.ConfigDir)
		st := "off"
		summary := "未安装"
		detail := "未在 /var/lib/honk/tools/nexttrace 或 /usr/local/bin/nexttrace 找到"
		repair := ""
		if ntBin != "" {
			ver := readNextTraceVersion(ctx, ntBin)
			if ntRuleOK {
				st = "ok"
				summary = "运行就绪"
				if ver != "" {
					summary = ver + " · 直连保护"
				}
				detail = fmt.Sprintf("路径 %s · pname(nexttrace) -> direct(must) 生效", ntBin)
			} else {
				st = "warn"
				summary = "缺少直连保护"
				detail = "30-routing.dae 缺少 pname(nexttrace) -> direct(must)，路由追踪可能绕行代理"
				repair = "sync_dualcore"
			}
		}
		components = append(components, ComponentItem{
			ID:           "nexttrace",
			Name:         "NextTrace 线路",
			Status:       st,
			Summary:      summary,
			Detail:       detail,
			RepairAction: repair,
		})
	}

	// Aggregate overall health
	overall := "ok"
	healthy := 0
	active := 0
	for _, c := range components {
		if c.Status == "off" {
			continue
		}
		active++
		switch c.Status {
		case "ok":
			healthy++
		case "warn":
			if overall == "ok" {
				overall = "warn"
			}
		case "bad":
			overall = "bad"
		}
	}

	autoSt := h.cfg.Autopilot.Status()

	return ComponentsResponse{
		Overall:      overall,
		HealthyCount: healthy,
		ActiveCount:  active,
		TotalCount:   len(components),
		CheckedAt:    now,
		Components:   components,
		Toggles: FeatureToggles{
			OxiDNSEnabled:      dnsSt.Enabled,
			AdblockEnabled:     dnsSt.Config.AdblockEnabledBool(),
			CNIPGuard:          dnsSt.Config.CNIPGuardEnabled(),
			IPSelectorEnabled:  dnsSt.Config.IPSelectorEnabledBool(),
			LearnDomainEnabled: dnsSt.Config.LearnDomainEnabledBool(),
			BlockAAAAHTTPS:     dnsSt.Config.BlockAAAAHTTPSBool(),
			CNIPAutoUpdate:     dnsSt.Config.CNIPAutoUpdateEnabled(),
			QuicRejectEnabled:  quicActive,
			KernelNetEnabled:   bbrActive && (cakeActive || tuneSt.ConfigExists),
		},
		Nodes: NodeOverviewSummary{
			Total:       len(specs),
			Domains:     sortedStringKeys(domainSet),
			UDP443Hosts: sortedStringKeys(udp443Set),
			MuxNodes:    muxNodes,
			Protocols:   sortedStringKeys(protoSet),
		},
		Autopilot:     &autoSt,
		DualCore:      dnsSt.DualCore,
		Metrics:       dnsSt.Metrics,
		KernelProfile: kp,
		Core7:         c7,
		NFTCounters:   nftCounters,
	}
}

func parseKernelMajorMinor(release string) (int, int) {
	parts := strings.Split(strings.TrimSpace(release), ".")
	if len(parts) < 2 {
		return 0, 0
	}
	major, _ := strconv.Atoi(parts[0])
	minorStr := parts[1]
	if idx := strings.IndexFunc(minorStr, func(r rune) bool { return r < '0' || r > '9' }); idx >= 0 {
		minorStr = minorStr[:idx]
	}
	minor, _ := strconv.Atoi(minorStr)
	return major, minor
}

// BuildKernelProfile classifies dual-layer kernel capabilities for a given release and arch.
func BuildKernelProfile(release, arch string, btfAvailable bool) *KernelProfile {
	major, minor := parseKernelMajorMinor(release)
	tier := "legacy"
	if major >= 7 {
		tier = "enhanced_7x"
	} else if major > 6 || (major == 6 && minor >= 13) {
		tier = "enhanced_6_13_plus"
	} else if major == 6 && minor >= 12 {
		tier = "baseline_6_12_lts"
	}
	baselineOK := major > 6 || (major == 6 && minor >= 12)
	recommendXanMod := arch == "amd64" && tier == "baseline_6_12_lts"
	note := ""
	if recommendXanMod {
		note = "当前运行 Linux 6.12 LTS（全核功能完整可用）；x86_64 网关可选升级 XanMod 7.x 获取 BBRv3 与现代 eBPF 增强"
	}
	return &KernelProfile{
		Release:             strings.TrimSpace(release),
		Arch:                arch,
		Tier:                tier,
		BTFAvailable:        btfAvailable,
		ExitBypassGuard:     baselineOK && btfAvailable,
		QuadrantHealthLease: baselineOK,
		RecommendXanMod7x:   recommendXanMod,
		RecommendationNote:  note,
	}
}

func detectKernelProfile() *KernelProfile {
	if runtime.GOOS != "linux" {
		return nil
	}
	relBytes, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return nil
	}
	_, btfErr := os.Stat("/sys/kernel/btf/vmlinux")
	return BuildKernelProfile(strings.TrimSpace(string(relBytes)), runtime.GOARCH, btfErr == nil)
}

func readPIDRSSMB(pid int) float64 {
	if runtime.GOOS != "linux" || pid <= 0 {
		return 0
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, perr := strconv.ParseFloat(fields[1], 64); perr == nil && kb > 0 {
					return kb / 1024.0
				}
			}
		}
	}
	return 0
}

func readUnitRSSMB(ctx context.Context, unit string) float64 {
	if runtime.GOOS != "linux" || strings.TrimSpace(unit) == "" {
		return 0
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return 0
	}
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(cctx, "systemctl", "show", "-p", "MainPID", "--value", unit).Output()
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || pid <= 0 {
		return 0
	}
	return readPIDRSSMB(pid)
}

func fileNonEmpty(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}

func findNextTraceBinary(dataDir string) string {
	candidates := []string{
		filepath.Join(dataDir, "tools", "nexttrace"),
		"/usr/local/bin/nexttrace",
		"/usr/bin/nexttrace",
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("nexttrace"); err == nil && strings.TrimSpace(p) != "" {
		return p
	}
	return ""
}

type nextTraceVerCacheEntry struct {
	modTimeUnixNano int64
	version         string
}

var (
	nextTraceVerMu    sync.RWMutex
	nextTraceVerCache = make(map[string]nextTraceVerCacheEntry)
)

func readNextTraceVersion(ctx context.Context, bin string) string {
	if runtime.GOOS != "linux" || strings.TrimSpace(bin) == "" {
		return ""
	}
	info, err := os.Stat(bin)
	if err != nil || info.IsDir() {
		return ""
	}
	mtime := info.ModTime().UnixNano()
	nextTraceVerMu.RLock()
	if ent, ok := nextTraceVerCache[bin]; ok && ent.modTimeUnixNano == mtime {
		nextTraceVerMu.RUnlock()
		return ent.version
	}
	nextTraceVerMu.RUnlock()

	vctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(vctx, bin, "--version").CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	ver := ""
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "nexttrace ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				ver = fields[1]
				break
			}
		}
	}
	nextTraceVerMu.Lock()
	nextTraceVerCache[bin] = nextTraceVerCacheEntry{modTimeUnixNano: mtime, version: ver}
	nextTraceVerMu.Unlock()
	return ver
}

func hasNextTraceDirectRule(configDir string) bool {
	for _, p := range []string{
		filepath.Join(configDir, "config.d", "30-routing.dae"),
		filepath.Join(configDir, "30-routing.dae"),
	} {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		lower := strings.ToLower(string(raw))
		if strings.Contains(lower, "pname(nexttrace)") && strings.Contains(lower, "direct") {
			return true
		}
	}
	return false
}

func boolLabel(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}

func nonEmptyOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return strings.TrimSpace(s)
}

func sortedStringKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

type core7StatsWire struct {
	ActiveNode           string `json:"active_node"`
	DatapathReady        int    `json:"datapath_ready"`
	TxBytes              uint64 `json:"tx_bytes"`
	RxBytes              uint64 `json:"rx_bytes"`
	ActiveConns          uint64 `json:"active_conns"`
	TotalConns           uint64 `json:"total_conns"`
	CgroupDirectBypasses uint64 `json:"cgroup_direct_bypasses"`
	CgroupProxyRedirects uint64 `json:"cgroup_proxy_redirects"`
	CNLPMHits            uint64 `json:"cn_lpm_hits"`
	ProjHits             uint64 `json:"proj_hits"`
	DNSL1Hits            uint64 `json:"dns_l1_hits"`
	NetkitDNSL1Replies   uint64 `json:"netkit_dns_l1_replies"`
	LANTProxyMarks       uint64 `json:"lan_tproxy_marks"`
	SkLookupAssigns      uint64 `json:"sk_lookup_assigns"`
}

func scrapeCore7Stats(ctx context.Context) *Core7Stats {
	if runtime.GOOS != "linux" {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, "http://127.0.0.1:19529/stats", nil)
	if err != nil {
		return nil
	}
	resp, err := (&http.Client{Timeout: 400 * time.Millisecond}).Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var w core7StatsWire
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32*1024)).Decode(&w); err != nil {
		return nil
	}
	return &Core7Stats{
		Active:               true,
		ActiveNode:           w.ActiveNode,
		DatapathReady:        w.DatapathReady != 0,
		TxBytes:              w.TxBytes,
		RxBytes:              w.RxBytes,
		ActiveConns:          w.ActiveConns,
		TotalConns:           w.TotalConns,
		CgroupDirectBypasses: w.CgroupDirectBypasses,
		CgroupProxyRedirects: w.CgroupProxyRedirects,
		CNLPMHits:            w.CNLPMHits,
		ProjHits:             w.ProjHits,
		DNSL1Hits:            w.DNSL1Hits,
		NetkitDNSL1Replies:   w.NetkitDNSL1Replies,
		LANTProxyMarks:       w.LANTProxyMarks,
		SkLookupAssigns:      w.SkLookupAssigns,
	}
}

var reNFTCounter = regexp.MustCompile(`counter packets (\d+) bytes (\d+)`)

func parseNFTTableCounters(raw string) (uint64, uint64) {
	var pkts, bytes uint64
	for _, m := range reNFTCounter.FindAllStringSubmatch(raw, -1) {
		if len(m) >= 3 {
			if p, err := strconv.ParseUint(m[1], 10, 64); err == nil {
				pkts += p
			}
			if b, err := strconv.ParseUint(m[2], 10, 64); err == nil {
				bytes += b
			}
		}
	}
	return pkts, bytes
}

func scrapeNFTCounters(ctx context.Context) *NFTCounterStats {
	if runtime.GOOS != "linux" {
		return nil
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return nil
	}
	var st NFTCounterStats
	readTable := func(family, table string) (uint64, uint64) {
		cctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		out, err := exec.CommandContext(cctx, "nft", "list", "table", family, table).Output()
		if err != nil {
			return 0, 0
		}
		return parseNFTTableCounters(string(out))
	}
	st.QuicRejectPackets, st.QuicRejectBytes = readTable("inet", "honk_quic_reject")
	st.DNSRedirectPackets, st.DNSRedirectBytes = readTable("ip", "honk_dns_redirect")
	return &st
}

func shortKernelRelease(rel string) string {
	s := strings.TrimSpace(rel)
	if idx := strings.IndexByte(s, '-'); idx > 0 {
		return s[:idx]
	}
	return s
}

func formatCompactCount(n uint64) string {
	switch {
	case n >= 100000000:
		return fmt.Sprintf("%.1f亿", float64(n)/1e8)
	case n >= 10000:
		return fmt.Sprintf("%.1f万", float64(n)/1e4)
	default:
		return strconv.FormatUint(n, 10)
	}
}

func formatCompactBytes(b uint64) string {
	switch {
	case b >= 1024*1024*1024:
		return fmt.Sprintf("%.1f GB", float64(b)/(1024*1024*1024))
	case b >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
