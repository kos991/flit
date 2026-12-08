package mosdns

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// DualCoreSyncResult summarizes an automatic node <-> dual-engine synchronization pass.
type DualCoreSyncResult struct {
	OK              bool       `json:"ok"`
	NodeCount       int        `json:"node_count"`
	Protocols       []string   `json:"protocols"`
	NodeDomains     []string   `json:"node_domains"`
	UDP443Hosts     []string   `json:"udp443_hosts"`
	UDP443ExemptIPs []string   `json:"udp443_exempt_ips"`
	MuxNodeCount    int        `json:"mux_node_count"`
	RoutingUpdated  bool       `json:"routing_updated"`
	OxiDNSUpdated   bool       `json:"oxidns_updated"`
	QuicUpdated     bool       `json:"quic_updated"`
	Summary         string     `json:"summary"`
	Warnings        []string   `json:"warnings,omitempty"`
	Specs           []NodeSpec `json:"specs,omitempty"`
}

// SyncDualCoreNodes inspects all configured proxy nodes and automatically synchronizes:
//  1. 30-routing.dae direct(must) node-domain protection (anti-loopback)
//  2. OxiDNS bypass_cn_guard domain list (anti-bootstrap-deadlock)
//  3. Resolved IP list for UDP-443 QUIC proxy nodes (for honk-quic-reject exemption)
//
// Files and services are only touched when the rendered content actually changes.
func (m *Manager) SyncDualCoreNodes(ctx context.Context) (DualCoreSyncResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}

	specs := ExtractNodeSpecs(m.configDir)
	cfg := m.LoadConfig()
	engine := m.activeEngine(cfg)

	protoSet := make(map[string]struct{})
	domainSet := make(map[string]struct{})
	udp443Set := make(map[string]struct{})
	muxCount := 0

	for _, s := range specs {
		if s.Scheme != "" {
			protoSet[s.Scheme] = struct{}{}
		}
		if s.IsDomain {
			if d := validBypassDomain(s.Host); d != "" {
				domainSet[d] = struct{}{}
			}
		}
		if s.IsUDP443 && s.Host != "" {
			udp443Set[strings.ToLower(s.Host)] = struct{}{}
		}
		if s.HasMux {
			muxCount++
		}
	}
	for _, d := range ExtractCustomDoHDomains(cfg.CNUpstreams, cfg.RemoteUpstreams) {
		domainSet[d] = struct{}{}
	}

	res := DualCoreSyncResult{
		OK:              true,
		NodeCount:       len(specs),
		Protocols:       sortedMapKeys(protoSet),
		NodeDomains:     sortedMapKeys(domainSet),
		UDP443Hosts:     sortedMapKeys(udp443Set),
		UDP443ExemptIPs: resolveNodeHostsToIPs(ctx, sortedMapKeys(udp443Set)),
		MuxNodeCount:    muxCount,
		Specs:           specs,
	}

	// 1. Keep 30-routing.dae oxidns port-53 guard, direct(must) node/DoH domain bypass, nexttrace, and zero-node fallback up to date.
	hasProxyTargets := res.NodeCount > 0 || HasConfiguredSubscriptions(m.configDir)
	routingPath := m.routingDAEPath()
	if raw, err := os.ReadFile(routingPath); err == nil {
		curText := string(raw)
		var oxiBypassChanged bool
		var nextText string
		if engine == EngineOxiDNS && (m.IsHonkLinked() || m.detectFrontendMode(cfg)) {
			nextText, oxiBypassChanged = EnsureRoutingBypassForEngine(curText, EngineOxiDNS)
		} else {
			nextText, oxiBypassChanged = SanitizeRoutingOxidnsBypass(curText)
		}
		nextText, nodeChanged := EnsureRoutingNodeBypass(nextText, res.NodeDomains)
		nextText, ntChanged := EnsureNextTraceRoutingBypass(nextText)
		nextText, fbChanged := EnsureRoutingZeroNodeFallback(nextText, hasProxyTargets)
		if oxiBypassChanged || nodeChanged || ntChanged || fbChanged {
			mode := os.FileMode(0o600)
			if info, serr := os.Stat(routingPath); serr == nil {
				mode = info.Mode().Perm()
			}
			if werr := writeFileAtomic(routingPath, []byte(nextText), mode); werr != nil {
				res.Warnings = append(res.Warnings, "写入 30-routing.dae 保护规则失败: "+werr.Error())
			} else {
				res.RoutingUpdated = true
				if rerr := m.reloadHonkCore(ctx); rerr != nil {
					res.Warnings = append(res.Warnings, "重载 honk-core 失败: "+rerr.Error())
				}
			}
		}
	}

	// 2. Keep OxiDNS / mosdns bypass_cn_guard & zero-node domestic mode in sync (only rewrite & restart if YAML changed).
	if m.IsHonkLinked() || m.detectFrontendMode(cfg) {
		yamlPath := m.yamlPathFor(engine)
		cacheDir := m.cacheDirFor(engine)
		rcfg := m.runtimeConfigFor(engine, cfg)
		bypassExps := mergeCustomDoHBypassExps(ExtractCNGuardBypassExps(m.configDir), rcfg.CNUpstreams, rcfg.RemoteUpstreams)
		desiredYAML := RenderEngineYAMLWithBypass(rcfg, cacheDir, engine, bypassExps)
		curBytes, readErr := os.ReadFile(yamlPath)
		if readErr != nil || string(curBytes) != desiredYAML {
			if err := m.writeAndValidateYAML(ctx, engine, cfg); err != nil {
				res.Warnings = append(res.Warnings, "同步 OxiDNS 节点防污染白名单失败: "+err.Error())
			} else {
				res.OxiDNSUpdated = true
				if active, _ := m.queryServiceStateFor(ctx, engine); active {
					if _, rerr := m.runSystemctl(ctx, "restart", m.serviceUnitFor(engine)); rerr != nil {
						res.Warnings = append(res.Warnings, "重启 OxiDNS 生效失败: "+rerr.Error())
					}
				}
			}
		}
	}

	var changes []string
	if res.RoutingUpdated {
		changes = append(changes, "已同步 honk-core 节点直连保护")
	}
	if res.OxiDNSUpdated {
		changes = append(changes, "已同步 OxiDNS 节点防污染白名单")
	}
	if len(changes) == 0 {
		res.Summary = fmt.Sprintf("双核联动已对齐（%d 个节点，%d 个节点域名受保护）", res.NodeCount, len(res.NodeDomains))
	} else {
		res.Summary = strings.Join(changes, "；")
	}
	return res, nil
}

// ReloadOxiDNSGeosite triggers zero-restart plugin reload for geosite providers in OxiDNS.
func (m *Manager) ReloadOxiDNSGeosite(ctx context.Context) error {
	cfg := m.LoadConfig()
	if m.activeEngine(cfg) != EngineOxiDNS {
		return nil
	}
	apiAddr := strings.TrimSpace(cfg.APIAddr)
	if apiAddr == "" {
		apiAddr = DefaultAPIAddr
	}
	baseURL := "http://" + strings.TrimPrefix(strings.TrimPrefix(apiAddr, "http://"), "https://")
	baseURL = strings.TrimRight(baseURL, "/")

	tags := []string{"geosite_ads", "geosite_cn", "geosite_global"}
	var errs []string
	for _, tag := range tags {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(rctx, http.MethodPost, baseURL+"/api/plugins/"+tag+"/reload", nil)
		if err != nil {
			cancel()
			errs = append(errs, err.Error())
			continue
		}
		resp, err := m.httpClient.Do(req)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", tag, err))
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
			errs = append(errs, fmt.Sprintf("%s: HTTP %d", tag, resp.StatusCode))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("reload oxidns geosite: %s", strings.Join(errs, "; "))
	}
	return nil
}

func resolveNodeHostsToIPs(ctx context.Context, hosts []string) []string {
	if len(hosts) == 0 {
		return []string{}
	}
	set := make(map[string]struct{})
	resolver := &net.Resolver{}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			set[ip.String()] = struct{}{}
			continue
		}
		lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		addrs, err := resolver.LookupIPAddr(lctx, h)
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
	return sortedMapKeys(set)
}

func sortedMapKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
