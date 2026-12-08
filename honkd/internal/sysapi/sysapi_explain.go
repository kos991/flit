package sysapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"honkd/internal/mosdns"
)

const (
	defaultExplainDNSLookupTimeout  = 1500 * time.Millisecond
	defaultExplainProjectionTimeout = 1500 * time.Millisecond
	defaultExplainUpstreamTimeout   = 4000 * time.Millisecond
	maxExplainRuleFileBytes         = 2 * 1024 * 1024
)

// ExplainDNSLookupFunc resolves A/AAAA records for domain via serverAddr (e.g. "127.0.0.1:53").
type ExplainDNSLookupFunc func(ctx context.Context, serverAddr string, domain string) ([]net.IP, error)

// ExplainRequest is the JSON request body accepted by POST /sys/explain.
type ExplainRequest struct {
	Target      string `json:"target"`
	Network     string `json:"network"`
	Port        int    `json:"port"`
	SrcIP       string `json:"src_ip"`
	MAC         string `json:"mac"`
	PName       string `json:"pname"`
	ResolveLive *bool  `json:"resolve_live,omitempty"`
}

// ExplainTarget describes the normalized target parsed from ExplainRequest.
type ExplainTarget struct {
	Raw      string `json:"raw"`
	Scheme   string `json:"scheme,omitempty"`
	Domain   string `json:"domain,omitempty"`
	IP       string `json:"ip,omitempty"`
	Network  string `json:"network"`
	Port     int    `json:"port"`
	SrcIP    string `json:"src_ip,omitempty"`
	MAC      string `json:"mac,omitempty"`
	PName    string `json:"pname,omitempty"`
	IsDomain bool   `json:"is_domain"`
}

// ExplainDNSStage summarizes Stage 1 (OxiDNS dual-core classification & optional live :53 lookup).
type ExplainDNSStage struct {
	Engine            string   `json:"engine"`
	Enabled           bool     `json:"enabled"`
	DualCore          bool     `json:"dual_core"`
	AdblockEnabled    bool     `json:"adblock_enabled"`
	CNFastIP          bool     `json:"cn_fast_ip"`
	ZeroNodeDomestic  bool     `json:"zero_node_domestic"`
	Classification    string   `json:"classification"`
	PipelineStage     string   `json:"pipeline_stage"`
	UpstreamGroup     string   `json:"upstream_group"`
	CustomAllowHit    bool     `json:"custom_allow_hit"`
	AdblockHit        bool     `json:"adblock_hit"`
	LearnedCNHit      bool     `json:"learned_cn_hit"`
	BypassCNGuardHit  bool     `json:"bypass_cn_guard_hit"`
	ResolvedIPs       []string `json:"resolved_ips"`
	CNIPMatch         bool     `json:"cn_ip_match"`
	LatencyMs         int64    `json:"latency_ms"`
	ResolveLive       bool     `json:"resolve_live"`
	LookupError       string   `json:"lookup_error,omitempty"`
	Note              string   `json:"note"`
}

// ExplainProjectionStage summarizes Stage 2 (:9526 loopback eBPF routing projection lookup).
type ExplainProjectionStage struct {
	Reachable        bool     `json:"reachable"`
	Found            bool     `json:"found"`
	Domain           *string  `json:"domain"`
	IPs              []string `json:"ips"`
	Owners           []string `json:"owners"`
	AppliedInEBPF    bool     `json:"applied_in_ebpf"`
	RemainingTTLSecs uint64   `json:"remaining_ttl_secs"`
	HasDomainBitmap  bool     `json:"has_domain_bitmap"`
	Scope            string   `json:"scope,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
	Error            string   `json:"error,omitempty"`
}

// ExplainRuleSource locates a rule or fallback in its .dae configuration file.
type ExplainRuleSource struct {
	File     string `json:"file"`
	SourceID string `json:"source_id"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
}

// ExplainRuleCondition describes one evaluated predicate inside a rule.
type ExplainRuleCondition struct {
	ID            string   `json:"id"`
	Expression    string   `json:"expression"`
	Result        string   `json:"result"`
	MissingInputs []string `json:"missing_inputs,omitempty"`
}

// ExplainRuleEvaluation mirrors honk-core's enriched RuleEvaluation.
type ExplainRuleEvaluation struct {
	RuleID        string                 `json:"rule_id"`
	Expression    string                 `json:"expression"`
	Result        string                 `json:"result"`
	MissingInputs []string               `json:"missing_inputs,omitempty"`
	Conditions    []ExplainRuleCondition `json:"conditions,omitempty"`
	Outbound      string                 `json:"outbound,omitempty"`
	Must          *bool                  `json:"must,omitempty"`
	Source        *ExplainRuleSource     `json:"source,omitempty"`
}

// ExplainOutboundGroup describes the resolved policy group and its currently active node.
type ExplainOutboundGroup struct {
	Name             string `json:"name"`
	Policy           string `json:"policy"`
	SelectedNode     string `json:"selected_node,omitempty"`
	SelectedProtocol string `json:"selected_protocol,omitempty"`
	Alive            *bool  `json:"alive,omitempty"`
}

// ExplainRoutingStage summarizes Stage 3 (honk-core routing/trace + group/node resolution).
type ExplainRoutingStage struct {
	Reachable     bool                    `json:"reachable"`
	Decision      string                  `json:"decision,omitempty"`
	Outbound      string                  `json:"outbound,omitempty"`
	OutboundKind  string                  `json:"outbound_kind,omitempty"`
	DstIP         string                  `json:"dst_ip,omitempty"`
	MissingInputs []string                `json:"missing_inputs,omitempty"`
	MatchedRule   *ExplainRuleEvaluation  `json:"matched_rule,omitempty"`
	OutboundGroup *ExplainOutboundGroup   `json:"outbound_group,omitempty"`
	Rules         []ExplainRuleEvaluation `json:"rules,omitempty"`
	GenerationID  string                  `json:"generation_id,omitempty"`
	Error         string                  `json:"error,omitempty"`
}

// ExplainResponse is the full 3-stage dry-run response returned by POST /sys/explain.
type ExplainResponse struct {
	ObservedAt string                 `json:"observed_at"`
	Query      ExplainTarget          `json:"query"`
	DNS        ExplainDNSStage        `json:"dns"`
	Projection ExplainProjectionStage `json:"projection"`
	Routing    ExplainRoutingStage    `json:"routing"`
}

func (h *Handler) handleExplain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is allowed")
		return
	}

	var req ExplainRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxFetchReqBytes))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body: "+err.Error())
		return
	}

	parsedTarget, code, err := parseExplainRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, code, err.Error())
		return
	}

	resolveLive := req.ResolveLive == nil || *req.ResolveLive
	dnsStage := h.evaluateExplainDNS(r.Context(), parsedTarget, resolveLive)

	lookupIP := parsedTarget.IP
	if lookupIP == "" && len(dnsStage.ResolvedIPs) > 0 {
		lookupIP = dnsStage.ResolvedIPs[0]
	}

	projStage := h.evaluateExplainProjection(r.Context(), parsedTarget.Domain, lookupIP)
	if lookupIP == "" && len(projStage.IPs) > 0 {
		lookupIP = projStage.IPs[0]
	}

	routingStage := h.evaluateExplainRouting(r.Context(), r.Header.Get("Authorization"), parsedTarget, lookupIP)

	writeJSON(w, http.StatusOK, ExplainResponse{
		ObservedAt: time.Now().UTC().Format(time.RFC3339),
		Query:      parsedTarget,
		DNS:        dnsStage,
		Projection: projStage,
		Routing:    routingStage,
	})
}

func parseExplainRequest(req ExplainRequest) (ExplainTarget, string, error) {
	raw := strings.TrimSpace(req.Target)
	if raw == "" {
		return ExplainTarget{}, "invalid_target", errors.New("target is required")
	}

	networkName := strings.ToLower(strings.TrimSpace(req.Network))
	if networkName == "" {
		networkName = "tcp"
	}
	if networkName != "tcp" && networkName != "udp" {
		return ExplainTarget{}, "invalid_network", fmt.Errorf("unsupported network %q (expected tcp or udp)", req.Network)
	}

	var (
		scheme      string
		host        string
		parsedPort  int
		defaultPort = 443
	)

	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || strings.TrimSpace(u.Host) == "" {
			return ExplainTarget{}, "invalid_target", errors.New("malformed target URL")
		}
		scheme = strings.ToLower(strings.TrimSpace(u.Scheme))
		if scheme == "http" || scheme == "ws" {
			defaultPort = 80
		}
		host = strings.TrimSpace(u.Hostname())
		if pStr := strings.TrimSpace(u.Port()); pStr != "" {
			p, err := strconv.Atoi(pStr)
			if err != nil || p < 1 || p > 65535 {
				return ExplainTarget{}, "invalid_port", fmt.Errorf("invalid port %q in target URL", pStr)
			}
			parsedPort = p
		}
	} else {
		trimmed := raw
		// Strip accidental path/query suffix on schemeless domain inputs like "www.netflix.com/watch".
		if slash := strings.IndexAny(trimmed, "/?#"); slash >= 0 {
			trimmed = strings.TrimSpace(trimmed[:slash])
		}
		if strings.HasPrefix(trimmed, "[") {
			if h, pStr, err := net.SplitHostPort(trimmed); err == nil {
				host = h
				p, err := strconv.Atoi(pStr)
				if err != nil || p < 1 || p > 65535 {
					return ExplainTarget{}, "invalid_port", fmt.Errorf("invalid port %q in target", pStr)
				}
				parsedPort = p
			} else if strings.HasSuffix(trimmed, "]") {
				host = strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
			} else {
				return ExplainTarget{}, "invalid_target", errors.New("malformed bracketed IPv6 target")
			}
		} else if strings.Count(trimmed, ":") == 1 {
			h, pStr, err := net.SplitHostPort(trimmed)
			if err != nil {
				return ExplainTarget{}, "invalid_target", fmt.Errorf("malformed host:port target %q", raw)
			}
			host = h
			p, err := strconv.Atoi(pStr)
			if err != nil || p < 1 || p > 65535 {
				return ExplainTarget{}, "invalid_port", fmt.Errorf("invalid port %q in target", pStr)
			}
			parsedPort = p
		} else {
			host = trimmed
		}
	}

	host = strings.TrimSpace(host)
	if host == "" {
		return ExplainTarget{}, "invalid_target", errors.New("target host must not be empty")
	}

	port := req.Port
	if port == 0 {
		if parsedPort > 0 {
			port = parsedPort
		} else {
			port = defaultPort
		}
	}
	if port < 1 || port > 65535 {
		return ExplainTarget{}, "invalid_port", fmt.Errorf("port %d must be between 1 and 65535", port)
	}

	var srcIPStr string
	if rawSrc := strings.TrimSpace(req.SrcIP); rawSrc != "" {
		ip := net.ParseIP(rawSrc)
		if ip == nil {
			return ExplainTarget{}, "invalid_src_ip", fmt.Errorf("invalid src_ip %q", req.SrcIP)
		}
		srcIPStr = ip.String()
	}

	normMAC, err := normalizeStandardMAC(req.MAC)
	if err != nil {
		return ExplainTarget{}, "invalid_mac", err
	}

	out := ExplainTarget{
		Raw:     raw,
		Scheme:  scheme,
		Network: networkName,
		Port:    port,
		SrcIP:   srcIPStr,
		MAC:     normMAC,
		PName:   strings.TrimSpace(req.PName),
	}

	if ip := net.ParseIP(host); ip != nil {
		out.IP = ip.String()
		out.IsDomain = false
		return out, "", nil
	}

	domain := strings.ToLower(strings.TrimSuffix(host, "."))
	if !isValidExplainDomain(domain) {
		return ExplainTarget{}, "invalid_target", fmt.Errorf("invalid domain or IP target %q", host)
	}
	out.Domain = domain
	out.IsDomain = true
	return out, "", nil
}

func normalizeStandardMAC(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	sep := ""
	hasColon := strings.Contains(trimmed, ":")
	hasDash := strings.Contains(trimmed, "-")
	switch {
	case hasColon && !hasDash:
		sep = ":"
	case hasDash && !hasColon:
		sep = "-"
	default:
		return "", fmt.Errorf("invalid MAC address %q (expected aa:bb:cc:dd:ee:ff)", raw)
	}
	parts := strings.Split(trimmed, sep)
	if len(parts) != 6 {
		return "", fmt.Errorf("invalid MAC address %q (expected 6 octets)", raw)
	}
	out := make([]string, 6)
	for i, part := range parts {
		if len(part) != 2 {
			return "", fmt.Errorf("invalid MAC address %q", raw)
		}
		for j := 0; j < 2; j++ {
			c := part[j]
			isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			if !isHex {
				return "", fmt.Errorf("invalid MAC address %q", raw)
			}
		}
		out[i] = strings.ToLower(part)
	}
	return strings.Join(out, ":"), nil
}

func isValidExplainDomain(domain string) bool {
	if domain == "" || len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

func (h *Handler) candidateOxiDNSDirs() []string {
	var dirs []string
	add := func(base, sub string) {
		b := strings.TrimSpace(base)
		if b == "" {
			return
		}
		p := filepath.Join(b, sub)
		for _, existing := range dirs {
			if existing == p {
				return
			}
		}
		dirs = append(dirs, p)
	}
	add(h.cfg.ConfigDir, "mosdns")
	add(h.cfg.ConfigDir, "oxidns")
	add(h.cfg.DataDir, "oxidns")
	add(h.cfg.DataDir, "mosdns")
	return dirs
}

func readActiveLinesFromDirs(dirs []string, filename string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, dir := range dirs {
		p := filepath.Join(dir, filename)
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(io.LimitReader(f, maxExplainRuleFileBytes))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "//") {
				continue
			}
			if _, ok := seen[line]; !ok {
				seen[line] = struct{}{}
				out = append(out, line)
			}
		}
		_ = f.Close()
	}
	return out
}

func matchDomainExpr(domain string, rawRule string) bool {
	rule := strings.TrimSpace(rawRule)
	if idx := strings.Index(rule, " #"); idx >= 0 {
		rule = strings.TrimSpace(rule[:idx])
	}
	if rule == "" {
		return false
	}
	lower := strings.ToLower(rule)

	// Hosts-style syntax: "0.0.0.0 ads.example.com" or "127.0.0.1 ads.example.com"
	if fields := strings.Fields(lower); len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::" || fields[0] == "::1") {
		for _, h := range fields[1:] {
			h = strings.TrimSuffix(h, ".")
			if h == domain {
				return true
			}
		}
		return false
	}

	// AdGuard style: ||example.com^ or ||example.com^$important
	if strings.HasPrefix(lower, "||") {
		body := strings.TrimPrefix(lower, "||")
		if dollar := strings.IndexByte(body, '$'); dollar >= 0 {
			opts := body[dollar+1:]
			if strings.Contains(opts, "badfilter") {
				return false
			}
			body = body[:dollar]
		}
		body = strings.TrimSuffix(body, "^")
		body = strings.TrimSuffix(body, "/")
		body = strings.TrimSuffix(body, ".")
		if body == "" || strings.ContainsAny(body, "/*") {
			return false
		}
		return domain == body || strings.HasSuffix(domain, "."+body)
	}

	if strings.HasPrefix(lower, "|") && strings.HasSuffix(lower, "^") {
		exact := strings.TrimSuffix(strings.TrimPrefix(lower, "|"), "^")
		exact = strings.TrimSuffix(exact, ".")
		return domain == exact
	}

	// mosdns / OxiDNS expression prefixes: full:, domain:, suffix:, keyword:
	switch {
	case strings.HasPrefix(lower, "full:"):
		target := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(lower, "full:")), ".")
		return domain == target
	case strings.HasPrefix(lower, "domain:"), strings.HasPrefix(lower, "suffix:"):
		idx := strings.IndexByte(lower, ':')
		target := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(lower[idx+1:]), "."), ".")
		return target != "" && (domain == target || strings.HasSuffix(domain, "."+target))
	case strings.HasPrefix(lower, "keyword:"):
		kw := strings.TrimSpace(strings.TrimPrefix(lower, "keyword:"))
		return kw != "" && strings.Contains(domain, kw)
	case strings.HasPrefix(lower, "*."):
		suf := strings.TrimSuffix(strings.TrimPrefix(lower, "*."), ".")
		return suf != "" && (domain == suf || strings.HasSuffix(domain, "."+suf))
	case strings.HasPrefix(lower, "."):
		suf := strings.TrimSuffix(strings.TrimPrefix(lower, "."), ".")
		return suf != "" && (domain == suf || strings.HasSuffix(domain, "."+suf))
	default:
		clean := strings.TrimSuffix(lower, ".")
		if strings.ContainsAny(clean, "$^/* ") {
			return false
		}
		return clean != "" && (domain == clean || strings.HasSuffix(domain, "."+clean))
	}
}

func matchDomainList(domain string, lines []string) bool {
	for _, line := range lines {
		if strings.HasPrefix(line, "@@") {
			continue
		}
		if matchDomainExpr(domain, line) {
			return true
		}
	}
	return false
}

func matchAdguardRules(domain string, lines []string) (blocked bool, allowed bool) {
	for _, line := range lines {
		if strings.HasPrefix(line, "@@") {
			exc := strings.TrimPrefix(line, "@@")
			if matchDomainExpr(domain, exc) {
				return false, true
			}
		}
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "@@") {
			continue
		}
		if matchDomainExpr(domain, line) {
			return true, false
		}
	}
	return false, false
}

func parseCNIPCidrs(lines []string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(lines))
	for _, line := range lines {
		token := line
		if idx := strings.IndexAny(token, " \t#"); idx >= 0 {
			token = strings.TrimSpace(token[:idx])
		}
		if token == "" {
			continue
		}
		if strings.Contains(token, "/") {
			if _, ipnet, err := net.ParseCIDR(token); err == nil && ipnet != nil {
				nets = append(nets, ipnet)
			}
			continue
		}
		if ip := net.ParseIP(token); ip != nil {
			bits := 128
			if v4 := ip.To4(); v4 != nil {
				ip = v4
				bits = 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return nets
}

func ipMatchesAnyCIDR(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil || len(nets) == 0 {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func defaultExplainDNSLookup(ctx context.Context, serverAddr string, domain string) ([]net.IP, error) {
	dialer := &net.Dialer{Timeout: defaultExplainDNSLookupTimeout}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
			if strings.HasPrefix(network, "tcp") {
				return dialer.DialContext(dctx, "tcp", serverAddr)
			}
			return dialer.DialContext(dctx, "udp", serverAddr)
		},
	}
	addrs, err := resolver.LookupIPAddr(ctx, domain)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP != nil {
			ips = append(ips, a.IP)
		}
	}
	return ips, nil
}

func resolveLocalDNSServerAddr(listenAddr string) string {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" {
		return "127.0.0.1:53"
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "127.0.0.1:53"
	}
	if port == "" {
		port = "53"
	}
	ip := net.ParseIP(host)
	if host == "" || host == "0.0.0.0" || host == "::" || (ip != nil && ip.IsUnspecified()) {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return net.JoinHostPort(host, port)
}

func (h *Handler) evaluateExplainDNS(ctx context.Context, target ExplainTarget, resolveLive bool) ExplainDNSStage {
	st := h.cfg.MosdnsMgr.Status(ctx)
	dualCore := st.DualCore != nil || st.Config.IsFrontendMode()
	adblockEnabled := st.Config.AdblockEnabledBool()
	cnFastIP := st.Config.IPSelectorEnabledBool()
	zeroNodeDomestic := !mosdns.HasConfiguredProxyTargets(h.cfg.ConfigDir) ||
		h.cfg.MosdnsMgr.CircuitBreakerDirect() ||
		h.cfg.MosdnsMgr.ProxySuspended() ||
		mosdns.IsRoutingExplicitAllDirect(h.cfg.ConfigDir)

	stage := ExplainDNSStage{
		Engine:           st.Engine,
		Enabled:          st.Enabled,
		DualCore:         dualCore,
		AdblockEnabled:   adblockEnabled,
		CNFastIP:         cnFastIP,
		ZeroNodeDomestic: zeroNodeDomestic,
		ResolvedIPs:      []string{},
		ResolveLive:      resolveLive,
	}
	if stage.Engine == "" {
		stage.Engine = mosdns.EngineOxiDNS
	}

	dirs := h.candidateOxiDNSDirs()
	cnNets := parseCNIPCidrs(readActiveLinesFromDirs(dirs, "cn_ip.txt"))

	if !target.IsDomain {
		ip := net.ParseIP(target.IP)
		stage.Classification = "ip_literal"
		stage.PipelineStage = "bypass_dns"
		stage.UpstreamGroup = "none"
		stage.ResolvedIPs = []string{target.IP}
		stage.CNIPMatch = ipMatchesAnyCIDR(ip, cnNets)
		if stage.CNIPMatch {
			stage.Note = "目标为国内 IP 字面量，跳过 DNS 解析直接进入数据面路由判定"
		} else {
			stage.Note = "目标为非国内 IP 字面量，跳过 DNS 解析直接进入数据面路由判定"
		}
		return stage
	}

	domain := target.Domain
	customAllowLines := readActiveLinesFromDirs(dirs, "custom_allow.txt")
	adguardLines := readActiveLinesFromDirs(dirs, "adguard_custom.txt")
	bypassLines := readActiveLinesFromDirs(dirs, "bypass_cn_guard.txt")
	bypassLines = append(bypassLines, mosdns.ExtractCNGuardBypassExps(h.cfg.ConfigDir)...)
	for _, dohDom := range mosdns.ExtractCustomDoHDomains(st.Config.CNUpstreams, st.Config.RemoteUpstreams) {
		bypassLines = append(bypassLines, "domain:"+dohDom)
	}
	learnedLines := readActiveLinesFromDirs(dirs, "learned_cn.txt")

	customAllowHit := matchDomainList(domain, customAllowLines)
	adguardBlocked, adguardAllowed := false, false
	if adblockEnabled && !customAllowHit {
		adguardBlocked, adguardAllowed = matchAdguardRules(domain, adguardLines)
		if adguardAllowed {
			customAllowHit = true
		}
	}
	bypassHit := matchDomainList(domain, bypassLines)
	learnedHit := st.Config.LearnDomainEnabledBool() && matchDomainList(domain, learnedLines)

	stage.CustomAllowHit = customAllowHit
	stage.AdblockHit = adguardBlocked
	stage.BypassCNGuardHit = bypassHit
	stage.LearnedCNHit = learnedHit

	if !st.Enabled && !dualCore && !st.HonkLinked {
		stage.Classification = "dns_engine_disabled"
		stage.PipelineStage = "honk_core_dns"
		stage.UpstreamGroup = "honk_core"
		stage.Note = "独立前端 DNS 引擎未启用，由 honk-core 内置 DNS 处理"
		return stage
	}

	if resolveLive && !stage.AdblockHit {
		lookupFn := h.cfg.ExplainDNSLookup
		if lookupFn == nil {
			lookupFn = defaultExplainDNSLookup
		}
		serverAddr := resolveLocalDNSServerAddr(st.Config.EffectiveListenAddr())
		dctx, cancel := context.WithTimeout(ctx, defaultExplainDNSLookupTimeout)
		start := time.Now()
		ips, err := lookupFn(dctx, serverAddr, domain)
		stage.LatencyMs = time.Since(start).Milliseconds()
		cancel()

		if err != nil {
			stage.LookupError = err.Error()
		} else {
			seen := make(map[string]struct{}, len(ips))
			sinkhole := false
			for _, ip := range ips {
				if ip == nil {
					continue
				}
				if ip.IsUnspecified() {
					sinkhole = true
					continue
				}
				s := ip.String()
				if _, exists := seen[s]; !exists {
					seen[s] = struct{}{}
					stage.ResolvedIPs = append(stage.ResolvedIPs, s)
					if ipMatchesAnyCIDR(ip, cnNets) {
						stage.CNIPMatch = true
					}
				}
			}
			if sinkhole && len(stage.ResolvedIPs) == 0 && adblockEnabled && !customAllowHit {
				stage.AdblockHit = true
			}
		}
	}

	switch {
	case stage.AdblockHit:
		stage.Classification = "adblock"
		stage.PipelineStage = "adguard_block"
		stage.UpstreamGroup = "none"
		stage.Note = "命中 OxiDNS 去广告拦截规则（DNS 层直接阻断，同时继续模拟下游 L4/L7 路由规则）"
	case zeroNodeDomestic:
		stage.Classification = "zero_node_domestic"
		stage.PipelineStage = "seq_cn_only"
		stage.UpstreamGroup = "cn_upstreams"
		stage.Note = "当前处于零节点/全直连保护态，域名强制走国内并发上游直连解析"
	case stage.BypassCNGuardHit:
		stage.Classification = "bypass_cn_guard"
		stage.PipelineStage = "seq_cn_direct"
		stage.UpstreamGroup = "cn_upstreams"
		stage.Note = "命中节点/订阅或显式直连防回环白名单（bypass_cn_guard），走国内上游并跳过 CN IP 防污染复核"
	case stage.LearnedCNHit:
		stage.Classification = "learned_cn"
		stage.PipelineStage = "learned_cn_fastpath"
		stage.UpstreamGroup = "cn_upstreams"
		if cnFastIP {
			stage.Note = "命中已自学习国内域名（learned_cn.txt），直走国内并发上游 + CDN TCP:443 边缘优选"
		} else {
			stage.Note = "命中已自学习国内域名（learned_cn.txt），直走国内并发上游快路径"
		}
	case stage.CNIPMatch:
		stage.Classification = "domestic_cn"
		stage.PipelineStage = "seq_cn_verified"
		stage.UpstreamGroup = "cn_upstreams"
		if cnFastIP {
			stage.Note = "国内上游解析应答通过 cn_ip.txt 校验，启用国内 CDN 边缘优选并异步沉淀自学习"
		} else {
			stage.Note = "国内上游解析应答通过 cn_ip.txt 校验，判定为国内直连域名"
		}
	case len(stage.ResolvedIPs) > 0:
		stage.Classification = "overseas_clean"
		stage.PipelineStage = "seq_unknown_zero_leak"
		stage.UpstreamGroup = "remote_doh"
		stage.Note = "解析结果非国内 IP，经海外防污染加密 DoH 通道获取无污染记录并异步推送 :9526 投影"
	default:
		stage.Classification = "unknown_unverified"
		stage.PipelineStage = "seq_unknown_zero_leak"
		stage.UpstreamGroup = "remote_doh"
		if !resolveLive {
			stage.Note = "未启用实时 DNS 探测（resolve_live=false），默认按未知域名双序列防污染链路推演"
		} else if stage.LookupError != "" {
			stage.Note = "本地 OxiDNS 实时解析未返回记录（" + stage.LookupError + "），仍按域名继续推演 L7 路由"
		} else {
			stage.Note = "未获取到有效 A/AAAA 记录，继续按域名推演 L7 路由"
		}
	}

	return stage
}

func (h *Handler) projectionBaseURL(ctx context.Context) string {
	if custom := strings.TrimRight(strings.TrimSpace(h.cfg.ProjectionURL), "/"); custom != "" {
		return custom
	}
	st := h.cfg.MosdnsMgr.Status(ctx)
	listen := st.Config.EffectiveProjectionListen()
	if listen == "" {
		return ""
	}
	if strings.HasPrefix(listen, "http://") || strings.HasPrefix(listen, "https://") {
		return strings.TrimRight(listen, "/")
	}
	return "http://" + listen
}

func (h *Handler) explainHTTPClient() *http.Client {
	if h.cfg.ExplainHTTPClient != nil {
		return h.cfg.ExplainHTTPClient
	}
	return h.healthClient
}

func (h *Handler) evaluateExplainProjection(ctx context.Context, domain string, ip string) ExplainProjectionStage {
	res := ExplainProjectionStage{
		IPs:    []string{},
		Owners: []string{},
	}
	baseURL := h.projectionBaseURL(ctx)
	if baseURL == "" {
		res.Error = "external DNS projection bridge is disabled"
		return res
	}

	q := url.Values{}
	if domain != "" {
		q.Set("domain", domain)
	}
	if ip != "" {
		q.Set("ip", ip)
	}
	lookupURL := baseURL + "/lookup"
	if encoded := q.Encode(); encoded != "" {
		lookupURL += "?" + encoded
	}

	pctx, cancel := context.WithTimeout(ctx, defaultExplainProjectionTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, http.MethodGet, lookupURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	resp, err := h.explainHTTPClient().Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("projection lookup HTTP %d", resp.StatusCode)
		return res
	}

	var parsed struct {
		Found            bool     `json:"found"`
		Domain           *string  `json:"domain"`
		IPs              []string `json:"ips"`
		Owners           []string `json:"owners"`
		AppliedInEBPF    bool     `json:"applied_in_ebpf"`
		RemainingTTLSecs uint64   `json:"remaining_ttl_secs"`
		HasDomainBitmap  bool     `json:"has_domain_bitmap"`
		Scope            string   `json:"scope"`
		Scopes           []string `json:"scopes"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		res.Error = "invalid projection JSON: " + err.Error()
		return res
	}

	res.Reachable = true
	res.Found = parsed.Found
	res.Domain = parsed.Domain
	if parsed.IPs != nil {
		res.IPs = parsed.IPs
	}
	if parsed.Owners != nil {
		res.Owners = parsed.Owners
	}
	res.AppliedInEBPF = parsed.AppliedInEBPF
	res.RemainingTTLSecs = parsed.RemainingTTLSecs
	res.HasDomainBitmap = parsed.HasDomainBitmap
	res.Scope = parsed.Scope
	if len(parsed.Scopes) > 0 {
		res.Scopes = parsed.Scopes
	}
	return res
}

func (h *Handler) resolveUpstreamAuthHeader(callerAuth string) string {
	if trimmed := strings.TrimSpace(callerAuth); trimmed != "" {
		return trimmed
	}
	if h.cfg.TokenStore != nil {
		if tok := strings.TrimSpace(h.cfg.TokenStore.Token()); tok != "" {
			return "Bearer " + tok
		}
	}
	return ""
}

func isBuiltinRoutingOutbound(name string) bool {
	switch strings.TrimSpace(name) {
	case "direct", "block", "reject", "reject(rst)", "reject(icmp)":
		return true
	default:
		return false
	}
}

func (h *Handler) evaluateExplainRouting(ctx context.Context, callerAuth string, target ExplainTarget, dstIP string) ExplainRoutingStage {
	res := ExplainRoutingStage{}
	if h.cfg.Upstream == "" {
		res.Error = "honk-core upstream URL is not configured"
		return res
	}

	traceInput := map[string]any{
		"network":  target.Network,
		"dst_port": target.Port,
	}
	if target.Domain != "" {
		traceInput["domain"] = target.Domain
	}
	if dstIP != "" {
		if ip := net.ParseIP(dstIP); ip != nil && !ip.IsUnspecified() {
			traceInput["dst_ip"] = ip.String()
			res.DstIP = ip.String()
		}
	}
	if target.SrcIP != "" {
		traceInput["src_ip"] = target.SrcIP
	}
	if target.MAC != "" {
		traceInput["mac"] = target.MAC
	}
	if target.PName != "" {
		traceInput["pname"] = target.PName
	} else {
		traceInput["pname"] = "client"
	}

	// honk-core requires at least one of domain or dst_ip.
	if _, hasDom := traceInput["domain"]; !hasDom {
		if _, hasIP := traceInput["dst_ip"]; !hasIP {
			res.Error = "cannot run routing trace without either domain or dst_ip"
			return res
		}
	}

	payloadBytes, err := json.Marshal(map[string]any{
		"input":   traceInput,
		"resolve": "none",
	})
	if err != nil {
		res.Error = err.Error()
		return res
	}

	authHdr := h.resolveUpstreamAuthHeader(callerAuth)
	uctx, cancel := context.WithTimeout(ctx, defaultExplainUpstreamTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(uctx, http.MethodPost, h.cfg.Upstream+"/api/v1/routing/trace", bytes.NewReader(payloadBytes))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Content-Type", "application/json")
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}

	resp, err := h.explainHTTPClient().Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("honk-core routing/trace HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		return res
	}

	var traceResp struct {
		GenerationID string `json:"generation_id"`
		Evaluations  []struct {
			DstIP         *string                 `json:"dst_ip"`
			Decision      string                  `json:"decision"`
			Outbound      *string                 `json:"outbound"`
			MissingInputs []string                `json:"missing_inputs"`
			Rules         []ExplainRuleEvaluation `json:"rules"`
		} `json:"evaluations"`
	}
	if err := json.Unmarshal(body, &traceResp); err != nil {
		res.Error = "invalid routing/trace JSON: " + err.Error()
		return res
	}

	res.Reachable = true
	res.GenerationID = traceResp.GenerationID
	if len(traceResp.Evaluations) == 0 {
		return res
	}

	ev := traceResp.Evaluations[0]
	res.Decision = ev.Decision
	if ev.DstIP != nil && *ev.DstIP != "" {
		res.DstIP = *ev.DstIP
	}
	if ev.Outbound != nil {
		res.Outbound = *ev.Outbound
	}
	res.MissingInputs = ev.MissingInputs
	res.Rules = ev.Rules

	for i := range ev.Rules {
		if ev.Rules[i].Result == "matched" {
			matched := ev.Rules[i]
			if matched.Outbound == "" && res.Outbound != "" {
				matched.Outbound = res.Outbound
			}
			res.MatchedRule = &matched
			if res.Outbound == "" && matched.Outbound != "" {
				res.Outbound = matched.Outbound
			}
			break
		}
	}

	if res.Outbound == "" {
		return res
	}
	if isBuiltinRoutingOutbound(res.Outbound) {
		res.OutboundKind = "builtin"
		return res
	}

	if grp := h.resolveExplainOutboundGroup(uctx, authHdr, res.Outbound, target.Network); grp != nil {
		res.OutboundKind = "group"
		res.OutboundGroup = grp
	} else {
		res.OutboundKind = "group"
	}
	return res
}

type upstreamGroupItem struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Policy    json.RawMessage `json:"policy"`
	Selection struct {
		TCPMemberID      string `json:"tcp_member_id"`
		UDPMemberID      string `json:"udp_member_id"`
		SelectedMemberID string `json:"selected_member_id"`
		TCP              *struct {
			MemberID string `json:"member_id"`
		} `json:"tcp"`
		UDP *struct {
			MemberID string `json:"member_id"`
		} `json:"udp"`
	} `json:"selection"`
	Members []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"members"`
}

type upstreamNodeItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Alive    *bool  `json:"alive"`
	Health   []struct {
		Purpose string `json:"purpose"`
		State   string `json:"state"`
		Error   any    `json:"error"`
	} `json:"health"`
}

func extractRawPolicyString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		for _, k := range []string{"kind", "type", "name", "value"} {
			if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func inferNodeAlive(n upstreamNodeItem) *bool {
	if n.Alive != nil {
		val := *n.Alive
		return &val
	}
	if len(n.Health) == 0 {
		return nil
	}
	hasHealthy := false
	hasUnhealthy := false
	for _, h := range n.Health {
		if h.Purpose != "" && h.Purpose != "data" {
			continue
		}
		if h.State == "healthy" && h.Error == nil {
			hasHealthy = true
		} else if h.State == "unhealthy" || h.Error != nil {
			hasUnhealthy = true
		}
	}
	if hasHealthy {
		v := true
		return &v
	}
	if hasUnhealthy {
		v := false
		return &v
	}
	return nil
}

func (h *Handler) fetchUpstreamJSON(ctx context.Context, authHdr string, path string) ([]byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.cfg.Upstream+path, nil)
	if err != nil {
		return nil, false
	}
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}
	resp, err := h.explainHTTPClient().Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, false
	}
	return raw, true
}

func (h *Handler) resolveExplainOutboundGroup(ctx context.Context, authHdr string, groupName string, network string) *ExplainOutboundGroup {
	groupsRaw, ok := h.fetchUpstreamJSON(ctx, authHdr, "/api/v1/groups")
	if !ok {
		return nil
	}
	var groups []upstreamGroupItem
	if err := json.Unmarshal(groupsRaw, &groups); err != nil {
		var env struct {
			Groups []upstreamGroupItem `json:"groups"`
		}
		if err2 := json.Unmarshal(groupsRaw, &env); err2 != nil {
			return nil
		}
		groups = env.Groups
	}

	groupByKey := make(map[string]upstreamGroupItem, len(groups)*2)
	var rootGroup *upstreamGroupItem
	for i := range groups {
		g := groups[i]
		if g.ID != "" {
			groupByKey[g.ID] = g
		}
		if g.Name != "" {
			groupByKey[g.Name] = g
		}
		if g.Name == groupName || g.ID == groupName {
			copied := g
			rootGroup = &copied
		}
	}
	if rootGroup == nil {
		return nil
	}

	var nodes []upstreamNodeItem
	if nodesRaw, nok := h.fetchUpstreamJSON(ctx, authHdr, "/api/v1/nodes"); nok {
		if err := json.Unmarshal(nodesRaw, &nodes); err != nil {
			var env struct {
				Nodes []upstreamNodeItem `json:"nodes"`
			}
			if err2 := json.Unmarshal(nodesRaw, &env); err2 == nil {
				nodes = env.Nodes
			}
		}
	}
	nodeByKey := make(map[string]upstreamNodeItem, len(nodes)*2)
	for _, n := range nodes {
		if n.ID != "" {
			nodeByKey[n.ID] = n
		}
		if n.Name != "" {
			nodeByKey[n.Name] = n
		}
	}

	pickMemberID := func(g upstreamGroupItem) string {
		if network == "udp" {
			if g.Selection.UDPMemberID != "" {
				return g.Selection.UDPMemberID
			}
			if g.Selection.UDP != nil && g.Selection.UDP.MemberID != "" {
				return g.Selection.UDP.MemberID
			}
		}
		if g.Selection.TCPMemberID != "" {
			return g.Selection.TCPMemberID
		}
		if g.Selection.TCP != nil && g.Selection.TCP.MemberID != "" {
			return g.Selection.TCP.MemberID
		}
		if g.Selection.SelectedMemberID != "" {
			return g.Selection.SelectedMemberID
		}
		if len(g.Members) == 1 {
			if g.Members[0].ID != "" {
				return g.Members[0].ID
			}
			return g.Members[0].Name
		}
		return ""
	}

	out := &ExplainOutboundGroup{
		Name:   rootGroup.Name,
		Policy: extractRawPolicyString(rootGroup.Policy),
	}

	curr := *rootGroup
	for depth := 0; depth < 5; depth++ {
		memberKey := pickMemberID(curr)
		if memberKey == "" {
			break
		}
		if node, found := nodeByKey[memberKey]; found {
			out.SelectedNode = node.Name
			out.SelectedProtocol = node.Protocol
			out.Alive = inferNodeAlive(node)
			return out
		}
		// Check member display name inside curr.Members before traversing nested group
		memberDisplay := memberKey
		for _, m := range curr.Members {
			if m.ID == memberKey && m.Name != "" {
				memberDisplay = m.Name
				if node, found := nodeByKey[m.Name]; found {
					out.SelectedNode = node.Name
					out.SelectedProtocol = node.Protocol
					out.Alive = inferNodeAlive(node)
					return out
				}
				break
			}
		}
		nextGrp, isNestedGrp := groupByKey[memberKey]
		if !isNestedGrp && memberDisplay != memberKey {
			nextGrp, isNestedGrp = groupByKey[memberDisplay]
		}
		if isNestedGrp {
			curr = nextGrp
			continue
		}
		out.SelectedNode = memberDisplay
		break
	}

	return out
}
