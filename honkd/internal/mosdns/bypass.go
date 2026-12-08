package mosdns

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	reQNameCall   = regexp.MustCompile(`(?i)\bqname\s*\(([^)]*)\)`)
	reDomainCall  = regexp.MustCompile(`(?i)\bdomain\s*\(([^)]*)\)`)
	reNodeURILine = regexp.MustCompile(`(?i)['"]((?:vmess|vless|hysteria2|hysteria|hy2|trojan|ss|tuic|anytls|juicity|socks5|socks4a|socks4)://[^'"]+)['"]`)
	reSubURLLine  = regexp.MustCompile(`(?i)['"](https?://[^'"]+)['"]`)
	reDirectMust  = regexp.MustCompile(`(?i)->\s*direct\s*\(\s*must\s*\)`)
)

// blockedPublicDoHSuffixes lists global public DoH provider domains that are
// blocked/throttled on mainland domestic links and must traverse Proxy rather
// than being pinned to direct(must) or bypass_cn_guard.
var blockedPublicDoHSuffixes = []string{
	"cloudflare-dns.com",
	"one.one.one.one",
	"dns.google",
	"dns.google.com",
	"8888.google",
	"dns.quad9.net",
	"quad9.net",
	"dns.opendns.com",
	"opendns.com",
	"dns.adguard-dns.com",
	"adguard-dns.com",
	"dns.adguard.com",
	"dns.nextdns.io",
	"nextdns.io",
	"doh.cleanbrowsing.org",
	"freedns.controld.com",
	"dns.mullvad.net",
}

// IsBlockedPublicDoHDomain reports whether domain matches a well-known blocked
// global public DoH hostname (or subdomain thereof).
func IsBlockedPublicDoHDomain(domain string) bool {
	d := validBypassDomain(domain)
	if d == "" {
		return false
	}
	for _, suf := range blockedPublicDoHSuffixes {
		if d == suf || strings.HasSuffix(d, "."+suf) {
			return true
		}
	}
	return false
}

// ExtractCustomDoHDomain returns the normalized hostname if raw is a DoH/H3/DoT/DoQ
// upstream URL with a custom non-public domain hostname (not an IP literal and
// not a blocked global public DoH provider). Otherwise it returns "".
func ExtractCustomDoHDomain(raw string) string {
	u := NormalizeUpstream(raw)
	if u == "" {
		return ""
	}
	lower := strings.ToLower(u)
	if !strings.HasPrefix(lower, "https://") &&
		!strings.HasPrefix(lower, "h3://") &&
		!strings.HasPrefix(lower, "tls://") &&
		!strings.HasPrefix(lower, "quic://") {
		return ""
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return ""
	}
	d := validBypassDomain(parsed.Hostname())
	if d == "" || IsBlockedPublicDoHDomain(d) {
		return ""
	}
	return d
}

// ExtractCustomDoHDomains returns deduplicated, sorted custom non-public DoH
// domain hostnames across one or more upstream lists.
func ExtractCustomDoHDomains(upstreamLists ...[]string) []string {
	set := make(map[string]struct{})
	for _, list := range upstreamLists {
		for _, raw := range list {
			if d := ExtractCustomDoHDomain(raw); d != "" {
				set[d] = struct{}{}
			}
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func readPersistedCustomDoHDomains(configDir string) []string {
	if strings.TrimSpace(configDir) == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(configDir, engineStateFilename))
	if err != nil {
		return nil
	}
	var partial struct {
		CNUpstreams     []string `json:"cn_upstreams"`
		RemoteUpstreams []string `json:"remote_upstreams"`
	}
	if err := json.Unmarshal(raw, &partial); err != nil {
		return nil
	}
	return ExtractCustomDoHDomains(partial.CNUpstreams, partial.RemoteUpstreams)
}

func mergeCustomDoHBypassExps(baseExps []string, upstreamLists ...[]string) []string {
	customDoms := ExtractCustomDoHDomains(upstreamLists...)
	if len(customDoms) == 0 {
		return baseExps
	}
	suffixes := make(map[string]struct{})
	existing := make(map[string]struct{}, len(baseExps))
	out := make([]string, 0, len(baseExps)+len(customDoms))
	for _, exp := range baseExps {
		trimmed := strings.TrimSpace(exp)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		existing[lower] = struct{}{}
		out = append(out, trimmed)
		if strings.HasPrefix(lower, "domain:") {
			if d := validBypassDomain(lower[len("domain:"):]); d != "" {
				suffixes[d] = struct{}{}
			}
		}
	}
	added := false
	for _, dom := range customDoms {
		if domainCoveredBySuffix(dom, suffixes) {
			continue
		}
		key := "full:" + dom
		if _, ok := existing[key]; ok {
			continue
		}
		existing[key] = struct{}{}
		out = append(out, key)
		added = true
	}
	if added {
		sort.Strings(out)
	}
	return out
}

// NodeSpec captures protocol, endpoint, UDP-443, and mux metadata extracted from a node share link.
type NodeSpec struct {
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	HopPorts string `json:"hop_ports,omitempty"`
	IsDomain bool   `json:"is_domain"`
	IsUDP443 bool   `json:"is_udp443"`
	HasMux   bool   `json:"has_mux"`
}

// ExtractNodeSpecs scans config.dae and node config.d/*.dae files to extract structured node specs.
func ExtractNodeSpecs(configDir string) []NodeSpec {
	if strings.TrimSpace(configDir) == "" {
		return nil
	}
	paths := []string{
		filepath.Join(configDir, "config.d", "10-nodes.dae"),
		filepath.Join(configDir, "config.dae"),
	}
	if matches, err := filepath.Glob(filepath.Join(configDir, "config.d", "*.dae")); err == nil {
		sort.Strings(matches)
		for _, p := range matches {
			base := strings.ToLower(filepath.Base(p))
			if base == "10-nodes.dae" || base == "20-groups.dae" || base == "30-routing.dae" || base == "40-dns.dae" || base == "api.dae" {
				continue
			}
			paths = append(paths, p)
		}
	}

	seen := make(map[string]struct{})
	var out []NodeSpec
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, rawLine := range splitLines(string(raw)) {
			trimmed := strings.TrimSpace(stripLineComment(rawLine))
			if trimmed == "" {
				continue
			}
			for _, m := range reNodeURILine.FindAllStringSubmatch(trimmed, -1) {
				if len(m) < 2 {
					continue
				}
				spec, ok := ParseNodeSpec(m[1])
				if !ok || spec.Host == "" {
					continue
				}
				key := strings.ToLower(spec.Scheme + "|" + spec.Host + "|" + strconv.Itoa(spec.Port) + "|" + spec.HopPorts)
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				out = append(out, spec)
			}
		}
	}
	return out
}

// ExtractNodeDomains returns deduplicated, sorted proxy server and custom
// non-public DoH domain hostnames from configDir.
func ExtractNodeDomains(configDir string) []string {
	set := make(map[string]struct{})
	for _, spec := range ExtractNodeSpecs(configDir) {
		if spec.IsDomain {
			if d := validBypassDomain(spec.Host); d != "" {
				set[d] = struct{}{}
			}
		}
	}
	for _, d := range readPersistedCustomDoHDomains(configDir) {
		set[d] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// ExtractUDP443NodeHosts returns deduplicated, sorted hosts (IPs or domains) of UDP/QUIC proxy
// nodes (Hysteria2 / TUIC / Juicity) whose port or port-hopping range touches UDP/443.
func ExtractUDP443NodeHosts(configDir string) []string {
	set := make(map[string]struct{})
	for _, spec := range ExtractNodeSpecs(configDir) {
		if spec.IsUDP443 && spec.Host != "" {
			set[strings.ToLower(spec.Host)] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// HasConfiguredSubscriptions reports whether any uncommented remote http(s) subscription URL
// is configured inside a `subscription { ... }` block under configDir.
func HasConfiguredSubscriptions(configDir string) bool {
	if strings.TrimSpace(configDir) == "" {
		return false
	}
	paths := []string{
		filepath.Join(configDir, "config.d", "10-nodes.dae"),
		filepath.Join(configDir, "config.dae"),
	}
	if matches, err := filepath.Glob(filepath.Join(configDir, "config.d", "*.dae")); err == nil {
		sort.Strings(matches)
		for _, p := range matches {
			base := strings.ToLower(filepath.Base(p))
			if base == "10-nodes.dae" || base == "20-groups.dae" || base == "30-routing.dae" || base == "40-dns.dae" || base == "api.dae" {
				continue
			}
			paths = append(paths, p)
		}
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if hasActiveSubscriptionBlockURL(string(raw)) {
			return true
		}
	}
	return false
}

// HasConfiguredProxyTargets reports whether at least one real proxy node or remote subscription
// URL is currently configured in configDir.
func HasConfiguredProxyTargets(configDir string) bool {
	return len(ExtractNodeSpecs(configDir)) > 0 || HasConfiguredSubscriptions(configDir)
}

func hasActiveSubscriptionBlockURL(content string) bool {
	inSub := false
	depth := 0
	awaitBrace := false
	for _, rawLine := range splitLines(content) {
		trimmed := strings.TrimSpace(stripLineComment(rawLine))
		if trimmed == "" {
			continue
		}
		if !inSub {
			if isBlockHeader(trimmed, "subscription") {
				inSub = true
				depth = countBraces(trimmed)
				if depth == 0 && !strings.Contains(trimmed, "{") {
					awaitBrace = true
				}
			}
			continue
		}
		if awaitBrace {
			if strings.Contains(trimmed, "{") {
				awaitBrace = false
				depth = countBraces(trimmed)
				if depth <= 0 {
					inSub = false
					depth = 0
				}
			}
			continue
		}
		if reSubURLLine.MatchString(trimmed) {
			return true
		}
		depth += countBraces(trimmed)
		if depth <= 0 {
			inSub = false
			depth = 0
		}
	}
	return false
}

// ExtractCNGuardBypassExps collects domain_set expressions (e.g. "domain:example.com",
// "full:node.example.com") that should bypass the CN IP anti-pollution guard in seq_cn.
//
// Why this matters: proxy node domains (from 10-nodes.dae, 30-routing.dae direct(must),
// and explicit non-geosite rules routed to mosdns_cn in 40-dns.dae such as suffix:example.com
// or suffix:push.apple.com) legitimately resolve to overseas IPs. If seq_cn subjects them
// to `resp_ip $cn_ip` -> `drop_resp` -> `forward_remote`, resolving a proxy server domain
// enters a circular bootstrap deadlock whenever the proxy outbound is unavailable.
func ExtractCNGuardBypassExps(configDir string) []string {
	if strings.TrimSpace(configDir) == "" {
		return nil
	}

	suffixes := make(map[string]struct{})
	fulls := make(map[string]struct{})

	// 1. Explicit non-geosite rules routed to mosdns_cn / domestic upstream in 40-dns.dae.
	for _, p := range []string{
		filepath.Join(configDir, "config.d", daeDNSFilename),
		filepath.Join(configDir, daeDNSFilename),
	} {
		if raw, err := os.ReadFile(p); err == nil {
			extractFromDNSContent(string(raw), suffixes, fulls)
		}
	}

	// 2. Explicit non-geosite `domain(...) -> direct(must)` rules in 30-routing.dae.
	for _, p := range []string{
		filepath.Join(configDir, "config.d", daeRoutingFilename),
		filepath.Join(configDir, daeRoutingFilename),
	} {
		if raw, err := os.ReadFile(p); err == nil {
			extractFromRoutingContent(string(raw), suffixes, fulls)
		}
	}

	// 3. Proxy server hostnames defined in 10-nodes.dae and config.dae.
	for _, p := range []string{
		filepath.Join(configDir, "config.d", "10-nodes.dae"),
		filepath.Join(configDir, "config.dae"),
	} {
		if raw, err := os.ReadFile(p); err == nil {
			extractNodeHosts(string(raw), fulls)
		}
	}

	// 4. Custom non-public DoH hostnames persisted in mosdns-engine.json.
	for _, d := range readPersistedCustomDoHDomains(configDir) {
		fulls[d] = struct{}{}
	}

	return buildBypassExpList(suffixes, fulls)
}

func extractFromDNSContent(content string, suffixes, fulls map[string]struct{}) {
	upstreamClass := make(map[string]bool)
	for _, e := range parseUpstreamEntries(content) {
		upstreamClass[strings.ToLower(e.name)] = e.domestic
	}

	inRequest := false
	depth := 0
	awaitOpenBrace := false

	for _, rawLine := range splitLines(content) {
		trimmed := strings.TrimSpace(stripLineComment(rawLine))
		if trimmed == "" {
			continue
		}
		if !inRequest {
			if isBlockHeader(trimmed, "request") {
				inRequest = true
				depth = countBraces(trimmed)
				if depth == 0 && !strings.Contains(trimmed, "{") {
					awaitOpenBrace = true
				}
			}
			continue
		}
		if awaitOpenBrace {
			if strings.Contains(trimmed, "{") {
				awaitOpenBrace = false
				depth = countBraces(trimmed)
				if depth <= 0 {
					inRequest = false
					depth = 0
				}
			}
			continue
		}

		nextDepth := depth + countBraces(trimmed)
		if arrow := lastArrowOutsideQuotes(trimmed); arrow >= 0 {
			lhs := trimmed[:arrow]
			rhs := strings.ToLower(strings.TrimSpace(trimmed[arrow+2:]))
			isCNTarget := rhs == "mosdns_cn" || upstreamClass[rhs] || isDomesticUpstream(rhs, "")
			if isCNTarget {
				for _, m := range reQNameCall.FindAllStringSubmatch(lhs, -1) {
					if len(m) >= 2 {
						parseDomainExprArgs(m[1], suffixes, fulls)
					}
				}
			}
		}

		depth = nextDepth
		if depth <= 0 {
			inRequest = false
			depth = 0
		}
	}
}

func extractFromRoutingContent(content string, suffixes, fulls map[string]struct{}) {
	for _, rawLine := range splitLines(content) {
		trimmed := strings.TrimSpace(stripLineComment(rawLine))
		if trimmed == "" || !reDirectMust.MatchString(trimmed) {
			continue
		}
		for _, m := range reDomainCall.FindAllStringSubmatch(trimmed, -1) {
			if len(m) >= 2 {
				parseDomainExprArgs(m[1], suffixes, fulls)
			}
		}
	}
}

func parseDomainExprArgs(argList string, suffixes, fulls map[string]struct{}) {
	for _, raw := range strings.Split(argList, ",") {
		tok := strings.TrimSpace(raw)
		tok = strings.Trim(tok, `"'`)
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		lower := strings.ToLower(tok)
		switch {
		case strings.HasPrefix(lower, "geosite:"),
			strings.HasPrefix(lower, "ext:"),
			strings.HasPrefix(lower, "regexp:"),
			strings.HasPrefix(lower, "keyword:"):
			continue
		case strings.HasPrefix(lower, "suffix:"):
			if d := validBypassDomain(tok[len("suffix:"):]); d != "" {
				suffixes[d] = struct{}{}
			}
		case strings.HasPrefix(lower, "domain:"):
			if d := validBypassDomain(tok[len("domain:"):]); d != "" {
				suffixes[d] = struct{}{}
			}
		case strings.HasPrefix(lower, "full:"):
			if d := validBypassDomain(tok[len("full:"):]); d != "" {
				fulls[d] = struct{}{}
			}
		default:
			if !strings.Contains(tok, ":") {
				if d := validBypassDomain(tok); d != "" {
					suffixes[d] = struct{}{}
				}
			}
		}
	}
}

func extractNodeHosts(content string, fulls map[string]struct{}) {
	for _, rawLine := range splitLines(content) {
		trimmed := strings.TrimSpace(stripLineComment(rawLine))
		if trimmed == "" {
			continue
		}
		for _, m := range reNodeURILine.FindAllStringSubmatch(trimmed, -1) {
			if len(m) < 2 {
				continue
			}
			host := hostFromNodeURI(m[1])
			if d := validBypassDomain(host); d != "" {
				fulls[d] = struct{}{}
			}
		}
	}
}

func hostFromNodeURI(raw string) string {
	spec, ok := ParseNodeSpec(raw)
	if !ok {
		return ""
	}
	return spec.Host
}

func isUDPQuicScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "hysteria2", "hysteria", "hy2", "tuic", "juicity":
		return true
	default:
		return false
	}
}

func portListContains(spec string, target int) bool {
	for _, seg := range strings.Split(spec, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if loStr, hiStr, ok := strings.Cut(seg, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 == nil && err2 == nil && lo <= target && target <= hi {
				return true
			}
			continue
		}
		if p, err := strconv.Atoi(seg); err == nil && p == target {
			return true
		}
	}
	return false
}

func hasMuxQueryValue(raw string) bool {
	v := strings.ToLower(strings.TrimSpace(raw))
	return v != "" && v != "off" && v != "none" && v != "false" && v != "0"
}

// ParseNodeSpec extracts scheme, host, port, hop-ports, UDP-443, and mux metadata from any honk-core URI.
func ParseNodeSpec(raw string) (NodeSpec, bool) {
	s := strings.TrimSpace(raw)
	sep := strings.Index(s, "://")
	if sep <= 0 {
		return NodeSpec{}, false
	}
	scheme := strings.ToLower(strings.TrimSpace(s[:sep]))
	rest := s[sep+3:]

	if scheme == "vmess" {
		payload := rest
		if idx := strings.IndexByte(payload, '#'); idx >= 0 {
			payload = payload[:idx]
		}
		var queryStr string
		if idx := strings.IndexByte(payload, '?'); idx >= 0 {
			queryStr = payload[idx+1:]
			payload = payload[:idx]
		}
		if decoded, ok := decodeBase64Flex(payload); ok {
			var obj struct {
				Add  string      `json:"add"`
				Port interface{} `json:"port"`
				Mux  string      `json:"mux"`
			}
			if err := json.Unmarshal(decoded, &obj); err == nil && strings.TrimSpace(obj.Add) != "" {
				host := strings.TrimSpace(obj.Add)
				port := 0
				switch v := obj.Port.(type) {
				case float64:
					port = int(v)
				case string:
					port, _ = strconv.Atoi(strings.TrimSpace(v))
				}
				hasMux := hasMuxQueryValue(obj.Mux)
				if !hasMux && queryStr != "" {
					if q, err := url.ParseQuery(queryStr); err == nil {
						hasMux = hasMuxQueryValue(q.Get("mux"))
					}
				}
				return NodeSpec{
					Scheme:   "vmess",
					Host:     host,
					Port:     port,
					IsDomain: validBypassDomain(host) != "",
					HasMux:   hasMux,
				}, true
			}
		}
		// Fallback to URL parsing for URI-style vmess://uuid@host:port
	}

	// Handle Hysteria2 / Hy2 official port-hopping authority syntax:
	// hysteria2://auth@host:443,5000-6000/?... or [::1]:443,5000-6000
	var hopPorts string
	parseTarget := s
	if isUDPQuicScheme(scheme) {
		authEnd := strings.IndexAny(rest, "/?#")
		authority := rest
		tail := ""
		if authEnd >= 0 {
			authority = rest[:authEnd]
			tail = rest[authEnd:]
		}
		userinfo := ""
		hostport := authority
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			userinfo = authority[:at+1]
			hostport = authority[at+1:]
		}
		colonIdx := -1
		if strings.HasPrefix(hostport, "[") {
			if rb := strings.IndexByte(hostport, ']'); rb >= 0 && rb+1 < len(hostport) && hostport[rb+1] == ':' {
				colonIdx = rb + 1
			}
		} else {
			colonIdx = strings.LastIndexByte(hostport, ':')
		}
		if colonIdx >= 0 {
			portSpec := hostport[colonIdx+1:]
			if strings.ContainsAny(portSpec, ",-") {
				hopPorts = portSpec
				primary := strings.Split(portSpec, ",")[0]
				if lo, _, ok := strings.Cut(primary, "-"); ok {
					primary = lo
				}
				parseTarget = scheme + "://" + userinfo + hostport[:colonIdx+1] + strings.TrimSpace(primary) + tail
			}
		}
	}

	u, err := url.Parse(parseTarget)
	if err != nil {
		return NodeSpec{}, false
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return NodeSpec{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 && (scheme == "vless" || scheme == "trojan" || isUDPQuicScheme(scheme) || scheme == "anytls") {
		port = 443
	}
	q := u.Query()
	if mport := strings.TrimSpace(q.Get("mport")); mport != "" && hopPorts == "" {
		hopPorts = mport
	}
	isUDP443 := isUDPQuicScheme(scheme) && (port == 443 || (hopPorts != "" && portListContains(hopPorts, 443)))
	hasMux := hasMuxQueryValue(q.Get("mux"))

	normScheme := scheme
	if normScheme == "hy2" || normScheme == "hysteria" {
		normScheme = "hysteria2"
	}
	return NodeSpec{
		Scheme:   normScheme,
		Host:     host,
		Port:     port,
		HopPorts: hopPorts,
		IsDomain: validBypassDomain(host) != "",
		IsUDP443: isUDP443,
		HasMux:   hasMux,
	}, true
}

func decodeBase64Flex(s string) ([]byte, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(trimmed); err == nil && len(b) > 0 {
			return b, true
		}
	}
	return nil, false
}

func validBypassDomain(raw string) string {
	d := normalizeDomain(raw)
	d = strings.TrimPrefix(d, ".")
	if d == "" || d == "localhost" || !strings.Contains(d, ".") {
		return ""
	}
	if net.ParseIP(d) != nil {
		return ""
	}
	if strings.ContainsAny(d, " \t/:*?\"'<>|\\") {
		return ""
	}
	return d
}

func domainCoveredBySuffix(domain string, suffixes map[string]struct{}) bool {
	for suf := range suffixes {
		if domain == suf || strings.HasSuffix(domain, "."+suf) {
			return true
		}
	}
	return false
}

func buildBypassExpList(suffixes, fulls map[string]struct{}) []string {
	var out []string
	for suf := range suffixes {
		out = append(out, "domain:"+suf)
	}
	for host := range fulls {
		if domainCoveredBySuffix(host, suffixes) {
			continue
		}
		out = append(out, "full:"+host)
	}
	sort.Strings(out)
	return out
}
