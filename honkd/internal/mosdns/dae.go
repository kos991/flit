package mosdns

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	mosdnsLinkMarker           = "# mosdns-backend: enabled"
	dualCoreLinkMarker         = "# managed: dns (dual-core mode"
	mosdnsRoutingBypassRule    = "pname(mosdns) && dport(53) -> direct(must)"
	mosdnsRoutingBypassComment = "# managed: mosdns-backend"
	mosdnsRoutingBypassLine    = mosdnsRoutingBypassRule + " " + mosdnsRoutingBypassComment
	oxidnsRoutingBypassRule    = "pname(oxidns) && dport(53) -> direct(must)"
	oxidnsRoutingBypassComment = "# managed: oxidns-backend"
	oxidnsRoutingBypassLine    = oxidnsRoutingBypassRule + " " + oxidnsRoutingBypassComment
	nodeBypassComment          = "# managed: node-bypass"
	zeroNodeDirectComment      = "# managed: zero-node-direct"
)

var (
	reUpstreamCall        = regexp.MustCompile(`\bupstream\s*\(([^)]*)\)`)
	reFallbackLine        = regexp.MustCompile(`^(\s*fallback\s*:\s*)(\S+)(.*)$`)
	reMosdnsRoutingBypass = regexp.MustCompile(`(?i)^pname\s*\(\s*mosdns\s*\)\s*&&\s*dport\s*\(\s*53\s*\)\s*->\s*direct\s*\(\s*must\s*\)$`)
	reOxidnsRoutingBypass = regexp.MustCompile(`(?i)^pname\s*\(\s*oxidns\s*\)\s*&&\s*dport\s*\(\s*53\s*\)\s*->\s*direct\s*\(\s*must\s*\)$`)
	rePNameCall           = regexp.MustCompile(`(?i)\bpname\s*\(([^)]*)\)`)
	reDport53             = regexp.MustCompile(`(?i)\bdport\s*\(\s*53\s*\)`)
	reDirectTarget        = regexp.MustCompile(`(?i)->\s*direct(?:\s*\(\s*must\s*\))?\s*$`)
)

// IsDualCoreDAEContent reports whether a 40-dns.dae file is configured in dual-core
// mode (OxiDNS owns 0.0.0.0:53; honk-core forwards only local queries to local_oxidns).
func IsDualCoreDAEContent(content string) bool {
	return strings.Contains(content, dualCoreLinkMarker) || strings.Contains(content, "local_oxidns:")
}

// RenderDualCoreDAE returns the clean pure-proxy 40-dns.dae for dual-core mode.
func RenderDualCoreDAE() string {
	return `# managed: dns (dual-core mode: oxidns owns 0.0.0.0:53; honk-core acts as pure eBPF proxy)
dns {
    upstream {
        local_oxidns: 'udp://127.0.0.1:53' -> direct
    }
    ipversion_prefer: 4
    max_cache_size: 16
    optimistic_cache: false
    routing {
        request {
            fallback: local_oxidns
        }
    }
}
`
}

// IsLinkedContent reports whether a 40-dns.dae file has been linked to mosdns or dual-core OxiDNS.
func IsLinkedContent(content string) bool {
	if strings.Contains(content, mosdnsLinkMarker) {
		return true
	}
	if IsDualCoreDAEContent(content) {
		return true
	}
	return strings.Contains(content, "mosdns_cn:") && strings.Contains(content, "mosdns_remote:")
}

func isDomesticUpstream(name, addr string) bool {
	lname := strings.ToLower(strings.TrimSpace(name))
	for _, kw := range []string{"ali", "cn", "dnspod", "local", "china"} {
		if strings.Contains(lname, kw) {
			return true
		}
	}
	laddr := strings.ToLower(strings.TrimSpace(addr))
	for _, ip := range []string{"223.5.5.5", "223.6.6.6", "119.29.29.29", "114.114.114.114", "180.76.76.76"} {
		if strings.Contains(laddr, ip) {
			return true
		}
	}
	return false
}

type parsedUpstream struct {
	name     string
	addr     string
	domestic bool
}

func parseUpstreamEntries(content string) []parsedUpstream {
	lines := splitLines(content)
	inUpstream := false
	depth := 0
	var out []parsedUpstream

	for _, rawLine := range lines {
		code := stripLineComment(rawLine)
		trimmed := strings.TrimSpace(code)

		if !inUpstream {
			if isBlockHeader(trimmed, "upstream") {
				inUpstream = true
				depth = countBraces(trimmed)
				if depth <= 0 {
					// Brace might be on the next line; wait for it.
					depth = 0
				}
			}
			continue
		}

		// Handle standalone opening brace if upstream was on previous line.
		if depth == 0 && strings.Contains(trimmed, "{") {
			depth += countBraces(trimmed)
			if depth <= 0 {
				inUpstream = false
			}
			continue
		}

		if trimmed != "" && !strings.HasPrefix(trimmed, "}") {
			if name, addr, ok := parseUpstreamLine(trimmed); ok {
				lname := strings.ToLower(name)
				if lname != "mosdns_cn" && lname != "mosdns_remote" {
					out = append(out, parsedUpstream{
						name:     name,
						addr:     addr,
						domestic: isDomesticUpstream(name, addr),
					})
				}
			}
		}

		depth += countBraces(trimmed)
		if depth <= 0 {
			inUpstream = false
			depth = 0
		}
	}

	return out
}

// ParseDAEUpstreams extracts domestic (CN) and remote upstream addresses from a 40-dns.dae file.
func ParseDAEUpstreams(content string) (cn []string, remote []string) {
	entries := parseUpstreamEntries(content)
	seenCN := make(map[string]struct{})
	seenRemote := make(map[string]struct{})

	for _, e := range entries {
		norm := NormalizeUpstream(e.addr)
		if norm == "" {
			continue
		}
		if e.domestic {
			if _, ok := seenCN[norm]; !ok {
				seenCN[norm] = struct{}{}
				cn = append(cn, norm)
			}
		} else {
			if _, ok := seenRemote[norm]; !ok {
				seenRemote[norm] = struct{}{}
				remote = append(remote, norm)
			}
		}
	}
	return cn, remote
}

// RewriteDAEForMosdns rewrites a 40-dns.dae file to route DNS queries through
// local mosdns CN and remote listeners while preserving match rules and rejects.
func RewriteDAEForMosdns(content string, cnPort, remotePort int) string {
	if cnPort <= 0 {
		cnPort = DefaultCNPort
	}
	if remotePort <= 0 {
		remotePort = DefaultRemotePort
	}

	if strings.TrimSpace(content) == "" {
		return renderDefaultLinkedDAE(cnPort, remotePort)
	}

	upstreamClass := make(map[string]bool)
	for _, e := range parseUpstreamEntries(content) {
		upstreamClass[strings.ToLower(e.name)] = e.domestic
	}

	mapTarget := func(target string) string {
		t := strings.TrimSpace(target)
		lt := strings.ToLower(t)
		switch lt {
		case "mosdns_cn":
			return "mosdns_cn"
		case "mosdns_remote":
			return "mosdns_remote"
		case "reject", "asis", "accept":
			return t
		}
		if domestic, ok := upstreamClass[lt]; ok {
			if domestic {
				return "mosdns_cn"
			}
			return "mosdns_remote"
		}
		if isDomesticUpstream(t, "") {
			return "mosdns_cn"
		}
		return "mosdns_remote"
	}

	lines := splitLines(content)
	var out []string

	hasMarker := false
	for _, l := range lines {
		if strings.TrimSpace(l) == mosdnsLinkMarker {
			hasMarker = true
			break
		}
	}
	if !hasMarker {
		out = append(out, mosdnsLinkMarker)
	}

	type sectionKind int
	const (
		secNone sectionKind = iota
		secUpstream
		secRequest
		secResponse
	)

	curSec := secNone
	secDepth := 0
	awaitOpenBrace := false
	upstreamReplaced := false

	for _, rawLine := range lines {
		code, comment := splitCodeAndComment(rawLine)
		trimmed := strings.TrimSpace(code)

		switch curSec {
		case secNone:
			switch {
			case isBlockHeader(trimmed, "upstream"):
				indent := leadingWhitespace(rawLine)
				out = append(out,
					fmt.Sprintf("%supstream {", indent),
					fmt.Sprintf("%s    mosdns_cn: 'udp://127.0.0.1:%d' -> direct", indent, cnPort),
					fmt.Sprintf("%s    mosdns_remote: 'udp://127.0.0.1:%d' -> direct", indent, remotePort),
					fmt.Sprintf("%s}", indent),
				)
				upstreamReplaced = true
				secDepth = countBraces(trimmed)
				if secDepth > 0 {
					curSec = secUpstream
				} else if !strings.Contains(trimmed, "{") {
					curSec = secUpstream
					awaitOpenBrace = true
				}
				continue

			case isBlockHeader(trimmed, "request"):
				out = append(out, rawLine)
				secDepth = countBraces(trimmed)
				if secDepth > 0 {
					curSec = secRequest
				} else if !strings.Contains(trimmed, "{") {
					curSec = secRequest
					awaitOpenBrace = true
				}
				continue

			case isBlockHeader(trimmed, "response"):
				out = append(out, rawLine)
				secDepth = countBraces(trimmed)
				if secDepth > 0 {
					curSec = secResponse
				} else if !strings.Contains(trimmed, "{") {
					curSec = secResponse
					awaitOpenBrace = true
				}
				continue

			default:
				out = append(out, rawLine)
			}

		case secUpstream:
			if awaitOpenBrace {
				if strings.Contains(trimmed, "{") {
					awaitOpenBrace = false
					secDepth = countBraces(trimmed)
					if secDepth <= 0 {
						curSec = secNone
						secDepth = 0
					}
				}
				continue
			}
			secDepth += countBraces(trimmed)
			if secDepth <= 0 {
				curSec = secNone
				secDepth = 0
			}

		case secRequest:
			if awaitOpenBrace {
				out = append(out, rawLine)
				if strings.Contains(trimmed, "{") {
					awaitOpenBrace = false
					secDepth = countBraces(trimmed)
					if secDepth <= 0 {
						curSec = secNone
						secDepth = 0
					}
				}
				continue
			}
			nextDepth := secDepth + countBraces(trimmed)
			if trimmed == "" || trimmed == "}" || trimmed == "{" {
				out = append(out, rawLine)
			} else {
				out = append(out, rewriteRequestLine(code, comment, mapTarget))
			}
			secDepth = nextDepth
			if secDepth <= 0 {
				curSec = secNone
				secDepth = 0
			}

		case secResponse:
			if awaitOpenBrace {
				out = append(out, rawLine)
				if strings.Contains(trimmed, "{") {
					awaitOpenBrace = false
					secDepth = countBraces(trimmed)
					if secDepth <= 0 {
						curSec = secNone
						secDepth = 0
					}
				}
				continue
			}
			nextDepth := secDepth + countBraces(trimmed)
			if trimmed == "" || trimmed == "}" || trimmed == "{" {
				out = append(out, rawLine)
			} else {
				out = append(out, rewriteResponseLine(code, comment, mapTarget))
			}
			secDepth = nextDepth
			if secDepth <= 0 {
				curSec = secNone
				secDepth = 0
			}
		}
	}

	if !upstreamReplaced {
		return renderDefaultLinkedDAE(cnPort, remotePort)
	}

	res := strings.Join(out, "\n")
	if !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return res
}

// EnsureRoutingBypassForMosdns injects the loop-prevention rule
// `pname(mosdns) && dport(53) -> direct(must) # managed: mosdns-backend`
// right after the `routing {` opening line in a 30-routing.dae file.
// If content already contains `pname(mosdns)` (case-insensitive) or has no
// `routing {` block, it returns (content, false).
func EnsureRoutingBypassForMosdns(content string) (string, bool) {
	return EnsureRoutingBypassForEngine(content, EngineMosdns)
}

// SanitizeRoutingOxidnsBypass strips `oxidns` from any unguarded
// `pname(..., oxidns, ...) -> direct[(must)]` rule inside `routing { ... }`
// that lacks `dport(53)`, while preserving `pname(oxidns) && dport(53) -> direct(must)`.
// This allows OxiDNS's TCP/443 DoH connections (e.g. 1.1.1.1 / 8.8.8.8) to
// traverse Proxy when proxy nodes are active, while port-53 bootstrap/CN DNS
// stays loop-free via `pname(oxidns) && dport(53) -> direct(must)`.
func SanitizeRoutingOxidnsBypass(content string) (string, bool) {
	if strings.TrimSpace(content) == "" {
		return content, false
	}
	eol := "\n"
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
	}
	hasTrailingNewline := strings.HasSuffix(content, "\n")
	lines := splitLines(content)

	inRouting := false
	depth := 0
	globalDepth := 0
	awaitBrace := false
	changed := false
	out := make([]string, 0, len(lines))

	for _, rawLine := range lines {
		code, comment := splitCodeAndComment(rawLine)
		trimmed := strings.TrimSpace(code)
		braceDelta := countBraces(trimmed)

		if !inRouting {
			out = append(out, rawLine)
			if globalDepth == 0 && isBlockHeader(trimmed, "routing") {
				inRouting = true
				depth = braceDelta
				if depth == 0 && !strings.Contains(trimmed, "{") {
					awaitBrace = true
				}
			}
			globalDepth += braceDelta
			if globalDepth < 0 {
				globalDepth = 0
			}
			continue
		}
		if awaitBrace {
			out = append(out, rawLine)
			if strings.Contains(trimmed, "{") {
				awaitBrace = false
				depth = braceDelta
				if depth <= 0 {
					inRouting = false
					depth = 0
				}
			}
			globalDepth += braceDelta
			if globalDepth < 0 {
				globalDepth = 0
			}
			continue
		}

		nextDepth := depth + braceDelta
		if depth == 1 && trimmed != "" && !strings.HasPrefix(trimmed, "}") &&
			reDirectTarget.MatchString(trimmed) && !reDport53.MatchString(trimmed) && rePNameCall.MatchString(trimmed) {
			lineRemoved := false
			lineModified := false
			newCode := rePNameCall.ReplaceAllStringFunc(code, func(match string) string {
				sub := rePNameCall.FindStringSubmatch(match)
				if len(sub) < 2 {
					return match
				}
				rawArgs := strings.Split(sub[1], ",")
				kept := make([]string, 0, len(rawArgs))
				removedHere := false
				for _, arg := range rawArgs {
					clean := strings.Trim(strings.TrimSpace(arg), `"'`)
					if strings.EqualFold(clean, EngineOxiDNS) {
						removedHere = true
						continue
					}
					if strings.TrimSpace(arg) != "" {
						kept = append(kept, strings.TrimSpace(arg))
					}
				}
				if !removedHere {
					return match
				}
				lineModified = true
				if len(kept) == 0 {
					lineRemoved = true
					return ""
				}
				return "pname(" + strings.Join(kept, ", ") + ")"
			})

			if lineModified {
				changed = true
				if lineRemoved {
					// When pname(oxidns) had no other process arguments, any `&&` conjunction
					// (`pname(oxidns) && dport(443) -> direct(must)`) was scoped exclusively
					// to oxidns and MUST be removed as a whole rather than leaving `dport(443)`
					// active for all LAN traffic. Only preserve remaining `||` branches if present.
					arrow := lastArrowOutsideQuotes(newCode)
					rawLHS := ""
					if arrow >= 0 {
						rawLHS = newCode[:arrow]
					}
					var rebuiltLHS string
					if strings.Contains(rawLHS, "||") {
						var keptBranches []string
						for _, branch := range strings.Split(rawLHS, "||") {
							b := strings.TrimSpace(branch)
							// Drop any branch that lost its pname() term (leading/trailing/double && or empty).
							if b == "" || strings.HasPrefix(b, "&&") || strings.HasSuffix(b, "&&") || strings.Contains(b, "&& &&") {
								continue
							}
							keptBranches = append(keptBranches, b)
						}
						rebuiltLHS = strings.Join(keptBranches, " || ")
					}
					if rebuiltLHS == "" || arrow < 0 {
						depth = nextDepth
						if depth <= 0 {
							inRouting = false
							depth = 0
						}
						globalDepth += braceDelta
						if globalDepth < 0 {
							globalDepth = 0
						}
						continue
					}
					rhs := strings.TrimSpace(newCode[arrow:])
					indent := leadingWhitespace(code)
					rebuilt := indent + rebuiltLHS + " " + rhs
					if comment != "" {
						rebuilt += " " + comment
					}
					out = append(out, rebuilt)
				} else {
					out = append(out, newCode+comment)
				}
				depth = nextDepth
				if depth <= 0 {
					inRouting = false
					depth = 0
				}
				globalDepth += braceDelta
				if globalDepth < 0 {
					globalDepth = 0
				}
				continue
			}
		}

		out = append(out, rawLine)
		depth = nextDepth
		if depth <= 0 {
			inRouting = false
			depth = 0
		}
		globalDepth += braceDelta
		if globalDepth < 0 {
			globalDepth = 0
		}
	}

	if !changed {
		return content, false
	}
	res := strings.Join(out, eol)
	if hasTrailingNewline && len(out) > 0 {
		res += eol
	}
	return res, true
}

// EnsureRoutingBypassForEngine injects the loop-prevention rule for either
// mosdns or oxidns right after the `routing {` opening line in 30-routing.dae.
// For oxidns, any legacy unguarded `pname(..., oxidns, ...) -> direct(must)`
// rule without `dport(53)` is sanitized first.
func EnsureRoutingBypassForEngine(content, engine string) (string, bool) {
	isOxi := strings.EqualFold(strings.TrimSpace(engine), EngineOxiDNS)
	sanitizedChanged := false
	if isOxi {
		content, sanitizedChanged = SanitizeRoutingOxidnsBypass(content)
	}

	bypassLine := mosdnsRoutingBypassLine
	if isOxi {
		bypassLine = oxidnsRoutingBypassLine
	}
	if hasActiveEngineRoutingBypass(content, isOxi) {
		return content, sanitizedChanged
	}

	eol := "\n"
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
	}
	hasTrailingNewline := strings.HasSuffix(content, "\n")
	lines := splitLines(content)

	insertAfterIdx := -1
	blockIndent := ""
	awaitOpenBrace := false

	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(stripLineComment(rawLine))
		if awaitOpenBrace {
			if trimmed == "" {
				continue
			}
			if strings.Contains(trimmed, "{") {
				insertAfterIdx = i
				break
			}
			awaitOpenBrace = false
		}
		if isBlockHeader(trimmed, "routing") {
			blockIndent = leadingWhitespace(rawLine)
			if strings.Contains(trimmed, "{") {
				insertAfterIdx = i
				break
			}
			awaitOpenBrace = true
		}
	}

	if insertAfterIdx < 0 {
		return content, sanitizedChanged
	}

	ruleIndent := blockIndent + "    "
	for j := insertAfterIdx + 1; j < len(lines); j++ {
		trimmed := strings.TrimSpace(lines[j])
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "}") {
			break
		}
		candidate := leadingWhitespace(lines[j])
		if len(candidate) > len(blockIndent) {
			ruleIndent = candidate
		}
		break
	}

	out := make([]string, 0, len(lines)+1)
	out = append(out, lines[:insertAfterIdx+1]...)
	out = append(out, ruleIndent+bypassLine)
	out = append(out, lines[insertAfterIdx+1:]...)

	res := strings.Join(out, eol)
	if hasTrailingNewline {
		res += eol
	}
	return res, true
}

// RemoveRoutingBypassForMosdns removes any line matching the managed mosdns
// loop-prevention bypass rule (`pname(mosdns) && dport(53) -> direct(must)`,
// with or without the `# managed: mosdns-backend` comment).
func RemoveRoutingBypassForMosdns(content string) (string, bool) {
	return RemoveRoutingBypassForEngine(content, EngineMosdns)
}

// RemoveRoutingBypassForEngine removes the managed loop-prevention bypass rule
// for the given engine (or both mosdns & oxidns when engine is empty).
func RemoveRoutingBypassForEngine(content, engine string) (string, bool) {
	eol := "\n"
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
	}
	hasTrailingNewline := strings.HasSuffix(content, "\n")
	lines := splitLines(content)

	eng := strings.ToLower(strings.TrimSpace(engine))
	matchMosdns := eng == "" || eng == EngineMosdns
	matchOxidns := eng == "" || eng == EngineOxiDNS

	out := make([]string, 0, len(lines))
	changed := false
	for _, rawLine := range lines {
		code, _ := splitCodeAndComment(rawLine)
		trimmed := strings.TrimSpace(code)
		if (matchMosdns && reMosdnsRoutingBypass.MatchString(trimmed)) ||
			(matchOxidns && reOxidnsRoutingBypass.MatchString(trimmed)) {
			changed = true
			continue
		}
		out = append(out, rawLine)
	}

	if !changed {
		return content, false
	}

	res := strings.Join(out, eol)
	if hasTrailingNewline && len(out) > 0 {
		res += eol
	}
	return res, true
}

func renderDefaultLinkedDAE(cnPort, remotePort int) string {
	return fmt.Sprintf(`%s
# DNS upstream and routing configuration (managed by mosdns backend)

dns {
    bind: 'tcp+udp://0.0.0.0:53'
    ipversion_prefer: 4
    max_cache_size: 262144
    optimistic_cache: true
    optimistic_cache_ttl: 86400
    optimistic_stale_reply_ttl: 30
    upstream {
        mosdns_cn: 'udp://127.0.0.1:%d' -> direct
        mosdns_remote: 'udp://127.0.0.1:%d' -> direct
    }
    routing {
        request {
            qtype(AAAA, HTTPS) -> reject
            qname(geosite:tencent, geosite:apple-cn, suffix:push.apple.com) -> mosdns_cn
            qname(geosite:category-ads-all) -> reject
            qname(geosite:cn) -> mosdns_cn
            qname(geosite:geolocation-!cn) -> mosdns_remote
            fallback: mosdns_remote
        }
        response {
            upstream(mosdns_remote) -> accept
            ip(geoip:private) && !qname(geosite:cn) -> mosdns_remote
            fallback: accept
        }
    }
}
`, mosdnsLinkMarker, cnPort, remotePort)
}

func rewriteRequestLine(code, comment string, mapTarget func(string) string) string {
	if m := reFallbackLine.FindStringSubmatch(code); m != nil {
		prefix, target, tail := m[1], m[2], m[3]
		lt := strings.ToLower(strings.TrimSpace(target))
		if lt == "reject" || lt == "asis" {
			return code + comment
		}
		return prefix + "mosdns_remote" + tail + comment
	}

	if idx := lastArrowOutsideQuotes(code); idx >= 0 {
		lhs := code[:idx]
		rhs := code[idx+2:]
		rhsTrim := strings.TrimSpace(rhs)
		if rhsTrim == "" {
			return code + comment
		}
		mapped := mapTarget(rhsTrim)
		trailing := trailingWhitespace(rhs)
		return lhs + "-> " + mapped + trailing + comment
	}

	return code + comment
}

func rewriteResponseLine(code, comment string, mapTarget func(string) string) string {
	rewritten := reUpstreamCall.ReplaceAllStringFunc(code, func(match string) string {
		sub := reUpstreamCall.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		parts := strings.Split(sub[1], ",")
		seen := make(map[string]struct{}, len(parts))
		mapped := make([]string, 0, len(parts))
		for _, p := range parts {
			name := strings.TrimSpace(p)
			if name == "" {
				continue
			}
			t := mapTarget(name)
			if _, ok := seen[t]; ok {
				continue
			}
			seen[t] = struct{}{}
			mapped = append(mapped, t)
		}
		if len(mapped) == 0 {
			return match
		}
		return "upstream(" + strings.Join(mapped, ", ") + ")"
	})

	if m := reFallbackLine.FindStringSubmatch(rewritten); m != nil {
		prefix, target, tail := m[1], m[2], m[3]
		lt := strings.ToLower(strings.TrimSpace(target))
		if lt == "accept" || lt == "reject" || lt == "asis" {
			return rewritten + comment
		}
		return prefix + mapTarget(target) + tail + comment
	}

	if idx := lastArrowOutsideQuotes(rewritten); idx >= 0 {
		lhs := rewritten[:idx]
		rhs := rewritten[idx+2:]
		rhsTrim := strings.TrimSpace(rhs)
		if rhsTrim == "" {
			return rewritten + comment
		}
		lt := strings.ToLower(rhsTrim)
		if lt == "accept" || lt == "reject" || lt == "asis" {
			return rewritten + comment
		}
		mapped := mapTarget(rhsTrim)
		trailing := trailingWhitespace(rhs)
		return lhs + "-> " + mapped + trailing + comment
	}

	return rewritten + comment
}

func parseUpstreamLine(line string) (name, addr string, ok bool) {
	colon := strings.IndexByte(line, ':')
	if colon <= 0 {
		return "", "", false
	}
	name = strings.TrimSpace(line[:colon])
	if name == "" || strings.ContainsAny(name, " \t{}") {
		return "", "", false
	}
	rest := strings.TrimSpace(line[colon+1:])
	if rest == "" {
		return "", "", false
	}
	if arrow := lastArrowOutsideQuotes(rest); arrow >= 0 {
		rest = strings.TrimSpace(rest[:arrow])
	}
	rest = strings.Trim(rest, `"'`)
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", "", false
	}
	return name, rest, true
}

func isBlockHeader(trimmed, keyword string) bool {
	if !strings.HasPrefix(trimmed, keyword) {
		return false
	}
	rest := strings.TrimSpace(trimmed[len(keyword):])
	return rest == "{" || rest == ""
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func stripLineComment(line string) string {
	code, _ := splitCodeAndComment(line)
	return code
}

func splitCodeAndComment(line string) (code, comment string) {
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '#' {
			return line[:i], line[i:]
		}
	}
	return line, ""
}

func lastArrowOutsideQuotes(s string) int {
	var quote byte
	last := -1
	for i := 0; i+1 < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '-' && s[i+1] == '>' {
			last = i
			i++
		}
	}
	return last
}

func countBraces(s string) int {
	var quote byte
	delta := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		switch ch {
		case '{':
			delta++
		case '}':
			delta--
		}
	}
	return delta
}

func leadingWhitespace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[:i]
}

func trailingWhitespace(s string) string {
	i := len(s)
	for i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
		i--
	}
	return s[i:]
}

// EnsureNextTraceRoutingBypass guarantees `pname(nexttrace) -> direct(must)` is pinned near the
// top of 30-routing.dae so NextTrace always probes over local WAN instead of looping into proxy.
func EnsureNextTraceRoutingBypass(content string) (string, bool) {
	if strings.TrimSpace(content) == "" {
		return content, false
	}
	lines := splitLines(content)
	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(stripLineComment(rawLine))
		if strings.Contains(strings.ToLower(trimmed), "pname(nexttrace)") && strings.Contains(strings.ToLower(trimmed), "direct") {
			return content, false
		}
	}
	insertIdx := -1
	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(stripLineComment(rawLine))
		if isBlockHeader(trimmed, "routing") && strings.Contains(trimmed, "{") {
			insertIdx = i + 1
			break
		}
	}
	if insertIdx < 0 {
		return content, false
	}
	next := make([]string, 0, len(lines)+1)
	next = append(next, lines[:insertIdx]...)
	next = append(next, "    pname(nexttrace) -> direct(must)")
	next = append(next, lines[insertIdx:]...)
	return strings.Join(next, "\n") + "\n", true
}

// EnsureRoutingNodeBypass ensures every configured proxy node domain is protected by a
// `direct(must)` rule in 30-routing.dae without modifying user-maintained suffix rules.
// Only uncovered node domains are emitted into a single managed `# managed: node-bypass` line.
func EnsureRoutingNodeBypass(content string, nodeDomains []string) (string, bool) {
	if strings.TrimSpace(content) == "" {
		return content, false
	}
	lines := splitLines(content)

	// 1. Collect user-maintained direct(must) domain coverage (excluding our managed line).
	userSuffixes := make(map[string]struct{})
	userFulls := make(map[string]struct{})
	managedIdx := -1

	for i, rawLine := range lines {
		code, comment := splitCodeAndComment(rawLine)
		if strings.Contains(comment, nodeBypassComment) {
			managedIdx = i
			continue
		}
		trimmed := strings.TrimSpace(code)
		if trimmed == "" || !reDirectMust.MatchString(trimmed) {
			continue
		}
		for _, m := range reDomainCall.FindAllStringSubmatch(trimmed, -1) {
			if len(m) >= 2 {
				parseDomainExprArgs(m[1], userSuffixes, userFulls)
			}
		}
	}

	// 2. Find node domains NOT already covered by user rules.
	uncoveredSet := make(map[string]struct{})
	for _, rawDom := range nodeDomains {
		d := validBypassDomain(rawDom)
		if d == "" {
			continue
		}
		if _, ok := userFulls[d]; ok {
			continue
		}
		if domainCoveredBySuffix(d, userSuffixes) {
			continue
		}
		uncoveredSet[d] = struct{}{}
	}
	uncovered := make([]string, 0, len(uncoveredSet))
	for d := range uncoveredSet {
		uncovered = append(uncovered, d)
	}
	// Deterministic ordering
	for i := 0; i < len(uncovered); i++ {
		for j := i + 1; j < len(uncovered); j++ {
			if uncovered[j] < uncovered[i] {
				uncovered[i], uncovered[j] = uncovered[j], uncovered[i]
			}
		}
	}

	// 3. Build desired managed line (or remove stale managed line if none uncovered).
	if len(uncovered) == 0 {
		if managedIdx < 0 {
			return content, false
		}
		next := append([]string{}, lines[:managedIdx]...)
		next = append(next, lines[managedIdx+1:]...)
		return strings.Join(next, "\n") + "\n", true
	}

	parts := make([]string, 0, len(uncovered))
	for _, d := range uncovered {
		parts = append(parts, "full:"+d)
	}
	desiredLine := fmt.Sprintf("    domain(%s) -> direct(must) %s", strings.Join(parts, ", "), nodeBypassComment)

	if managedIdx >= 0 {
		if strings.TrimSpace(lines[managedIdx]) == strings.TrimSpace(desiredLine) {
			return content, false
		}
		indent := leadingWhitespace(lines[managedIdx])
		if indent == "" {
			indent = "    "
		}
		lines[managedIdx] = fmt.Sprintf("%sdomain(%s) -> direct(must) %s", indent, strings.Join(parts, ", "), nodeBypassComment)
		return strings.Join(lines, "\n") + "\n", true
	}

	// Insert right before geosite:cn / geoip:cn / fallback: inside routing { ... }
	insertIdx := -1
	inRouting := false
	depth := 0
	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(stripLineComment(rawLine))
		if !inRouting {
			if isBlockHeader(trimmed, "routing") {
				inRouting = true
				depth = countBraces(trimmed)
			}
			continue
		}
		if strings.Contains(trimmed, "geosite:cn") || strings.Contains(trimmed, "geoip:cn") || strings.HasPrefix(trimmed, "fallback:") {
			insertIdx = i
			break
		}
		depth += countBraces(trimmed)
		if depth <= 0 {
			insertIdx = i
			break
		}
	}
	if insertIdx < 0 {
		return content, false
	}

	next := make([]string, 0, len(lines)+1)
	next = append(next, lines[:insertIdx]...)
	next = append(next, desiredLine)
	next = append(next, lines[insertIdx:]...)
	return strings.Join(next, "\n") + "\n", true
}

// EnsureRoutingZeroNodeFallback keeps 30-routing.dae's default `fallback:` safe across zero-node
// and has-node states:
//   - When hasProxyTargets is false (0 nodes & 0 subscriptions), `fallback: Proxy` would hit an
//     empty Proxy group and break domestic non-geosite traffic, so it is switched to
//     `fallback: direct # managed: zero-node-direct`.
//   - When hasProxyTargets becomes true (>= 1 node or subscription), a managed
//     `fallback: direct # managed: zero-node-direct` line is automatically upgraded to `fallback: Proxy`,
//     while an explicit user-selected `fallback: direct` (without the managed marker) is preserved.
func EnsureRoutingZeroNodeFallback(content string, hasProxyTargets bool) (string, bool) {
	if strings.TrimSpace(content) == "" {
		return content, false
	}
	eol := "\n"
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
	}
	hasTrailingNewline := strings.HasSuffix(content, "\n")
	lines := splitLines(content)

	inRouting := false
	depth := 0
	awaitBrace := false
	changed := false

	for i, rawLine := range lines {
		code, comment := splitCodeAndComment(rawLine)
		trimmed := strings.TrimSpace(code)

		if !inRouting {
			if isBlockHeader(trimmed, "routing") {
				inRouting = true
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
					inRouting = false
					depth = 0
				}
			}
			continue
		}

		if m := reFallbackLine.FindStringSubmatch(code); m != nil {
			prefix, target := m[1], strings.TrimSpace(m[2])
			lowerTarget := strings.ToLower(target)
			if !hasProxyTargets {
				if lowerTarget == "proxy" {
					lines[i] = prefix + "direct " + zeroNodeDirectComment
					changed = true
				}
			} else {
				if lowerTarget == "direct" && strings.Contains(comment, zeroNodeDirectComment) {
					lines[i] = prefix + "Proxy"
					changed = true
				}
			}
		}

		depth += countBraces(trimmed)
		if depth <= 0 {
			inRouting = false
			depth = 0
		}
	}

	if !changed {
		return content, false
	}
	res := strings.Join(lines, eol)
	if hasTrailingNewline {
		res += eol
	}
	return res, true
}

func hasActiveEngineRoutingBypass(content string, isOxi bool) bool {
	wantProc := EngineMosdns
	if isOxi {
		wantProc = EngineOxiDNS
	}
	inRouting := false
	depth := 0
	globalDepth := 0
	awaitBrace := false

	for _, rawLine := range splitLines(content) {
		trimmed := strings.TrimSpace(stripLineComment(rawLine))
		delta := countBraces(trimmed)
		if !inRouting {
			if globalDepth == 0 && isBlockHeader(trimmed, "routing") {
				inRouting = true
				depth = delta
				if depth == 0 && !strings.Contains(trimmed, "{") {
					awaitBrace = true
				}
			}
			globalDepth += delta
			if globalDepth < 0 {
				globalDepth = 0
			}
			continue
		}
		if awaitBrace {
			if strings.Contains(trimmed, "{") {
				awaitBrace = false
				depth = delta
				if depth <= 0 {
					inRouting = false
					depth = 0
				}
			}
			globalDepth += delta
			if globalDepth < 0 {
				globalDepth = 0
			}
			continue
		}

		if depth == 1 && trimmed != "" && !strings.HasPrefix(trimmed, "}") && reDirectTarget.MatchString(trimmed) {
			if !isOxi || reDport53.MatchString(trimmed) {
				for _, sub := range rePNameCall.FindAllStringSubmatch(trimmed, -1) {
					if len(sub) < 2 {
						continue
					}
					for _, arg := range strings.Split(sub[1], ",") {
						clean := strings.Trim(strings.TrimSpace(arg), `"'`)
						if strings.EqualFold(clean, wantProc) {
							return true
						}
					}
				}
			}
		}

		depth += delta
		if depth <= 0 {
			inRouting = false
			depth = 0
		}
		globalDepth += delta
		if globalDepth < 0 {
			globalDepth = 0
		}
	}
	return false
}

// IsRoutingExplicitAllDirect reports whether 30-routing.dae has been explicitly
// switched to full-direct mode by the user (`fallback: direct` without the
// `# managed: zero-node-direct` marker, and zero proxy/group outbound rules).
func IsRoutingExplicitAllDirect(configDir string) bool {
	if strings.TrimSpace(configDir) == "" {
		return false
	}
	for _, p := range []string{
		filepath.Join(configDir, "config.d", daeRoutingFilename),
		filepath.Join(configDir, daeRoutingFilename),
	} {
		raw, err := os.ReadFile(p)
		if err == nil {
			return isRoutingContentExplicitAllDirect(string(raw))
		}
	}
	return false
}

func isRoutingContentExplicitAllDirect(content string) bool {
	if strings.TrimSpace(content) == "" {
		return false
	}
	inRouting := false
	depth := 0
	globalDepth := 0
	awaitBrace := false
	sawExplicitDirectFallback := false

	for _, rawLine := range splitLines(content) {
		code, comment := splitCodeAndComment(rawLine)
		trimmed := strings.TrimSpace(code)
		delta := countBraces(trimmed)

		if !inRouting {
			if globalDepth == 0 && isBlockHeader(trimmed, "routing") {
				inRouting = true
				depth = delta
				if depth == 0 && !strings.Contains(trimmed, "{") {
					awaitBrace = true
				}
			}
			globalDepth += delta
			if globalDepth < 0 {
				globalDepth = 0
			}
			continue
		}
		if awaitBrace {
			if strings.Contains(trimmed, "{") {
				awaitBrace = false
				depth = delta
				if depth <= 0 {
					inRouting = false
					depth = 0
				}
			}
			globalDepth += delta
			if globalDepth < 0 {
				globalDepth = 0
			}
			continue
		}

		if depth == 1 && trimmed != "" && !strings.HasPrefix(trimmed, "}") {
			if m := reFallbackLine.FindStringSubmatch(code); m != nil {
				target := strings.ToLower(strings.Trim(strings.TrimSpace(m[2]), `"'`))
				if target != "direct" || strings.Contains(comment, zeroNodeDirectComment) {
					return false
				}
				sawExplicitDirectFallback = true
			} else if arrow := lastArrowOutsideQuotes(trimmed); arrow >= 0 {
				rhs := strings.TrimSpace(trimmed[arrow+2:])
				if idx := strings.IndexByte(rhs, '('); idx > 0 {
					rhs = strings.TrimSpace(rhs[:idx])
				}
				rhs = strings.ToLower(strings.Trim(rhs, `"'`))
				switch rhs {
				case "", "direct", "block", "reject", "must_direct", "must_rules":
				default:
					return false
				}
			}
		}

		depth += delta
		if depth <= 0 {
			inRouting = false
			depth = 0
		}
		globalDepth += delta
		if globalDepth < 0 {
			globalDepth = 0
		}
	}
	return sawExplicitDirectFallback
}
