package autopilot

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

var (
	reNamedNodeLine = regexp.MustCompile(`(?i)^\s*(?:'([^']+)'|"([^"]+)"|([A-Za-z0-9_.-]+))\s*:\s*['"]((?:vmess|vless|hysteria2|hysteria|hy2|trojan|ss|tuic|anytls|juicity|socks5|socks4a|socks4)://[^'"]+)['"]`)
	reNamedSubLine  = regexp.MustCompile(`(?i)^\s*(?:'([^']+)'|"([^"]+)"|([A-Za-z0-9_.-]+))\s*:\s*['"](https?://[^'"]+)['"]`)
	reBareSubLine   = regexp.MustCompile(`(?i)^\s*['"](https?://[^'"]+)['"]`)
	reSimpleIdent   = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	reSubtagFilter  = regexp.MustCompile(`(?i)^\s*filter\s*:\s*subtag\s*\(`)
	reAnyFilter     = regexp.MustCompile(`(?i)^\s*filter\s*:`)
	reSubtagArg     = regexp.MustCompile(`(?i)\bsubtag\s*\(\s*(?:'([^']+)'|"([^"]+)"|([A-Za-z0-9_.-]+))\s*\)`)
	reSingleNameArg = regexp.MustCompile(`(?i)\bname\s*\(\s*(?:'([^']+)'|"([^"]+)"|([^,)]+))\s*\)`)
)

// RuntimeNodeInfo describes a live node reported by honk-core's /api/v1/nodes endpoint.
type RuntimeNodeInfo struct {
	Name   string
	Subtag string
}

// ConfiguredTargets holds discovered node names and subscription tags across DAE config files.
type ConfiguredTargets struct {
	NodeNames      []string
	Subtags        []string
	HasUnnamedSubs bool
}

// GroupReconcileResult summarizes changes made while reconciling 20-groups.dae and 30-routing.dae.
type GroupReconcileResult struct {
	GroupsUpdated  bool
	RoutingUpdated bool
	NodeCount      int
	SubtagCount    int
}

// GroupTagForNode computes the deterministic per-node group tag (`G_<token>`) matching honk-panel.
func GroupTagForNode(nodeName string) string {
	raw := strings.TrimSpace(nodeName)
	if raw == "" {
		return "G_node"
	}
	if reSimpleIdent.MatchString(raw) {
		return "G_" + raw
	}

	// Strip leading regional indicator flag runes and whitespace.
	runes := []rune(raw)
	idx := 0
	for idx < len(runes) {
		r := runes[idx]
		if (r >= 0x1F1E6 && r <= 0x1F1FF) || unicode.IsSpace(r) {
			idx++
			continue
		}
		break
	}
	stripped := strings.TrimSpace(string(runes[idx:]))

	fields := strings.Fields(stripped)
	if len(fields) > 0 {
		var tok strings.Builder
		for _, r := range fields[0] {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
				tok.WriteRune(unicode.ToLower(r))
			}
		}
		if s := tok.String(); len(s) >= 2 && len(s) <= 10 {
			return "G_" + s
		}
	}

	var cleaned strings.Builder
	lastUnderscore := false
	for _, r := range stripped {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			cleaned.WriteRune(unicode.ToLower(r))
			lastUnderscore = false
		} else if !lastUnderscore {
			cleaned.WriteByte('_')
			lastUnderscore = true
		}
	}
	res := strings.Trim(cleaned.String(), "_")
	if len(res) > 12 {
		res = res[:12]
	}
	if res == "" {
		res = "node"
	}
	return "G_" + res
}

// DiscoverConfiguredTargets scans config.dae and config.d/*.dae for declared nodes and subscriptions.
func DiscoverConfiguredTargets(configDir string) ConfiguredTargets {
	var out ConfiguredTargets
	if strings.TrimSpace(configDir) == "" {
		return out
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

	seenNodes := make(map[string]struct{})
	seenSubs := make(map[string]struct{})

	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		scanTargetsFromContent(string(raw), seenNodes, seenSubs, &out)
	}
	return out
}

func scanTargetsFromContent(content string, seenNodes, seenSubs map[string]struct{}, out *ConfiguredTargets) {
	inSection := ""
	depth := 0
	awaitBrace := false

	for _, rawLine := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		code := stripDAEComment(rawLine)
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}

		if inSection == "" {
			if sec := matchTopBlockHeader(trimmed); sec != "" {
				inSection = sec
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
					inSection = ""
					depth = 0
				}
			}
			continue
		}

		switch inSection {
		case "node":
			if m := reNamedNodeLine.FindStringSubmatch(trimmed); m != nil {
				name := firstNonEmptyStr(m[1], m[2], m[3])
				if isRealNodeName(name) {
					if _, exists := seenNodes[name]; !exists {
						seenNodes[name] = struct{}{}
						out.NodeNames = append(out.NodeNames, name)
					}
				}
			}
		case "subscription":
			if m := reNamedSubLine.FindStringSubmatch(trimmed); m != nil {
				tag := firstNonEmptyStr(m[1], m[2], m[3])
				if tag != "" {
					if _, exists := seenSubs[tag]; !exists {
						seenSubs[tag] = struct{}{}
						out.Subtags = append(out.Subtags, tag)
					}
				}
			} else if reBareSubLine.MatchString(trimmed) {
				out.HasUnnamedSubs = true
			}
		}

		depth += countBraces(trimmed)
		if depth <= 0 {
			inSection = ""
			depth = 0
		}
	}
}

func isRealNodeName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || lower == "direct" || lower == "block" || lower == "reject" {
		return false
	}
	if strings.Contains(lower, "mistgate") && strings.Contains(lower, "placeholder") {
		return false
	}
	return true
}

type parsedSubgroup struct {
	Name  string
	Lines []string
}

// ReconcileGroupsAndRouting ensures config.d/20-groups.dae stays aligned with
// current nodes & subscriptions without clobbering Proxy's active policy or
// custom non-G_* groups, and replaces any deleted G_* references in 30-routing.dae.
func ReconcileGroupsAndRouting(configDir string) (GroupReconcileResult, error) {
	return ReconcileGroupsAndRoutingWithNodes(configDir, nil, false)
}

// ReconcileGroupsAndRoutingWithNodes is like ReconcileGroupsAndRouting, additionally
// incorporating live subscription nodes from honk-core (/api/v1/nodes) when available.
func ReconcileGroupsAndRoutingWithNodes(configDir string, runtimeNodes []RuntimeNodeInfo, hasRuntimeNodes bool) (GroupReconcileResult, error) {
	var res GroupReconcileResult
	if strings.TrimSpace(configDir) == "" {
		return res, nil
	}

	groupsPath := filepath.Join(configDir, "config.d", "20-groups.dae")
	rawGroups, err := os.ReadFile(groupsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return res, nil
		}
		return res, err
	}

	targets := DiscoverConfiguredTargets(configDir)

	existingStr := string(rawGroups)
	nextGroupsStr, staleGroupTags, nodeCnt, subtagCnt, changed := reconcileGroupsContent(existingStr, targets, runtimeNodes, hasRuntimeNodes)
	res.NodeCount = nodeCnt
	res.SubtagCount = subtagCnt
	if len(staleGroupTags) > 0 {
		routingPath := filepath.Join(configDir, "config.d", "30-routing.dae")
		if rawRouting, rerr := os.ReadFile(routingPath); rerr == nil {
			updatedRouting := replaceStaleGroupsInRouting(string(rawRouting), staleGroupTags)
			if updatedRouting != string(rawRouting) {
				if werr := writeFileAtomic(routingPath, []byte(updatedRouting), 0o644); werr != nil {
					return res, werr
				}
				res.RoutingUpdated = true
			}
		}
	}

	if changed && nextGroupsStr != existingStr {
		if werr := writeFileAtomic(groupsPath, []byte(nextGroupsStr), 0o644); werr != nil {
			return res, werr
		}
		res.GroupsUpdated = true
	}
	return res, nil
}

func reconcileGroupsContent(existing string, targets ConfiguredTargets, runtimeNodes []RuntimeNodeInfo, hasRuntimeNodes bool) (rendered string, removedG []string, nodeCount int, subtagCount int, changed bool) {
	existingSubgroups := parseGroupBlocks(existing)

	activeSubtags := make(map[string]struct{}, len(targets.Subtags))
	allSubtags := make([]string, 0, len(targets.Subtags))
	for _, st := range targets.Subtags {
		activeSubtags[st] = struct{}{}
		allSubtags = append(allSubtags, st)
	}

	allNodeNames := make([]string, 0, len(targets.NodeNames))
	seenNodeNames := make(map[string]struct{}, len(targets.NodeNames))
	nodeSubtags := make(map[string]string)
	for _, n := range targets.NodeNames {
		if _, ok := seenNodeNames[n]; !ok {
			seenNodeNames[n] = struct{}{}
			allNodeNames = append(allNodeNames, n)
		}
	}

	if hasRuntimeNodes {
		for _, rn := range runtimeNodes {
			name := strings.TrimSpace(rn.Name)
			sub := strings.TrimSpace(rn.Subtag)
			if !isRealNodeName(name) || sub == "" {
				continue
			}
			if _, ok := activeSubtags[sub]; !ok && !targets.HasUnnamedSubs {
				continue
			}
			nodeSubtags[name] = sub
			if _, ok := seenNodeNames[name]; !ok {
				seenNodeNames[name] = struct{}{}
				allNodeNames = append(allNodeNames, name)
			}
			if _, ok := activeSubtags[sub]; !ok {
				activeSubtags[sub] = struct{}{}
				allSubtags = append(allSubtags, sub)
			}
		}
	}

	var (
		proxyExtraLines     []string
		preservedSubtagFlt  []string
		preservedSubGBlocks []parsedSubgroup
		customGroups        []parsedSubgroup
		oldGTags            []string
	)

	for _, sg := range existingSubgroups {
		switch {
		case strings.EqualFold(sg.Name, "Proxy"):
			for _, ln := range sg.Lines {
				code := strings.TrimSpace(stripDAEComment(ln))
				if code == "" {
					continue
				}
				if reSubtagFilter.MatchString(code) {
					preservedSubtagFlt = append(preservedSubtagFlt, "        "+code)
					continue
				}
				if reAnyFilter.MatchString(code) {
					continue
				}
				proxyExtraLines = append(proxyExtraLines, "        "+code)
			}
		case strings.HasPrefix(sg.Name, "G_"):
			oldGTags = append(oldGTags, sg.Name)
			if !hasRuntimeNodes {
				if sub, nodeName := extractSubtagAndNodeFromGroup(sg); sub != "" {
					if _, active := activeSubtags[sub]; active || targets.HasUnnamedSubs {
						if nodeName != "" && isRealNodeName(nodeName) {
							nodeSubtags[nodeName] = sub
							if _, ok := seenNodeNames[nodeName]; !ok {
								seenNodeNames[nodeName] = struct{}{}
								allNodeNames = append(allNodeNames, nodeName)
							}
						} else {
							preservedSubGBlocks = append(preservedSubGBlocks, sg)
						}
					}
				}
			}
		default:
			customGroups = append(customGroups, sg)
		}
	}

	nodeCount = len(allNodeNames)
	subtagCount = len(allSubtags)
	hasTargets := len(allNodeNames) > 0 || len(allSubtags) > 0 || len(preservedSubGBlocks) > 0 || (targets.HasUnnamedSubs && len(preservedSubtagFlt) > 0)

	// Zero-target steady state: if existing 20-groups.dae already has Proxy with no filters and no G_* groups, leave untouched.
	if !hasTargets {
		hasExistingFilter := false
		for _, sg := range existingSubgroups {
			if strings.EqualFold(sg.Name, "Proxy") {
				for _, ln := range sg.Lines {
					if reAnyFilter.MatchString(strings.TrimSpace(stripDAEComment(ln))) {
						hasExistingFilter = true
						break
					}
				}
			}
		}
		if !hasExistingFilter && len(oldGTags) == 0 && strings.Contains(existing, "Proxy") {
			return existing, nil, 0, 0, false
		}

		var b strings.Builder
		b.WriteString("# managed: groups\ngroup {\n    Proxy {\n")
		hasPolicy := false
		for _, pl := range proxyExtraLines {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(pl)), "policy:") {
				hasPolicy = true
			}
			b.WriteString(pl + "\n")
		}
		if !hasPolicy {
			b.WriteString("        policy: selector\n")
		}
		b.WriteString("    }\n")
		for _, cg := range customGroups {
			writeSubgroupBlock(&b, cg)
		}
		b.WriteString("}\n")
		return b.String(), oldGTags, 0, 0, b.String() != existing
	}

	// Build desired Proxy filters and G_<node> groups.
	var proxyBody []string
	if len(allNodeNames) > 0 {
		quoted := make([]string, 0, len(allNodeNames))
		for _, n := range allNodeNames {
			quoted = append(quoted, quoteDAEName(n))
		}
		proxyBody = append(proxyBody, "        filter: name("+strings.Join(quoted, ", ")+")")
	}
	emittedSubtagSet := make(map[string]struct{})
	for _, st := range allSubtags {
		line := "        filter: subtag(" + quoteDAEName(st) + ")"
		proxyBody = append(proxyBody, line)
		emittedSubtagSet[strings.TrimSpace(line)] = struct{}{}
	}
	if targets.HasUnnamedSubs {
		for _, flt := range preservedSubtagFlt {
			if _, ok := emittedSubtagSet[strings.TrimSpace(flt)]; !ok {
				proxyBody = append(proxyBody, flt)
			}
		}
	}
	// Preserve any non-filter lines inside Proxy (such as policy: min_moving_avg or policy: selector).
	proxyBody = append(proxyBody, proxyExtraLines...)

	usedTags := map[string]struct{}{"Proxy": {}}
	for _, cg := range customGroups {
		usedTags[cg.Name] = struct{}{}
	}

	newGSet := make(map[string]struct{})
	var gBlocks []parsedSubgroup
	for _, rn := range allNodeNames {
		gName := GroupTagForNode(rn)
		if _, taken := usedTags[gName]; taken {
			i := 2
			for {
				cand := gName + "_" + itoaSimple(i)
				if _, exists := usedTags[cand]; !exists {
					gName = cand
					break
				}
				i++
			}
		}
		usedTags[gName] = struct{}{}
		newGSet[gName] = struct{}{}
		filterExpr := "name(" + quoteDAEName(rn) + ")"
		if st := nodeSubtags[rn]; st != "" {
			filterExpr = "subtag(" + quoteDAEName(st) + ") && " + filterExpr
		}
		gBlocks = append(gBlocks, parsedSubgroup{
			Name:  gName,
			Lines: []string{"        filter: " + filterExpr},
		})
	}
	for _, pg := range preservedSubGBlocks {
		if _, taken := usedTags[pg.Name]; !taken {
			usedTags[pg.Name] = struct{}{}
			newGSet[pg.Name] = struct{}{}
			gBlocks = append(gBlocks, pg)
		}
	}

	for _, old := range oldGTags {
		if _, still := newGSet[old]; !still {
			removedG = append(removedG, old)
		}
	}

	var b strings.Builder
	b.WriteString("# managed: groups\ngroup {\n    Proxy {\n")
	for _, ln := range proxyBody {
		b.WriteString(ln + "\n")
	}
	b.WriteString("    }\n")
	for _, cg := range customGroups {
		writeSubgroupBlock(&b, cg)
	}
	for _, gb := range gBlocks {
		writeSubgroupBlock(&b, gb)
	}
	b.WriteString("}\n")

	next := b.String()
	if normalizeWS(next) == normalizeWS(existing) {
		return existing, removedG, nodeCount, subtagCount, false
	}
	return next, removedG, nodeCount, subtagCount, true
}

func extractSubtagAndNodeFromGroup(sg parsedSubgroup) (subtag, nodeName string) {
	for _, ln := range sg.Lines {
		code := strings.TrimSpace(stripDAEComment(ln))
		if !reAnyFilter.MatchString(code) {
			continue
		}
		if sm := reSubtagArg.FindStringSubmatch(code); sm != nil {
			subtag = firstNonEmptyStr(sm[1], sm[2], sm[3])
		}
		if nm := reSingleNameArg.FindStringSubmatch(code); nm != nil {
			nodeName = strings.Trim(strings.TrimSpace(firstNonEmptyStr(nm[1], nm[2], nm[3])), `'"`)
		}
		if subtag != "" {
			return subtag, nodeName
		}
	}
	return "", ""
}

func parseGroupBlocks(content string) []parsedSubgroup {
	var out []parsedSubgroup
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	inGroup := false
	groupDepth := 0
	awaitGroupBrace := false

	var cur *parsedSubgroup
	subDepth := 0

	for _, rawLine := range lines {
		code := stripDAEComment(rawLine)
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}

		if !inGroup {
			if matchTopBlockHeader(trimmed) == "group" {
				inGroup = true
				groupDepth = countBraces(trimmed)
				if groupDepth == 0 && !strings.Contains(trimmed, "{") {
					awaitGroupBrace = true
				}
			}
			continue
		}

		if awaitGroupBrace {
			if strings.Contains(trimmed, "{") {
				awaitGroupBrace = false
				groupDepth = countBraces(trimmed)
				if groupDepth <= 0 {
					inGroup = false
					groupDepth = 0
				}
			}
			continue
		}

		if cur == nil {
			if strings.HasPrefix(trimmed, "}") {
				groupDepth += countBraces(trimmed)
				if groupDepth <= 0 {
					inGroup = false
					groupDepth = 0
				}
				continue
			}
			if braceIdx := strings.IndexByte(trimmed, '{'); braceIdx > 0 {
				name := strings.Trim(strings.TrimSpace(trimmed[:braceIdx]), `'"`)
				rest := strings.TrimSpace(trimmed[braceIdx+1:])
				sg := parsedSubgroup{Name: name}
				d := 1 + countBraces(rest)
				if d <= 0 {
					inner := strings.TrimSpace(strings.TrimSuffix(rest, "}"))
					if inner != "" {
						sg.Lines = append(sg.Lines, "        "+inner)
					}
					out = append(out, sg)
				} else {
					if rest != "" {
						sg.Lines = append(sg.Lines, "        "+rest)
					}
					cur = &sg
					subDepth = d
				}
				groupDepth += countBraces(trimmed)
				continue
			}
		} else {
			delta := countBraces(trimmed)
			if subDepth+delta <= 0 {
				beforeClose := strings.TrimSpace(strings.TrimSuffix(trimmed, "}"))
				if beforeClose != "" {
					cur.Lines = append(cur.Lines, "        "+beforeClose)
				}
				out = append(out, *cur)
				cur = nil
				subDepth = 0
			} else {
				cur.Lines = append(cur.Lines, rawLine)
				subDepth += delta
			}
			groupDepth += delta
			if groupDepth <= 0 {
				inGroup = false
				groupDepth = 0
			}
			continue
		}

		groupDepth += countBraces(trimmed)
		if groupDepth <= 0 {
			inGroup = false
			groupDepth = 0
		}
	}
	return out
}

func replaceStaleGroupsInRouting(routingContent string, staleGroups []string) string {
	updated := routingContent
	for _, gName := range staleGroups {
		if gName == "" {
			continue
		}
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(gName) + `\b`)
		updated = re.ReplaceAllString(updated, "Proxy")
	}
	return updated
}

func writeSubgroupBlock(b *strings.Builder, sg parsedSubgroup) {
	b.WriteString("    " + sg.Name + " {\n")
	for _, ln := range sg.Lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		if strings.HasPrefix(ln, " ") || strings.HasPrefix(ln, "\t") {
			b.WriteString(ln + "\n")
		} else {
			b.WriteString("        " + ln + "\n")
		}
	}
	b.WriteString("    }\n")
}

func quoteDAEName(name string) string {
	if reSimpleIdent.MatchString(name) {
		return name
	}
	return "'" + strings.ReplaceAll(name, "'", "") + "'"
}

func stripDAEComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func matchTopBlockHeader(trimmed string) string {
	for _, kw := range []string{"node", "subscription", "group"} {
		if trimmed == kw || strings.HasPrefix(trimmed, kw+" ") || strings.HasPrefix(trimmed, kw+"\t") || strings.HasPrefix(trimmed, kw+"{") {
			return kw
		}
	}
	return ""
}

func countBraces(s string) int {
	inSingle := false
	inDouble := false
	delta := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '{':
			if !inSingle && !inDouble {
				delta++
			}
		case '}':
			if !inSingle && !inDouble {
				delta--
			}
		}
	}
	return delta
}

func normalizeWS(s string) string {
	var lines []string
	for _, ln := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(stripDAEComment(ln))
		if t != "" {
			lines = append(lines, t)
		}
	}
	return strings.Join(lines, "\n")
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
