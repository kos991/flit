package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"honkd/internal/logging"
)

const (
	// DefaultFallbackOutbound is the outbound group substituted when a routing
	// rule references a node that is being deleted.
	DefaultFallbackOutbound = "Proxy"

	nodeDeleteCleanupTimeout = 5 * time.Second
	nodeDeleteOpPollMaxWait  = 1500 * time.Millisecond
	nodeDeleteOpPollInterval = 50 * time.Millisecond
	maxUpstreamReadBytes     = 4 << 20 // 4 MiB
)

var builtinOutbounds = map[string]bool{
	"direct":      true,
	"block":       true,
	"must_direct": true,
	"must_rules":  true,
}

// RewriteRoutingOutbound rewrites any rule (or fallback) inside a top-level
// `routing { ... }` block whose outbound matches deletedOutbound to
// fallbackOutbound (defaulting to "Proxy"). Unrelated rules, comments,
// indentation, `(must)` modifiers, and non-routing blocks (such as
// `dns { routing { ... } }`) are left untouched.
func RewriteRoutingOutbound(content, deletedOutbound, fallbackOutbound string) (string, bool) {
	return RewriteRoutingOutbounds(content, []string{deletedOutbound}, fallbackOutbound)
}

// RewriteRoutingOutbounds rewrites any rule (or fallback) inside a top-level
// `routing { ... }` block whose outbound matches any entry in deletedOutbounds
// to fallbackOutbound (defaulting to "Proxy").
func RewriteRoutingOutbounds(content string, deletedOutbounds []string, fallbackOutbound string) (string, bool) {
	fallback := strings.TrimSpace(fallbackOutbound)
	if fallback == "" {
		fallback = DefaultFallbackOutbound
	}

	targets := make(map[string]struct{}, len(deletedOutbounds))
	for _, raw := range deletedOutbounds {
		name := unquoteToken(strings.TrimSpace(raw))
		if name == "" || name == fallback || builtinOutbounds[strings.ToLower(name)] {
			continue
		}
		targets[name] = struct{}{}
	}
	if len(targets) == 0 || content == "" {
		return content, false
	}

	eol := "\n"
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
	}
	hasTrailingNewline := strings.HasSuffix(content, "\n")

	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if hasTrailingNewline {
		normalized = strings.TrimSuffix(normalized, "\n")
	}
	lines := strings.Split(normalized, "\n")

	depth := 0
	inTopRouting := false
	awaitRoutingOpenBrace := false
	changed := false

	for i, rawLine := range lines {
		code, comment := splitCodeAndComment(rawLine)
		trimmedCode := strings.TrimSpace(code)

		if inTopRouting && depth == 1 && trimmedCode != "" && !strings.HasPrefix(trimmedCode, "}") {
			if rewritten, ok := rewriteRoutingLine(code, comment, targets, fallback); ok {
				lines[i] = rewritten
				changed = true
			}
		}

		// Update brace depth and top-level routing block tracking.
		if depth == 0 {
			if awaitRoutingOpenBrace {
				if trimmedCode != "" {
					if strings.HasPrefix(trimmedCode, "{") {
						inTopRouting = true
					}
					awaitRoutingOpenBrace = false
				}
			} else if isTopLevelRoutingHeader(trimmedCode) {
				if strings.Contains(trimmedCode, "{") {
					inTopRouting = true
				} else {
					awaitRoutingOpenBrace = true
				}
			}
		}

		depth += braceDelta(code)
		if depth < 0 {
			depth = 0
		}
		if depth == 0 {
			inTopRouting = false
		}
	}

	if !changed {
		return content, false
	}

	out := strings.Join(lines, eol)
	if hasTrailingNewline {
		out += eol
	}
	return out, true
}

func rewriteRoutingLine(code, comment string, targets map[string]struct{}, fallback string) (string, bool) {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return "", false
	}
	indent := leadingSpaces(code)

	// Handle `fallback: <outbound>`
	if strings.HasPrefix(trimmed, "fallback:") {
		rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "fallback:"))
		if _, match := targets[unquoteToken(rest)]; match {
			return indent + "fallback: " + formatOutboundToken(fallback) + formatCommentSuffix(code, comment), true
		}
		return "", false
	}

	// Handle `<expr> -> <outbound>[(must)]`
	arrowIdx := findArrowOutsideQuotes(code)
	if arrowIdx < 0 {
		return "", false
	}
	lhs := strings.TrimRight(code[:arrowIdx], " \t")
	rhsRaw := strings.TrimSpace(code[arrowIdx+2:])
	if rhsRaw == "" {
		return "", false
	}

	must := false
	outboundToken := rhsRaw
	if strings.HasSuffix(outboundToken, "(must)") {
		must = true
		outboundToken = strings.TrimSpace(strings.TrimSuffix(outboundToken, "(must)"))
	}
	unquoted := unquoteToken(outboundToken)
	if !must && strings.HasSuffix(unquoted, "(must)") {
		must = true
		unquoted = strings.TrimSpace(strings.TrimSuffix(unquoted, "(must)"))
	}

	if _, match := targets[unquoted]; !match {
		return "", false
	}

	mustStr := ""
	if must {
		mustStr = "(must)"
	}
	return lhs + " -> " + formatOutboundToken(fallback) + mustStr + formatCommentSuffix(code, comment), true
}

func formatOutboundToken(name string) string {
	if isSafeIdent(name) {
		return name
	}
	escaped := strings.ReplaceAll(name, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `'`, `\'`)
	return "'" + escaped + "'"
}

func formatCommentSuffix(code, comment string) string {
	if comment == "" {
		return ""
	}
	// Preserve at least one space before an inline comment.
	trailing := code[len(strings.TrimRight(code, " \t")):]
	if trailing == "" {
		return " " + comment
	}
	return trailing + comment
}

func splitCodeAndComment(line string) (code, comment string) {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' {
			return line[:i], line[i:]
		}
	}
	return line, ""
}

func findArrowOutsideQuotes(code string) int {
	var quote byte
	escaped := false
	for i := 0; i < len(code)-1; i++ {
		c := code[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '-' && code[i+1] == '>' {
			return i
		}
	}
	return -1
}

func braceDelta(code string) int {
	delta := 0
	var quote byte
	escaped := false
	for i := 0; i < len(code); i++ {
		c := code[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		switch c {
		case '{':
			delta++
		case '}':
			delta--
		}
	}
	return delta
}

func isTopLevelRoutingHeader(trimmedCode string) bool {
	if !strings.HasPrefix(trimmedCode, "routing") {
		return false
	}
	rest := trimmedCode[len("routing"):]
	if rest == "" {
		return true
	}
	r := rune(rest[0])
	if r != '{' && !unicode.IsSpace(r) {
		return false
	}
	rest = strings.TrimSpace(rest)
	return rest == "" || strings.HasPrefix(rest, "{")
}

func unquoteToken(s string) string {
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func leadingSpaces(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[:i]
}

// parseDeleteNodeID extracts the node ID from DELETE /api/v1/nodes/{id}.
// reqPath should be the escaped request path (e.g. r.URL.EscapedPath()) so
// percent-encoded slashes (%2F) cannot bypass single-segment validation and
// IDs are not double-decoded.
func parseDeleteNodeID(method, reqPath string) (string, bool) {
	if method != http.MethodDelete {
		return "", false
	}
	const prefix = "/api/v1/nodes/"
	if !strings.HasPrefix(reqPath, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(reqPath, prefix)
	if rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	decoded, err := url.PathUnescape(rest)
	if err != nil || strings.TrimSpace(decoded) == "" {
		return "", false
	}
	if strings.Contains(decoded, "/") || strings.ContainsRune(decoded, '\x00') {
		return "", false
	}
	return decoded, true
}

func isSafeIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '_' {
			return false
		}
	}
	return true
}

func escapePathSegments(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

func bearerHeaderFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); authz != "" {
		return authz
	}
	if tok := strings.TrimSpace(r.URL.Query().Get("token")); tok != "" {
		return "Bearer " + tok
	}
	return ""
}

type routingBackup struct {
	sourceID string
	content  string
}

// cleanupRoutingBeforeNodeDelete inspects upstream nodes & config before a
// proxied DELETE /api/v1/nodes/{id} and rewrites any routing rules referencing
// the deleted node to DefaultFallbackOutbound ("Proxy"). If any config source
// update fails midway, previously modified sources are rolled back immediately.
// When one or more sources are rewritten, a rollback function is returned so
// the caller can restore original routing if the subsequent DELETE fails.
func cleanupRoutingBeforeNodeDelete(
	ctx context.Context,
	target *url.URL,
	client *http.Client,
	incoming *http.Request,
	nodeID string,
	logger *logging.Logger,
) func() {
	if target == nil || client == nil || nodeID == "" {
		return nil
	}

	cctx, cancel := context.WithTimeout(ctx, nodeDeleteCleanupTimeout)
	defer cancel()

	baseURL := strings.TrimRight(target.String(), "/")
	authHeader := bearerHeaderFromRequest(incoming)

	candidates, nodesErr := collectDeletedNodeCandidates(cctx, baseURL, client, authHeader, nodeID)
	if nodesErr != nil && logger != nil {
		logger.Warn("proxy_node_delete_nodes_fetch_failed",
			"node_id", nodeID,
			"error", nodesErr.Error(),
		)
	}
	if len(candidates) == 0 {
		return nil
	}

	sources, err := fetchUpstreamConfigSources(cctx, baseURL, client, authHeader)
	if err != nil || len(sources) == 0 {
		if err != nil && logger != nil {
			logger.Debug("proxy_node_delete_config_fetch_skipped",
				"node_id", nodeID,
				"error", err.Error(),
			)
		}
		return nil
	}

	var applied []routingBackup
	rollbackSources := func(rbCtx context.Context, backups []routingBackup) {
		for i := len(backups) - 1; i >= 0; i-- {
			b := backups[i]
			if rerr := putUpstreamConfigSource(rbCtx, baseURL, client, authHeader, b.sourceID, b.content); rerr != nil {
				if logger != nil {
					logger.Warn("proxy_node_delete_routing_rollback_failed",
						"node_id", nodeID,
						"source_id", b.sourceID,
						"error", rerr.Error(),
					)
				}
			} else if logger != nil {
				logger.Info("proxy_node_delete_routing_rolled_back",
					"node_id", nodeID,
					"source_id", b.sourceID,
				)
			}
		}
	}

	for _, src := range sources {
		if src.ID == "" || src.Content == "" {
			continue
		}
		updated, changed := RewriteRoutingOutbounds(src.Content, candidates, DefaultFallbackOutbound)
		if !changed {
			continue
		}
		if err := putUpstreamConfigSource(cctx, baseURL, client, authHeader, src.ID, updated); err != nil {
			if logger != nil {
				logger.Warn("proxy_node_delete_routing_rewrite_failed",
					"node_id", nodeID,
					"source_id", src.ID,
					"error", err.Error(),
				)
			}
			if len(applied) > 0 {
				rbCtx, rbCancel := context.WithTimeout(context.Background(), nodeDeleteCleanupTimeout)
				rollbackSources(rbCtx, applied)
				rbCancel()
			}
			return nil
		}
		applied = append(applied, routingBackup{sourceID: src.ID, content: src.Content})
		if logger != nil {
			logger.Info("proxy_node_delete_routing_rewritten",
				"node_id", nodeID,
				"source_id", src.ID,
				"fallback", DefaultFallbackOutbound,
			)
		}
	}

	if len(applied) == 0 {
		return nil
	}

	return func() {
		rbCtx, rbCancel := context.WithTimeout(context.Background(), nodeDeleteCleanupTimeout)
		defer rbCancel()
		rollbackSources(rbCtx, applied)
	}
}

type upstreamConfigSource struct {
	ID      string `json:"id"`
	Path    string `json:"path"`
	Content string `json:"content"`
}

func collectDeletedNodeCandidates(
	ctx context.Context,
	baseURL string,
	client *http.Client,
	authHeader string,
	nodeID string,
) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || builtinOutbounds[strings.ToLower(s)] {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}

	add(nodeID)
	trimmedPrefix := strings.TrimPrefix(nodeID, "node:")
	add(trimmedPrefix)

	var fetchErr error
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/nodes", nil)
	if err != nil {
		fetchErr = err
	} else {
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fetchErr = err
		} else {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				_, _ = io.Copy(io.Discard, resp.Body)
				fetchErr = &upstreamStatusError{status: resp.StatusCode}
			} else {
				var payload struct {
					Nodes []struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					} `json:"nodes"`
				}
				if err := json.NewDecoder(io.LimitReader(resp.Body, maxUpstreamReadBytes)).Decode(&payload); err != nil {
					fetchErr = err
				} else {
					// Match by ID first so a node whose Name collides with another
					// node's ID is never mistakenly included.
					matchedByID := false
					for _, n := range payload.Nodes {
						if n.ID == nodeID || strings.TrimPrefix(n.ID, "node:") == trimmedPrefix {
							matchedByID = true
							add(n.Name)
							add(n.ID)
							add(strings.TrimPrefix(n.ID, "node:"))
							if isSafeIdent(n.Name) {
								add("G_" + n.Name)
							}
						}
					}
					if !matchedByID {
						for _, n := range payload.Nodes {
							if n.Name == nodeID {
								add(n.Name)
								add(n.ID)
								add(strings.TrimPrefix(n.ID, "node:"))
								if isSafeIdent(n.Name) {
									add("G_" + n.Name)
								}
							}
						}
					}
				}
			}
		}
	}

	if isSafeIdent(trimmedPrefix) {
		add("G_" + trimmedPrefix)
	}
	return out, fetchErr
}

func fetchUpstreamConfigSources(
	ctx context.Context,
	baseURL string,
	client *http.Client,
	authHeader string,
) ([]upstreamConfigSource, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/config", nil)
	if err != nil {
		return nil, err
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, nil
	}

	var payload struct {
		Sources []upstreamConfigSource `json:"sources"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxUpstreamReadBytes)).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Sources, nil
}

func putUpstreamConfigSource(
	ctx context.Context,
	baseURL string,
	client *http.Client,
	authHeader string,
	sourceID string,
	content string,
) error {
	bodyBytes, err := json.Marshal(map[string]string{"content": content})
	if err != nil {
		return err
	}

	putURL := baseURL + "/api/v1/config/sources/" + escapePathSegments(sourceID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("If-Match", "*")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &upstreamStatusError{status: resp.StatusCode}
	}

	// If honk-core accepted an async reload operation, wait briefly so the
	// rewritten routing config is active before DELETE /api/v1/nodes/{id} runs.
	if resp.StatusCode == http.StatusAccepted && len(respBytes) > 0 {
		var opResp struct {
			OperationID string `json:"operation_id"`
			ID          string `json:"id"`
		}
		if json.Unmarshal(respBytes, &opResp) == nil {
			opID := opResp.OperationID
			if opID == "" {
				opID = opResp.ID
			}
			if opID != "" {
				waitUpstreamOperationBrief(ctx, baseURL, client, authHeader, opID)
			}
		}
	}
	return nil
}

func waitUpstreamOperationBrief(
	ctx context.Context,
	baseURL string,
	client *http.Client,
	authHeader string,
	opID string,
) {
	deadline := time.Now().Add(nodeDeleteOpPollMaxWait)
	opURL := baseURL + "/api/v1/operations/" + url.PathEscape(opID)

	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, opURL, nil)
		if err != nil {
			return
		}
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return
		}
		var op struct {
			Status string `json:"status"`
		}
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&op)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decodeErr != nil {
			return
		}
		switch op.Status {
		case "succeeded", "failed", "cancelled":
			return
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(nodeDeleteOpPollInterval):
		}
	}
}

type upstreamStatusError struct {
	status int
}

func (e *upstreamStatusError) Error() string {
	return http.StatusText(e.status)
}
