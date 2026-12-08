package mosdns

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxRuleFileBytes = 512 * 1024

// RulesPayload holds the editable custom AdGuard rules, domain whitelist,
// OxiDNS-managed remote AdGuard filter subscriptions, and learned CN domains.
type RulesPayload struct {
	AdguardCustom         string                      `json:"adguard_custom"`
	AdguardCustomCount    int                         `json:"adguard_custom_count"`
	CustomAllow           string                      `json:"custom_allow"`
	CustomAllowCount      int                         `json:"custom_allow_count"`
	Subscriptions         []AdblockSubscriptionStatus `json:"subscriptions,omitempty"`
	SubscriptionRuleTotal int                         `json:"subscription_rule_total"`
	LearnedCN             []string                    `json:"learned_cn"`
	LearnedCNCount        int                         `json:"learned_cn_count"`
	Reloaded              []string                    `json:"reloaded,omitempty"`
	Message               string                      `json:"message,omitempty"`
}

// AdblockSubscriptionsRequest replaces the OxiDNS remote AdGuard filter subscription list.
type AdblockSubscriptionsRequest struct {
	Subscriptions []AdblockSubscription `json:"subscriptions"`
}

// RulesUpdateRequest updates custom AdGuard block rules and/or whitelist rules.
type RulesUpdateRequest struct {
	AdguardCustom *string `json:"adguard_custom,omitempty"`
	CustomAllow   *string `json:"custom_allow,omitempty"`
}

func (m *Manager) reloadOxiDNSProvider(ctx context.Context, apiAddr, tag string) error {
	addr := strings.TrimSpace(apiAddr)
	if addr == "" {
		addr = DefaultAPIAddr
	}
	baseURL := "http://" + strings.TrimPrefix(strings.TrimPrefix(addr, "http://"), "https://")
	baseURL = strings.TrimRight(baseURL, "/")

	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(rctx, http.MethodPost, fmt.Sprintf("%s/api/plugins/%s/reload", baseURL, tag), nil)
	if err != nil {
		return err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if msg != "" {
			return fmt.Errorf("reload provider %s: HTTP %d (%s)", tag, resp.StatusCode, msg)
		}
		return fmt.Errorf("reload provider %s: HTTP %d", tag, resp.StatusCode)
	}
	return nil
}

func countActiveRuleLines(text string) int {
	count := 0
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "//") {
			continue
		}
		count++
	}
	return count
}

type ruleLineCountCacheEntry struct {
	modTimeUnixNano int64
	size            int64
	count           int
}

var (
	ruleLineCountCacheMu sync.RWMutex
	ruleLineCountCache   = make(map[string]ruleLineCountCacheEntry)
)

func countActiveRuleLinesFile(path string) int {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return 0
	}
	mtime := info.ModTime().UnixNano()
	sz := info.Size()

	ruleLineCountCacheMu.RLock()
	if ent, ok := ruleLineCountCache[path]; ok && ent.modTimeUnixNano == mtime && ent.size == sz {
		ruleLineCountCacheMu.RUnlock()
		return ent.count
	}
	ruleLineCountCacheMu.RUnlock()

	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "//") {
			continue
		}
		count++
	}
	ruleLineCountCacheMu.Lock()
	ruleLineCountCache[path] = ruleLineCountCacheEntry{
		modTimeUnixNano: mtime,
		size:            sz,
		count:           count,
	}
	ruleLineCountCacheMu.Unlock()
	return count
}

func inspectAdblockSubscriptions(cacheDir string, cfg Config) ([]AdblockSubscriptionStatus, int, int) {
	subs := cfg.EffectiveAdblockSubscriptions()
	out := make([]AdblockSubscriptionStatus, 0, len(subs))
	enabledCnt := 0
	totalRules := 0
	subDir := filepath.Join(cacheDir, adblockSubDirName)
	for _, s := range subs {
		fp := filepath.Join(subDir, s.ID+".txt")
		st := AdblockSubscriptionStatus{
			ID:       s.ID,
			Name:     s.Name,
			URL:      s.URL,
			Enabled:  s.Enabled,
			FilePath: fp,
		}
		if info, err := os.Stat(fp); err == nil && !info.IsDir() {
			st.Exists = true
			st.SizeBytes = info.Size()
			st.UpdatedAt = info.ModTime().UTC().Format(time.RFC3339)
			st.RuleCount = countActiveRuleLinesFile(fp)
		}
		if s.Enabled {
			enabledCnt++
			totalRules += st.RuleCount
		}
		out = append(out, st)
	}
	return out, enabledCnt, totalRules
}

func parseRuleLines(text string) []string {
	out := make([]string, 0)
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "//") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func normalizeRuleContent(text string) string {
	s := strings.ReplaceAll(text, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return s
}

func (m *Manager) readRulesLocked() RulesPayload {
	cfg := m.LoadConfig()
	dir := m.cacheDirFor(EngineOxiDNS)
	adguardRaw, _ := os.ReadFile(filepath.Join(dir, adguardCustomFilename))
	allowRaw, _ := os.ReadFile(filepath.Join(dir, customAllowFilename))
	learnedRaw, _ := os.ReadFile(filepath.Join(dir, learnedCNFilename))

	adguardText := string(adguardRaw)
	allowText := string(allowRaw)
	learnedLines := parseRuleLines(string(learnedRaw))
	subs, _, subRules := inspectAdblockSubscriptions(dir, cfg)

	return RulesPayload{
		AdguardCustom:         adguardText,
		AdguardCustomCount:    countActiveRuleLines(adguardText),
		CustomAllow:           allowText,
		CustomAllowCount:      countActiveRuleLines(allowText),
		Subscriptions:         subs,
		SubscriptionRuleTotal: subRules,
		LearnedCN:             learnedLines,
		LearnedCNCount:        len(learnedLines),
	}
}

func (m *Manager) triggerOxiDNSCronJob(ctx context.Context, apiAddr, cronTag, jobName string) error {
	addr := strings.TrimSpace(apiAddr)
	if addr == "" {
		addr = DefaultAPIAddr
	}
	baseURL := "http://" + strings.TrimPrefix(strings.TrimPrefix(addr, "http://"), "https://")
	baseURL = strings.TrimRight(baseURL, "/")

	tctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	endpoint := fmt.Sprintf("%s/api/plugins/%s/jobs/%s/run", baseURL, cronTag, jobName)
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		req, err := http.NewRequestWithContext(tctx, http.MethodPost, endpoint, nil)
		if err != nil {
			return err
		}
		resp, err := (&http.Client{Timeout: 45 * time.Second}).Do(req)
		if err != nil {
			lastErr = err
			select {
			case <-tctx.Done():
				return lastErr
			case <-time.After(400 * time.Millisecond):
				continue
			}
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("oxidns cron %s/%s: HTTP %d (%s)", cronTag, jobName, resp.StatusCode, strings.TrimSpace(string(body)))
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest {
			return lastErr
		}
		select {
		case <-tctx.Done():
			return lastErr
		case <-time.After(500 * time.Millisecond):
		}
	}
	return lastErr
}

func snapshotAdblockSubFiles(cacheDir string, subs []AdblockSubscription) map[string]struct {
	mod  time.Time
	size int64
} {
	snap := make(map[string]struct {
		mod  time.Time
		size int64
	}, len(subs))
	subDir := filepath.Join(cacheDir, adblockSubDirName)
	for _, s := range subs {
		if !s.Enabled {
			continue
		}
		if info, err := os.Stat(filepath.Join(subDir, s.ID+".txt")); err == nil && !info.IsDir() {
			snap[s.ID] = struct {
				mod  time.Time
				size int64
			}{mod: info.ModTime(), size: info.Size()}
		} else {
			snap[s.ID] = struct {
				mod  time.Time
				size int64
			}{}
		}
	}
	return snap
}

func waitAdblockSubFilesUpdated(ctx context.Context, cacheDir string, subs []AdblockSubscription, before map[string]struct {
	mod  time.Time
	size int64
}) {
	if len(before) == 0 {
		return
	}
	subDir := filepath.Join(cacheDir, adblockSubDirName)
	deadline := time.NewTimer(12 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		allUpdated := true
		for id, prev := range before {
			info, err := os.Stat(filepath.Join(subDir, id+".txt"))
			if err != nil || info.IsDir() {
				allUpdated = false
				break
			}
			if !info.ModTime().After(prev.mod) && info.Size() == prev.size {
				allUpdated = false
				break
			}
		}
		if allUpdated {
			// Brief settle so reload_provider completes right after download atomic rename.
			select {
			case <-ctx.Done():
			case <-time.After(350 * time.Millisecond):
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			return
		case <-ticker.C:
		}
	}
}

// SaveAdblockSubscriptions persists OxiDNS-native remote AdGuard filter subscriptions,
// regenerates oxidns.yaml (download + adguard_rule + reload_provider + cron), restarts
// OxiDNS if active, and triggers OxiDNS's native download+reload job for enabled lists.
func (m *Manager) SaveAdblockSubscriptions(ctx context.Context, incoming []AdblockSubscription) (RulesPayload, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sanitized := SanitizeAdblockSubscriptions(incoming)
	if len(sanitized) > 16 {
		return m.readRulesLocked(), fmt.Errorf("%w: at most 16 adblock subscriptions are supported", ErrInvalidConfig)
	}

	cfg := m.LoadConfig()
	cfg.AdblockSubscriptions = sanitized
	cfg, err := cfg.NormalizeAndValidate()
	if err != nil {
		return m.readRulesLocked(), err
	}
	engine := m.activeEngine(cfg)

	if err := m.writeAndValidateYAML(ctx, engine, cfg); err != nil {
		return m.readRulesLocked(), err
	}
	if err := m.saveConfig(cfg); err != nil {
		return m.readRulesLocked(), err
	}

	enabledCount := 0
	for _, s := range sanitized {
		if s.Enabled {
			enabledCount++
		}
	}

	var msg string
	active, _ := m.queryServiceStateFor(ctx, engine)
	if active && engine == EngineOxiDNS {
		if _, err := m.runSystemctl(ctx, "restart", m.serviceUnitFor(engine)); err != nil {
			return m.readRulesLocked(), fmt.Errorf("restart oxidns: %w", err)
		}
		if cfg.IsFrontendMode() && cfg.AdblockEnabledBool() && enabledCount > 0 {
			dir := m.cacheDirFor(EngineOxiDNS)
			before := snapshotAdblockSubFiles(dir, sanitized)
			if err := m.triggerOxiDNSCronJob(ctx, cfg.APIAddr, "adblock_cron", "refresh_adblock_rules"); err != nil {
				res := m.readRulesLocked()
				res.Message = fmt.Sprintf("订阅已写入 OxiDNS，但立即拉取失败（24h 定时任务将重试）：%s", err.Error())
				return res, nil
			}
			waitAdblockSubFilesUpdated(ctx, dir, sanitized, before)
			res := m.readRulesLocked()
			res.Reloaded = []string{"download_adblock_rules", "adguard_custom"}
			res.Message = fmt.Sprintf("已由 OxiDNS 原生拉取并热重载 %d 个规则源（共 %d 条规则）", enabledCount, res.SubscriptionRuleTotal)
			return res, nil
		}
		msg = fmt.Sprintf("OxiDNS 订阅配置已更新（已启用 %d 个规则源）", enabledCount)
	} else {
		msg = fmt.Sprintf("OxiDNS 订阅配置已保存（已启用 %d 个规则源）", enabledCount)
	}

	res := m.readRulesLocked()
	res.Message = msg
	return res, nil
}

// RefreshAdblockSubscriptions triggers OxiDNS's native adblock_cron job (download + reload_provider)
// so remote AdGuard filter lists update and hot-reload in memory with zero restart.
func (m *Manager) RefreshAdblockSubscriptions(ctx context.Context) (RulesPayload, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg := m.LoadConfig()
	if !cfg.IsFrontendMode() || !cfg.AdblockEnabledBool() {
		return m.readRulesLocked(), fmt.Errorf("adblock is disabled")
	}
	effSubs := cfg.EffectiveAdblockSubscriptions()
	enabledCount := 0
	for _, s := range effSubs {
		if s.Enabled {
			enabledCount++
		}
	}
	if enabledCount == 0 {
		res := m.readRulesLocked()
		res.Message = "当前未启用任何远程去广告规则订阅"
		return res, nil
	}

	// Ensure existing oxidns.yaml includes download_adblock_rules & adblock_cron (e.g. upgraded from older config).
	yamlPath := m.yamlPathFor(EngineOxiDNS)
	rawYAML, _ := os.ReadFile(yamlPath)
	if !strings.Contains(string(rawYAML), "tag: adblock_cron") {
		if err := m.writeAndValidateYAML(ctx, EngineOxiDNS, cfg); err != nil {
			return m.readRulesLocked(), err
		}
		if active, _ := m.queryServiceStateFor(ctx, EngineOxiDNS); active {
			if _, err := m.runSystemctl(ctx, "restart", m.serviceUnitFor(EngineOxiDNS)); err != nil {
				return m.readRulesLocked(), fmt.Errorf("restart oxidns: %w", err)
			}
		}
	}

	dir := m.cacheDirFor(EngineOxiDNS)
	before := snapshotAdblockSubFiles(dir, effSubs)
	if err := m.triggerOxiDNSCronJob(ctx, cfg.APIAddr, "adblock_cron", "refresh_adblock_rules"); err != nil {
		return m.readRulesLocked(), err
	}
	waitAdblockSubFilesUpdated(ctx, dir, effSubs, before)
	res := m.readRulesLocked()
	res.Reloaded = []string{"download_adblock_rules", "adguard_custom"}
	res.Message = fmt.Sprintf("OxiDNS 已完成热更新（%d 个规则源 · 共 %d 条规则，零中断）", enabledCount, res.SubscriptionRuleTotal)
	return res, nil
}

// GetRules returns the current custom AdGuard rules, domain whitelist, and learned CN domains.
func (m *Manager) GetRules(_ context.Context) RulesPayload {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.readRulesLocked()
}

// SaveRules persists custom AdGuard rules and/or whitelist rules and performs a
// zero-restart provider hot reload against OxiDNS when running.
func (m *Manager) SaveRules(ctx context.Context, req RulesUpdateRequest) (RulesPayload, error) {
	if req.AdguardCustom == nil && req.CustomAllow == nil {
		return RulesPayload{}, fmt.Errorf("%w: at least one of adguard_custom or custom_allow is required", ErrInvalidConfig)
	}
	if req.AdguardCustom != nil && len(*req.AdguardCustom) > maxRuleFileBytes {
		return RulesPayload{}, fmt.Errorf("%w: adguard_custom exceeds %d bytes", ErrInvalidConfig, maxRuleFileBytes)
	}
	if req.CustomAllow != nil && len(*req.CustomAllow) > maxRuleFileBytes {
		return RulesPayload{}, fmt.Errorf("%w: custom_allow exceeds %d bytes", ErrInvalidConfig, maxRuleFileBytes)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	cfg := m.LoadConfig()
	dir := m.cacheDirFor(EngineOxiDNS)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return m.readRulesLocked(), fmt.Errorf("create oxidns dir: %w", err)
	}

	var toReload []string
	if req.AdguardCustom != nil {
		content := normalizeRuleContent(*req.AdguardCustom)
		if err := writeFileAtomic(filepath.Join(dir, adguardCustomFilename), []byte(content), 0o644); err != nil {
			return m.readRulesLocked(), fmt.Errorf("write %s: %w", adguardCustomFilename, err)
		}
		toReload = append(toReload, "adguard_custom")
	}
	if req.CustomAllow != nil {
		content := normalizeRuleContent(*req.CustomAllow)
		if err := writeFileAtomic(filepath.Join(dir, customAllowFilename), []byte(content), 0o644); err != nil {
			return m.readRulesLocked(), fmt.Errorf("write %s: %w", customAllowFilename, err)
		}
		toReload = append(toReload, "custom_allow")
	}

	var reloaded []string
	var reloadErrs []string
	active, _ := m.queryServiceStateFor(ctx, EngineOxiDNS)
	if active && cfg.IsFrontendMode() && cfg.AdblockEnabledBool() {
		for _, tag := range toReload {
			if err := m.reloadOxiDNSProvider(ctx, cfg.APIAddr, tag); err != nil {
				reloadErrs = append(reloadErrs, err.Error())
			} else {
				reloaded = append(reloaded, tag)
			}
		}
	}

	res := m.readRulesLocked()
	res.Reloaded = reloaded
	if len(reloadErrs) > 0 {
		res.Message = fmt.Sprintf("规则已保存，但热重载部分失败：%s", strings.Join(reloadErrs, "; "))
		return res, nil
	}
	if len(reloaded) > 0 {
		res.Message = fmt.Sprintf("规则已保存并热重载生效（%s，零中断）", strings.Join(reloaded, ", "))
	} else {
		res.Message = "规则已保存"
	}
	return res, nil
}

// ClearLearnedCN empties learned_cn.txt and hot-reloads the learned_cn provider in OxiDNS.
func (m *Manager) ClearLearnedCN(ctx context.Context) (RulesPayload, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg := m.LoadConfig()
	dir := m.cacheDirFor(EngineOxiDNS)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return m.readRulesLocked(), fmt.Errorf("create oxidns dir: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(dir, learnedCNFilename), []byte{}, 0o644); err != nil {
		return m.readRulesLocked(), fmt.Errorf("clear %s: %w", learnedCNFilename, err)
	}

	var reloaded []string
	active, _ := m.queryServiceStateFor(ctx, EngineOxiDNS)
	if active && cfg.IsFrontendMode() && cfg.LearnDomainEnabledBool() {
		if err := m.reloadOxiDNSProvider(ctx, cfg.APIAddr, "learned_cn"); err == nil {
			reloaded = append(reloaded, "learned_cn")
		}
	}

	res := m.readRulesLocked()
	res.Reloaded = reloaded
	if len(reloaded) > 0 {
		res.Message = "已清空自学习国内域名列表并热重载生效"
	} else {
		res.Message = "已清空自学习国内域名列表"
	}
	return res, nil
}
