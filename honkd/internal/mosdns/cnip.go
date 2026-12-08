package mosdns

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"honkd/internal/ghproxy"
)

const (
	cnIPHTTPTimeout        = 30 * time.Second
	cnIPMaxChecksumBytes   = 64 * 1024
	cnIPMaxListBytes       = 16 * 1024 * 1024
	cnIPMinValidEntries    = 100
	cnIPStartupGraceDelay  = 15 * time.Second
	cnIPAutoUpdateMaxAge   = 24 * time.Hour
	cnIPDailyUpdateHour    = 4
	cnIPDailyUpdateMinute  = 0
	cnIPAutoUpdateJobLimit = 45 * time.Second
)

var reSHA256Hex = regexp.MustCompile(`(?i)\b([0-9a-f]{64})\b`)

// CNIPStatus reports the on-disk and guard activation state of cn_ip.txt.
type CNIPStatus struct {
	Exists      bool   `json:"exists"`
	Path        string `json:"path"`
	GuardActive bool   `json:"guard_active"`
	EntryCount  int    `json:"entry_count"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256,omitempty"`
	ModifiedAt  string `json:"modified_at,omitempty"`
	SourceURL   string `json:"source_url"`
}

// CNIPUpdateResult summarizes the outcome of a CN IP list update operation.
type CNIPUpdateResult struct {
	Updated    bool   `json:"updated"`
	Unchanged  bool   `json:"unchanged"`
	EntryCount int    `json:"entry_count"`
	SizeBytes  int64  `json:"size_bytes"`
	SHA256     string `json:"sha256"`
	Restarted  bool   `json:"restarted"`
	SourceURL  string `json:"source_url"`
	Message    string `json:"message"`
}

// FormatText returns a concise human-readable summary of a CN IP update result.
func (r CNIPUpdateResult) FormatText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "CN IP List Update\n")
	sb.WriteString(strings.Repeat("-", 48) + "\n")
	fmt.Fprintf(&sb, "Message:    %s\n", r.Message)
	fmt.Fprintf(&sb, "Updated:    %v (unchanged=%v)\n", r.Updated, r.Unchanged)
	fmt.Fprintf(&sb, "Entries:    %d\n", r.EntryCount)
	fmt.Fprintf(&sb, "Size:       %d bytes\n", r.SizeBytes)
	if r.SHA256 != "" {
		fmt.Fprintf(&sb, "SHA256:     %s\n", r.SHA256)
	}
	fmt.Fprintf(&sb, "Restarted:  %v\n", r.Restarted)
	fmt.Fprintf(&sb, "Source:     %s\n", r.SourceURL)
	return sb.String()
}

func (m *Manager) cnIPPathFor(engine string) string {
	return filepath.Join(m.cacheDirFor(engine), cnIPFilename)
}

func (m *Manager) cnIPPath() string {
	return m.cnIPPathFor(m.activeEngine(m.LoadConfig()))
}

func (m *Manager) cnIPHTTPClient() *http.Client {
	if m.customHTTPClient && m.httpClient != nil {
		return m.httpClient
	}
	return ghproxy.NewFallbackHTTPClient(cnIPHTTPTimeout)
}

func (m *Manager) cnIPStatusFor(cfg Config, engine string) CNIPStatus {
	p := m.cnIPPathFor(engine)
	st := CNIPStatus{
		Path:      p,
		SourceURL: cfg.EffectiveCNIPURL(),
	}

	info, err := os.Stat(p)
	if err != nil || info.IsDir() {
		return st
	}

	st.Exists = true
	st.SizeBytes = info.Size()
	st.ModifiedAt = info.ModTime().UTC().Format(time.RFC3339)

	if data, rerr := os.ReadFile(p); rerr == nil && len(data) > 0 {
		st.SHA256 = sha256Hex(data)
		st.EntryCount = countValidCNIPEntries(data)
	}
	st.GuardActive = cfg.CNIPGuardEnabled() && st.Exists && st.EntryCount > 0
	return st
}

// UpdateCNIP fetches the remote CN IP checksum and CIDR list, verifies SHA256
// and minimum entry count, atomically updates cn_ip.txt, and regenerates
// the engine YAML + restarts the engine service when currently active/enabled.
func (m *Manager) UpdateCNIP(ctx context.Context) (CNIPUpdateResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg := m.LoadConfig()
	engine := m.activeEngine(cfg)
	sourceURL := cfg.EffectiveCNIPURL()
	checksumURL := cfg.EffectiveCNIPChecksumURL()
	res := CNIPUpdateResult{
		SourceURL: sourceURL,
	}

	client := m.cnIPHTTPClient()

	// 1. Fetch checksum file (with automatic GitHub front-proxy fallback) and extract SHA256.
	checksumData, usedChecksumURL, err := ghproxy.FetchBytes(ctx, client, checksumURL, ghproxy.FetchOptions{
		CustomPrefix:   cfg.GitHubProxy,
		UserAgent:      "honkd-mosdns-cnip/1.0",
		MaxBytes:       cnIPMaxChecksumBytes,
		AttemptTimeout: 8 * time.Second,
	})
	if err != nil {
		return res, fmt.Errorf("fetch CN IP checksum from %s: %w", checksumURL, err)
	}
	expectedSHA, ok := extractSHA256Hex(string(checksumData))
	if !ok {
		return res, fmt.Errorf("no valid 64-hex SHA256 checksum found in %s", usedChecksumURL)
	}
	winningPrefix := ghproxy.WinningPrefix(usedChecksumURL, checksumURL)

	// 2. Compare against existing local cn_ip.txt if present and non-empty.
	cnIPFile := m.cnIPPathFor(engine)
	if existing, rerr := os.ReadFile(cnIPFile); rerr == nil && len(existing) > 0 {
		localSHA := sha256Hex(existing)
		if localSHA == expectedSHA {
			entries := countValidCNIPEntries(existing)
			res.Updated = false
			res.Unchanged = true
			res.EntryCount = entries
			res.SizeBytes = int64(len(existing))
			res.SHA256 = localSHA
			res.Message = "CN IP 列表已是最新"
			return res, nil
		}
	}

	// 3. Download CN IP list (preferring the winning front proxy) and verify SHA256 before touching disk.
	listData, usedListURL, err := ghproxy.FetchBytes(ctx, client, sourceURL, ghproxy.FetchOptions{
		CustomPrefix:    cfg.GitHubProxy,
		PreferredPrefix: winningPrefix,
		UserAgent:       "honkd-mosdns-cnip/1.0",
		MaxBytes:        cnIPMaxListBytes,
		AttemptTimeout:  12 * time.Second,
	})
	if err != nil {
		return res, fmt.Errorf("fetch CN IP list from %s: %w", sourceURL, err)
	}
	if usedListURL != "" {
		res.SourceURL = usedListURL
	}
	actualSHA := sha256Hex(listData)
	if actualSHA != expectedSHA {
		return res, fmt.Errorf("CN IP checksum mismatch: expected %s, got %s", expectedSHA, actualSHA)
	}

	// 4. Validate at least 100 valid CIDR/IP lines.
	entryCount := countValidCNIPEntries(listData)
	if entryCount < cnIPMinValidEntries {
		return res, fmt.Errorf("CN IP list validation failed: found %d valid CIDR/IP entries (minimum %d required)", entryCount, cnIPMinValidEntries)
	}

	// 5. Write atomically via temp file + rename (ensuring parent dir exists).
	if err := writeFileAtomic(cnIPFile, listData, 0o644); err != nil {
		return res, fmt.Errorf("write %s: %w", cnIPFile, err)
	}

	res.Updated = true
	res.Unchanged = false
	res.EntryCount = entryCount
	res.SizeBytes = int64(len(listData))
	res.SHA256 = actualSHA

	// 6. If the DNS engine is currently enabled or active, prefer zero-restart provider
	// hot reload in OxiDNS frontend mode; otherwise re-render YAML and restart service.
	active, _ := m.queryServiceStateFor(ctx, engine)
	linked := m.IsHonkLinked()
	hotReloaded := false
	if engine == EngineOxiDNS && cfg.IsFrontendMode() && active {
		if err := m.reloadOxiDNSProvider(ctx, cfg.APIAddr, "cn_ip"); err == nil {
			hotReloaded = true
		}
	}
	if !hotReloaded {
		if active || linked {
			if err := m.writeAndValidateYAML(ctx, engine, cfg); err != nil {
				return res, fmt.Errorf("re-render %s: %w", filepath.Base(m.yamlPathFor(engine)), err)
			}
		}
		if active {
			svcUnit := m.serviceUnitFor(engine)
			if _, err := m.runSystemctl(ctx, "restart", svcUnit); err != nil {
				return res, fmt.Errorf("restart %s: %w", svcUnit, err)
			}
			res.Restarted = true
		}
	}

	if hotReloaded {
		res.Message = fmt.Sprintf("CN IP 列表已更新（%d 条 CIDR），已热重载 OxiDNS（零中断）", entryCount)
	} else if res.Restarted {
		res.Message = fmt.Sprintf("CN IP 列表已更新（%d 条 CIDR），已重载 %s", entryCount, engineDisplayName(engine))
	} else {
		res.Message = fmt.Sprintf("CN IP 列表已更新（%d 条 CIDR）", entryCount)
	}
	return res, nil
}

// StartCNIPAutoUpdater starts a background goroutine that keeps cn_ip.txt up
// to date. On startup (after a 15s grace delay), if auto-update is enabled and
// cn_ip.txt is missing or older than 24h, it performs an immediate update. It
// then runs daily at 04:00 local time until ctx is canceled.
// In OxiDNS dual-core frontend mode, OxiDNS's built-in cron + download + reload_provider
// handles zero-restart daily 04:00 updates natively, so honkd skips duplicate scheduled runs.
func (m *Manager) StartCNIPAutoUpdater(ctx context.Context, logf func(format string, args ...any)) {
	if logf == nil {
		logf = func(string, ...any) {}
	}

	go func() {
		// Startup grace delay before first check.
		graceTimer := time.NewTimer(cnIPStartupGraceDelay)
		select {
		case <-ctx.Done():
			graceTimer.Stop()
			return
		case <-graceTimer.C:
		}

		cfg := m.LoadConfig()
		if cfg.CNIPAutoUpdateEnabled() && m.cnIPNeedsStartupUpdate(time.Now()) {
			m.runScheduledCNIPUpdate(ctx, "startup", logf)
		}

		for {
			wait := durationUntilNextDailyRun(time.Now(), cnIPDailyUpdateHour, cnIPDailyUpdateMinute)
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}

			cfg := m.LoadConfig()
			if !cfg.CNIPAutoUpdateEnabled() {
				continue
			}
			hasExplicitCron := strings.TrimSpace(cfg.CronCNIPSchedule) != "" || strings.TrimSpace(cfg.CronCNIPURL) != ""
			if m.activeEngine(cfg) == EngineOxiDNS && cfg.IsFrontendMode() && hasExplicitCron {
				// Explicit OxiDNS cron override configured; skip duplicate scheduled run.
				continue
			}
			m.runScheduledCNIPUpdate(ctx, "daily-04:00", logf)
		}
	}()
}

func (m *Manager) cnIPNeedsStartupUpdate(now time.Time) bool {
	info, err := os.Stat(m.cnIPPath())
	if err != nil || info.IsDir() || info.Size() == 0 {
		return true
	}
	return now.Sub(info.ModTime()) > cnIPAutoUpdateMaxAge
}

func (m *Manager) runScheduledCNIPUpdate(ctx context.Context, trigger string, logf func(format string, args ...any)) {
	uctx, cancel := context.WithTimeout(ctx, cnIPAutoUpdateJobLimit)
	defer cancel()

	res, err := m.UpdateCNIP(uctx)
	if err != nil {
		logf("cn_ip auto-update (%s) failed: %v", trigger, err)
		return
	}
	logf("cn_ip auto-update (%s): %s (entries=%d restarted=%v)", trigger, res.Message, res.EntryCount, res.Restarted)
}

func durationUntilNextDailyRun(now time.Time, hour, minute int) time.Duration {
	next := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, now.Location())
	if !next.After(now) {
		next = next.AddDate(0, 0, 1)
	}
	return next.Sub(now)
}

func extractSHA256Hex(text string) (string, bool) {
	m := reSHA256Hex.FindStringSubmatch(text)
	if len(m) < 2 {
		return "", false
	}
	return strings.ToLower(m[1]), true
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func countValidCNIPEntries(data []byte) int {
	count := 0
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}
		if isValidCIDROrIP(line) {
			count++
		}
	}
	return count
}

func isValidCIDROrIP(token string) bool {
	if strings.ContainsRune(token, '/') {
		_, _, err := net.ParseCIDR(token)
		return err == nil
	}
	return net.ParseIP(token) != nil
}
