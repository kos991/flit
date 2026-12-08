package updater

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"honkd/internal/auth"
	"honkd/internal/ghproxy"
)

const (
	DefaultHonkBin      = "/usr/local/bin/honk-core"
	DefaultDataDir      = "/var/lib/honk"
	DefaultServiceName  = "honk-core"
	DefaultConsoleTitle  = "honk 控制台"
	DefaultReleasesAPI   = "https://api.github.com/repos/daeuniverse/honk/releases?per_page=10"
	DefaultUserAgent     = "honk-panel-updater/1.0"
	BundleManagedMessage = "当前双核自治内核由网关完整发行包统一托管，请通过新版 honkd 一体化安装包升级（已保护定制双核特性不被上游原版覆盖）"
	maxUIMetaBodyBytes   = 4096
)

var (
	semverRe        = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$`)
	verInOutputRe   = regexp.MustCompile(`v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?`)
	leadingDigitDot = regexp.MustCompile(`^\d+\.`)
	sha256HexRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ctrlCharsRe     = regexp.MustCompile("[\x00-\x1f\x7f]+")
	htmlTitleRe     = regexp.MustCompile(`<title>[^<]*</title>`)
	safeTagCharsRe  = regexp.MustCompile(`[^0-9A-Za-z._-]`)
)

// GeodataSource describes a remote geodata asset and its sha256sum URL.
type GeodataSource struct {
	Filename  string
	SHA256URL string
}

// DefaultGeodataSources returns the upstream MetaCubeX geodata sources.
func DefaultGeodataSources() map[string]GeodataSource {
	return map[string]GeodataSource{
		"geoip": {
			Filename:  "geoip.dat",
			SHA256URL: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geoip.dat.sha256sum",
		},
		"geosite": {
			Filename:  "geosite.dat",
			SHA256URL: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geosite.dat.sha256sum",
		},
	}
}

// Semver represents a parsed semantic version tag.
type Semver struct {
	Major int
	Minor int
	Patch int
	Pre   []prePart
}

type prePart struct {
	isAlpha bool
	num     int
	str     string
}

// ParseSemver parses a semantic version string (e.g. "v0.1.0-beta.6" or "1.2.3").
func ParseSemver(tag string) (*Semver, bool) {
	m := semverRe.FindStringSubmatch(strings.TrimSpace(tag))
	if m == nil {
		return nil, false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	sv := &Semver{Major: major, Minor: minor, Patch: patch}
	if m[4] != "" {
		segs := strings.Split(m[4], ".")
		sv.Pre = make([]prePart, 0, len(segs))
		for _, seg := range segs {
			if n, err := strconv.Atoi(seg); err == nil && isDigits(seg) {
				sv.Pre = append(sv.Pre, prePart{isAlpha: false, num: n})
			} else {
				sv.Pre = append(sv.Pre, prePart{isAlpha: true, str: seg})
			}
		}
	}
	return sv, true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// CompareSemver returns -1 if a < b, 0 if a == b, +1 if a > b.
// Final releases sort higher than any prerelease of the same X.Y.Z.
func CompareSemver(a, b *Semver) int {
	if a.Major != b.Major {
		return cmpInt(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpInt(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpInt(a.Patch, b.Patch)
	}
	aFinal := len(a.Pre) == 0
	bFinal := len(b.Pre) == 0
	if aFinal && bFinal {
		return 0
	}
	if aFinal {
		return 1
	}
	if bFinal {
		return -1
	}
	minLen := len(a.Pre)
	if len(b.Pre) < minLen {
		minLen = len(b.Pre)
	}
	for i := 0; i < minLen; i++ {
		pa, pb := a.Pre[i], b.Pre[i]
		if pa.isAlpha != pb.isAlpha {
			if pa.isAlpha {
				return 1
			}
			return -1
		}
		if !pa.isAlpha {
			if pa.num != pb.num {
				return cmpInt(pa.num, pb.num)
			}
		} else if pa.str != pb.str {
			if pa.str < pb.str {
				return -1
			}
			return 1
		}
	}
	return cmpInt(len(a.Pre), len(b.Pre))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// DetectArch maps runtime.GOARCH to the upstream release archive architecture token.
func DetectArch() string {
	switch strings.ToLower(runtime.GOARCH) {
	case "amd64", "x86_64":
		return "x86_64"
	case "arm64", "aarch64":
		return "aarch64"
	default:
		return runtime.GOARCH
	}
}

// NormalizeConsoleTitle sanitizes a user-provided console title (strips control chars,
// trims whitespace, caps to 48 runes, falls back to DefaultConsoleTitle).
func NormalizeConsoleTitle(raw string) string {
	cleaned := strings.TrimSpace(ctrlCharsRe.ReplaceAllString(raw, " "))
	runes := []rune(cleaned)
	if len(runes) > 48 {
		cleaned = string(runes[:48])
	}
	if cleaned == "" {
		return DefaultConsoleTitle
	}
	return cleaned
}

// UpgradeError carries a structured machine-readable code matching honk_updater.py.
type UpgradeError struct {
	Code string
	Err  error
}

func (e *UpgradeError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Code, e.Err)
	}
	return e.Code
}

func (e *UpgradeError) Unwrap() error { return e.Err }

// Config configures the built-in updater & ui-meta handler.
type Config struct {
	Upstream           string
	DataDir            string
	HonkBin            string
	ServiceName        string
	Verifier           *auth.Verifier
	HTTPClient         *http.Client
	ReleasesAPI        string
	GeodataSources     map[string]GeodataSource
	Arch               string
	HealthWaitTimeout  time.Duration
	HealthPollInterval time.Duration
	RunBinaryVersion   func(ctx context.Context, binPath string) (string, error)
	RestartService     func(ctx context.Context, unit string) error
}

// Handler serves /sys/updater/* endpoints.
type Handler struct {
	cfg             Config
	managedByBundle bool
	client          *http.Client
	downloadClient  *http.Client
	geodataSources  map[string]GeodataSource
	arch            string
	healthTimeout   time.Duration
	healthInterval  time.Duration
	runBinVersion   func(ctx context.Context, binPath string) (string, error)
	restartService  func(ctx context.Context, unit string) error

	uiMetaMu    sync.Mutex
	upgradeLock chan struct{}
}

// New constructs a new updater Handler.
func New(cfg Config) *Handler {
	cfg.Upstream = strings.TrimRight(strings.TrimSpace(cfg.Upstream), "/")
	if strings.TrimSpace(cfg.DataDir) == "" {
		cfg.DataDir = DefaultDataDir
	}
	if strings.TrimSpace(cfg.HonkBin) == "" {
		cfg.HonkBin = DefaultHonkBin
	}
	if strings.TrimSpace(cfg.ServiceName) == "" {
		cfg.ServiceName = DefaultServiceName
	}
	explicitReleasesAPI := strings.TrimSpace(cfg.ReleasesAPI)
	if explicitReleasesAPI == "" {
		explicitReleasesAPI = strings.TrimSpace(os.Getenv("HONK_RELEASES_API"))
	}
	managedByBundle := explicitReleasesAPI == ""
	if managedByBundle {
		cfg.ReleasesAPI = DefaultReleasesAPI
	} else {
		cfg.ReleasesAPI = explicitReleasesAPI
	}
	if cfg.Verifier == nil {
		cfg.Verifier = auth.NewVerifier(cfg.Upstream, 10*time.Second)
	}

	client := cfg.HTTPClient
	if client == nil {
		client = ghproxy.NewFallbackHTTPClient(12 * time.Second)
	}
	dlClient := cfg.HTTPClient
	if dlClient == nil {
		dlClient = ghproxy.NewFallbackHTTPClient(180 * time.Second)
	}

	geoSources := cfg.GeodataSources
	if geoSources == nil {
		geoSources = DefaultGeodataSources()
	}

	arch := strings.TrimSpace(cfg.Arch)
	if arch == "" {
		arch = DetectArch()
	}

	healthTimeout := cfg.HealthWaitTimeout
	if healthTimeout <= 0 {
		healthTimeout = 25 * time.Second
	}
	healthInterval := cfg.HealthPollInterval
	if healthInterval <= 0 {
		healthInterval = 500 * time.Millisecond
	}

	runBinVer := cfg.RunBinaryVersion
	if runBinVer == nil {
		runBinVer = defaultRunBinaryVersion
	}
	restartSvc := cfg.RestartService
	if restartSvc == nil {
		restartSvc = defaultRestartService
	}

	return &Handler{
		cfg:             cfg,
		managedByBundle: managedByBundle,
		client:          client,
		downloadClient:  dlClient,
		geodataSources:  geoSources,
		arch:            arch,
		healthTimeout:   healthTimeout,
		healthInterval:  healthInterval,
		runBinVersion:   runBinVer,
		restartService:  restartSvc,
		upgradeLock:     make(chan struct{}, 1),
	}
}

// Register mounts /sys/updater/* routes onto mux.
func (h *Handler) Register(mux *http.ServeMux) {
	protect := h.cfg.Verifier.Middleware

	mux.HandleFunc("/sys/updater/healthz", h.handleHealthz)
	mux.HandleFunc("/sys/updater/ui-meta", h.handleUIMeta)
	mux.Handle("/sys/updater/check", protect(http.HandlerFunc(h.handleCheck)))
	mux.Handle("/sys/updater/upgrade", protect(http.HandlerFunc(h.handleUpgrade)))
}

func defaultRunBinaryVersion(ctx context.Context, binPath string) (string, error) {
	tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, binPath, "--version")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func defaultRestartService(ctx context.Context, unit string) error {
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !strings.HasSuffix(unit, ".service") {
		unit += ".service"
	}
	cmd := exec.CommandContext(tctx, "systemctl", "restart", unit)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl restart %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (h *Handler) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) uiMetaPath() string {
	return filepath.Join(h.cfg.DataDir, "ui-meta.json")
}

func (h *Handler) uiIndexPath() string {
	return filepath.Join(h.cfg.DataDir, "ui", "index.html")
}

// ReadUIMeta returns {"console_title": "..."} from <DataDir>/ui-meta.json or default.
func (h *Handler) ReadUIMeta() map[string]string {
	data, err := os.ReadFile(h.uiMetaPath())
	if err == nil {
		var parsed map[string]any
		if json.Unmarshal(data, &parsed) == nil && parsed != nil {
			if raw, ok := parsed["console_title"].(string); ok {
				return map[string]string{"console_title": NormalizeConsoleTitle(raw)}
			}
		}
	}
	return map[string]string{"console_title": DefaultConsoleTitle}
}

// WriteUIMeta persists console_title to <DataDir>/ui-meta.json atomically and
// updates <title> in <DataDir>/ui/index.html if present on disk.
func (h *Handler) WriteUIMeta(consoleTitle string) (map[string]string, error) {
	normalized := NormalizeConsoleTitle(consoleTitle)
	payload := map[string]any{
		"console_title": normalized,
		"updated_at":    time.Now().Unix(),
	}

	h.uiMetaMu.Lock()
	defer h.uiMetaMu.Unlock()

	if err := os.MkdirAll(h.cfg.DataDir, 0o755); err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	tmpMeta := h.uiMetaPath() + ".tmp"
	if err := os.WriteFile(tmpMeta, encoded, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpMeta, h.uiMetaPath()); err != nil {
		_ = os.Remove(tmpMeta)
		return nil, err
	}

	idxPath := h.uiIndexPath()
	if info, err := os.Stat(idxPath); err == nil && !info.IsDir() {
		if srcBytes, err := os.ReadFile(idxPath); err == nil {
			srcHTML := string(srcBytes)
			escaped := html.EscapeString(normalized)
			replaced := false
			updatedHTML := htmlTitleRe.ReplaceAllStringFunc(srcHTML, func(m string) string {
				if replaced {
					return m
				}
				replaced = true
				return "<title>" + escaped + "</title>"
			})
			if replaced && updatedHTML != srcHTML {
				tmpIdx := idxPath + ".tmp"
				if err := os.WriteFile(tmpIdx, []byte(updatedHTML), 0o644); err == nil {
					_ = os.Chmod(tmpIdx, 0o644)
					if err := os.Rename(tmpIdx, idxPath); err != nil {
						_ = os.Remove(tmpIdx)
					}
				}
			}
		}
	}

	return map[string]string{"console_title": normalized}, nil
}

func (h *Handler) handleUIMeta(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, h.ReadUIMeta())
	case http.MethodPost:
		// POST /sys/updater/ui-meta requires authentication.
		h.cfg.Verifier.Middleware(http.HandlerFunc(h.handleUIMetaPost)).ServeHTTP(w, r)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
	}
}

func (h *Handler) handleUIMetaPost(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > maxUIMetaBodyBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "payload_too_large"})
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxUIMetaBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	if len(rawBody) > maxUIMetaBodyBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "payload_too_large"})
		return
	}
	if len(strings.TrimSpace(string(rawBody))) == 0 {
		rawBody = []byte("{}")
	}

	var body map[string]any
	if err := json.Unmarshal(rawBody, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	rawTitle, _ := body["console_title"].(string)
	saved, err := h.WriteUIMeta(rawTitle)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "ui_meta_write_failed", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"console_title": saved["console_title"],
	})
}

func normalizeVersionTag(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "v0.0.0"
	}
	if !strings.HasPrefix(v, "v") && leadingDigitDot.MatchString(v) {
		return "v" + v
	}
	return v
}

func (h *Handler) fetchUpstreamVersion(ctx context.Context, token string) string {
	if h.cfg.Upstream == "" || token == "" {
		return ""
	}
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(vctx, http.MethodGet, h.cfg.Upstream+"/api/v1/version", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := h.client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var payload struct {
		Engine struct {
			Version string `json:"version"`
		} `json:"engine"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.Engine.Version)
}

// LocalBinaryVersion runs `<HonkBin> --version` and extracts a semver tag.
func (h *Handler) LocalBinaryVersion(ctx context.Context) string {
	out, err := h.runBinVersion(ctx, h.cfg.HonkBin)
	if err != nil {
		return ""
	}
	m := verInOutputRe.FindString(out)
	if m == "" {
		return ""
	}
	return normalizeVersionTag(m)
}

// ReleaseInfo summarizes the latest upstream GitHub release compared to current version.
type ReleaseInfo struct {
	Current     string  `json:"current"`
	Latest      string  `json:"latest"`
	HasUpdate   bool    `json:"has_update"`
	PublishedAt *string `json:"published_at"`
	HTMLURL     *string `json:"html_url"`
	AssetName   string  `json:"asset_name"`
	AssetURL    string  `json:"-"`
	SumsURL     string  `json:"-"`
}

// FetchLatestRelease queries GitHub releases for daeuniverse/honk and finds the
// highest valid semver non-draft release.
func (h *Handler) FetchLatestRelease(ctx context.Context, currentVer string) (*ReleaseInfo, error) {
	current := strings.TrimSpace(currentVer)
	if current == "" {
		current = h.LocalBinaryVersion(ctx)
	}
	current = normalizeVersionTag(current)

	rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(rctx, http.MethodGet, h.cfg.ReleasesAPI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", DefaultUserAgent)

	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("github_http_%d", resp.StatusCode)
	}

	var releases []struct {
		TagName     string  `json:"tag_name"`
		Draft       bool    `json:"draft"`
		PublishedAt *string `json:"published_at"`
		HTMLURL     *string `json:"html_url"`
		Assets      []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return nil, err
	}

	type candidate struct {
		sv  *Semver
		idx int
	}
	var candidates []candidate
	for i, rel := range releases {
		if rel.Draft {
			continue
		}
		if sv, ok := ParseSemver(rel.TagName); ok {
			candidates = append(candidates, candidate{sv: sv, idx: i})
		}
	}
	if len(candidates) == 0 {
		return nil, errors.New("no_valid_release_found")
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return CompareSemver(candidates[i].sv, candidates[j].sv) > 0
	})

	bestSV := candidates[0].sv
	bestRel := releases[candidates[0].idx]
	latestTag := strings.TrimSpace(bestRel.TagName)

	curSV, curOK := ParseSemver(current)
	hasUpdate := false
	if latestTag != current {
		hasUpdate = !curOK || CompareSemver(bestSV, curSV) > 0
	}

	expectedName := fmt.Sprintf("honk-core-%s-%s-unknown-linux-gnu-full.tar.gz", latestTag, h.arch)
	assetURL := ""
	sumsURL := ""
	for _, asset := range bestRel.Assets {
		if asset.Name == expectedName {
			assetURL = asset.BrowserDownloadURL
		} else if asset.Name == "SHA256SUMS" {
			sumsURL = asset.BrowserDownloadURL
		}
	}

	return &ReleaseInfo{
		Current:     current,
		Latest:      latestTag,
		HasUpdate:   hasUpdate,
		PublishedAt: bestRel.PublishedAt,
		HTMLURL:     bestRel.HTMLURL,
		AssetName:   expectedName,
		AssetURL:    assetURL,
		SumsURL:     sumsURL,
	}, nil
}

// GeodataAssetStatus holds check status for one geodata file (geoip / geosite).
type GeodataAssetStatus struct {
	Checked      bool    `json:"checked"`
	HasUpdate    bool    `json:"has_update"`
	LocalSHA256  *string `json:"local_sha256"`
	RemoteSHA256 *string `json:"remote_sha256"`
	Error        string  `json:"error,omitempty"`
}

// GeodataStatus summarizes geodata update checks across geoip.dat and geosite.dat.
type GeodataStatus struct {
	Checked   bool                          `json:"checked"`
	HasUpdate bool                          `json:"has_update"`
	Assets    map[string]GeodataAssetStatus `json:"assets"`
}

// SHA256File returns the lowercase hex SHA256 digest of a file.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func (h *Handler) fetchRemoteSHA256(ctx context.Context, rawURL string) (string, error) {
	rctx, cancel := context.WithTimeout(ctx, 16*time.Second)
	defer cancel()

	raw, _, err := ghproxy.FetchBytes(rctx, h.client, rawURL, ghproxy.FetchOptions{
		UserAgent:      DefaultUserAgent,
		MaxBytes:       512,
		AttemptTimeout: 4 * time.Second,
	})
	if err != nil {
		return "", err
	}
	fields := strings.Fields(strings.TrimSpace(string(raw)))
	token := ""
	if len(fields) > 0 {
		token = strings.ToLower(fields[0])
	}
	if !sha256HexRe.MatchString(token) {
		preview := token
		if len(preview) > 16 {
			preview = preview[:16]
		}
		return "", fmt.Errorf("invalid_sha256:%s", preview)
	}
	return token, nil
}

// CheckGeodataUpdate checks local vs remote SHA256 for geoip.dat and geosite.dat in parallel.
func (h *Handler) CheckGeodataUpdate(ctx context.Context) GeodataStatus {
	var mu sync.Mutex
	results := make(map[string]GeodataAssetStatus, len(h.geodataSources))
	var wg sync.WaitGroup

	gctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()

	for kind, spec := range h.geodataSources {
		wg.Add(1)
		go func(k string, s GeodataSource) {
			defer wg.Done()
			localPath := filepath.Join(h.cfg.DataDir, s.Filename)
			var localSHA *string
			if digest, err := SHA256File(localPath); err == nil {
				localSHA = &digest
			}
			remoteSHA, err := h.fetchRemoteSHA256(gctx, s.SHA256URL)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				results[k] = GeodataAssetStatus{
					Checked:      false,
					HasUpdate:    false,
					LocalSHA256:  localSHA,
					RemoteSHA256: nil,
					Error:        err.Error(),
				}
				return
			}
			rCopy := remoteSHA
			hasUpd := localSHA == nil || *localSHA != remoteSHA
			results[k] = GeodataAssetStatus{
				Checked:      true,
				HasUpdate:    hasUpd,
				LocalSHA256:  localSHA,
				RemoteSHA256: &rCopy,
			}
		}(kind, spec)
	}
	wg.Wait()

	checked := false
	hasUpdate := false
	for _, item := range results {
		if item.Checked {
			checked = true
			if item.HasUpdate {
				hasUpdate = true
			}
		}
	}
	return GeodataStatus{
		Checked:   checked,
		HasUpdate: hasUpdate,
		Assets:    results,
	}
}

func (h *Handler) handleCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}

	token := auth.ExtractToken(r)
	ver := h.fetchUpstreamVersion(r.Context(), token)

	if h.managedByBundle {
		geoInfo := h.CheckGeodataUpdate(r.Context())
		if geoInfo.Assets == nil {
			geoInfo.Assets = map[string]GeodataAssetStatus{}
		}
		cur := ver
		if cur == "" {
			cur = h.LocalBinaryVersion(r.Context())
		}
		cur = normalizeVersionTag(cur)
		writeJSON(w, http.StatusOK, map[string]any{
			"status":            "up_to_date",
			"core_checked":      true,
			"managed_by_bundle": true,
			"current":           cur,
			"latest":            cur,
			"has_update":        false,
			"published_at":      nil,
			"html_url":          nil,
			"message":           BundleManagedMessage,
			"geodata":           geoInfo,
		})
		return
	}

	var (
		coreInfo *ReleaseInfo
		coreErr  error
		geoInfo  GeodataStatus
		wg       sync.WaitGroup
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(r.Context(), 14*time.Second)
		defer cancel()
		coreInfo, coreErr = h.FetchLatestRelease(cctx, ver)
	}()
	go func() {
		defer wg.Done()
		geoInfo = h.CheckGeodataUpdate(r.Context())
	}()
	wg.Wait()

	if geoInfo.Assets == nil {
		geoInfo.Assets = map[string]GeodataAssetStatus{}
	}

	if coreErr == nil && coreInfo != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"core_checked": true,
			"current":      coreInfo.Current,
			"latest":       coreInfo.Latest,
			"has_update":   coreInfo.HasUpdate,
			"published_at": coreInfo.PublishedAt,
			"html_url":     coreInfo.HTMLURL,
			"asset_name":   coreInfo.AssetName,
			"geodata":      geoInfo,
		})
		return
	}

	if coreErr == nil {
		coreErr = errors.New("core_check_timeout")
	}

	if geoInfo.Checked {
		cur := ver
		if cur == "" {
			cur = h.LocalBinaryVersion(r.Context())
		}
		cur = normalizeVersionTag(cur)
		writeJSON(w, http.StatusOK, map[string]any{
			"core_checked": false,
			"core_error":   coreErr.Error(),
			"current":      cur,
			"latest":       nil,
			"has_update":   false,
			"geodata":      geoInfo,
		})
		return
	}

	writeJSON(w, http.StatusBadGateway, map[string]any{
		"error":   "check_failed",
		"message": fmt.Sprintf("检查上游版本失败 (%v)", coreErr),
	})
}

func (h *Handler) downloadFile(ctx context.Context, rawURL, destPath string, timeout time.Duration) error {
	candidates := ghproxy.CandidateURLs(rawURL, "", "")
	if len(candidates) == 0 {
		return fmt.Errorf("download %s: empty url", rawURL)
	}

	var lastErr error
	for _, targetURL := range candidates {
		if ctx.Err() != nil {
			if lastErr != nil {
				return lastErr
			}
			return ctx.Err()
		}
		err := h.downloadSingleFile(ctx, targetURL, destPath, timeout)
		if err == nil {
			return nil
		}
		lastErr = err
	}
	return lastErr
}

func (h *Handler) downloadSingleFile(ctx context.Context, targetURL, destPath string, timeout time.Duration) error {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(dctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", DefaultUserAgent)

	resp, err := h.downloadClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("download %s: http %d", targetURL, resp.StatusCode)
	}

	tmpPath := destPath + ".part"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, resp.Body)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}
	return os.Rename(tmpPath, destPath)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dst)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dst)
		return closeErr
	}
	return os.Chmod(dst, mode)
}

func extractTarGzSafe(archivePath, extractDir string) (string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer gzr.Close()

	absRoot, err := filepath.Abs(extractDir)
	if err != nil {
		return "", err
	}
	rootPrefix := absRoot + string(filepath.Separator)

	tr := tar.NewReader(gzr)
	candidateBin := ""

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}

		cleanName := filepath.Clean(hdr.Name)
		if filepath.IsAbs(cleanName) || strings.HasPrefix(cleanName, "..") {
			return "", &UpgradeError{Code: "unsafe_archive_path"}
		}
		targetPath := filepath.Join(absRoot, cleanName)
		if targetPath != absRoot && !strings.HasPrefix(targetPath, rootPrefix) {
			return "", &UpgradeError{Code: "unsafe_archive_path"}
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0o755); err != nil {
				return "", err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return "", err
			}
			out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o777|0o600)
			if err != nil {
				return "", err
			}
			if _, err := io.Copy(out, tr); err != nil {
				_ = out.Close()
				return "", err
			}
			if err := out.Close(); err != nil {
				return "", err
			}
			if filepath.Base(targetPath) == "honk-core" && candidateBin == "" {
				candidateBin = targetPath
			}
		case tar.TypeSymlink, tar.TypeLink:
			return "", &UpgradeError{Code: "unsafe_archive_path"}
		}
	}

	return candidateBin, nil
}

func (h *Handler) waitHonkHealthy(ctx context.Context) bool {
	deadline := time.Now().Add(h.healthTimeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return false
		}
		pctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, h.cfg.Upstream+"/api", nil)
		if err == nil {
			resp, err := h.client.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				cancel()
				if resp.StatusCode == http.StatusOK {
					return true
				}
			} else {
				cancel()
			}
		} else {
			cancel()
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(h.healthInterval):
		}
	}
	return false
}

// PerformUpgrade downloads, verifies SHA256, extracts, sanity-checks, backs up,
// atomically swaps honk-core, restarts systemd, waits for health, and rolls back on failure.
func (h *Handler) PerformUpgrade(ctx context.Context, currentVer string) (map[string]any, error) {
	if h.managedByBundle {
		cur := strings.TrimSpace(currentVer)
		if cur == "" {
			cur = h.LocalBinaryVersion(ctx)
		}
		cur = normalizeVersionTag(cur)
		return map[string]any{
			"status":            "up_to_date",
			"has_update":        false,
			"managed_by_bundle": true,
			"current":           cur,
			"latest":            cur,
			"message":           BundleManagedMessage,
		}, nil
	}

	info, err := h.FetchLatestRelease(ctx, currentVer)
	if err != nil {
		return nil, err
	}
	if !info.HasUpdate {
		return map[string]any{
			"status":       "up_to_date",
			"current":      info.Current,
			"latest":       info.Latest,
			"published_at": info.PublishedAt,
			"message":      fmt.Sprintf("当前内核 %s 已是上游最新版本", info.Current),
		}, nil
	}

	if info.AssetURL == "" || info.SumsURL == "" {
		return nil, &UpgradeError{Code: "release_asset_missing"}
	}

	tag := safeTagCharsRe.ReplaceAllString(info.Latest, "")
	stageDir := filepath.Join(h.cfg.DataDir, "upgrade-"+tag)
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return nil, err
	}

	sumsPath := filepath.Join(stageDir, "SHA256SUMS")
	archivePath := filepath.Join(stageDir, info.AssetName)

	if err := h.downloadFile(ctx, info.SumsURL, sumsPath, 30*time.Second); err != nil {
		return nil, err
	}
	sumsRaw, err := os.ReadFile(sumsPath)
	if err != nil {
		return nil, err
	}

	expectedSHA := ""
	for _, line := range strings.Split(string(sumsRaw), "\n") {
		parts := strings.Fields(strings.TrimSpace(line))
		if len(parts) >= 2 && strings.TrimPrefix(parts[len(parts)-1], "*") == info.AssetName {
			expectedSHA = strings.ToLower(parts[0])
			break
		}
	}
	if expectedSHA == "" {
		return nil, &UpgradeError{Code: "checksum_entry_missing"}
	}

	needDownload := true
	if curSHA, err := SHA256File(archivePath); err == nil && curSHA == expectedSHA {
		needDownload = false
	}
	if needDownload {
		if err := h.downloadFile(ctx, info.AssetURL, archivePath, 180*time.Second); err != nil {
			return nil, err
		}
		actualSHA, err := SHA256File(archivePath)
		if err != nil || actualSHA != expectedSHA {
			_ = os.Remove(archivePath)
			return nil, &UpgradeError{Code: "checksum_mismatch"}
		}
	}

	extractDir, err := os.MkdirTemp(stageDir, "extract-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(extractDir)

	candidateBin, err := extractTarGzSafe(archivePath, extractDir)
	if err != nil {
		return nil, err
	}
	if candidateBin == "" {
		return nil, &UpgradeError{Code: "binary_not_in_archive"}
	}

	if err := os.Chmod(candidateBin, 0o755); err != nil {
		return nil, err
	}
	if _, err := h.runBinVersion(ctx, candidateBin); err != nil {
		return nil, &UpgradeError{Code: "binary_sanity_check_failed", Err: err}
	}

	backupPath := filepath.Join(h.cfg.DataDir, fmt.Sprintf("honk-core.bak-%d", time.Now().Unix()))
	if err := copyFile(h.cfg.HonkBin, backupPath, 0o755); err != nil {
		return nil, err
	}

	tmpTarget := h.cfg.HonkBin + ".new"
	if err := copyFile(candidateBin, tmpTarget, 0o755); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpTarget, h.cfg.HonkBin); err != nil {
		_ = os.Remove(tmpTarget)
		return nil, err
	}

	restartErr := h.restartService(ctx, h.cfg.ServiceName)
	healthy := restartErr == nil && h.waitHonkHealthy(ctx)
	if !healthy {
		// Roll back atomically.
		tmpRB := h.cfg.HonkBin + ".rollback"
		if copyFile(backupPath, tmpRB, 0o755) == nil {
			_ = os.Rename(tmpRB, h.cfg.HonkBin)
		}
		_ = h.restartService(context.Background(), h.cfg.ServiceName)
		return nil, &UpgradeError{Code: "upgrade_rolled_back"}
	}

	return map[string]any{
		"status":   "upgraded",
		"previous": info.Current,
		"version":  info.Latest,
		"message":  fmt.Sprintf("内核已成功升级至 %s", info.Latest),
	}, nil
}

func (h *Handler) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}

	select {
	case h.upgradeLock <- struct{}{}:
		defer func() { <-h.upgradeLock }()
	default:
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   "upgrade_busy",
			"message": "内核升级正在进行中，请勿重复操作",
		})
		return
	}

	token := auth.ExtractToken(r)
	ver := h.fetchUpstreamVersion(r.Context(), token)

	res, err := h.PerformUpgrade(r.Context(), ver)
	if err != nil {
		var uerr *UpgradeError
		if errors.As(err, &uerr) {
			msgMap := map[string]string{
				"upgrade_rolled_back":   "新内核启动自检超时，已自动回滚至原版本",
				"checksum_mismatch":     "安装包 SHA256 校验未通过，已中止升级",
				"release_asset_missing": "上游发布中未找到当前架构安装包",
			}
			msg, ok := msgMap[uerr.Code]
			if !ok {
				msg = "升级失败: " + uerr.Code
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error":   uerr.Code,
				"message": msg,
			})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":   "upgrade_failed",
			"message": "升级过程出现异常，原内核未受影响",
		})
		return
	}

	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
