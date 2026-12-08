package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"honkd/internal/service"
)

const (
	// DefaultUpstream is the fallback honk-core API URL.
	DefaultUpstream = "http://127.0.0.1:9527"
	// DefaultUsername is the default administrator username for setup.
	DefaultUsername = "admin"
	// DefaultServiceName is the default systemd service name for honk-core.
	DefaultServiceName = "honk-core"
	// DefaultHonkBin is the default path to the honk-core binary.
	DefaultHonkBin = "/usr/local/bin/honk-core"
	// DefaultDataDir is the default honk-core data directory.
	DefaultDataDir = "/var/lib/honk"
	// DefaultHonkdServicePath is the systemd unit file inspected by DetectUpstream.
	DefaultHonkdServicePath = "/etc/systemd/system/honkd.service"

	// DefaultPasswordLength is the default length for generated passwords.
	DefaultPasswordLength = 16
	// MinPasswordLength is the minimum password length enforced by honk-core.
	MinPasswordLength = 8
	// MaxPasswordLength is the maximum password length enforced by honk-core.
	MaxPasswordLength = 128

	defaultHTTPTimeout = 10 * time.Second
	defaultCmdTimeout  = 30 * time.Second
	maxResponseBytes   = 1 << 20 // 1 MiB

	upperChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lowerChars = "abcdefghijklmnopqrstuvwxyz"
	digitChars = "0123456789"
	allChars   = upperChars + lowerChars + digitChars
)

// ErrAlreadyInitialized is returned by Setup when honk-core reports setup_required == false.
var ErrAlreadyInitialized = errors.New("admin account is already initialized; run 'honkd admin reset' to reset it")

// ErrConfirmRequired is returned by Reset when neither DryRun nor Yes is set.
var ErrConfirmRequired = errors.New("admin reset clears existing administrator credentials; pass --yes to confirm or --dry-run to preview")

// AdminStatus describes the authentication and discovery state of honk-core.
type AdminStatus struct {
	Upstream      string `json:"upstream"`
	APIMajor      int    `json:"api_major"`
	Name          string `json:"name"`
	AuthMode      string `json:"auth_mode"`
	SetupRequired bool   `json:"setup_required"`
	AuthSetupLink string `json:"auth_setup_link,omitempty"`
	AuthLoginLink string `json:"auth_login_link,omitempty"`
}

// FormatText returns a concise human-readable summary of AdminStatus.
func (s *AdminStatus) FormatText() string {
	var sb strings.Builder
	sb.WriteString("honkd admin status\n")
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	fmt.Fprintf(&sb, "Upstream       : %s\n", s.Upstream)
	if s.Name != "" {
		fmt.Fprintf(&sb, "Service        : %s (API v%d)\n", s.Name, s.APIMajor)
	} else {
		fmt.Fprintf(&sb, "API Major      : %d\n", s.APIMajor)
	}
	if s.AuthMode != "" {
		fmt.Fprintf(&sb, "Auth Mode      : %s\n", s.AuthMode)
	}
	if s.SetupRequired {
		sb.WriteString("Admin State    : setup required (not initialized)\n")
	} else {
		sb.WriteString("Admin State    : initialized\n")
	}
	if s.AuthSetupLink != "" {
		fmt.Fprintf(&sb, "Setup Endpoint : %s\n", s.AuthSetupLink)
	}
	if s.AuthLoginLink != "" {
		fmt.Fprintf(&sb, "Login Endpoint : %s\n", s.AuthLoginLink)
	}
	return sb.String()
}

// SetupOptions controls administrator initialization via honk-core's setup API.
type SetupOptions struct {
	Upstream   string
	Username   string
	Password   string
	Generate   bool
	HTTPClient *http.Client
}

// SetupResult reports the outcome of a successful administrator setup.
// Raw bearer tokens are intentionally omitted.
type SetupResult struct {
	Username          string `json:"username"`
	GeneratedPassword string `json:"generated_password,omitempty"`
	ExpiresAt         string `json:"expires_at,omitempty"`
	Upstream          string `json:"upstream"`
}

// FormatText returns a human-readable summary of SetupResult.
func (r *SetupResult) FormatText() string {
	var sb strings.Builder
	sb.WriteString("honkd admin setup\n")
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	fmt.Fprintf(&sb, "Status         : initialized\n")
	fmt.Fprintf(&sb, "Upstream       : %s\n", r.Upstream)
	fmt.Fprintf(&sb, "Username       : %s\n", r.Username)
	if r.GeneratedPassword != "" {
		fmt.Fprintf(&sb, "Password       : %s\n", r.GeneratedPassword)
	}
	if r.ExpiresAt != "" {
		fmt.Fprintf(&sb, "Session Expiry : %s\n", r.ExpiresAt)
	}
	if r.GeneratedPassword != "" {
		sb.WriteString("\nSave the generated password now; it will not be shown again.\n")
	}
	return sb.String()
}

// ServiceController abstracts systemd service management for testability.
// *service.Manager implements this interface directly.
type ServiceController interface {
	Unit() string
	Status(ctx context.Context) service.Status
	Do(ctx context.Context, action string) (service.ActionResult, error)
}

// CmdRunner executes an external command and returns combined stdout/stderr output.
type CmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ResetOptions controls planning and execution of an administrator reset.
type ResetOptions struct {
	ServiceName string            `json:"service_name"`
	HonkBin     string            `json:"honk_bin"`
	DataDir     string            `json:"data_dir"`
	DryRun      bool              `json:"dry_run"`
	Yes         bool              `json:"yes"`
	Start       bool              `json:"start,omitempty"`
	ServiceMgr  ServiceController `json:"-"`
	CmdRunner   CmdRunner         `json:"-"`
}

// ResetStep describes a single operation in an administrator reset plan.
type ResetStep struct {
	Action      string   `json:"action"` // "service_stop", "exec", "service_start"
	Description string   `json:"description"`
	Command     string   `json:"command"`
	Args        []string `json:"args,omitempty"`
}

// ResetPlan contains the resolved parameters and exact commands for an admin reset.
type ResetPlan struct {
	ServiceName      string      `json:"service_name"`
	Unit             string      `json:"unit"`
	HonkBin          string      `json:"honk_bin"`
	DataDir          string      `json:"data_dir"`
	ServiceAvailable bool        `json:"service_available"`
	WasActive        bool        `json:"was_active"`
	StartAfter       bool        `json:"start_after"`
	Steps            []ResetStep `json:"steps"`
	Commands         []string    `json:"commands"`
	Message          string      `json:"message"`
}

// ResetResult reports the outcome of a Reset call (dry-run or applied).
type ResetResult struct {
	DryRun    bool       `json:"dry_run"`
	Executed  bool       `json:"executed"`
	WasActive bool       `json:"was_active"`
	Stopped   bool       `json:"stopped"`
	Started   bool       `json:"started"`
	Plan      *ResetPlan `json:"plan"`
	Outputs   []string   `json:"outputs,omitempty"`
	Message   string     `json:"message"`
}

// FormatText returns a human-readable summary of ResetResult.
func (r *ResetResult) FormatText() string {
	var sb strings.Builder
	mode := "APPLY"
	if r.DryRun {
		mode = "DRY-RUN"
	}
	fmt.Fprintf(&sb, "honkd admin reset [%s]\n", mode)
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	if r.Plan != nil {
		fmt.Fprintf(&sb, "Service        : %s (active=%v)\n", r.Plan.Unit, r.Plan.WasActive)
		fmt.Fprintf(&sb, "Binary         : %s\n", r.Plan.HonkBin)
		fmt.Fprintf(&sb, "Data Dir       : %s\n", r.Plan.DataDir)
		sb.WriteString("\nPlanned commands:\n")
		for i, cmd := range r.Plan.Commands {
			fmt.Fprintf(&sb, "  %d. %s\n", i+1, cmd)
		}
	}
	if len(r.Outputs) > 0 {
		sb.WriteString("\nOutput:\n")
		for _, out := range r.Outputs {
			fmt.Fprintf(&sb, "  %s\n", out)
		}
	}
	if r.Message != "" {
		fmt.Fprintf(&sb, "\n%s\n", r.Message)
	}
	return sb.String()
}

type discoveryResponse struct {
	APIMajor int    `json:"api_major"`
	Name     string `json:"name"`
	Auth     struct {
		Mode          string `json:"mode"`
		SetupRequired bool   `json:"setup_required"`
	} `json:"auth"`
	Links struct {
		AuthSetup string `json:"auth_setup"`
		AuthLogin string `json:"auth_login"`
	} `json:"links"`
}

type setupRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type setupResponse struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
}

type apiErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// Status probes GET <upstream>/api and parses the honk-core discovery metadata.
func Status(ctx context.Context, upstream string, client *http.Client) (*AdminStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	base := normalizeUpstream(upstream)
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api", nil)
	if err != nil {
		return nil, fmt.Errorf("create discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request %s/api: %w", base, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read %s/api response: %w", base, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, formatAPIError(resp.StatusCode, body)
	}

	var disc discoveryResponse
	if err := json.Unmarshal(body, &disc); err != nil {
		return nil, fmt.Errorf("decode %s/api response: %w", base, err)
	}

	return &AdminStatus{
		Upstream:      base,
		APIMajor:      disc.APIMajor,
		Name:          disc.Name,
		AuthMode:      disc.Auth.Mode,
		SetupRequired: disc.Auth.SetupRequired,
		AuthSetupLink: disc.Links.AuthSetup,
		AuthLoginLink: disc.Links.AuthLogin,
	}, nil
}

// GeneratePassword uses crypto/rand to produce a URL- and shell-friendly strong
// password containing uppercase letters, lowercase letters, and digits.
// If length <= 0, DefaultPasswordLength (16) is used.
func GeneratePassword(length int) (string, error) {
	if length <= 0 {
		length = DefaultPasswordLength
	}
	if length < MinPasswordLength || length > MaxPasswordLength {
		return "", fmt.Errorf("password length must be between %d and %d characters (got %d)",
			MinPasswordLength, MaxPasswordLength, length)
	}

	buf := make([]byte, length)
	requiredSets := []string{upperChars, lowerChars, digitChars}
	for i, set := range requiredSets {
		ch, err := randChar(set)
		if err != nil {
			return "", fmt.Errorf("generate password: %w", err)
		}
		buf[i] = ch
	}
	for i := len(requiredSets); i < length; i++ {
		ch, err := randChar(allChars)
		if err != nil {
			return "", fmt.Errorf("generate password: %w", err)
		}
		buf[i] = ch
	}

	// Fisher-Yates shuffle using crypto/rand so class positions are unpredictable.
	for i := length - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", fmt.Errorf("shuffle password: %w", err)
		}
		j := int(n.Int64())
		buf[i], buf[j] = buf[j], buf[i]
	}

	return string(buf), nil
}

// Setup initializes the honk-core administrator account via POST <upstream>/api/v1/auth/setup.
func Setup(ctx context.Context, opts SetupOptions) (*SetupResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	base := normalizeUpstream(opts.Upstream)

	username := DefaultUsername
	if opts.Username != "" {
		username = strings.TrimSpace(opts.Username)
		if username == "" {
			return nil, errors.New("username must not be empty")
		}
	}

	password := opts.Password
	generatedPassword := ""
	if opts.Generate {
		if password != "" {
			return nil, errors.New("cannot specify both password and generate")
		}
		pwd, err := GeneratePassword(DefaultPasswordLength)
		if err != nil {
			return nil, err
		}
		password = pwd
		generatedPassword = pwd
	}

	if len(password) < MinPasswordLength || len(password) > MaxPasswordLength {
		return nil, fmt.Errorf("password length must be between %d and %d characters (got %d)",
			MinPasswordLength, MaxPasswordLength, len(password))
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	status, err := Status(ctx, base, client)
	if err != nil {
		return nil, fmt.Errorf("check admin status: %w", err)
	}
	if !status.SetupRequired {
		return nil, ErrAlreadyInitialized
	}

	setupPath := "/api/v1/auth/setup"
	if strings.HasPrefix(status.AuthSetupLink, "/api/") {
		setupPath = status.AuthSetupLink
	}

	payload, err := json.Marshal(setupRequest{
		Username: username,
		Password: password,
	})
	if err != nil {
		return nil, fmt.Errorf("encode setup request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+setupPath, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create setup request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request %s%s: %w", base, setupPath, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read setup response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, formatAPIError(resp.StatusCode, body)
	}

	var out setupResponse
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("decode setup response: %w", err)
		}
	}

	return &SetupResult{
		Username:          username,
		GeneratedPassword: generatedPassword,
		ExpiresAt:         out.ExpiresAt,
		Upstream:          base,
	}, nil
}

// PlanReset resolves defaults, checks service status (read-only), and returns
// the exact sequence of steps and commands that Reset would perform.
func PlanReset(opts ResetOptions) *ResetPlan {
	opts, mgr := resolveResetDeps(opts)
	st := mgr.Status(context.Background())
	return buildResetPlan(opts, mgr.Unit(), st)
}

// Reset orchestrates stopping honk-core (if active), running
// `<honk-bin> admin reset --data-dir <data-dir>`, and restarting honk-core
// if it was previously active (or if opts.Start is true).
func Reset(ctx context.Context, opts ResetOptions) (*ResetResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	opts, mgr := resolveResetDeps(opts)
	runner := opts.CmdRunner
	if runner == nil {
		runner = defaultCmdRunner
	}

	st := mgr.Status(ctx)
	plan := buildResetPlan(opts, mgr.Unit(), st)

	if opts.DryRun {
		return &ResetResult{
			DryRun:    true,
			Executed:  false,
			WasActive: plan.WasActive,
			Plan:      plan,
			Message:   fmt.Sprintf("dry-run: planned %d step(s) for %s; pass --yes to execute", len(plan.Steps), plan.Unit),
		}, nil
	}

	if !opts.Yes {
		return nil, ErrConfirmRequired
	}

	res := &ResetResult{
		DryRun:    false,
		Executed:  true,
		WasActive: plan.WasActive,
		Plan:      plan,
	}

	// Step 2: stop honk-core if it was active.
	if plan.WasActive {
		stopRes, err := mgr.Do(ctx, "stop")
		if stopRes.Output != "" {
			res.Outputs = append(res.Outputs, stopRes.Output)
		}
		if err != nil {
			return res, fmt.Errorf("stop %s: %w", plan.Unit, err)
		}
		res.Stopped = true
	}

	// Step 3: run `<honk-bin> admin reset --data-dir <data-dir>`.
	out, err := runner(ctx, plan.HonkBin, "admin", "reset", "--data-dir", plan.DataDir)
	if text := strings.TrimSpace(string(out)); text != "" {
		res.Outputs = append(res.Outputs, text)
	}
	if err != nil {
		// Best-effort recovery: restart service if we stopped it so proxy stays online.
		if res.Stopped {
			if startRes, startErr := mgr.Do(ctx, "start"); startErr == nil {
				res.Started = true
				if startRes.Output != "" {
					res.Outputs = append(res.Outputs, startRes.Output)
				}
			} else {
				return res, fmt.Errorf("run %s admin reset: %w (additionally failed to restart %s: %v)",
					plan.HonkBin, err, plan.Unit, startErr)
			}
		}
		return res, fmt.Errorf("run %s admin reset: %w", plan.HonkBin, err)
	}

	// Step 4: start honk-core back up if it was active or --start was requested.
	if plan.StartAfter {
		startRes, err := mgr.Do(ctx, "start")
		if startRes.Output != "" {
			res.Outputs = append(res.Outputs, startRes.Output)
		}
		if err != nil {
			return res, fmt.Errorf("start %s: %w", plan.Unit, err)
		}
		res.Started = true
	}

	if res.Started {
		res.Message = fmt.Sprintf("Admin credentials reset in %s and %s started. Re-initialize via 'honkd admin setup --username admin --generate' or the web UI.",
			plan.DataDir, plan.Unit)
	} else {
		res.Message = fmt.Sprintf("Admin credentials reset in %s. Start %s and initialize via 'honkd admin setup --username admin --generate' or the web UI.",
			plan.DataDir, plan.Unit)
	}
	return res, nil
}

// DetectUpstream resolves the honk-core upstream URL with priority:
// 1. explicit --upstream flag value
// 2. HONKD_UPSTREAM environment variable
// 3. --upstream <url> parsed from /etc/systemd/system/honkd.service (if readable)
// 4. fallback "http://127.0.0.1:9527"
func DetectUpstream(flagVal string) string {
	return DetectUpstreamWithServiceFile(flagVal, DefaultHonkdServicePath)
}

// DetectUpstreamWithServiceFile behaves like DetectUpstream while allowing the
// systemd unit file path to be overridden (primarily for testing).
func DetectUpstreamWithServiceFile(flagVal, serviceFilePath string) string {
	if v := strings.TrimSpace(flagVal); v != "" {
		return normalizeUpstream(v)
	}
	if v := strings.TrimSpace(os.Getenv("HONKD_UPSTREAM")); v != "" {
		return normalizeUpstream(v)
	}
	if serviceFilePath != "" {
		if data, err := os.ReadFile(serviceFilePath); err == nil {
			if parsed := ParseUpstreamFromSystemdUnit(string(data)); parsed != "" {
				return normalizeUpstream(parsed)
			}
		}
	}
	return DefaultUpstream
}

// ParseUpstreamFromSystemdUnit extracts the value of --upstream (or -upstream)
// from ExecStart lines in a systemd unit file.
func ParseUpstreamFromSystemdUnit(content string) string {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "ExecStart" {
			continue
		}
		fields := splitCommandFields(v)
		for i := 0; i < len(fields); i++ {
			tok := fields[i]
			switch {
			case tok == "--upstream" || tok == "-upstream":
				if i+1 < len(fields) && fields[i+1] != "" {
					return fields[i+1]
				}
			case strings.HasPrefix(tok, "--upstream="):
				if val := strings.TrimPrefix(tok, "--upstream="); val != "" {
					return val
				}
			case strings.HasPrefix(tok, "-upstream="):
				if val := strings.TrimPrefix(tok, "-upstream="); val != "" {
					return val
				}
			}
		}
	}
	return ""
}

func resolveResetDeps(opts ResetOptions) (ResetOptions, ServiceController) {
	if strings.TrimSpace(opts.ServiceName) == "" {
		opts.ServiceName = DefaultServiceName
	} else {
		opts.ServiceName = strings.TrimSpace(opts.ServiceName)
	}
	if strings.TrimSpace(opts.HonkBin) == "" {
		opts.HonkBin = DefaultHonkBin
	} else {
		opts.HonkBin = strings.TrimSpace(opts.HonkBin)
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		opts.DataDir = DefaultDataDir
	} else {
		opts.DataDir = strings.TrimSpace(opts.DataDir)
	}

	mgr := opts.ServiceMgr
	if mgr == nil {
		mgr = service.NewManager(opts.ServiceName)
	}
	return opts, mgr
}

func buildResetPlan(opts ResetOptions, unit string, st service.Status) *ResetPlan {
	if unit == "" {
		unit = service.NormalizeUnit(opts.ServiceName)
	}
	wasActive := st.Active
	startAfter := wasActive || opts.Start

	var steps []ResetStep
	var commands []string

	if wasActive {
		steps = append(steps, ResetStep{
			Action:      "service_stop",
			Description: fmt.Sprintf("Stop active service %s", unit),
			Command:     "systemctl",
			Args:        []string{"stop", unit},
		})
		commands = append(commands, fmt.Sprintf("systemctl stop %s", unit))
	}

	resetArgs := []string{"admin", "reset", "--data-dir", opts.DataDir}
	steps = append(steps, ResetStep{
		Action:      "exec",
		Description: fmt.Sprintf("Reset administrator credentials in %s", opts.DataDir),
		Command:     opts.HonkBin,
		Args:        resetArgs,
	})
	commands = append(commands, fmt.Sprintf("%s admin reset --data-dir %s", opts.HonkBin, opts.DataDir))

	if startAfter {
		steps = append(steps, ResetStep{
			Action:      "service_start",
			Description: fmt.Sprintf("Start service %s", unit),
			Command:     "systemctl",
			Args:        []string{"start", unit},
		})
		commands = append(commands, fmt.Sprintf("systemctl start %s", unit))
	}

	msg := fmt.Sprintf("Planned %d step(s) to reset admin credentials in %s.", len(steps), opts.DataDir)
	return &ResetPlan{
		ServiceName:      opts.ServiceName,
		Unit:             unit,
		HonkBin:          opts.HonkBin,
		DataDir:          opts.DataDir,
		ServiceAvailable: st.Available,
		WasActive:        wasActive,
		StartAfter:       startAfter,
		Steps:            steps,
		Commands:         commands,
		Message:          msg,
	}
}

func normalizeUpstream(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return DefaultUpstream
	}
	return strings.TrimRight(u, "/")
}

func randChar(alphabet string) (byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
	if err != nil {
		return 0, err
	}
	return alphabet[n.Int64()], nil
}

func formatAPIError(statusCode int, body []byte) error {
	var env apiErrorEnvelope
	if json.Unmarshal(body, &env) == nil && (env.Error.Code != "" || env.Error.Message != "") {
		if env.Error.Code != "" && env.Error.Message != "" {
			return fmt.Errorf("upstream HTTP %d (%s): %s", statusCode, env.Error.Code, env.Error.Message)
		}
		if env.Error.Message != "" {
			return fmt.Errorf("upstream HTTP %d: %s", statusCode, env.Error.Message)
		}
		return fmt.Errorf("upstream HTTP %d (%s)", statusCode, env.Error.Code)
	}
	text := strings.TrimSpace(string(body))
	if len(text) > 256 {
		text = text[:256] + "..."
	}
	if text != "" {
		return fmt.Errorf("upstream HTTP %d: %s", statusCode, text)
	}
	return fmt.Errorf("upstream HTTP %d", statusCode)
}

func defaultCmdRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, defaultCmdTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(cctx, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

// splitCommandFields splits a systemd ExecStart value into tokens while
// respecting simple single and double quotes.
func splitCommandFields(s string) []string {
	var fields []string
	var cur strings.Builder
	var quote byte
	inToken := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
			inToken = true
		case ' ', '\t', '\r', '\n':
			if inToken {
				fields = append(fields, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}
	if inToken {
		fields = append(fields, cur.String())
	}
	return fields
}
