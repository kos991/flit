package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"honkd/internal/installer"
	"honkd/internal/mosdns"
	"honkd/internal/netbird"
	"honkd/internal/service"
	"honkd/internal/tune"
)

// Runner executes a host command and returns combined stdout/stderr output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Options controls the end-to-end Go-native Debian installation pipeline.
type Options struct {
	DryRun          bool
	LanInterface    string
	Listen          string
	HonkListen      string
	ForceConfig     bool
	ForceBin        bool
	ConfigDir       string
	DataDir         string
	LogDir          string
	LogFile         string
	SystemdDir      string
	HonkBin         string
	HonkdBin        string
	BinDir          string
	SkipPreflight   bool
	SkipApt         bool
	SkipSelfInstall bool
	SkipSystemd     bool
	SkipTune        bool
	SkipExtras      bool
	SkipNetbird     bool
	SkipHealthCheck bool
	HealthTimeout   time.Duration
}

// StepResult records the outcome of a single bootstrap pipeline stage.
type StepResult struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "ok", "skipped", "dry_run", "warn", "failed"
	Detail  string `json:"detail"`
	Elapsed int64  `json:"elapsed_ms,omitempty"`
}

// Result summarizes an entire bootstrap run.
type Result struct {
	DryRun       bool                  `json:"dry_run"`
	LanInterface string                `json:"lan_interface"`
	Listen       string                `json:"listen"`
	HonkListen   string                `json:"honk_listen"`
	Steps        []StepResult          `json:"steps"`
	Installer    *installer.Result     `json:"installer,omitempty"`
	Tune         *tune.ApplyResult     `json:"tune,omitempty"`
	Cake         *tune.CakeApplyResult `json:"cake,omitempty"`
	Healthy      bool                  `json:"healthy"`
	HealthDetail string                `json:"health_detail,omitempty"`
}

// Env holds injectable OS/host dependencies so the full pipeline is unit-testable.
type Env struct {
	GOOS            string
	GetEUID         func() int
	ReadFile        func(string) ([]byte, error)
	Stat            func(string) (os.FileInfo, error)
	Executable      func() (string, error)
	LookPath        func(string) (string, error)
	Run             Runner
	HTTPClient      *http.Client
	Now             func() time.Time
	Sleep           func(time.Duration)
	InstallFiles    func(installer.Options) (*installer.Result, error)
	ApplyTune       func(tune.ApplyOptions) (*tune.ApplyResult, error)
	ApplyExtras     func(context.Context, tune.StackExtrasApplyOptions) (tune.StackExtrasApplyResult, error)
	ApplyCAKE       func(context.Context, tune.CakeApplyOptions) (tune.CakeApplyResult, error)
	InstallNetbird  func(context.Context, Options) (string, error)
	EnableOxiDNS    func(context.Context, Options) (string, error)
	SelfInstallCopy func(src, dst string) error
}

func defaultEnv() Env {
	return Env{
		GOOS:            runtime.GOOS,
		GetEUID:         os.Geteuid,
		ReadFile:        os.ReadFile,
		Stat:            os.Stat,
		Executable:      os.Executable,
		LookPath:        exec.LookPath,
		Run:             defaultRunner,
		HTTPClient:      &http.Client{Timeout: 3 * time.Second},
		Now:             time.Now,
		Sleep:           time.Sleep,
		InstallFiles:    installer.Run,
		ApplyTune:       tune.Apply,
		ApplyExtras:     tune.ApplyStackExtras,
		ApplyCAKE:       tune.ApplyCAKE,
		InstallNetbird:  defaultInstallNetbird,
		EnableOxiDNS:    defaultEnableOxiDNS,
		SelfInstallCopy: copyFileAtomic0755,
	}
}

type noopHonkServiceController struct{}

func (noopHonkServiceController) Do(_ context.Context, _ string) (service.ActionResult, error) {
	return service.ActionResult{}, nil
}

func defaultEnableOxiDNS(ctx context.Context, opts Options) (string, error) {
	binDir := strings.TrimSpace(opts.BinDir)
	if binDir == "" {
		binDir = "/usr/local/bin"
	}
	mgr := mosdns.NewManager(mosdns.ManagerOptions{
		Engine:         mosdns.EngineOxiDNS,
		ConfigDir:      opts.ConfigDir,
		DataDir:        opts.DataDir,
		BinaryPath:     filepath.Join(binDir, "oxidns"),
		SystemdDir:     opts.SystemdDir,
		HonkServiceMgr: noopHonkServiceController{},
	})
	st, err := mgr.Enable(ctx, &mosdns.Config{
		Engine: mosdns.EngineOxiDNS,
		Mode:   mosdns.ModeFrontend,
	})
	if err != nil {
		return "", err
	}
	syncRes, _ := mgr.SyncDualCoreNodes(ctx)
	modeNote := "dual-core zero-leak"
	if syncRes.NodeCount == 0 && !mosdns.HasConfiguredSubscriptions(opts.ConfigDir) {
		modeNote = "zero-node domestic direct"
	}
	return fmt.Sprintf("OxiDNS %s enabled on :53 (%s)", st.Version, modeNote), nil
}

func defaultInstallNetbird(ctx context.Context, opts Options) (string, error) {
	mgr := netbird.NewManager(netbird.ManagerOptions{
		ConfigDir:  opts.ConfigDir,
		DataDir:    opts.DataDir,
		BinDir:     opts.BinDir,
		SystemdDir: opts.SystemdDir,
	})
	res, err := mgr.Install(ctx)
	if err != nil {
		return "", err
	}
	return res.Message, nil
}

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

// Run executes the Debian-focused bootstrap pipeline on the local host.
func Run(ctx context.Context, opts Options) (*Result, error) {
	return RunWithEnv(ctx, opts, defaultEnv())
}

// RunWithEnv executes the bootstrap pipeline using the supplied Env.
func RunWithEnv(ctx context.Context, opts Options, env Env) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	defaults := installer.DefaultOptions()
	if strings.TrimSpace(opts.Listen) == "" {
		opts.Listen = defaults.Listen
	}
	if strings.TrimSpace(opts.HonkListen) == "" {
		opts.HonkListen = defaults.HonkListen
	}
	if strings.TrimSpace(opts.ConfigDir) == "" {
		opts.ConfigDir = defaults.ConfigDir
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		opts.DataDir = defaults.DataDir
	}
	if strings.TrimSpace(opts.SystemdDir) == "" && !opts.SkipSystemd {
		opts.SystemdDir = defaults.SystemdDir
	}
	if strings.TrimSpace(opts.HonkBin) == "" {
		opts.HonkBin = defaults.HonkBin
	}
	if strings.TrimSpace(opts.HonkdBin) == "" {
		opts.HonkdBin = defaults.HonkdBin
	}
	if opts.HealthTimeout <= 0 {
		opts.HealthTimeout = 15 * time.Second
	}
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Sleep == nil {
		env.Sleep = time.Sleep
	}

	res := &Result{
		DryRun:       opts.DryRun,
		LanInterface: opts.LanInterface,
		Listen:       opts.Listen,
		HonkListen:   opts.HonkListen,
	}

	record := func(name string, fn func() (status, detail string, err error)) error {
		start := env.Now()
		st, detail, err := fn()
		elapsed := env.Now().Sub(start).Milliseconds()
		if err != nil {
			if st == "" {
				st = "failed"
			}
			if detail == "" {
				detail = err.Error()
			}
		}
		res.Steps = append(res.Steps, StepResult{
			Name:    name,
			Status:  st,
			Detail:  detail,
			Elapsed: elapsed,
		})
		return err
	}

	// Step 1: Debian + BTF + root preflight gate
	if err := record("preflight", func() (string, string, error) {
		return stepPreflight(opts, env)
	}); err != nil {
		return res, err
	}

	// Step 2: Install missing Debian APT dependencies (skipped if all present)
	if err := record("apt_deps", func() (string, string, error) {
		return stepAptDeps(ctx, opts, env)
	}); err != nil {
		return res, err
	}

	// Step 3: Self-install current binary to opts.HonkdBin if running from another path
	if err := record("self_install", func() (string, string, error) {
		return stepSelfInstall(opts, env)
	}); err != nil {
		return res, err
	}

	// Step 4: Extract embedded bundle assets, config skeletons, and systemd units
	if err := record("install_files", func() (string, string, error) {
		instRes, err := env.InstallFiles(installer.Options{
			DryRun:       opts.DryRun,
			LanInterface: opts.LanInterface,
			Listen:       opts.Listen,
			HonkListen:   opts.HonkListen,
			ForceConfig:  opts.ForceConfig,
			ForceBin:     opts.ForceBin,
			ConfigDir:    opts.ConfigDir,
			DataDir:      opts.DataDir,
			LogDir:       opts.LogDir,
			LogFile:      opts.LogFile,
			SystemdDir:   opts.SystemdDir,
			HonkBin:      opts.HonkBin,
			HonkdBin:     opts.HonkdBin,
			BinDir:       opts.BinDir,
			SkipSystemd:  opts.SkipSystemd,
		})
		res.Installer = instRes
		if instRes != nil && instRes.LanInterface != "" {
			res.LanInterface = instRes.LanInterface
		}
		if err != nil {
			return "failed", err.Error(), err
		}
		if opts.DryRun {
			return "dry_run", fmt.Sprintf("%d file/dir steps planned (lan=%s)", len(instRes.Steps), res.LanInterface), nil
		}
		return "ok", fmt.Sprintf("%d file/dir steps completed (lan=%s)", len(instRes.Steps), res.LanInterface), nil
	}); err != nil {
		return res, err
	}

	// Step 5: Kernel TCP sysctl tuning
	if err := record("sysctl_tune", func() (string, string, error) {
		if opts.SkipTune {
			return "skipped", "skipped by --skip-tune", nil
		}
		if env.GOOS != "linux" {
			return "skipped", fmt.Sprintf("skipped on %s", env.GOOS), nil
		}
		tRes, err := env.ApplyTune(tune.ApplyOptions{
			Profile: tune.ProfileAuto,
			DryRun:  opts.DryRun,
		})
		res.Tune = tRes
		if err != nil {
			return "warn", fmt.Sprintf("default TCP tune skipped: %v", err), nil
		}
		if opts.DryRun {
			return "dry_run", fmt.Sprintf("profile=%s (%d changes planned)", tRes.Profile, len(tRes.Diff)), nil
		}
		return "ok", fmt.Sprintf("profile=%s (%d changes applied)", tRes.Profile, len(tRes.Diff)), nil
	}); err != nil {
		return res, err
	}

	// Step 6: Stack extras (honk-quic-reject + honk-route-tune)
	if err := record("stack_extras", func() (string, string, error) {
		if opts.SkipExtras {
			return "skipped", "skipped by --skip-extras", nil
		}
		if opts.SkipSystemd {
			return "skipped", "skipped by --skip-systemd", nil
		}
		if env.GOOS != "linux" {
			return "skipped", fmt.Sprintf("skipped on %s", env.GOOS), nil
		}
		if opts.DryRun {
			return "dry_run", "would enable honk-quic-reject and honk-route-tune", nil
		}
		t := true
		extRes, err := env.ApplyExtras(ctx, tune.StackExtrasApplyOptions{
			RouteTune:  &t,
			QuicReject: &t,
		})
		if err != nil {
			return "warn", fmt.Sprintf("stack extras partial/failed: %v", err), nil
		}
		return "ok", strings.Join(extRes.Changes, ", "), nil
	}); err != nil {
		return res, err
	}

	// Step 7: CAKE qdisc + honk-cake.service
	if err := record("cake_qdisc", func() (string, string, error) {
		if opts.SkipTune {
			return "skipped", "skipped by --skip-tune", nil
		}
		if env.GOOS != "linux" {
			return "skipped", fmt.Sprintf("skipped on %s", env.GOOS), nil
		}
		cRes, err := env.ApplyCAKE(ctx, tune.CakeApplyOptions{
			Interface:   res.LanInterface,
			DryRun:      opts.DryRun,
			SkipSystemd: opts.SkipSystemd,
		})
		res.Cake = &cRes
		if err != nil {
			return "warn", fmt.Sprintf("CAKE setup warning: %v", err), nil
		}
		if opts.DryRun {
			return "dry_run", cRes.Message, nil
		}
		if cRes.Skipped {
			if cRes.Warning != "" {
				return "warn", cRes.Warning, nil
			}
			return "skipped", cRes.Message, nil
		}
		if cRes.Warning != "" {
			return "warn", cRes.Warning, nil
		}
		return "ok", cRes.Message, nil
	}); err != nil {
		return res, err
	}

	// Step 7.5: Ensure NetBird client binary & netbird.service are installed (bundle -> GitHub -> Debian APT)
	if err := record("netbird", func() (string, string, error) {
		if opts.SkipNetbird {
			return "skipped", "skipped by --skip-netbird", nil
		}
		if env.GOOS != "linux" {
			return "skipped", fmt.Sprintf("skipped on %s", env.GOOS), nil
		}
		if opts.DryRun {
			return "dry_run", "would ensure netbird client binary and netbird.service", nil
		}
		if env.InstallNetbird == nil {
			return "skipped", "netbird installer not configured", nil
		}
		detail, err := env.InstallNetbird(ctx, opts)
		if err != nil {
			return "warn", fmt.Sprintf("netbird setup warning (can retry in Web UI): %v", err), nil
		}
		return "ok", detail, nil
	}); err != nil {
		return res, err
	}

	// Step 7.6: Provision OxiDNS dual-core frontend (:53) + LAN :53 redirect out-of-the-box
	if err := record("oxidns_dualcore", func() (string, string, error) {
		if opts.SkipExtras {
			return "skipped", "skipped by --skip-extras", nil
		}
		if opts.SkipSystemd {
			return "skipped", "skipped by --skip-systemd", nil
		}
		if env.GOOS != "linux" {
			return "skipped", fmt.Sprintf("skipped on %s", env.GOOS), nil
		}
		if opts.DryRun {
			return "dry_run", "would enable OxiDNS dual-core frontend (:53) and LAN DNS redirect", nil
		}
		if env.EnableOxiDNS == nil {
			return "skipped", "oxidns installer not configured", nil
		}
		detail, err := env.EnableOxiDNS(ctx, opts)
		if err != nil {
			return "warn", fmt.Sprintf("oxidns dual-core setup warning (can enable in Web UI): %v", err), nil
		}
		return "ok", detail, nil
	}); err != nil {
		return res, err
	}

	// Step 8: Ordered systemd service reload + restart
	if err := record("services", func() (string, string, error) {
		return stepServices(ctx, opts, env)
	}); err != nil {
		return res, err
	}

	// Step 9: Health verification (/sys/health -> status=ok, upstream_ok=true)
	if err := record("health_check", func() (string, string, error) {
		st, detail, healthy, err := stepHealthCheck(ctx, opts, env)
		res.Healthy = healthy
		res.HealthDetail = detail
		return st, detail, err
	}); err != nil {
		return res, err
	}

	return res, nil
}

// IsDebianFamily parses /etc/os-release content and returns whether the host is
// Debian / Ubuntu / Armbian (or declares ID_LIKE containing debian).
func IsDebianFamily(osRelease string) (bool, string) {
	var id, idLike, pretty string
	for _, raw := range strings.Split(osRelease, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "ID_LIKE":
			idLike = strings.ToLower(v)
		case "PRETTY_NAME":
			pretty = v
		}
	}
	label := pretty
	if label == "" {
		label = id
	}
	if label == "" {
		label = "unknown"
	}
	switch id {
	case "debian", "ubuntu", "armbian":
		return true, label
	}
	for _, tok := range strings.Fields(idLike) {
		if tok == "debian" {
			return true, label
		}
	}
	return false, label
}

func stepPreflight(opts Options, env Env) (string, string, error) {
	if opts.SkipPreflight {
		return "skipped", "skipped by --skip-preflight", nil
	}
	if env.GOOS != "linux" {
		return "skipped", fmt.Sprintf("non-Linux host (%s), skipping Linux preflight", env.GOOS), nil
	}
	if !opts.DryRun && env.GetEUID != nil && env.GetEUID() != 0 {
		return "failed", "", fmt.Errorf("honkd install requires root privileges (run with sudo)")
	}

	rawOS, err := env.ReadFile("/etc/os-release")
	if err != nil {
		return "failed", "", fmt.Errorf("read /etc/os-release: %w", err)
	}
	okDebian, osLabel := IsDebianFamily(string(rawOS))
	if !okDebian {
		return "failed", "", fmt.Errorf("unsupported OS %q: only Debian-family systems (Debian/Ubuntu/Armbian) are supported", osLabel)
	}

	if _, err := env.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return "failed", "", fmt.Errorf("kernel BTF (/sys/kernel/btf/vmlinux) not available: honk-core requires a BTF-enabled Linux kernel (Debian 12/13 or XanMod)")
	}

	if !opts.SkipSystemd {
		if _, err := env.LookPath("systemctl"); err != nil {
			return "failed", "", fmt.Errorf("systemctl not found: systemd is required (use --skip-systemd to bypass)")
		}
	}

	if opts.DryRun {
		return "dry_run", fmt.Sprintf("OS=%s, BTF=ok, systemd=ok", osLabel), nil
	}
	return "ok", fmt.Sprintf("OS=%s, BTF=ok, systemd=ok", osLabel), nil
}

type aptDepSpec struct {
	pkg      string
	cmd      string // checked via LookPath if non-empty
	filePath string // checked via Stat if non-empty
}

var debianDeps = []aptDepSpec{
	{pkg: "ca-certificates", filePath: "/etc/ssl/certs/ca-certificates.crt"},
	{pkg: "curl", cmd: "curl"},
	{pkg: "gnupg", cmd: "gpg"},
	{pkg: "iproute2", cmd: "ip"},
	{pkg: "iproute2", cmd: "tc"},
	{pkg: "nftables", cmd: "nft"},
	{pkg: "procps", cmd: "sysctl"},
	{pkg: "kmod", cmd: "modprobe"},
	{pkg: "ethtool", cmd: "ethtool"},
}

func missingAptPackages(env Env) []string {
	seen := make(map[string]bool)
	var missing []string
	for _, dep := range debianDeps {
		if seen[dep.pkg] {
			continue
		}
		present := false
		if dep.cmd != "" {
			if _, err := env.LookPath(dep.cmd); err == nil {
				present = true
			}
		} else if dep.filePath != "" {
			if _, err := env.Stat(dep.filePath); err == nil {
				present = true
			}
		}
		if !present {
			seen[dep.pkg] = true
			missing = append(missing, dep.pkg)
		}
	}
	return missing
}

func stepAptDeps(ctx context.Context, opts Options, env Env) (string, string, error) {
	if opts.SkipApt {
		return "skipped", "skipped by --skip-apt", nil
	}
	if env.GOOS != "linux" {
		return "skipped", fmt.Sprintf("skipped on %s", env.GOOS), nil
	}

	missing := missingAptPackages(env)
	if len(missing) == 0 {
		return "skipped", "all Debian runtime dependencies already present", nil
	}
	if opts.DryRun {
		return "dry_run", fmt.Sprintf("would install missing apt packages: %s", strings.Join(missing, ", ")), nil
	}
	if _, err := env.LookPath("apt-get"); err != nil {
		return "failed", "", fmt.Errorf("missing packages (%s) and apt-get not found", strings.Join(missing, ", "))
	}

	if out, err := env.Run(ctx, "apt-get", "update", "-qq"); err != nil {
		return "failed", "", fmt.Errorf("apt-get update failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	installArgs := append([]string{"install", "-y", "--no-install-recommends"}, missing...)
	if out, err := env.Run(ctx, "apt-get", installArgs...); err != nil {
		return "failed", "", fmt.Errorf("apt-get install %s failed: %w (%s)", strings.Join(missing, " "), err, strings.TrimSpace(string(out)))
	}
	return "ok", fmt.Sprintf("installed: %s", strings.Join(missing, ", ")), nil
}

func stepSelfInstall(opts Options, env Env) (string, string, error) {
	if opts.SkipSelfInstall {
		return "skipped", "skipped by --skip-self-install", nil
	}
	if env.GOOS != "linux" {
		return "skipped", fmt.Sprintf("skipped on %s", env.GOOS), nil
	}
	if env.Executable == nil {
		return "skipped", "executable path unavailable", nil
	}
	exePath, err := env.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return "skipped", "could not resolve current executable path", nil
	}
	srcClean := filepath.Clean(exePath)
	dstClean := filepath.Clean(opts.HonkdBin)
	if srcClean == dstClean {
		return "skipped", fmt.Sprintf("already running from %s", dstClean), nil
	}
	if opts.DryRun {
		return "dry_run", fmt.Sprintf("would install %s -> %s", srcClean, dstClean), nil
	}
	if err := env.SelfInstallCopy(srcClean, dstClean); err != nil {
		return "failed", "", fmt.Errorf("install honkd binary %s -> %s: %w", srcClean, dstClean, err)
	}
	return "ok", fmt.Sprintf("installed %s -> %s", srcClean, dstClean), nil
}

func stepServices(ctx context.Context, opts Options, env Env) (string, string, error) {
	if opts.SkipSystemd {
		return "skipped", "skipped by --skip-systemd", nil
	}
	if env.GOOS != "linux" {
		return "skipped", fmt.Sprintf("skipped on %s", env.GOOS), nil
	}
	if opts.DryRun {
		return "dry_run", "would daemon-reload and restart honk-quic-reject, honk-route-tune, honk-cake, honk-core, honk-mosdns (if enabled), honkd", nil
	}
	if _, err := env.LookPath("systemctl"); err != nil {
		return "failed", "", fmt.Errorf("systemctl unavailable: %w", err)
	}

	if out, err := env.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return "failed", "", fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	unitExists := func(name string) bool {
		_, err := env.Stat(filepath.Join(opts.SystemdDir, name+".service"))
		return err == nil
	}

	var restarted []string

	// 1. Network foundation units first
	for _, svc := range []string{"honk-quic-reject", "honk-route-tune", "honk-cake"} {
		if !unitExists(svc) {
			continue
		}
		_, _ = env.Run(ctx, "systemctl", "enable", svc)
		if _, err := env.Run(ctx, "systemctl", "restart", svc); err == nil {
			restarted = append(restarted, svc)
		}
	}

	// 2. Dataplane: honk-core
	if out, err := env.Run(ctx, "systemctl", "enable", "honk-core"); err != nil {
		return "failed", "", fmt.Errorf("systemctl enable honk-core: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := env.Run(ctx, "systemctl", "restart", "honk-core"); err != nil {
		return "failed", "", fmt.Errorf("systemctl restart honk-core: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	restarted = append(restarted, "honk-core")

	// 3. OxiDNS dual-core engine + LAN :53 redirect (and retire any legacy honk-mosdns unit)
	if unitExists("honk-mosdns") {
		_, _ = env.Run(ctx, "systemctl", "disable", "--now", "honk-mosdns")
	}
	for _, dnsSvc := range []string{"honk-oxidns", "honk-dns-redirect"} {
		if unitExists(dnsSvc) {
			if _, err := env.Run(ctx, "systemctl", "is-enabled", dnsSvc); err == nil {
				if _, rerr := env.Run(ctx, "systemctl", "restart", dnsSvc); rerr == nil {
					restarted = append(restarted, dnsSvc)
				}
			}
		}
	}

	// 4. Control plane: honkd (last, so it picks up the newly installed binary and running honk-core)
	if out, err := env.Run(ctx, "systemctl", "enable", "honkd"); err != nil {
		return "failed", "", fmt.Errorf("systemctl enable honkd: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := env.Run(ctx, "systemctl", "restart", "honkd"); err != nil {
		return "failed", "", fmt.Errorf("systemctl restart honkd: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	restarted = append(restarted, "honkd")

	return "ok", fmt.Sprintf("restarted: %s", strings.Join(restarted, " -> ")), nil
}

func healthURLFromListen(listen string) string {
	addr := strings.TrimSpace(listen)
	if addr == "" {
		return "http://127.0.0.1:9528/sys/health"
	}
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return strings.TrimRight(addr, "/") + "/sys/health"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	} else if strings.HasPrefix(addr, "0.0.0.0:") {
		addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
	}
	return "http://" + addr + "/sys/health"
}

func stepHealthCheck(ctx context.Context, opts Options, env Env) (string, string, bool, error) {
	if opts.SkipHealthCheck || opts.SkipSystemd {
		return "skipped", "health check skipped", false, nil
	}
	if env.GOOS != "linux" {
		return "skipped", fmt.Sprintf("skipped on %s", env.GOOS), false, nil
	}
	if opts.DryRun {
		return "dry_run", fmt.Sprintf("would poll %s", healthURLFromListen(opts.Listen)), false, nil
	}
	client := env.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}

	url := healthURLFromListen(opts.Listen)
	deadline := env.Now().Add(opts.HealthTimeout)
	var lastErr string

	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "failed", "", false, err
		}
		resp, err := client.Do(req)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var payload struct {
					Status     string `json:"status"`
					UpstreamOK bool   `json:"upstream_ok"`
					Version    string `json:"version"`
				}
				if jerr := json.Unmarshal(body, &payload); jerr == nil && payload.Status == "ok" && payload.UpstreamOK {
					detail := fmt.Sprintf("status=ok, upstream_ok=true, version=%s (%s)", payload.Version, url)
					return "ok", detail, true, nil
				}
				lastErr = fmt.Sprintf("http 200 but not ready: %s", strings.TrimSpace(string(body)))
			} else {
				lastErr = fmt.Sprintf("http %d", resp.StatusCode)
			}
		} else {
			lastErr = err.Error()
		}

		if !env.Now().Before(deadline) {
			return "warn", fmt.Sprintf("health check timed out after %s (%s): %s", opts.HealthTimeout, url, lastErr), false, nil
		}
		if ctx.Err() != nil {
			return "failed", "", false, ctx.Err()
		}
		env.Sleep(500 * time.Millisecond)
	}
}

func copyFileAtomic0755(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".honkd-self-tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// FormatText returns a concise human-readable summary of all bootstrap steps.
func (r *Result) FormatText() string {
	var sb strings.Builder
	mode := "APPLY"
	if r.DryRun {
		mode = "DRY-RUN"
	}
	fmt.Fprintf(&sb, "honkd bootstrap [%s] (lan_interface=%s, listen=%s)\n", mode, r.LanInterface, r.Listen)
	sb.WriteString(strings.Repeat("-", 68) + "\n")
	for _, s := range r.Steps {
		fmt.Fprintf(&sb, "%-14s %-8s %s\n", s.Name, "["+s.Status+"]", s.Detail)
	}
	if r.Installer != nil {
		sb.WriteString("\n")
		sb.WriteString(r.Installer.FormatText())
	}
	if r.Tune != nil {
		sb.WriteString("\n")
		sb.WriteString(r.Tune.FormatText())
	}
	return sb.String()
}
