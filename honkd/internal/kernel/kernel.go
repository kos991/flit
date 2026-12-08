package kernel

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	xanModKeyURL      = "https://dl.xanmod.org/archive.key"
	xanModKeyringPath = "/etc/apt/keyrings/xanmod-archive-keyring.gpg"
	xanModListPath    = "/etc/apt/sources.list.d/xanmod-release.list"
	backportsListPath = "/etc/apt/sources.list.d/honk-backports.list"
)

var (
	psabiV2Flags = []string{"cx16", "lahf_lm", "popcnt", "sse4_1", "sse4_2", "ssse3"}
	psabiV3Flags = []string{"avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "movbe", "xsave"}
	psabiV4Flags = []string{"avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"}
)

// DistroInfo holds parsed Linux distribution metadata from /etc/os-release.
type DistroInfo struct {
	ID              string `json:"id"`
	VersionCodename string `json:"version_codename"`
	PrettyName      string `json:"pretty_name"`
}

// KernelStatus summarizes host kernel, architecture, BTF, and repository status.
type KernelStatus struct {
	OS                   string     `json:"os"`
	Arch                 string     `json:"arch"`
	Distro               DistroInfo `json:"distro"`
	CurrentKernel        string     `json:"current_kernel"`
	BTFAvailable         bool       `json:"btf_available"`
	PSABILevel           string     `json:"psabi_level"`
	XanModRepoConfigured bool       `json:"xanmod_repo_configured"`
	InstalledKernels     []string   `json:"installed_kernels"`
	RecommendedPackage   string     `json:"recommended_package"`
}

// UpgradeOptions controls kernel upgrade planning and execution.
type UpgradeOptions struct {
	Flavor   string `json:"flavor"` // "xanmod" (default on amd64) | "debian-backports"
	Level    string `json:"level"`  // "auto" | "v1" | "v2" | "v3" | "v4"
	Branch   string `json:"branch"` // "main" | "lts" | "edge" (default "main")
	DryRun   bool   `json:"dry_run"`
	Yes      bool   `json:"yes"`
	Reboot   bool   `json:"reboot"`
	Arch     string `json:"-"` // optional override for testing (defaults to runtime.GOARCH)
	Codename string `json:"-"` // optional override for testing (defaults to detected distro codename)
	PSABI    string `json:"-"` // optional override for testing (defaults to detected psABI level)
}

// PlanStep describes a single operation in a kernel upgrade plan.
type PlanStep struct {
	Action      string   `json:"action"` // "fetch_gpg_key", "write_file", "exec", "reboot"
	Description string   `json:"description"`
	Command     string   `json:"command,omitempty"`
	Args        []string `json:"args,omitempty"`
	WriteFile   string   `json:"write_file,omitempty"`
	Content     string   `json:"content,omitempty"`
}

// UpgradePlan contains the resolved package and exact steps for a kernel upgrade.
type UpgradePlan struct {
	Flavor         string     `json:"flavor"`
	Branch         string     `json:"branch,omitempty"`
	Level          string     `json:"level,omitempty"`
	Arch           string     `json:"arch"`
	Codename       string     `json:"codename,omitempty"`
	Package        string     `json:"package"`
	Steps          []PlanStep `json:"steps"`
	Commands       []string   `json:"commands"`
	RebootRequired bool       `json:"reboot_required"`
	Message        string     `json:"message"`
}

// UpgradeResult reports the outcome of an Upgrade call (dry-run or applied).
type UpgradeResult struct {
	DryRun         bool         `json:"dry_run"`
	Executed       bool         `json:"executed"`
	Plan           *UpgradePlan `json:"plan"`
	Outputs        []string     `json:"outputs,omitempty"`
	RebootRequired bool         `json:"reboot_required"`
	Rebooted       bool         `json:"rebooted"`
	Message        string       `json:"message"`
}

// ProgressEvent reports real-time progress during UpgradeWithProgress.
type ProgressEvent struct {
	StepIndex  int    `json:"step_index"`
	TotalSteps int    `json:"total_steps"`
	StepAction string `json:"step_action"`
	StepLabel  string `json:"step_label"`
	Percent    int    `json:"percent"`
	LogLine    string `json:"log_line,omitempty"`
}

// Status inspects the current host kernel and package environment.
func Status() KernelStatus {
	arch := runtime.GOARCH
	distro := readOSRelease()
	currentKernel := detectCurrentKernel()
	btf := checkBTFAvailable()

	psabi := ""
	if arch == "amd64" {
		if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
			psabi = DetectPSABILevel(string(data))
		}
	}

	xanmodConfigured := isXanModRepoConfigured()
	installed := listInstalledKernels()
	recommended := recommendPackage(arch, psabi)

	return KernelStatus{
		OS:                   runtime.GOOS,
		Arch:                 arch,
		Distro:               distro,
		CurrentKernel:        currentKernel,
		BTFAvailable:         btf,
		PSABILevel:           psabi,
		XanModRepoConfigured: xanmodConfigured,
		InstalledKernels:     installed,
		RecommendedPackage:   recommended,
	}
}

// ParseOSRelease parses key=value pairs from /etc/os-release content.
func ParseOSRelease(content string) DistroInfo {
	var info DistroInfo
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = unquoteOSReleaseValue(strings.TrimSpace(v))
		switch k {
		case "ID":
			info.ID = v
		case "VERSION_CODENAME":
			info.VersionCodename = v
		case "PRETTY_NAME":
			info.PrettyName = v
		}
	}
	return info
}

func unquoteOSReleaseValue(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
	}
	v = strings.ReplaceAll(v, `\"`, `"`)
	v = strings.ReplaceAll(v, `\\`, `\`)
	return v
}

// DetectPSABILevel determines the x86-64 psABI microarchitecture level
// (v1, v2, v3, or v4) from /proc/cpuinfo content (or raw flags text).
func DetectPSABILevel(cpuinfo string) string {
	var flagSets []map[string]bool
	for _, line := range strings.Split(cpuinfo, "\n") {
		trimmed := strings.TrimSpace(line)
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "flags") {
			set := make(map[string]bool)
			for _, f := range strings.Fields(v) {
				set[strings.ToLower(f)] = true
			}
			flagSets = append(flagSets, set)
		}
	}

	var common map[string]bool
	if len(flagSets) == 0 {
		// Allow raw space-separated flag strings as a convenience.
		common = make(map[string]bool)
		for _, f := range strings.Fields(cpuinfo) {
			common[strings.ToLower(f)] = true
		}
	} else {
		common = make(map[string]bool, len(flagSets[0]))
		for f := range flagSets[0] {
			inAll := true
			for _, other := range flagSets[1:] {
				if !other[f] {
					inAll = false
					break
				}
			}
			if inAll {
				common[f] = true
			}
		}
	}

	if !hasAllFlags(common, psabiV2Flags) {
		return "v1"
	}
	if !hasAllFlags(common, psabiV3Flags) {
		return "v2"
	}
	if !hasAllFlags(common, psabiV4Flags) {
		return "v3"
	}
	return "v4"
}

func hasAllFlags(set map[string]bool, required []string) bool {
	for _, f := range required {
		if !set[f] {
			return false
		}
	}
	return true
}

// PlanUpgrade computes the exact package and upgrade steps without making any changes.
func PlanUpgrade(opts UpgradeOptions) (*UpgradePlan, error) {
	arch := strings.TrimSpace(opts.Arch)
	if arch == "" {
		arch = runtime.GOARCH
	}

	flavor := strings.ToLower(strings.TrimSpace(opts.Flavor))
	if flavor == "" {
		if arch == "amd64" {
			flavor = "xanmod"
		} else {
			flavor = "debian-backports"
		}
	}
	if flavor != "xanmod" && flavor != "debian-backports" {
		return nil, fmt.Errorf("unsupported kernel flavor %q (allowed: xanmod, debian-backports)", flavor)
	}

	switch flavor {
	case "xanmod":
		if arch != "amd64" {
			return nil, fmt.Errorf("xanmod kernel is only supported on amd64 (current arch: %s; use --flavor debian-backports)", arch)
		}
		return planXanMod(opts, arch)
	case "debian-backports":
		return planDebianBackports(opts, arch)
	default:
		return nil, fmt.Errorf("unsupported kernel flavor %q", flavor)
	}
}

func resolveCodename(override string) string {
	codename := strings.TrimSpace(override)
	if codename == "" {
		codename = readOSRelease().VersionCodename
	}
	if codename == "" {
		codename = "bookworm"
	}
	return codename
}

func planXanMod(opts UpgradeOptions, arch string) (*UpgradePlan, error) {
	branch := strings.ToLower(strings.TrimSpace(opts.Branch))
	if branch == "" {
		branch = "main"
	}
	if branch != "main" && branch != "lts" && branch != "edge" {
		return nil, fmt.Errorf("unsupported xanmod branch %q (allowed: main, lts, edge)", branch)
	}

	level := strings.ToLower(strings.TrimSpace(opts.Level))
	if level == "" || level == "auto" {
		detected := strings.ToLower(strings.TrimSpace(opts.PSABI))
		if detected == "" {
			if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
				detected = DetectPSABILevel(string(data))
			}
		}
		if detected == "" {
			detected = "v3"
		}
		level = detected
	}
	if level != "v1" && level != "v2" && level != "v3" && level != "v4" {
		return nil, fmt.Errorf("unsupported x86-64 psABI level %q (allowed: auto, v1, v2, v3, v4)", level)
	}

	var pkg string
	switch branch {
	case "main":
		pkg = "linux-xanmod-x64" + level
	case "lts":
		pkg = "linux-xanmod-lts-x64" + level
	case "edge":
		pkg = "linux-xanmod-edge-x64" + level
	}

	codename := resolveCodename(opts.Codename)
	repoLine := fmt.Sprintf("deb [signed-by=%s] https://deb.xanmod.org %s main\n", xanModKeyringPath, codename)

	steps := []PlanStep{
		{
			Action:      "fetch_gpg_key",
			Description: fmt.Sprintf("Fetch XanMod archive key from %s and dearmor to %s", xanModKeyURL, xanModKeyringPath),
			Command:     "gpg",
			Args:        []string{"--dearmor", "--yes", "-o", xanModKeyringPath},
			WriteFile:   xanModKeyringPath,
		},
		{
			Action:      "write_file",
			Description: fmt.Sprintf("Configure XanMod apt repository in %s", xanModListPath),
			WriteFile:   xanModListPath,
			Content:     repoLine,
		},
		{
			Action:      "exec",
			Description: "Update apt package index",
			Command:     "apt-get",
			Args:        []string{"update"},
		},
		{
			Action:      "exec",
			Description: fmt.Sprintf("Install XanMod kernel package %s", pkg),
			Command:     "apt-get",
			Args:        []string{"install", "-y", pkg},
		},
	}

	commands := []string{
		fmt.Sprintf("curl -fsSL %s | gpg --dearmor --yes -o %s", xanModKeyURL, xanModKeyringPath),
		fmt.Sprintf("printf '%%s' %q > %s", repoLine, xanModListPath),
		"apt-get update",
		fmt.Sprintf("apt-get install -y %s", pkg),
	}

	if opts.Reboot {
		steps = append(steps, PlanStep{
			Action:      "reboot",
			Description: "Reboot host into the newly installed kernel",
			Command:     "reboot",
		})
		commands = append(commands, "reboot")
	}

	msg := fmt.Sprintf("Planned XanMod (%s/%s) kernel package %s; reboot required after install.", branch, level, pkg)
	if opts.Reboot {
		msg = fmt.Sprintf("Planned XanMod (%s/%s) kernel package %s; host will reboot after install.", branch, level, pkg)
	}

	return &UpgradePlan{
		Flavor:         "xanmod",
		Branch:         branch,
		Level:          level,
		Arch:           arch,
		Codename:       codename,
		Package:        pkg,
		Steps:          steps,
		Commands:       commands,
		RebootRequired: true,
		Message:        msg,
	}, nil
}

func planDebianBackports(opts UpgradeOptions, arch string) (*UpgradePlan, error) {
	codename := resolveCodename(opts.Codename)

	pkg := "linux-image-" + arch
	repoLine := fmt.Sprintf("deb http://deb.debian.org/debian %s-backports main\n", codename)

	steps := []PlanStep{
		{
			Action:      "write_file",
			Description: fmt.Sprintf("Configure Debian backports repository in %s", backportsListPath),
			WriteFile:   backportsListPath,
			Content:     repoLine,
		},
		{
			Action:      "exec",
			Description: "Update apt package index",
			Command:     "apt-get",
			Args:        []string{"update"},
		},
		{
			Action:      "exec",
			Description: fmt.Sprintf("Install Debian backports kernel package %s", pkg),
			Command:     "apt-get",
			Args:        []string{"install", "-y", "-t", codename + "-backports", pkg},
		},
	}

	commands := []string{
		fmt.Sprintf("printf '%%s' %q > %s", repoLine, backportsListPath),
		"apt-get update",
		fmt.Sprintf("apt-get install -y -t %s-backports %s", codename, pkg),
	}

	if opts.Reboot {
		steps = append(steps, PlanStep{
			Action:      "reboot",
			Description: "Reboot host into the newly installed kernel",
			Command:     "reboot",
		})
		commands = append(commands, "reboot")
	}

	msg := fmt.Sprintf("Planned Debian backports (%s) kernel package %s; reboot required after install.", codename, pkg)
	if opts.Reboot {
		msg = fmt.Sprintf("Planned Debian backports (%s) kernel package %s; host will reboot after install.", codename, pkg)
	}

	return &UpgradePlan{
		Flavor:         "debian-backports",
		Arch:           arch,
		Codename:       codename,
		Package:        pkg,
		Steps:          steps,
		Commands:       commands,
		RebootRequired: true,
		Message:        msg,
	}, nil
}

// Upgrade plans and optionally executes a kernel upgrade.
// When opts.DryRun is true, no files are written and no commands are executed.
func Upgrade(opts UpgradeOptions) (*UpgradeResult, error) {
	return UpgradeWithProgress(context.Background(), opts, nil)
}

func stepProgressLabel(step PlanStep) string {
	switch step.Action {
	case "fetch_gpg_key":
		return "下载并导入 XanMod GPG 密钥"
	case "write_file":
		switch step.WriteFile {
		case xanModListPath:
			return "写入 XanMod APT 源配置"
		case backportsListPath:
			return "写入 Debian Backports APT 源配置"
		default:
			if step.WriteFile != "" {
				return fmt.Sprintf("写入配置文件 %s", filepath.Base(step.WriteFile))
			}
			return "写入配置文件"
		}
	case "exec":
		if step.Command == "apt-get" && len(step.Args) > 0 {
			switch step.Args[0] {
			case "update":
				return "更新 APT 软件包索引"
			case "install":
				pkg := step.Args[len(step.Args)-1]
				return fmt.Sprintf("下载并安装内核包 %s", pkg)
			}
		}
		if step.Description != "" {
			return step.Description
		}
		return strings.TrimSpace(step.Command + " " + strings.Join(step.Args, " "))
	case "reboot":
		return "重启宿主机以加载新内核"
	default:
		if step.Description != "" {
			return step.Description
		}
		return step.Action
	}
}

// UpgradeWithProgress plans and optionally executes a kernel upgrade while emitting
// real-time ProgressEvent updates (including streamed command output lines).
func UpgradeWithProgress(ctx context.Context, opts UpgradeOptions, onProgress func(ProgressEvent)) (*UpgradeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	plan, err := PlanUpgrade(opts)
	if err != nil {
		return nil, err
	}

	if opts.DryRun {
		return &UpgradeResult{
			DryRun:         true,
			Executed:       false,
			Plan:           plan,
			RebootRequired: true,
			Rebooted:       false,
			Message:        fmt.Sprintf("dry-run: would install %s (%d steps); reboot will be required after installation", plan.Package, len(plan.Steps)),
		}, nil
	}

	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("kernel upgrade execution requires Linux (current OS: %s); use --dry-run to preview steps", runtime.GOOS)
	}

	if !opts.Yes {
		return nil, errors.New("kernel upgrade modifies apt sources and installs a new kernel; pass --yes to confirm or --dry-run to preview")
	}

	res := &UpgradeResult{
		DryRun:         false,
		Executed:       true,
		Plan:           plan,
		RebootRequired: true,
	}

	emit := func(ev ProgressEvent) {
		if onProgress != nil {
			onProgress(ev)
		}
	}

	totalSteps := len(plan.Steps)
	if totalSteps == 0 {
		totalSteps = 1
	}

	for idx, step := range plan.Steps {
		stepNum := idx + 1
		label := stepProgressLabel(step)
		startPct := 5 + (idx*90)/totalSteps
		endPct := 5 + ((idx+1)*90)/totalSteps

		emit(ProgressEvent{
			StepIndex:  stepNum,
			TotalSteps: totalSteps,
			StepAction: step.Action,
			StepLabel:  label,
			Percent:    startPct,
			LogLine:    fmt.Sprintf("==> [%d/%d] %s", stepNum, totalSteps, label),
		})

		switch step.Action {
		case "fetch_gpg_key":
			if err := fetchAndDearmorKey(ctx, xanModKeyURL, step.WriteFile); err != nil {
				return res, err
			}
			line := fmt.Sprintf("wrote keyring %s", step.WriteFile)
			res.Outputs = append(res.Outputs, line)
			emit(ProgressEvent{
				StepIndex:  stepNum,
				TotalSteps: totalSteps,
				StepAction: step.Action,
				StepLabel:  label,
				Percent:    endPct,
				LogLine:    line,
			})
		case "write_file":
			if err := writeFileAtomic(step.WriteFile, []byte(step.Content), 0o644); err != nil {
				return res, err
			}
			line := fmt.Sprintf("wrote %s", step.WriteFile)
			res.Outputs = append(res.Outputs, line)
			emit(ProgressEvent{
				StepIndex:  stepNum,
				TotalSteps: totalSteps,
				StepAction: step.Action,
				StepLabel:  label,
				Percent:    endPct,
				LogLine:    line,
			})
		case "exec":
			lineCount := 0
			span := endPct - startPct - 1
			if span < 0 {
				span = 0
			}
			out, err := runCommandStream(ctx, step.Command, step.Args, func(line string) {
				lineCount++
				bump := lineCount / 6
				if bump > span {
					bump = span
				}
				emit(ProgressEvent{
					StepIndex:  stepNum,
					TotalSteps: totalSteps,
					StepAction: step.Action,
					StepLabel:  label,
					Percent:    startPct + bump,
					LogLine:    line,
				})
			})
			if out != "" {
				res.Outputs = append(res.Outputs, out)
			}
			if err != nil {
				return res, fmt.Errorf("%s %s failed: %w", step.Command, strings.Join(step.Args, " "), err)
			}
			emit(ProgressEvent{
				StepIndex:  stepNum,
				TotalSteps: totalSteps,
				StepAction: step.Action,
				StepLabel:  label,
				Percent:    endPct,
			})
		case "reboot":
			if !opts.Reboot {
				continue
			}
			out, err := runCommandStream(ctx, step.Command, step.Args, func(line string) {
				emit(ProgressEvent{
					StepIndex:  stepNum,
					TotalSteps: totalSteps,
					StepAction: step.Action,
					StepLabel:  label,
					Percent:    startPct,
					LogLine:    line,
				})
			})
			if out != "" {
				res.Outputs = append(res.Outputs, out)
			}
			if err != nil {
				return res, fmt.Errorf("reboot failed: %w", err)
			}
			res.Rebooted = true
			emit(ProgressEvent{
				StepIndex:  stepNum,
				TotalSteps: totalSteps,
				StepAction: step.Action,
				StepLabel:  label,
				Percent:    endPct,
			})
		}
	}

	if res.Rebooted {
		res.Message = fmt.Sprintf("Installed kernel package %s and initiated host reboot.", plan.Package)
	} else {
		res.Message = fmt.Sprintf("Installed kernel package %s. Reboot required to activate the new kernel (run: sudo reboot).", plan.Package)
	}

	emit(ProgressEvent{
		StepIndex:  totalSteps,
		TotalSteps: totalSteps,
		StepAction: "done",
		StepLabel:  "内核升级完成",
		Percent:    100,
		LogLine:    res.Message,
	})
	return res, nil
}

func fetchAndDearmorKey(ctx context.Context, keyURL, destPath string) error {
	if _, err := exec.LookPath("gpg"); err != nil {
		// Best-effort install gnupg and ca-certificates if gpg is missing.
		if _, aptErr := exec.LookPath("apt-get"); aptErr == nil {
			_, _ = runCommand(ctx, "apt-get", "update")
			_, _ = runCommand(ctx, "apt-get", "install", "-y", "gnupg", "ca-certificates")
		}
	}
	if _, err := exec.LookPath("gpg"); err != nil {
		return fmt.Errorf("gpg not found in PATH (install gnupg first): %w", err)
	}

	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, keyURL, nil)
	if err != nil {
		return fmt.Errorf("create key request: %w", err)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", keyURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch %s: unexpected HTTP status %d", keyURL, resp.StatusCode)
	}
	keyData, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return fmt.Errorf("read %s: %w", keyURL, err)
	}

	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(destPath), err)
	}

	cmd := exec.CommandContext(cctx, "gpg", "--dearmor", "--yes", "-o", destPath)
	cmd.Stdin = bytes.NewReader(keyData)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("gpg --dearmor failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".honkd-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, path, err)
	}
	return nil
}

func runCommand(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runCommandStream(ctx context.Context, name string, args []string, onLine func(string)) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return "", fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return "", err
	}

	var (
		mu    sync.Mutex
		lines []string
		wg    sync.WaitGroup
	)
	scanPipe := func(r io.Reader) {
		defer wg.Done()
		scanner := bufio.NewScanner(r)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimRight(scanner.Text(), "\r")
			mu.Lock()
			lines = append(lines, line)
			if onLine != nil {
				onLine(line)
			}
			mu.Unlock()
		}
	}

	wg.Add(2)
	go scanPipe(stdout)
	go scanPipe(stderr)

	wg.Wait()
	waitErr := cmd.Wait()
	return strings.TrimSpace(strings.Join(lines, "\n")), waitErr
}

func readOSRelease() DistroInfo {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return DistroInfo{}
	}
	return ParseOSRelease(string(data))
}

func detectCurrentKernel() string {
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if v := strings.TrimSpace(string(data)); v != "" {
			return v
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "uname", "-r").Output(); err == nil {
		if v := strings.TrimSpace(string(out)); v != "" {
			return v
		}
	}
	return ""
}

func checkBTFAvailable() bool {
	const btfPath = "/sys/kernel/btf/vmlinux"
	info, err := os.Stat(btfPath)
	if err != nil || info.IsDir() {
		return false
	}
	f, err := os.Open(btfPath)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func isXanModRepoConfigured() bool {
	matches, err := filepath.Glob("/etc/apt/sources.list.d/xanmod*")
	return err == nil && len(matches) > 0
}

func listInstalledKernels() []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	if _, err := exec.LookPath("dpkg-query"); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${Status}\t${Package}\t${Version}\n").Output()
	if err != nil {
		return nil
	}
	var kernels []string
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(strings.TrimSpace(line), "\t")
		if len(parts) < 3 {
			continue
		}
		status, pkg, ver := parts[0], parts[1], parts[2]
		if status != "install ok installed" {
			continue
		}
		if strings.HasPrefix(pkg, "linux-image-") || strings.HasPrefix(pkg, "linux-xanmod") {
			kernels = append(kernels, fmt.Sprintf("%s (%s)", pkg, ver))
		}
	}
	sort.Strings(kernels)
	return kernels
}

func recommendPackage(arch, psabi string) string {
	switch arch {
	case "amd64":
		lvl := psabi
		if lvl == "" {
			lvl = "v3"
		}
		return "linux-xanmod-x64" + lvl
	case "arm64":
		return "linux-image-arm64"
	default:
		return "linux-image-" + arch
	}
}

// FormatText returns a human-readable summary of KernelStatus.
func (s KernelStatus) FormatText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "honkd kernel status (%s/%s)\n", s.OS, s.Arch)
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	if s.Distro.PrettyName != "" {
		fmt.Fprintf(&sb, "Distro:          %s (id=%s, codename=%s)\n", s.Distro.PrettyName, s.Distro.ID, s.Distro.VersionCodename)
	} else {
		fmt.Fprintf(&sb, "Distro:          unknown\n")
	}
	k := s.CurrentKernel
	if k == "" {
		k = "unknown"
	}
	fmt.Fprintf(&sb, "Current Kernel:  %s\n", k)
	fmt.Fprintf(&sb, "BTF Available:   %v\n", s.BTFAvailable)
	if s.Arch == "amd64" {
		lvl := s.PSABILevel
		if lvl == "" {
			lvl = "unavailable"
		}
		fmt.Fprintf(&sb, "x86-64 psABI:    %s\n", lvl)
	}
	fmt.Fprintf(&sb, "XanMod Repo:     %v\n", s.XanModRepoConfigured)
	fmt.Fprintf(&sb, "Recommended Pkg: %s\n", s.RecommendedPackage)
	if len(s.InstalledKernels) > 0 {
		fmt.Fprintf(&sb, "Installed (%d):\n", len(s.InstalledKernels))
		for _, item := range s.InstalledKernels {
			fmt.Fprintf(&sb, "  - %s\n", item)
		}
	}
	return sb.String()
}

// FormatText returns a human-readable summary of UpgradeResult.
func (r *UpgradeResult) FormatText() string {
	var sb strings.Builder
	mode := "APPLY"
	if r.DryRun {
		mode = "DRY-RUN"
	}
	fmt.Fprintf(&sb, "honkd kernel upgrade [%s]\n", mode)
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	if r.Plan != nil {
		fmt.Fprintf(&sb, "Flavor:   %s\n", r.Plan.Flavor)
		if r.Plan.Branch != "" {
			fmt.Fprintf(&sb, "Branch:   %s\n", r.Plan.Branch)
		}
		if r.Plan.Level != "" {
			fmt.Fprintf(&sb, "psABI:    %s\n", r.Plan.Level)
		}
		if r.Plan.Codename != "" {
			fmt.Fprintf(&sb, "Codename: %s\n", r.Plan.Codename)
		}
		fmt.Fprintf(&sb, "Package:  %s\n", r.Plan.Package)
		sb.WriteString("Steps:\n")
		for i, cmd := range r.Plan.Commands {
			fmt.Fprintf(&sb, "  %d. %s\n", i+1, cmd)
		}
	}
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	fmt.Fprintf(&sb, "%s\n", r.Message)
	return sb.String()
}
