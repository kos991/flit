package tune

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const cakeServiceName = "honk-cake"

var cakeQdiscArgs = []string{
	"cake", "unlimited", "besteffort", "dual-srchost", "nonat", "nowash",
	"ack-filter", "no-split-gso", "rtt", "100ms", "noatm", "overhead", "38", "mpu", "84",
}

// CakeStatus describes the runtime state of CAKE qdisc on the target interface.
type CakeStatus struct {
	Supported    bool   `json:"supported"`
	Active       bool   `json:"active"`
	Interface    string `json:"interface,omitempty"`
	ServiceState string `json:"service_state"`
	Detail       string `json:"detail"`
}

// CakeApplyOptions controls applying and persisting the CAKE qdisc.
type CakeApplyOptions struct {
	Interface   string
	DryRun      bool
	SkipSystemd bool
}

// CakeApplyResult summarizes the outcome of ApplyCAKE.
type CakeApplyResult struct {
	Applied   bool       `json:"applied"`
	Skipped   bool       `json:"skipped"`
	Interface string     `json:"interface,omitempty"`
	UnitPath  string     `json:"unit_path,omitempty"`
	Warning   string     `json:"warning,omitempty"`
	Status    CakeStatus `json:"status"`
	Message   string     `json:"message"`
}

type cakeEnv struct {
	goos       string
	run        extrasRunner
	lookPath   func(string) (string, error)
	systemdDir string
	writeFile  func(path string, data []byte, perm uint32) error
}

func defaultCakeEnv() cakeEnv {
	return cakeEnv{
		goos:       runtime.GOOS,
		run:        defaultExtrasRunner,
		lookPath:   exec.LookPath,
		systemdDir: defaultSystemdDir,
		writeFile: func(path string, data []byte, perm uint32) error {
			return writeFileAtomic(path, data, 0o644)
		},
	}
}

func (e cakeEnv) toExtrasEnv() extrasEnv {
	return extrasEnv{
		goos:       e.goos,
		run:        e.run,
		lookPath:   e.lookPath,
		systemdDir: e.systemdDir,
	}
}

// DetectCAKE probes the host for CAKE qdisc status on iface (auto-detected if empty).
func DetectCAKE(ctx context.Context, iface string) CakeStatus {
	return detectCAKEWithEnv(ctx, iface, defaultCakeEnv())
}

func detectCAKEWithEnv(ctx context.Context, iface string, env cakeEnv) CakeStatus {
	if env.goos != "linux" {
		return CakeStatus{
			Supported:    false,
			Active:       false,
			Interface:    iface,
			ServiceState: "unavailable",
			Detail:       "仅支持 Linux 宿主机",
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if strings.TrimSpace(iface) == "" {
		iface = detectDefaultRouteIface(dctx, env)
	}
	svcState := querySystemctlIsActive(dctx, env.toExtrasEnv(), cakeServiceName)

	qdiscActive := false
	if iface != "" {
		if _, err := env.lookPath("tc"); err == nil {
			if out, err := env.run(dctx, "tc", "qdisc", "show", "dev", iface); err == nil {
				if strings.Contains(string(out), "qdisc cake ") {
					qdiscActive = true
				}
			}
		}
	}

	active := qdiscActive || svcState == "active"
	detail := "未启用"
	switch {
	case qdiscActive && svcState == "active":
		detail = fmt.Sprintf("CAKE 已在 %s 生效 · systemd 服务已启用", iface)
	case qdiscActive:
		detail = fmt.Sprintf("CAKE 已在 %s 生效", iface)
	case svcState == "active":
		detail = "systemd 服务运行中"
	}

	return CakeStatus{
		Supported:    qdiscActive,
		Active:       active,
		Interface:    iface,
		ServiceState: svcState,
		Detail:       detail,
	}
}

// ApplyCAKE enables CAKE qdisc on opts.Interface (auto-detected if empty) and
// persists it via honk-cake.service unless SkipSystemd is set.
// If the kernel does not support CAKE, ApplyCAKE degrades gracefully (Skipped=true, err=nil).
func ApplyCAKE(ctx context.Context, opts CakeApplyOptions) (CakeApplyResult, error) {
	return applyCAKEWithEnv(ctx, opts, defaultCakeEnv())
}

func applyCAKEWithEnv(ctx context.Context, opts CakeApplyOptions, env cakeEnv) (CakeApplyResult, error) {
	if env.goos != "linux" {
		st := detectCAKEWithEnv(ctx, opts.Interface, env)
		return CakeApplyResult{
			Skipped:   true,
			Interface: opts.Interface,
			Warning:   "仅支持 Linux 宿主机，跳过 CAKE 队列配置",
			Status:    st,
			Message:   "跳过 CAKE（非 Linux）",
		}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	iface := strings.TrimSpace(opts.Interface)
	if iface == "" {
		iface = detectDefaultRouteIface(ctx, env)
	}
	if iface == "" {
		return CakeApplyResult{
			Skipped: true,
			Warning: "未检测到默认网卡，跳过 CAKE 队列配置",
			Status:  detectCAKEWithEnv(ctx, "", env),
			Message: "跳过 CAKE（未检测到默认网卡）",
		}, nil
	}

	tcBin, err := env.lookPath("tc")
	if err != nil || strings.TrimSpace(tcBin) == "" {
		return CakeApplyResult{
			Skipped:   true,
			Interface: iface,
			Warning:   "未找到 tc 命令，跳过 CAKE 队列配置",
			Status:    detectCAKEWithEnv(ctx, iface, env),
			Message:   "跳过 CAKE（缺少 tc）",
		}, nil
	}

	unitPath := filepath.Join(env.systemdDir, cakeServiceName+".service")
	if opts.DryRun {
		return CakeApplyResult{
			Applied:   false,
			Skipped:   false,
			Interface: iface,
			UnitPath:  unitPath,
			Status:    detectCAKEWithEnv(ctx, iface, env),
			Message:   fmt.Sprintf("[dry-run] 将在 %s 启用 CAKE 队列并写入 %s", iface, unitPath),
		}, nil
	}

	// Best-effort module load; CAKE may already be built into the kernel.
	modprobeBin, modErr := env.lookPath("modprobe")
	if modErr == nil && strings.TrimSpace(modprobeBin) != "" {
		_, _ = env.run(ctx, modprobeBin, "sch_cake")
	}

	tcArgs := append([]string{"qdisc", "replace", "dev", iface, "root"}, cakeQdiscArgs...)
	if out, err := env.run(ctx, tcBin, tcArgs...); err != nil {
		detail := strings.TrimSpace(string(out))
		if detail == "" {
			detail = err.Error()
		}
		return CakeApplyResult{
			Applied:   false,
			Skipped:   true,
			Interface: iface,
			Warning:   fmt.Sprintf("当前内核或网卡 %s 不支持 CAKE qdisc，保留默认 fq 队列 (%s)", iface, detail),
			Status:    detectCAKEWithEnv(ctx, iface, env),
			Message:   fmt.Sprintf("内核不支持 CAKE，已在 %s 保留默认队列", iface),
		}, nil
	}

	var warning string
	if !opts.SkipSystemd {
		unitContent := renderCakeUnit(iface, tcBin, modprobeBin)
		if err := env.writeFile(unitPath, []byte(unitContent), 0o644); err != nil {
			return CakeApplyResult{
				Applied:   true,
				Interface: iface,
				UnitPath:  unitPath,
				Status:    detectCAKEWithEnv(ctx, iface, env),
			}, fmt.Errorf("write %s: %w", unitPath, err)
		}
		extEnv := env.toExtrasEnv()
		if _, err := env.lookPath("systemctl"); err == nil {
			if err := runSystemctlStrict(ctx, extEnv, "daemon-reload"); err != nil {
				warning = fmt.Sprintf("CAKE 已生效，但 systemctl daemon-reload 失败: %v", err)
			} else if err := runSystemctlStrict(ctx, extEnv, "enable", cakeServiceName); err != nil {
				warning = fmt.Sprintf("CAKE 已生效，但启用 %s.service 失败: %v", cakeServiceName, err)
			} else if err := runSystemctlStrict(ctx, extEnv, "restart", cakeServiceName); err != nil {
				warning = fmt.Sprintf("CAKE 已生效，但重启 %s.service 失败: %v", cakeServiceName, err)
			}
		}
	}

	st := detectCAKEWithEnv(ctx, iface, env)
	st.Supported = true
	st.Active = true
	return CakeApplyResult{
		Applied:   true,
		Skipped:   false,
		Interface: iface,
		UnitPath:  unitPath,
		Warning:   warning,
		Status:    st,
		Message:   fmt.Sprintf("已在 %s 启用 CAKE 队列并配置 %s.service 持久化", iface, cakeServiceName),
	}, nil
}

// DisableCAKE disables honk-cake.service and restores default fq qdisc on iface.
func DisableCAKE(ctx context.Context, iface string) ([]string, error) {
	return disableCAKEWithEnv(ctx, iface, defaultCakeEnv())
}

func disableCAKEWithEnv(ctx context.Context, iface string, env cakeEnv) ([]string, error) {
	var warnings []string
	if env.goos != "linux" {
		return warnings, fmt.Errorf("CAKE is only supported on Linux (current OS: %s)", env.goos)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := disableSystemdUnitBestEffort(ctx, env.toExtrasEnv(), cakeServiceName); err != nil {
		return warnings, err
	}
	if strings.TrimSpace(iface) == "" {
		iface = detectDefaultRouteIface(ctx, env)
	}
	if iface != "" {
		if tcBin, err := env.lookPath("tc"); err == nil && tcBin != "" {
			if out, err := env.run(ctx, tcBin, "qdisc", "replace", "dev", iface, "root", "fq"); err != nil {
				warnings = append(warnings, fmt.Sprintf("恢复 %s fq 队列失败: %v (%s)", iface, err, strings.TrimSpace(string(out))))
			}
		}
	}
	return warnings, nil
}

func detectDefaultRouteIface(ctx context.Context, env cakeEnv) string {
	if _, err := env.lookPath("ip"); err != nil {
		return ""
	}
	out, err := env.run(ctx, "ip", "-4", "route", "show", "default")
	if err != nil {
		return ""
	}
	return parseDefaultRouteAttrs(string(out)).Dev
}

func renderCakeUnit(iface, tcBin, modprobeBin string) string {
	var pre string
	if strings.TrimSpace(modprobeBin) != "" {
		pre = fmt.Sprintf("ExecStartPre=-%s sch_cake\n", filepath.ToSlash(modprobeBin))
	}
	return fmt.Sprintf(`[Unit]
Description=Apply CAKE qdisc on %s for smooth high-concurrency traffic
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
%sExecStart=%s qdisc replace dev %s root %s

[Install]
WantedBy=multi-user.target
`, iface, pre, filepath.ToSlash(tcBin), iface, strings.Join(cakeQdiscArgs, " "))
}
