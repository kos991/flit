package doctor

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"honkd/internal/service"
)

// Options configures where doctor looks for configs, geodata, and systemd service.
type Options struct {
	ConfigDir   string
	DataDir     string
	ServiceName string
}

// InterfaceInfo describes a non-loopback network interface on the host.
type InterfaceInfo struct {
	Name  string   `json:"name"`
	Index int      `json:"index"`
	MTU   int      `json:"mtu"`
	MAC   string   `json:"mac,omitempty"`
	Up    bool     `json:"up"`
	Flags []string `json:"flags"`
	IPv4  []string `json:"ipv4,omitempty"`
	IPv6  []string `json:"ipv6,omitempty"`
}

// Check represents a single diagnostic check item.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok", "warn", "fail"
	Detail string `json:"detail"`
}

// Report contains the full host diagnostic output.
type Report struct {
	Timestamp     time.Time       `json:"timestamp"`
	OK            bool            `json:"ok"`
	Hostname      string          `json:"hostname"`
	OS            string          `json:"os"`
	Arch          string          `json:"arch"`
	KernelVersion string          `json:"kernel_version"`
	BTFAvailable  bool            `json:"btf_available"`
	NFTPath       string          `json:"nft_path,omitempty"`
	SystemctlPath string          `json:"systemctl_path,omitempty"`
	HonkCorePath  string          `json:"honk_core_path,omitempty"`
	ConfigDir     string          `json:"config_dir"`
	DataDir       string          `json:"data_dir"`
	Interfaces    []InterfaceInfo `json:"interfaces"`
	ConfigFiles   map[string]bool `json:"config_files"`
	GeodataFiles  map[string]bool `json:"geodata_files"`
	ServiceStatus service.Status  `json:"service_status"`
	Checks        []Check         `json:"checks"`
}

// Run collects host diagnostics for running honk-core + honkd.
func Run(ctx context.Context, opts Options) Report {
	if strings.TrimSpace(opts.ConfigDir) == "" {
		opts.ConfigDir = "/etc/honk"
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		opts.DataDir = "/var/lib/honk"
	}
	if strings.TrimSpace(opts.ServiceName) == "" {
		opts.ServiceName = "honk-core"
	}

	hostname, _ := os.Hostname()
	kernel := detectKernelVersion(ctx)
	btfOK, btfDetail := checkBTF()
	nftPath, _ := exec.LookPath("nft")
	systemctlPath, _ := exec.LookPath("systemctl")
	honkCorePath := findHonkCore()
	ifaces, _ := ListInterfaces()

	expectedConfigs := []string{
		"config.dae",
		"api.dae",
		filepath.Join("config.d", "10-nodes.dae"),
		filepath.Join("config.d", "20-groups.dae"),
		filepath.Join("config.d", "30-routing.dae"),
		filepath.Join("config.d", "40-dns.dae"),
	}
	configFiles := make(map[string]bool, len(expectedConfigs))
	missingConfigs := 0
	for _, rel := range expectedConfigs {
		key := filepath.ToSlash(rel)
		exists := fileExists(filepath.Join(opts.ConfigDir, rel))
		configFiles[key] = exists
		if !exists {
			missingConfigs++
		}
	}

	expectedGeo := []string{"geoip.dat", "geosite.dat"}
	geoFiles := make(map[string]bool, len(expectedGeo))
	missingGeo := 0
	for _, name := range expectedGeo {
		exists := fileExists(filepath.Join(opts.DataDir, name))
		geoFiles[name] = exists
		if !exists {
			missingGeo++
		}
	}

	svcMgr := service.NewManager(opts.ServiceName)
	svcStatus := svcMgr.Status(ctx)

	var checks []Check

	// OS / Arch check
	osStatus := "ok"
	osDetail := fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS != "linux" {
		osStatus = "warn"
		osDetail += " (honk-core dataplane requires Linux)"
	}
	checks = append(checks, Check{Name: "os_arch", Status: osStatus, Detail: osDetail})

	// Kernel check
	kStatus := "ok"
	if kernel == "" || kernel == "unknown" {
		kStatus = "warn"
	}
	checks = append(checks, Check{Name: "kernel", Status: kStatus, Detail: kernel})

	// BTF check
	btfStatus := "ok"
	if !btfOK {
		if runtime.GOOS == "linux" {
			btfStatus = "fail"
		} else {
			btfStatus = "warn"
		}
	}
	checks = append(checks, Check{Name: "btf", Status: btfStatus, Detail: btfDetail})

	// nft check
	if nftPath != "" {
		checks = append(checks, Check{Name: "nft", Status: "ok", Detail: nftPath})
	} else {
		checks = append(checks, Check{Name: "nft", Status: "warn", Detail: "nft not found in PATH"})
	}

	// systemctl check
	if systemctlPath != "" {
		checks = append(checks, Check{Name: "systemctl", Status: "ok", Detail: systemctlPath})
	} else {
		checks = append(checks, Check{Name: "systemctl", Status: "warn", Detail: "systemctl not found in PATH"})
	}

	// Non-loopback interfaces check
	if len(ifaces) > 0 {
		names := make([]string, 0, len(ifaces))
		for _, iface := range ifaces {
			names = append(names, iface.Name)
		}
		checks = append(checks, Check{
			Name:   "interfaces",
			Status: "ok",
			Detail: fmt.Sprintf("%d non-loopback: %s", len(ifaces), strings.Join(names, ", ")),
		})
	} else {
		checks = append(checks, Check{Name: "interfaces", Status: "warn", Detail: "no non-loopback interfaces detected"})
	}

	// honk-core binary check
	if honkCorePath != "" {
		checks = append(checks, Check{Name: "honk_core", Status: "ok", Detail: honkCorePath})
	} else {
		checks = append(checks, Check{Name: "honk_core", Status: "fail", Detail: "honk-core binary not found"})
	}

	// Config files check
	if missingConfigs == 0 {
		checks = append(checks, Check{Name: "config_files", Status: "ok", Detail: fmt.Sprintf("all %d files present in %s", len(expectedConfigs), opts.ConfigDir)})
	} else {
		checks = append(checks, Check{Name: "config_files", Status: "warn", Detail: fmt.Sprintf("%d/%d files missing in %s", missingConfigs, len(expectedConfigs), opts.ConfigDir)})
	}

	// Geodata check
	if missingGeo == 0 {
		checks = append(checks, Check{Name: "geodata", Status: "ok", Detail: fmt.Sprintf("geoip.dat and geosite.dat present in %s", opts.DataDir)})
	} else {
		checks = append(checks, Check{Name: "geodata", Status: "warn", Detail: fmt.Sprintf("%d/%d geodata files missing in %s", missingGeo, len(expectedGeo), opts.DataDir)})
	}

	// Service status check
	if !svcStatus.Available {
		checks = append(checks, Check{Name: "service", Status: "warn", Detail: fmt.Sprintf("%s: systemctl unavailable", svcStatus.Unit)})
	} else if svcStatus.Active {
		checks = append(checks, Check{Name: "service", Status: "ok", Detail: fmt.Sprintf("%s active (%s, pid=%d)", svcStatus.Unit, svcStatus.SubState, svcStatus.MainPID)})
	} else {
		checks = append(checks, Check{Name: "service", Status: "warn", Detail: fmt.Sprintf("%s state=%s (%s)", svcStatus.Unit, svcStatus.ActiveState, svcStatus.SubState)})
	}

	overallOK := true
	for _, c := range checks {
		if c.Status == "fail" {
			overallOK = false
			break
		}
	}

	return Report{
		Timestamp:     time.Now().UTC(),
		OK:            overallOK,
		Hostname:      hostname,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		KernelVersion: kernel,
		BTFAvailable:  btfOK,
		NFTPath:       nftPath,
		SystemctlPath: systemctlPath,
		HonkCorePath:  honkCorePath,
		ConfigDir:     opts.ConfigDir,
		DataDir:       opts.DataDir,
		Interfaces:    ifaces,
		ConfigFiles:   configFiles,
		GeodataFiles:  geoFiles,
		ServiceStatus: svcStatus,
		Checks:        checks,
	}
}

// ListInterfaces returns all non-loopback network interfaces sorted by index.
func ListInterfaces() ([]InterfaceInfo, error) {
	raw, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	out := make([]InterfaceInfo, 0, len(raw))
	for _, iface := range raw {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		info := InterfaceInfo{
			Name:  iface.Name,
			Index: iface.Index,
			MTU:   iface.MTU,
			MAC:   iface.HardwareAddr.String(),
			Up:    iface.Flags&net.FlagUp != 0,
			Flags: splitFlags(iface.Flags),
		}

		addrs, err := iface.Addrs()
		if err == nil {
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				if ip4 := ipNet.IP.To4(); ip4 != nil {
					info.IPv4 = append(info.IPv4, a.String())
				} else {
					info.IPv6 = append(info.IPv6, a.String())
				}
			}
		}

		out = append(out, info)
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Index < out[j].Index
	})
	return out, nil
}

// DetectPrimaryLANInterface selects a sensible default non-loopback interface name
// (preferring an UP interface with a non-link-local IPv4 address), or returns "eth0".
func DetectPrimaryLANInterface() string {
	ifaces, err := ListInterfaces()
	if err != nil || len(ifaces) == 0 {
		return "eth0"
	}

	// Pass 1: UP non-virtual interface with IPv4
	for _, iface := range ifaces {
		if iface.Up && len(iface.IPv4) > 0 && !isVirtualInterface(iface.Name) {
			return iface.Name
		}
	}
	// Pass 2: Any UP interface with IPv4
	for _, iface := range ifaces {
		if iface.Up && len(iface.IPv4) > 0 {
			return iface.Name
		}
	}
	// Pass 3: Any UP interface
	for _, iface := range ifaces {
		if iface.Up {
			return iface.Name
		}
	}
	return ifaces[0].Name
}

func isVirtualInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"docker", "br-", "veth", "virbr", "wg", "tailscale", "tun", "tap", "kube", "cni", "flannel"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// FormatText formats a diagnostic report as human-readable terminal text.
func (r Report) FormatText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "honkd doctor (%s %s/%s, kernel=%s)\n", r.Hostname, r.OS, r.Arch, r.KernelVersion)
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	for _, c := range r.Checks {
		tag := strings.ToUpper(c.Status)
		fmt.Fprintf(&sb, "[%-4s] %-14s %s\n", tag, c.Name, c.Detail)
	}
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	if r.OK {
		sb.WriteString("Summary: OK\n")
	} else {
		sb.WriteString("Summary: ISSUES DETECTED (see FAIL items above)\n")
	}
	return sb.String()
}

func detectKernelVersion(ctx context.Context) string {
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if v := strings.TrimSpace(string(data)); v != "" {
			return v
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "uname", "-r").Output(); err == nil {
		if v := strings.TrimSpace(string(out)); v != "" {
			return v
		}
	}
	return "unknown"
}

func checkBTF() (bool, string) {
	const btfPath = "/sys/kernel/btf/vmlinux"
	info, err := os.Stat(btfPath)
	if err != nil {
		return false, fmt.Sprintf("%s not found (%v)", btfPath, err)
	}
	if info.IsDir() {
		return false, btfPath + " is a directory"
	}
	f, err := os.Open(btfPath)
	if err != nil {
		return false, fmt.Sprintf("%s unreadable (%v)", btfPath, err)
	}
	_ = f.Close()
	return true, fmt.Sprintf("%s (%d bytes)", btfPath, info.Size())
}

func findHonkCore() string {
	if p, err := exec.LookPath("honk-core"); err == nil {
		return p
	}
	candidates := []string{
		"/usr/local/bin/honk-core",
		"/usr/bin/honk-core",
		"/opt/honk/honk-core",
	}
	for _, c := range candidates {
		if fileExists(c) {
			return c
		}
	}
	return ""
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func splitFlags(f net.Flags) []string {
	s := f.String()
	if s == "" || s == "0" {
		return nil
	}
	return strings.Split(s, "|")
}
