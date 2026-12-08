package network

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	// BackendIfupdown is Debian /etc/network/interfaces + networking.service.
	BackendIfupdown = "ifupdown"
	// BackendSystemdNetworkd is systemd-networkd.
	BackendSystemdNetworkd = "systemd-networkd"
	// BackendNetworkManager is NetworkManager.
	BackendNetworkManager = "networkmanager"
	// BackendNetplan is Ubuntu Netplan.
	BackendNetplan = "netplan"
	// BackendUnknown is returned when no known backend is detected.
	BackendUnknown = "unknown"
)

// BackendInfo describes the detected host network configuration backend.
type BackendInfo struct {
	Backend   string `json:"backend"`
	Supported bool   `json:"supported"`
	Reason    string `json:"reason"`
}

// BackendProbeOptions injects filesystem paths and command probes for DetectBackend.
type BackendProbeOptions struct {
	InterfacesPath     string
	NetplanDir         string
	SystemdNetworkDir  string
	Runner             Runner
	LookPath           func(string) (string, error)
}

// DetectBackend identifies the active network management backend on the host.
// Only Debian ifupdown is supported for write operations in v1.
func DetectBackend(ctx context.Context, opts BackendProbeOptions) BackendInfo {
	ifacesPath := strings.TrimSpace(opts.InterfacesPath)
	if ifacesPath == "" {
		ifacesPath = DefaultInterfacesPath
	}
	netplanDir := strings.TrimSpace(opts.NetplanDir)
	if netplanDir == "" {
		netplanDir = "/etc/netplan"
	}
	networkdDir := strings.TrimSpace(opts.SystemdNetworkDir)
	if networkdDir == "" {
		networkdDir = "/etc/systemd/network"
	}
	run := opts.Runner
	if run == nil {
		run = defaultRunner
	}
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}

	hasSystemctl := false
	if _, err := lookPath("systemctl"); err == nil {
		hasSystemctl = true
	}

	isActive := func(unit string) bool {
		if !hasSystemctl {
			return false
		}
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		out, err := run(qctx, "systemctl", "is-active", unit)
		if err != nil {
			return false
		}
		return strings.TrimSpace(string(out)) == "active"
	}

	hasNetplanFiles := dirHasExt(netplanDir, ".yaml", ".yml")
	hasNetworkdFiles := dirHasExt(networkdDir, ".network")
	hasInterfacesFile := regularFileExists(ifacesPath)

	if isActive("NetworkManager") {
		if hasNetplanFiles {
			return BackendInfo{
				Backend:   BackendNetplan,
				Supported: false,
				Reason:    "当前主机使用 Netplan 管理网络，一期仅支持 Debian ifupdown（/etc/network/interfaces）",
			}
		}
		return BackendInfo{
			Backend:   BackendNetworkManager,
			Supported: false,
			Reason:    "当前主机使用 NetworkManager 管理网络，一期仅支持 Debian ifupdown（/etc/network/interfaces）",
		}
	}

	if isActive("systemd-networkd") {
		if hasNetplanFiles {
			return BackendInfo{
				Backend:   BackendNetplan,
				Supported: false,
				Reason:    "当前主机使用 Netplan 管理网络，一期仅支持 Debian ifupdown（/etc/network/interfaces）",
			}
		}
		return BackendInfo{
			Backend:   BackendSystemdNetworkd,
			Supported: false,
			Reason:    "当前主机使用 systemd-networkd 管理网络，一期仅支持 Debian ifupdown（/etc/network/interfaces）",
		}
	}

	if isActive("networking") && hasInterfacesFile {
		return BackendInfo{
			Backend:   BackendIfupdown,
			Supported: true,
			Reason:    "",
		}
	}

	// Fallback to config-file detection when systemctl is unavailable or services are inactive.
	if hasNetplanFiles {
		return BackendInfo{
			Backend:   BackendNetplan,
			Supported: false,
			Reason:    "当前主机存在 Netplan 配置，一期仅支持 Debian ifupdown（/etc/network/interfaces）",
		}
	}
	if hasNetworkdFiles {
		return BackendInfo{
			Backend:   BackendSystemdNetworkd,
			Supported: false,
			Reason:    "当前主机存在 systemd-networkd 配置，一期仅支持 Debian ifupdown（/etc/network/interfaces）",
		}
	}
	if hasInterfacesFile {
		return BackendInfo{
			Backend:   BackendIfupdown,
			Supported: true,
			Reason:    "",
		}
	}

	return BackendInfo{
		Backend:   BackendUnknown,
		Supported: false,
		Reason:    "未检测到受支持的网络配置后端（一期仅支持 Debian ifupdown /etc/network/interfaces）",
	}
}

func regularFileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func dirHasExt(dir string, exts ...string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		lower := strings.ToLower(filepath.Ext(entry.Name()))
		for _, ext := range exts {
			if lower == ext {
				return true
			}
		}
	}
	return false
}
