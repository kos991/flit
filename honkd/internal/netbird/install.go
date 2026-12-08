package netbird

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"honkd/internal/bundle"
	"honkd/internal/ghproxy"
)

const (
	defaultReleaseAPIURL    = "https://api.github.com/repos/netbirdio/netbird/releases/latest"
	maxNetbirdArchiveBytes  = 120 * 1024 * 1024 // 120 MiB
	maxNetbirdBinaryBytes   = 150 * 1024 * 1024 // 150 MiB
	netbirdAPTKeyURL        = "https://pkgs.netbird.io/debian/public.key"
	netbirdAPTKeyringPath   = "/etc/apt/keyrings/netbird-archive-keyring.gpg"
	netbirdAPTSourcesPath   = "/etc/apt/sources.list.d/netbird.list"
	netbirdAPTRepoLine      = "deb [signed-by=/etc/apt/keyrings/netbird-archive-keyring.gpg] https://pkgs.netbird.io/debian/ stable main\n"
	defaultSystemdUnitName  = "netbird.service"
	defaultNetbirdLogFile   = "/var/log/netbird/client.log"
)

// InstallResult summarizes a NetBird installation attempt (from bundle, GitHub release, or Debian APT).
type InstallResult struct {
	OK             bool           `json:"ok"`
	Method         string         `json:"method"` // "existing" | "bundle" | "github" | "apt"
	BinaryPath     string         `json:"binary_path"`
	Version        string         `json:"version,omitempty"`
	ServiceActive  bool           `json:"service_active"`
	Message        string         `json:"message"`
	Status         StatusResponse `json:"status"`
}

// RenderSystemdUnit generates a clean systemd unit file for an embedded/binary-installed netbird client.
func RenderSystemdUnit(binPath, logDir string) string {
	bin := strings.TrimSpace(binPath)
	if bin == "" {
		bin = "/usr/local/bin/netbird"
	}
	logFile := defaultNetbirdLogFile
	if strings.TrimSpace(logDir) != "" {
		logFile = filepath.ToSlash(filepath.Join(logDir, "client.log"))
	}
	return fmt.Sprintf(`[Unit]
Description=NetBird mesh network client
ConditionFileIsExecutable=%s
After=network-online.target
Wants=network-online.target

[Service]
StartLimitInterval=5
StartLimitBurst=10
ExecStart=%s service run --log-level info --daemon-addr unix:///var/run/netbird.sock --log-file %s
Restart=on-failure
RestartSec=5s
Environment=SYSTEMD_UNIT=netbird

[Install]
WantedBy=multi-user.target
`, filepath.ToSlash(bin), filepath.ToSlash(bin), logFile)
}

// Install ensures the NetBird client binary and netbird.service are installed and running.
// Resolution order:
//  1. Existing binary in PATH or BinDir
//  2. Embedded honkd runtime bundle asset (offline, zero network)
//  3. Official GitHub release tarball (with honkd ghproxy mirror fallback)
//  4. Official Debian APT repository fallback (pkgs.netbird.io/debian)
func (m *Manager) Install(ctx context.Context) (InstallResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	var (
		method  string
		binPath string
		errs    []string
	)

	if existing := m.findBinaryPathLocked(); existing != "" {
		method = "existing"
		binPath = existing
	}

	// 1. Offline embedded bundle extraction
	if binPath == "" && m.bundleHasAsset != nil && m.bundleHasAsset(netbirdServiceName) && m.bundleExtract != nil {
		steps, err := m.bundleExtract(netbirdServiceName, bundle.ExtractOptions{
			ForceBin:  true,
			ConfigDir: m.configDir,
			DataDir:   m.dataDir,
			BinDir:    m.binDir,
		})
		if err != nil {
			errs = append(errs, "bundle: "+err.Error())
		} else {
			for _, st := range steps {
				if st.Name == netbirdServiceName && st.Path != "" {
					binPath = st.Path
					break
				}
			}
			if binPath == "" {
				binPath = filepath.Join(m.binDir, netbirdServiceName)
			}
			method = "bundle"
		}
	}

	// 2. Online GitHub Release tarball (with ghproxy mirror fallback)
	if binPath == "" {
		if m.goos != "linux" {
			return InstallResult{}, fmt.Errorf("netbird auto-install is only supported on Linux (current GOOS=%s)", m.goos)
		}
		installedPath, gerr := m.installFromGitHubLocked(ctx)
		if gerr == nil && installedPath != "" {
			binPath = installedPath
			method = "github"
		} else if gerr != nil {
			errs = append(errs, "github: "+gerr.Error())
		}
	}

	// 3. Official Debian APT repository fallback
	if binPath == "" && m.goos == "linux" {
		installedPath, aerr := m.installFromAPTLocked(ctx)
		if aerr == nil && installedPath != "" {
			binPath = installedPath
			method = "apt"
		} else if aerr != nil {
			errs = append(errs, "apt: "+aerr.Error())
		}
	}

	if binPath == "" {
		return InstallResult{}, fmt.Errorf("install netbird failed (%s)", strings.Join(errs, "; "))
	}

	// Ensure log dir, systemd unit (if not already present), and active service
	var warnings []string
	if err := m.ensureServiceLocked(ctx, binPath); err != nil {
		warnings = append(warnings, "配置或启动 netbird.service 失败: "+err.Error())
	}

	st := m.collectStatusLocked(ctx, warnings)
	msg := buildInstallMessage(method, st.Version, st.ServiceActive)
	return InstallResult{
		OK:            st.Installed,
		Method:        method,
		BinaryPath:    binPath,
		Version:       st.Version,
		ServiceActive: st.ServiceActive,
		Message:       msg,
		Status:        st,
	}, nil
}

func buildInstallMessage(method, version string, active bool) string {
	verSuffix := ""
	if strings.TrimSpace(version) != "" {
		verSuffix = " v" + strings.TrimPrefix(strings.TrimSpace(version), "v")
	}
	src := "本地内置包"
	switch method {
	case "existing":
		src = "已安装的客户端"
	case "bundle":
		src = "项目内置离线包"
	case "github":
		src = "官方 Release 二进制"
	case "apt":
		src = "官方 Debian 软件源"
	}
	if active {
		return fmt.Sprintf("NetBird%s 已就绪（来源：%s），服务运行中", verSuffix, src)
	}
	return fmt.Sprintf("NetBird%s 已安装（来源：%s）", verSuffix, src)
}

func (m *Manager) ensureServiceLocked(ctx context.Context, binPath string) error {
	if m.logDir != "" {
		if err := os.MkdirAll(m.logDir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", m.logDir, err)
		}
	}
	unitPath := filepath.Join(m.systemdDir, defaultSystemdUnitName)
	unitCreated := false
	if _, err := os.Stat(unitPath); os.IsNotExist(err) {
		unitContent := RenderSystemdUnit(binPath, m.logDir)
		if werr := writeFileAtomic(unitPath, []byte(unitContent), 0o644); werr != nil {
			return fmt.Errorf("write %s: %w", unitPath, werr)
		}
		unitCreated = true
	}

	if _, err := m.lookPath("systemctl"); err != nil {
		return nil
	}
	if unitCreated {
		if out, err := m.run(ctx, "systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	if !m.serviceActive(ctx, netbirdServiceName) {
		if out, err := m.run(ctx, "systemctl", "enable", "--now", netbirdServiceName); err != nil {
			return fmt.Errorf("systemctl enable --now netbird: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

type githubRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func (m *Manager) installFromGitHubLocked(ctx context.Context) (string, error) {
	arch := normalizeLinuxArch(m.goarch)
	if arch == "" {
		return "", fmt.Errorf("unsupported architecture %q", m.goarch)
	}

	apiURL := m.releaseAPIURL
	if apiURL == "" {
		apiURL = defaultReleaseAPIURL
	}

	client := m.httpClient
	if client == nil {
		client = ghproxy.NewFallbackHTTPClient(60 * time.Second)
	}

	metaBytes, _, err := ghproxy.FetchBytes(ctx, client, apiURL, ghproxy.FetchOptions{
		UserAgent:      "honkd-netbird-installer",
		MaxBytes:       4 * 1024 * 1024,
		AttemptTimeout: 15 * time.Second,
	})
	if err != nil {
		return "", fmt.Errorf("fetch release metadata: %w", err)
	}

	var rel githubRelease
	if err := json.Unmarshal(metaBytes, &rel); err != nil {
		return "", fmt.Errorf("parse release metadata: %w", err)
	}

	suffix := fmt.Sprintf("_linux_%s.tar.gz", arch)
	var downloadURL string
	for _, a := range rel.Assets {
		if strings.HasPrefix(a.Name, "netbird_") && strings.HasSuffix(a.Name, suffix) {
			downloadURL = a.BrowserDownloadURL
			break
		}
	}
	if downloadURL == "" {
		return "", fmt.Errorf("no netbird_%s archive found in release %s", suffix, rel.TagName)
	}

	archiveBytes, _, err := ghproxy.FetchBytes(ctx, client, downloadURL, ghproxy.FetchOptions{
		UserAgent:      "honkd-netbird-installer",
		MaxBytes:       maxNetbirdArchiveBytes,
		AttemptTimeout: 45 * time.Second,
	})
	if err != nil {
		return "", fmt.Errorf("download archive: %w", err)
	}

	binBytes, err := extractNetbirdBinaryFromTarGz(archiveBytes)
	if err != nil {
		return "", err
	}

	destPath := filepath.Join(m.binDir, netbirdServiceName)
	if err := writeFileAtomic(destPath, binBytes, 0o755); err != nil {
		return "", fmt.Errorf("write %s: %w", destPath, err)
	}
	return destPath, nil
}

func (m *Manager) installFromAPTLocked(ctx context.Context) (string, error) {
	if _, err := m.lookPath("apt-get"); err != nil {
		return "", errors.New("apt-get unavailable")
	}
	if _, err := m.lookPath("curl"); err != nil {
		return "", errors.New("curl unavailable")
	}
	if _, err := m.lookPath("gpg"); err != nil {
		return "", errors.New("gpg unavailable")
	}

	if err := os.MkdirAll(filepath.Dir(netbirdAPTKeyringPath), 0o755); err != nil {
		return "", err
	}
	keyCmd := fmt.Sprintf("curl -sSfL %s | gpg --dearmor --yes -o %s", netbirdAPTKeyURL, netbirdAPTKeyringPath)
	if out, err := m.run(ctx, "sh", "-c", keyCmd); err != nil {
		return "", fmt.Errorf("import netbird apt key: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if err := writeFileAtomic(netbirdAPTSourcesPath, []byte(netbirdAPTRepoLine), 0o644); err != nil {
		return "", fmt.Errorf("write %s: %w", netbirdAPTSourcesPath, err)
	}
	if out, err := m.run(ctx, "apt-get", "update", "-qq"); err != nil {
		return "", fmt.Errorf("apt-get update: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := m.run(ctx, "apt-get", "install", "-y", "-qq", "netbird"); err != nil {
		return "", fmt.Errorf("apt-get install netbird: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if p := m.findBinaryPathLocked(); p != "" {
		return p, nil
	}
	return "/usr/bin/netbird", nil
}

func normalizeLinuxArch(goarch string) string {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "amd64", "x86_64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	default:
		return ""
	}
}

func extractNetbirdBinaryFromTarGz(raw []byte) ([]byte, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("open gzip archive: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if filepath.Base(hdr.Name) != "netbird" {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxNetbirdBinaryBytes+1))
		if err != nil {
			return nil, fmt.Errorf("extract netbird binary: %w", err)
		}
		if int64(len(data)) > maxNetbirdBinaryBytes {
			return nil, fmt.Errorf("netbird binary exceeds %d byte safety limit", maxNetbirdBinaryBytes)
		}
		if len(data) == 0 {
			return nil, errors.New("extracted netbird binary is empty")
		}
		return data, nil
	}
	return nil, errors.New("netbird binary not found in archive")
}
