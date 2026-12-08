package network

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"honkd/internal/doctor"
	"honkd/internal/logging"
	"honkd/internal/service"
)

const (
	// DefaultInterfacesPath is the Debian ifupdown interfaces configuration path.
	DefaultInterfacesPath = "/etc/network/interfaces"
	// DefaultConfigDir is the honk-core configuration directory.
	DefaultConfigDir = "/etc/honk"
	// DefaultDataDir is the honkd persistent state directory.
	DefaultDataDir = "/var/lib/honk"
	// DefaultSystemdDir is the systemd unit directory.
	DefaultSystemdDir = "/etc/systemd/system"
	// DefaultHonkServiceName is the honk-core systemd service name.
	DefaultHonkServiceName = "honk-core"
	// DefaultRouteTuneUnit is the systemd unit that tunes default route TCP attributes.
	DefaultRouteTuneUnit = "honk-route-tune.service"
	// DefaultPendingFilename is the persisted pending state file under DataDir.
	DefaultPendingFilename = "network-pending.json"
	// DefaultRollbackAfter is the auto-rollback confirmation window.
	DefaultRollbackAfter = 60 * time.Second
	// DefaultApplyDelay is the delay after returning the HTTP response before switching IP.
	DefaultApplyDelay = 500 * time.Millisecond
	// DefaultUIPort is the default honkd HTTP listen port.
	DefaultUIPort = "9528"
)

var (
	// ErrBackendUnsupported indicates the host network backend is not supported for writes.
	ErrBackendUnsupported = errors.New("network backend is unsupported")
	// ErrNoChange indicates the requested configuration matches the current configuration.
	ErrNoChange = errors.New("network configuration unchanged")
	// ErrNetworkPending indicates a pending network change is already awaiting confirmation.
	ErrNetworkPending = errors.New("network change already pending")
	// ErrNoPending indicates there is no active pending network change.
	ErrNoPending = errors.New("no pending network change")
	// ErrUnauthorized indicates an invalid confirmation nonce.
	ErrUnauthorized = errors.New("invalid confirmation nonce")

	lanIfConfigRe = regexp.MustCompile(`(?m)^\s*lan_interface\s*:\s*['"]?([A-Za-z0-9_.:-]+)['"]?`)
)

// Runner executes an external command and returns combined stdout/stderr output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ServiceController controls a systemd service unit (satisfied by *service.Manager).
type ServiceController interface {
	Do(ctx context.Context, action string) (service.ActionResult, error)
}

// Timer represents a cancellable one-shot timer returned by Clock.AfterFunc.
type Timer interface {
	Stop() bool
}

// Clock abstracts time and timers for deterministic unit testing.
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) Timer
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) AfterFunc(d time.Duration, f func()) Timer {
	return time.AfterFunc(d, f)
}

// AddressGateway holds an IPv4 CIDR address and an IPv4 gateway.
type AddressGateway struct {
	Address string `json:"address"`
	Gateway string `json:"gateway"`
}

// PendingView is the public JSON view of an active pending network switch (never exposes nonce).
type PendingView struct {
	ID           string         `json:"id"`
	Deadline     string         `json:"deadline"`
	RemainingSec int            `json:"remaining_sec"`
	Previous     AddressGateway `json:"previous"`
	Applied      AddressGateway `json:"applied"`
	NewUIURL     string         `json:"new_ui_url"`
}

// Status is returned by GET /sys/network.
type Status struct {
	Backend        string       `json:"backend"`
	Supported      bool         `json:"supported"`
	Reason         string       `json:"reason"`
	Interface      string       `json:"interface"`
	Method         string       `json:"method"`
	Address        string       `json:"address"`
	Gateway        string       `json:"gateway"`
	DNS            []string     `json:"dns"`
	RuntimeAddress string       `json:"runtime_address"`
	RuntimeGateway string       `json:"runtime_gateway"`
	Pending        *PendingView `json:"pending"`
}

// ApplyRequest is the payload for POST /sys/network/apply.
type ApplyRequest struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
	Gateway   string `json:"gateway"`
	DryRun    bool   `json:"dry_run"`
	UIScheme  string `json:"-"`
}

// ApplyResult is returned by POST /sys/network/apply (for both dry_run and live apply).
type ApplyResult struct {
	OK               bool         `json:"ok"`
	DryRun           bool         `json:"dry_run"`
	Interface        string       `json:"interface,omitempty"`
	Before           string       `json:"before,omitempty"`
	After            string       `json:"after,omitempty"`
	Pending          *PendingView `json:"pending,omitempty"`
	ConfirmNonce     string       `json:"confirm_nonce,omitempty"`
	ConfirmURL       string       `json:"confirm_url,omitempty"`
	RollbackAfterSec int          `json:"rollback_after_sec,omitempty"`
}

type pendingState struct {
	ID              string         `json:"id"`
	Interface       string         `json:"interface"`
	CreatedAt       time.Time      `json:"created_at"`
	Deadline        time.Time      `json:"deadline"`
	Previous        AddressGateway `json:"previous"`
	RuntimePrevious AddressGateway `json:"runtime_previous"`
	Applied         AddressGateway `json:"applied"`
	BackupPath      string         `json:"backup_path"`
	NonceSHA256     string         `json:"nonce_sha256"`
	NewUIURL        string         `json:"new_ui_url"`
}

// ManagerOptions configures a network configuration Manager.
type ManagerOptions struct {
	InterfacesPath    string
	NetplanDir        string
	SystemdNetworkDir string
	SystemdDir        string
	ConfigDir         string
	DataDir           string
	HonkServiceName   string
	HonkServiceMgr    ServiceController
	HonkCoreReload    func(context.Context) error
	ListenAddr        string
	UIPort            string
	ApplyDelay        time.Duration // 0 defaults to 500ms; <0 disables delay (0ms)
	RollbackTimeout   time.Duration // <=0 defaults to 60s
	Runner            Runner
	LookPath          func(string) (string, error)
	ListInterfaces    func() ([]doctor.InterfaceInfo, error)
	Clock             Clock
	Logger            *logging.Logger
}

// Manager inspects and safely updates host IPv4 network configuration with
// automatic rollback protection.
type Manager struct {
	mu                sync.Mutex
	interfacesPath    string
	netplanDir        string
	systemdNetworkDir string
	systemdDir        string
	configDir         string
	dataDir           string
	honkServiceName   string
	honkServiceMgr    ServiceController
	honkCoreReload    func(context.Context) error
	uiPort            string
	applyDelay        time.Duration
	rollbackTimeout   time.Duration
	run               Runner
	lookPath          func(string) (string, error)
	listInterfaces    func() ([]doctor.InterfaceInfo, error)
	clock             Clock
	logger            *logging.Logger

	lifecycleCtx   context.Context
	pending        *pendingState
	rollbackTimer  Timer
	applyTimer     *time.Timer
	applyRunning   bool
	applyCancelled bool
	applyDone      chan struct{}
}

// NewManager constructs a Manager with production defaults for omitted options.
func NewManager(opts ManagerOptions) *Manager {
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
	systemdDir := strings.TrimSpace(opts.SystemdDir)
	if systemdDir == "" {
		systemdDir = DefaultSystemdDir
	}
	cfgDir := strings.TrimSpace(opts.ConfigDir)
	if cfgDir == "" {
		cfgDir = DefaultConfigDir
	}
	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		dataDir = DefaultDataDir
	}
	honkSvcName := strings.TrimSpace(opts.HonkServiceName)
	if honkSvcName == "" {
		honkSvcName = DefaultHonkServiceName
	}
	honkMgr := opts.HonkServiceMgr
	if honkMgr == nil && opts.HonkCoreReload == nil {
		honkMgr = service.NewManager(honkSvcName)
	}

	uiPort := strings.TrimSpace(opts.UIPort)
	if uiPort == "" && strings.TrimSpace(opts.ListenAddr) != "" {
		if _, p, err := net.SplitHostPort(strings.TrimSpace(opts.ListenAddr)); err == nil && p != "" {
			uiPort = p
		}
	}
	if uiPort == "" {
		uiPort = DefaultUIPort
	}

	applyDelay := opts.ApplyDelay
	if applyDelay == 0 {
		applyDelay = DefaultApplyDelay
	} else if applyDelay < 0 {
		applyDelay = 0
	}

	rollbackTimeout := opts.RollbackTimeout
	if rollbackTimeout <= 0 {
		rollbackTimeout = DefaultRollbackAfter
	}

	runner := opts.Runner
	lookPath := opts.LookPath
	if lookPath == nil {
		if runner != nil {
			lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
		} else {
			lookPath = exec.LookPath
		}
	}
	if runner == nil {
		runner = defaultRunner
	}

	listIfaces := opts.ListInterfaces
	if listIfaces == nil {
		listIfaces = doctor.ListInterfaces
	}
	clk := opts.Clock
	if clk == nil {
		clk = realClock{}
	}

	return &Manager{
		interfacesPath:    ifacesPath,
		netplanDir:        netplanDir,
		systemdNetworkDir: networkdDir,
		systemdDir:        systemdDir,
		configDir:         cfgDir,
		dataDir:           dataDir,
		honkServiceName:   honkSvcName,
		honkServiceMgr:    honkMgr,
		honkCoreReload:    opts.HonkCoreReload,
		uiPort:            uiPort,
		applyDelay:        applyDelay,
		rollbackTimeout:   rollbackTimeout,
		run:               runner,
		lookPath:          lookPath,
		listInterfaces:    listIfaces,
		clock:             clk,
		logger:            opts.Logger,
		lifecycleCtx:      context.Background(),
	}
}

func (m *Manager) pendingPath() string {
	return filepath.Join(m.dataDir, DefaultPendingFilename)
}

func (m *Manager) logInfo(msg string, args ...any) {
	if m.logger != nil {
		m.logger.Info(msg, args...)
	}
}

func (m *Manager) logWarn(msg string, args ...any) {
	if m.logger != nil {
		m.logger.Warn(msg, args...)
	}
}

func (m *Manager) logError(msg string, args ...any) {
	if m.logger != nil {
		m.logger.Error(msg, args...)
	}
}

func (m *Manager) detectBackend(ctx context.Context) BackendInfo {
	return DetectBackend(ctx, BackendProbeOptions{
		InterfacesPath:    m.interfacesPath,
		NetplanDir:        m.netplanDir,
		SystemdNetworkDir: m.systemdNetworkDir,
		Runner:            m.run,
		LookPath:          m.lookPath,
	})
}

// Status returns current host network configuration, runtime state, and any pending switch.
func (m *Manager) Status(ctx context.Context) Status {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.loadPendingLocked()
	return m.statusLocked(ctx, "")
}

func (m *Manager) statusLocked(ctx context.Context, requestedIface string) Status {
	backend := m.detectBackend(ctx)

	var parsed *InterfacesFile
	if raw, err := os.ReadFile(m.interfacesPath); err == nil {
		parsed, _ = ParseInterfaces(string(raw))
	}

	iface := m.resolveInterfaceLocked(ctx, requestedIface, parsed)
	rtAddr, rtGW := m.probeRuntime(ctx, iface)

	st := Status{
		Backend:        backend.Backend,
		Supported:      backend.Supported,
		Reason:         backend.Reason,
		Interface:      iface,
		Method:         "unknown",
		DNS:            []string{},
		RuntimeAddress: rtAddr,
		RuntimeGateway: rtGW,
	}

	if parsed != nil && iface != "" {
		if stanza, ok := parsed.FindIPv4Stanza(iface); ok {
			if stanza.Method != "" {
				st.Method = stanza.Method
			}
			st.Address = stanza.Address
			st.Gateway = stanza.Gateway
			if len(stanza.DNS) > 0 {
				st.DNS = append([]string(nil), stanza.DNS...)
			}
		}
	}

	if st.Address == "" {
		st.Address = rtAddr
	}
	if st.Gateway == "" {
		st.Gateway = rtGW
	}

	if m.pending != nil {
		st.Pending = m.pending.toView(m.clock.Now())
	}
	return st
}

// Apply validates the requested IPv4 configuration, previews (if dry_run=true), or
// persists a pending switch and applies the network change asynchronously ~500ms after returning.
func (m *Manager) Apply(ctx context.Context, req ApplyRequest) (ApplyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.loadPendingLocked()

	backend := m.detectBackend(ctx)
	if !backend.Supported {
		return ApplyResult{}, fmt.Errorf("%w: %s", ErrBackendUnsupported, backend.Reason)
	}

	var parsed *InterfacesFile
	rawBytes, err := os.ReadFile(m.interfacesPath)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("read %s: %w", m.interfacesPath, err)
	}
	origContent := string(rawBytes)
	parsed, err = ParseInterfaces(origContent)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("parse %s: %w", m.interfacesPath, err)
	}

	iface := strings.TrimSpace(req.Interface)
	if iface == "" {
		iface = m.resolveInterfaceLocked(ctx, "", parsed)
	}
	iface, err = ValidateInterfaceName(iface)
	if err != nil {
		return ApplyResult{}, err
	}

	normAddr, normGW, err := ValidateIPv4Config(req.Address, req.Gateway)
	if err != nil {
		return ApplyResult{}, err
	}

	if !req.DryRun && m.pending != nil {
		return ApplyResult{}, fmt.Errorf("%w: 已有未确认的网络切换任务 (%s)", ErrNetworkPending, m.pending.ID)
	}

	stanza, ok := parsed.FindIPv4Stanza(iface)
	if !ok {
		return ApplyResult{}, fmt.Errorf("%w: 配置文件中未找到网卡 %s 的 inet 配置段", ErrInvalidNetwork, iface)
	}

	if stanza.Method == "static" && stanza.Address == normAddr && stanza.Gateway == normGW {
		return ApplyResult{}, fmt.Errorf("%w: 新配置与当前静态配置完全相同", ErrNoChange)
	}

	newContent, err := RenderInterfaces(origContent, iface, normAddr, normGW)
	if err != nil {
		return ApplyResult{}, err
	}

	if req.DryRun {
		return ApplyResult{
			OK:        true,
			DryRun:    true,
			Interface: iface,
			Before:    origContent,
			After:     newContent,
		}, nil
	}

	now := m.clock.Now().UTC()
	origMode := os.FileMode(0o644)
	if info, serr := os.Stat(m.interfacesPath); serr == nil {
		origMode = info.Mode().Perm()
	}

	backupPath := m.uniqueBackupPath(now)
	if err := writeFileAtomic(backupPath, rawBytes, origMode); err != nil {
		return ApplyResult{}, fmt.Errorf("backup %s: %w", m.interfacesPath, err)
	}

	nonce, nonceHash, err := generateNonce()
	if err != nil {
		_ = os.Remove(backupPath)
		return ApplyResult{}, fmt.Errorf("generate confirm nonce: %w", err)
	}

	id, err := generatePendingID(now)
	if err != nil {
		_ = os.Remove(backupPath)
		return ApplyResult{}, fmt.Errorf("generate pending id: %w", err)
	}

	rtAddr, rtGW := m.probeRuntime(ctx, iface)
	prevDisplayAddr := stanza.Address
	if prevDisplayAddr == "" {
		prevDisplayAddr = rtAddr
	}
	prevDisplayGW := stanza.Gateway
	if prevDisplayGW == "" {
		prevDisplayGW = rtGW
	}

	newPrefix, _ := netip.ParsePrefix(normAddr)
	newIP := newPrefix.Addr().String()
	newUIURL := m.buildUIURL(req.UIScheme, newIP)
	confirmURL := newUIURL + "?network_confirm=" + nonce
	deadline := now.Add(m.rollbackTimeout)

	ps := pendingState{
		ID:        id,
		Interface: iface,
		CreatedAt: now,
		Deadline:  deadline,
		Previous: AddressGateway{
			Address: prevDisplayAddr,
			Gateway: prevDisplayGW,
		},
		RuntimePrevious: AddressGateway{
			Address: rtAddr,
			Gateway: rtGW,
		},
		Applied: AddressGateway{
			Address: normAddr,
			Gateway: normGW,
		},
		BackupPath:  backupPath,
		NonceSHA256: nonceHash,
		NewUIURL:    newUIURL,
	}

	if err := m.savePendingLocked(&ps); err != nil {
		_ = os.Remove(backupPath)
		return ApplyResult{}, fmt.Errorf("persist pending state: %w", err)
	}

	m.pending = &ps
	doneCh := make(chan struct{})
	m.applyRunning = true
	m.applyCancelled = false
	m.applyDone = doneCh

	if m.applyDelay <= 0 {
		go m.runApplySwitch(ps.ID, newContent, origMode, doneCh)
	} else {
		m.applyTimer = time.AfterFunc(m.applyDelay, func() {
			m.runApplySwitch(ps.ID, newContent, origMode, doneCh)
		})
	}

	m.logInfo("network_apply_scheduled",
		"id", ps.ID,
		"interface", iface,
		"previous", prevDisplayAddr,
		"applied", normAddr,
		"gateway", normGW,
		"deadline", deadline.Format(time.RFC3339),
	)

	return ApplyResult{
		OK:               true,
		DryRun:           false,
		Pending:          ps.toView(now),
		ConfirmNonce:     nonce,
		ConfirmURL:       confirmURL,
		RollbackAfterSec: int(math.Ceil(m.rollbackTimeout.Seconds())),
	}, nil
}

func (m *Manager) runApplySwitch(pendingID, newContent string, mode os.FileMode, doneCh chan struct{}) {
	defer close(doneCh)

	m.mu.Lock()
	defer m.mu.Unlock()

	m.applyTimer = nil
	if m.applyCancelled || m.pending == nil || m.pending.ID != pendingID {
		m.applyRunning = false
		return
	}

	ps := *m.pending
	ctx := m.lifecycleCtx
	if ctx == nil || ctx.Err() != nil {
		ctx = context.Background()
	}

	if err := writeFileAtomic(m.interfacesPath, []byte(newContent), mode); err != nil {
		m.logError("network_write_interfaces_failed", "id", ps.ID, "error", err.Error())
		if rerr := m.rollbackLocked(ctx); rerr != nil {
			m.logError("network_auto_rollback_failed", "id", ps.ID, "error", rerr.Error())
		}
		m.applyRunning = false
		return
	}

	if err := m.switchRuntimeLocked(ctx, ps); err != nil {
		m.logError("network_runtime_switch_failed", "id", ps.ID, "error", err.Error())
		if rerr := m.rollbackLocked(ctx); rerr != nil {
			m.logError("network_auto_rollback_failed", "id", ps.ID, "error", rerr.Error())
		}
		m.applyRunning = false
		return
	}

	m.restartRouteTune(ctx)
	if err := m.reloadHonkCore(ctx); err != nil {
		m.logWarn("network_reload_honk_core_failed", "id", ps.ID, "error", err.Error())
	}

	m.applyRunning = false

	remaining := ps.Deadline.Sub(m.clock.Now())
	if remaining <= 0 {
		m.logWarn("network_deadline_already_elapsed", "id", ps.ID)
		if rerr := m.rollbackLocked(ctx); rerr != nil {
			m.logError("network_auto_rollback_failed", "id", ps.ID, "error", rerr.Error())
		}
		return
	}

	m.rollbackTimer = m.clock.AfterFunc(remaining, func() {
		m.autoRollback(ps.ID)
	})
	m.logInfo("network_apply_switched", "id", ps.ID, "interface", ps.Interface, "remaining_sec", int(math.Ceil(remaining.Seconds())))
}

func (m *Manager) switchRuntimeLocked(ctx context.Context, ps pendingState) error {
	if err := m.runIP(ctx, "-4", "addr", "replace", ps.Applied.Address, "dev", ps.Interface); err != nil {
		return err
	}
	if err := m.runIP(ctx, "-4", "route", "replace", "default", "via", ps.Applied.Gateway, "dev", ps.Interface); err != nil {
		return err
	}
	oldAddr := ps.RuntimePrevious.Address
	if oldAddr != "" && oldAddr != ps.Applied.Address {
		if err := m.runIP(ctx, "-4", "addr", "del", oldAddr, "dev", ps.Interface); err != nil {
			return err
		}
		// Deleting the old primary address can purge same-subnet secondaries
		// (when promote_secondaries=0) and flush the default route; re-ensure both.
		if err := m.runIP(ctx, "-4", "addr", "replace", ps.Applied.Address, "dev", ps.Interface); err != nil {
			return err
		}
		if err := m.runIP(ctx, "-4", "route", "replace", "default", "via", ps.Applied.Gateway, "dev", ps.Interface); err != nil {
			return err
		}
	}
	return nil
}

// Confirm confirms the active pending network switch via valid Bearer auth or
// constant-time SHA-256 verification of the one-time nonce.
func (m *Manager) Confirm(ctx context.Context, nonce string, byBearer bool) error {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := m.waitApplyDone(ctx); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.loadPendingLocked()
	if m.pending == nil {
		return ErrNoPending
	}

	if !byBearer {
		if !verifyNonceConstantTime(nonce, m.pending.NonceSHA256) {
			return ErrUnauthorized
		}
	}

	if m.rollbackTimer != nil {
		m.rollbackTimer.Stop()
		m.rollbackTimer = nil
	}

	id := m.pending.ID
	if err := m.removePendingFileLocked(); err != nil {
		return fmt.Errorf("remove pending state: %w", err)
	}
	m.pending = nil

	m.logInfo("network_apply_confirmed", "id", id, "by_bearer", byBearer)
	return nil
}

// Rollback immediately rolls back the active pending network change.
func (m *Manager) Rollback(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.Lock()
	if m.applyTimer != nil && m.applyTimer.Stop() {
		// Async switch had not started yet; cancel cleanly.
		m.applyCancelled = true
		m.applyRunning = false
		m.applyTimer = nil
		if m.applyDone != nil {
			close(m.applyDone)
			m.applyDone = nil
		}
		if m.pending == nil {
			m.mu.Unlock()
			return ErrNoPending
		}
		id := m.pending.ID
		_ = m.removePendingFileLocked()
		m.pending = nil
		m.mu.Unlock()
		m.logInfo("network_apply_cancelled_before_switch", "id", id)
		return nil
	}
	doneCh := m.applyDone
	running := m.applyRunning
	m.mu.Unlock()

	if running && doneCh != nil {
		select {
		case <-doneCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.loadPendingLocked()
	if m.pending == nil {
		return ErrNoPending
	}

	if m.rollbackTimer != nil {
		m.rollbackTimer.Stop()
		m.rollbackTimer = nil
	}

	return m.rollbackLocked(ctx)
}

func (m *Manager) autoRollback(pendingID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.pending == nil || m.pending.ID != pendingID {
		return
	}
	m.rollbackTimer = nil

	ctx := m.lifecycleCtx
	if ctx != nil && ctx.Err() != nil {
		// Server is shutting down; leave pending file on disk for next Recover().
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	m.logWarn("network_auto_rollback_triggered", "id", pendingID)
	if err := m.rollbackLocked(ctx); err != nil {
		m.logError("network_auto_rollback_failed", "id", pendingID, "error", err.Error())
	}
}

// Recover restores pending state on honkd startup: if the deadline has already
// expired it rolls back immediately; otherwise it re-arms the timer for the
// remaining duration.
func (m *Manager) Recover(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.lifecycleCtx = ctx

	ps, err := m.readPendingFile()
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read pending state: %w", err)
	}
	m.pending = ps

	remaining := ps.Deadline.Sub(m.clock.Now())
	if remaining <= 0 {
		m.logWarn("network_recover_expired_rollback", "id", ps.ID)
		return m.rollbackLocked(ctx)
	}

	if m.rollbackTimer != nil {
		m.rollbackTimer.Stop()
	}
	id := ps.ID
	m.rollbackTimer = m.clock.AfterFunc(remaining, func() {
		m.autoRollback(id)
	})

	// Cancel in-memory timer cleanly when serve context shuts down, keeping pending file on disk.
	go func(t Timer, c context.Context) {
		<-c.Done()
		m.mu.Lock()
		if m.rollbackTimer == t {
			t.Stop()
			m.rollbackTimer = nil
		}
		m.mu.Unlock()
	}(m.rollbackTimer, ctx)

	m.logInfo("network_recover_rearmed", "id", ps.ID, "remaining_sec", int(math.Ceil(remaining.Seconds())))
	return nil
}

func (m *Manager) rollbackLocked(ctx context.Context) error {
	ps := m.pending
	if ps == nil {
		return ErrNoPending
	}

	if ps.BackupPath != "" {
		backupBytes, err := os.ReadFile(ps.BackupPath)
		if err != nil {
			return fmt.Errorf("read backup %s: %w", ps.BackupPath, err)
		}
		mode := os.FileMode(0o644)
		if info, serr := os.Stat(ps.BackupPath); serr == nil {
			mode = info.Mode().Perm()
		} else if info, serr := os.Stat(m.interfacesPath); serr == nil {
			mode = info.Mode().Perm()
		}
		if err := writeFileAtomic(m.interfacesPath, backupBytes, mode); err != nil {
			return fmt.Errorf("restore %s: %w", m.interfacesPath, err)
		}
	}

	oldAddr := ps.RuntimePrevious.Address
	if oldAddr == "" {
		oldAddr = ps.Previous.Address
	}
	oldGW := ps.RuntimePrevious.Gateway
	if oldGW == "" {
		oldGW = ps.Previous.Gateway
	}

	if oldAddr != "" {
		if err := m.runIP(ctx, "-4", "addr", "replace", oldAddr, "dev", ps.Interface); err != nil {
			m.logWarn("network_rollback_addr_replace_failed", "id", ps.ID, "addr", oldAddr, "error", err.Error())
		}
	}
	if oldGW != "" {
		if err := m.runIP(ctx, "-4", "route", "replace", "default", "via", oldGW, "dev", ps.Interface); err != nil {
			m.logWarn("network_rollback_route_replace_failed", "id", ps.ID, "gateway", oldGW, "error", err.Error())
		}
	}
	if ps.Applied.Address != "" && ps.Applied.Address != oldAddr {
		if err := m.runIP(ctx, "-4", "addr", "del", ps.Applied.Address, "dev", ps.Interface); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "cannot assign requested address") {
				m.logWarn("network_rollback_addr_del_failed", "id", ps.ID, "addr", ps.Applied.Address, "error", err.Error())
			}
		}
		// Re-ensure the restored address and default route after deletion.
		if oldAddr != "" {
			if err := m.runIP(ctx, "-4", "addr", "replace", oldAddr, "dev", ps.Interface); err != nil {
				m.logWarn("network_rollback_addr_reensure_failed", "id", ps.ID, "addr", oldAddr, "error", err.Error())
			}
		}
		if oldGW != "" {
			if err := m.runIP(ctx, "-4", "route", "replace", "default", "via", oldGW, "dev", ps.Interface); err != nil {
				m.logWarn("network_rollback_route_reensure_failed", "id", ps.ID, "gateway", oldGW, "error", err.Error())
			}
		}
	}

	m.restartRouteTune(ctx)
	if err := m.reloadHonkCore(ctx); err != nil {
		m.logWarn("network_rollback_reload_honk_core_failed", "id", ps.ID, "error", err.Error())
	}

	if err := m.removePendingFileLocked(); err != nil {
		return fmt.Errorf("remove pending state: %w", err)
	}
	m.pending = nil

	m.logInfo("network_rollback_completed", "id", ps.ID, "interface", ps.Interface, "restored_address", oldAddr)
	return nil
}

func (m *Manager) waitApplyDone(ctx context.Context) error {
	m.mu.Lock()
	doneCh := m.applyDone
	running := m.applyRunning
	m.mu.Unlock()

	if !running || doneCh == nil {
		return nil
	}
	select {
	case <-doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) resolveInterfaceLocked(ctx context.Context, requested string, parsed *InterfacesFile) string {
	if s := strings.TrimSpace(requested); s != "" {
		return s
	}

	// 1. Check <ConfigDir>/config.dae lan_interface
	if m.configDir != "" {
		if data, err := os.ReadFile(filepath.Join(m.configDir, "config.dae")); err == nil {
			if match := lanIfConfigRe.FindStringSubmatch(string(data)); match != nil {
				iface := strings.TrimSpace(match[1])
				if iface != "" && iface != "lo" && iface != "dae0" {
					return iface
				}
			}
		}
	}

	// 2. Check default route interface
	if rtIface := m.defaultRouteInterface(ctx); rtIface != "" && rtIface != "lo" && rtIface != "dae0" {
		return rtIface
	}

	// 3. Probe host interfaces excluding lo / dae0
	if ifaces, err := m.listInterfaces(); err == nil {
		for _, info := range ifaces {
			if info.Up && len(info.IPv4) > 0 && info.Name != "lo" && info.Name != "dae0" && !isVirtualInterface(info.Name) {
				return info.Name
			}
		}
		for _, info := range ifaces {
			if info.Up && info.Name != "lo" && info.Name != "dae0" && !isVirtualInterface(info.Name) {
				return info.Name
			}
		}
		for _, info := range ifaces {
			if info.Name != "lo" && info.Name != "dae0" {
				return info.Name
			}
		}
	}

	// 4. Fall back to interfaces file
	if parsed != nil {
		if iface := parsed.FirstConfigurableInterface(); iface != "" {
			return iface
		}
	}
	return ""
}

func (m *Manager) defaultRouteInterface(ctx context.Context) string {
	if _, err := m.lookPath("ip"); err != nil {
		return ""
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := m.run(qctx, "ip", "-4", "route", "show", "default")
	if err != nil && len(out) == 0 {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				dev := fields[i+1]
				if dev != "" && dev != "lo" && dev != "dae0" {
					return dev
				}
			}
		}
	}
	return ""
}

func (m *Manager) probeRuntime(ctx context.Context, iface string) (addr string, gw string) {
	if _, err := m.lookPath("ip"); err != nil {
		return "", ""
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	if iface != "" {
		if out, err := m.run(qctx, "ip", "-4", "-o", "addr", "show", "dev", iface); err == nil || len(out) > 0 {
			addr = parseIPAddrShowOutput(string(out))
		}
	}

	if out, err := m.run(qctx, "ip", "-4", "route", "show", "default"); err == nil || len(out) > 0 {
		gw = parseDefaultRouteGateway(string(out), iface)
	}
	return addr, gw
}

func parseIPAddrShowOutput(output string) string {
	var fallback string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		var candidate string
		isGlobal := false
		for i := 0; i < len(fields); i++ {
			if fields[i] == "inet" && i+1 < len(fields) {
				if p, err := netip.ParsePrefix(fields[i+1]); err == nil && p.Addr().Is4() {
					candidate = p.String()
				}
			}
			if fields[i] == "scope" && i+1 < len(fields) && fields[i+1] == "global" {
				isGlobal = true
			}
		}
		if candidate != "" {
			if isGlobal {
				return candidate
			}
			if fallback == "" {
				fallback = candidate
			}
		}
	}
	return fallback
}

func parseDefaultRouteGateway(output, targetIface string) string {
	var fallback string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		var via, dev string
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "via":
				if ip, err := netip.ParseAddr(fields[i+1]); err == nil && ip.Is4() {
					via = ip.String()
				}
			case "dev":
				dev = fields[i+1]
			}
		}
		if via == "" {
			continue
		}
		if targetIface != "" && dev == targetIface {
			return via
		}
		if fallback == "" {
			fallback = via
		}
	}
	return fallback
}

func (m *Manager) runIP(ctx context.Context, args ...string) error {
	if _, err := m.lookPath("ip"); err != nil {
		return fmt.Errorf("ip command unavailable: %w", err)
	}
	ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := m.run(ictx, "ip", args...)
	if err != nil {
		text := strings.TrimSpace(string(out))
		if text != "" {
			return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, text)
		}
		return fmt.Errorf("ip %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func (m *Manager) restartRouteTune(ctx context.Context) {
	if _, err := m.lookPath("systemctl"); err != nil {
		return
	}
	unitExists := regularFileExists(filepath.Join(m.systemdDir, DefaultRouteTuneUnit))
	if !unitExists {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		out, err := m.run(sctx, "systemctl", "show", DefaultRouteTuneUnit, "--property=LoadState", "--no-pager")
		cancel()
		if err == nil && strings.Contains(string(out), "LoadState=loaded") {
			unitExists = true
		}
	}
	if !unitExists {
		return
	}

	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if out, err := m.run(rctx, "systemctl", "restart", DefaultRouteTuneUnit); err != nil {
		m.logWarn("network_restart_route_tune_failed", "unit", DefaultRouteTuneUnit, "error", err.Error(), "output", strings.TrimSpace(string(out)))
	}
}

func (m *Manager) reloadHonkCore(ctx context.Context) error {
	if m.honkCoreReload != nil {
		return m.honkCoreReload(ctx)
	}
	if m.honkServiceMgr == nil {
		return nil
	}
	if _, err := m.honkServiceMgr.Do(ctx, "reload"); err == nil {
		return nil
	}
	if _, err := m.honkServiceMgr.Do(ctx, "restart"); err != nil {
		return fmt.Errorf("reload/restart %s failed: %w", m.honkServiceName, err)
	}
	return nil
}

func (m *Manager) buildUIURL(scheme, ip string) string {
	s := strings.ToLower(strings.TrimSpace(scheme))
	if s != "https" {
		s = "http"
	}
	host := ip
	if m.uiPort != "" {
		host = net.JoinHostPort(ip, m.uiPort)
	}
	return fmt.Sprintf("%s://%s/ui/", s, host)
}

func (m *Manager) uniqueBackupPath(now time.Time) string {
	base := fmt.Sprintf("%s.honk-bak-%s", m.interfacesPath, now.UTC().Format("20060102T150405Z"))
	if _, err := os.Stat(base); os.IsNotExist(err) {
		return base
	}
	return fmt.Sprintf("%s.honk-bak-%s", m.interfacesPath, now.UTC().Format("20060102T150405.000000000Z"))
}

func (m *Manager) loadPendingLocked() {
	if m.pending != nil {
		return
	}
	if ps, err := m.readPendingFile(); err == nil {
		m.pending = ps
	}
}

func (m *Manager) readPendingFile() (*pendingState, error) {
	raw, err := os.ReadFile(m.pendingPath())
	if err != nil {
		return nil, err
	}
	var ps pendingState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return nil, err
	}
	if ps.ID == "" || ps.Interface == "" {
		return nil, errors.New("corrupt pending state: missing id or interface")
	}
	return &ps, nil
}

func (m *Manager) savePendingLocked(ps *pendingState) error {
	if err := os.MkdirAll(m.dataDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(m.pendingPath(), data, 0o600)
}

func (m *Manager) removePendingFileLocked() error {
	err := os.Remove(m.pendingPath())
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (ps *pendingState) toView(now time.Time) *PendingView {
	if ps == nil {
		return nil
	}
	rem := int(math.Ceil(ps.Deadline.Sub(now).Seconds()))
	if rem < 0 {
		rem = 0
	}
	return &PendingView{
		ID:           ps.ID,
		Deadline:     ps.Deadline.UTC().Format(time.RFC3339),
		RemainingSec: rem,
		Previous:     ps.Previous,
		Applied:      ps.Applied,
		NewUIURL:     ps.NewUIURL,
	}
}

func generateNonce() (nonce string, shaHex string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	nonce = hex.EncodeToString(buf)
	sum := sha256.Sum256([]byte(nonce))
	return nonce, hex.EncodeToString(sum[:]), nil
}

func generatePendingID(now time.Time) (string, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-%s", now.UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:])), nil
}

func verifyNonceConstantTime(nonce string, expectedHex string) bool {
	trimmed := strings.TrimSpace(nonce)
	if trimmed == "" || expectedHex == "" {
		return false
	}
	expected, err := hex.DecodeString(expectedHex)
	if err != nil || len(expected) != sha256.Size {
		return false
	}
	got := sha256.Sum256([]byte(trimmed))
	return subtle.ConstantTimeCompare(got[:], expected) == 1
}

func isVirtualInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"dae", "docker", "br-", "veth", "virbr", "wg", "tailscale", "tun", "tap", "kube", "cni", "flannel"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".honk-net-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}
