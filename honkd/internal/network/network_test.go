package network

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"honkd/internal/doctor"
	"honkd/internal/service"
)

// fakeTimer & fakeClock provide deterministic clock and timer control for tests.
type fakeTimer struct {
	clock   *fakeClock
	fireAt  time.Time
	fn      func()
	stopped bool
	fired   bool
}

func (t *fakeTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	if t.stopped || t.fired {
		return false
	}
	t.stopped = true
	return true
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{
		clock:  c,
		fireAt: c.now.Add(d),
		fn:     f,
	}
	c.timers = append(c.timers, t)
	return t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*fakeTimer
	for _, t := range c.timers {
		if !t.stopped && !t.fired && !c.now.Before(t.fireAt) {
			t.fired = true
			due = append(due, t)
		}
	}
	c.mu.Unlock()

	for _, t := range due {
		t.fn()
	}
}

func (c *fakeClock) ActiveTimers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for _, t := range c.timers {
		if !t.stopped && !t.fired {
			count++
		}
	}
	return count
}

type stubServiceCtrl struct {
	mu      sync.Mutex
	actions []string
	fail    bool
}

func (s *stubServiceCtrl) Do(_ context.Context, action string) (service.ActionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actions = append(s.actions, action)
	if s.fail && action == "reload" {
		return service.ActionResult{Action: action, OK: false}, errors.New("reload unsupported")
	}
	return service.ActionResult{Action: action, OK: true}, nil
}

type cmdCall struct {
	name string
	args []string
}

type cmdRecorder struct {
	mu    sync.Mutex
	calls []cmdCall
	fn    func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (r *cmdRecorder) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	cp := append([]string(nil), args...)
	r.calls = append(r.calls, cmdCall{name: name, args: cp})
	fn := r.fn
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, name, args...)
	}
	return nil, nil
}

func (r *cmdRecorder) HasCall(name string, contains ...string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if c.name != name {
			continue
		}
		joined := strings.Join(c.args, " ")
		ok := true
		for _, sub := range contains {
			if !strings.Contains(joined, sub) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func TestParseAndRenderInterfaces(t *testing.T) {
	t.Run("static preserves source, lo, other iface, comments, dns-nameservers, indent", func(t *testing.T) {
		input := strings.Join([]string{
			"source /etc/network/interfaces.d/*",
			"",
			"auto lo",
			"iface lo inet loopback",
			"",
			"# Primary LAN interface",
			"auto ens192",
			"iface ens192 inet static",
			"    address 192.168.8.41/24",
			"    gateway 192.168.8.2",
			"    # keep this comment",
			"    dns-nameservers 127.0.0.1",
			"",
			"auto ens224",
			"iface ens224 inet static",
			"    address 10.0.0.2/24",
			"",
		}, "\n")

		parsed, err := ParseInterfaces(input)
		if err != nil {
			t.Fatalf("ParseInterfaces failed: %v", err)
		}
		st, ok := parsed.FindIPv4Stanza("ens192")
		if !ok {
			t.Fatal("expected ens192 stanza")
		}
		if st.Method != "static" || st.Address != "192.168.8.41/24" || st.Gateway != "192.168.8.2" {
			t.Fatalf("unexpected parsed stanza: %+v", st)
		}
		if len(st.DNS) != 1 || st.DNS[0] != "127.0.0.1" {
			t.Fatalf("unexpected DNS: %+v", st.DNS)
		}

		out, err := RenderInterfaces(input, "ens192", "192.168.8.50/24", "192.168.8.1")
		if err != nil {
			t.Fatalf("RenderInterfaces failed: %v", err)
		}

		want := strings.Join([]string{
			"source /etc/network/interfaces.d/*",
			"",
			"auto lo",
			"iface lo inet loopback",
			"",
			"# Primary LAN interface",
			"auto ens192",
			"iface ens192 inet static",
			"    address 192.168.8.50/24",
			"    gateway 192.168.8.1",
			"    # keep this comment",
			"    dns-nameservers 127.0.0.1",
			"",
			"auto ens224",
			"iface ens224 inet static",
			"    address 10.0.0.2/24",
			"",
		}, "\n")
		if out != want {
			t.Fatalf("rendered mismatch:\ngot:\n%s\nwant:\n%s", out, want)
		}
	})

	t.Run("dhcp to static", func(t *testing.T) {
		input := "auto ens192\niface ens192 inet dhcp\n    dns-nameservers 223.5.5.5\n"
		parsed, err := ParseInterfaces(input)
		if err != nil {
			t.Fatal(err)
		}
		st, ok := parsed.FindIPv4Stanza("ens192")
		if !ok || st.Method != "dhcp" {
			t.Fatalf("expected dhcp stanza, got %+v", st)
		}

		out, err := RenderInterfaces(input, "ens192", "192.168.8.50/24", "192.168.8.2")
		if err != nil {
			t.Fatal(err)
		}
		want := "auto ens192\niface ens192 inet static\n    address 192.168.8.50/24\n    gateway 192.168.8.2\n    dns-nameservers 223.5.5.5\n"
		if out != want {
			t.Fatalf("dhcp->static mismatch:\ngot:\n%q\nwant:\n%q", out, want)
		}
	})

	t.Run("legacy netmask conversion, tab indent, and CRLF", func(t *testing.T) {
		input := "auto ens192\r\niface ens192 inet static\r\n\taddress 192.168.8.41\r\n\tnetmask 255.255.255.0\r\n\tgateway 192.168.8.2\r\n"
		parsed, err := ParseInterfaces(input)
		if err != nil {
			t.Fatal(err)
		}
		st, ok := parsed.FindIPv4Stanza("ens192")
		if !ok || st.Address != "192.168.8.41/24" {
			t.Fatalf("expected netmask converted to /24 CIDR, got %+v", st)
		}

		out, err := RenderInterfaces(input, "ens192", "192.168.8.60/24", "192.168.8.1")
		if err != nil {
			t.Fatal(err)
		}
		want := "auto ens192\r\niface ens192 inet static\r\n\taddress 192.168.8.60/24\r\n\tgateway 192.168.8.1\r\n"
		if out != want {
			t.Fatalf("CRLF/netmask render mismatch:\ngot:\n%q\nwant:\n%q", out, want)
		}
	})

	t.Run("missing target stanza returns error", func(t *testing.T) {
		input := "auto lo\niface lo inet loopback\n"
		if _, err := RenderInterfaces(input, "ens192", "192.168.8.50/24", "192.168.8.2"); !errors.Is(err, ErrInvalidNetwork) {
			t.Fatalf("expected ErrInvalidNetwork, got %v", err)
		}
	})
}

func TestValidateIPv4ConfigAndInterface(t *testing.T) {
	validCases := []struct {
		addr, gw, wantAddr, wantGW string
	}{
		{"192.168.8.41/24", "192.168.8.2", "192.168.8.41/24", "192.168.8.2"},
		{"10.0.0.2/8", "10.0.0.1", "10.0.0.2/8", "10.0.0.1"},
		{"172.16.1.2/30", "172.16.1.1", "172.16.1.2/30", "172.16.1.1"},
	}
	for _, tc := range validCases {
		gotA, gotG, err := ValidateIPv4Config(tc.addr, tc.gw)
		if err != nil {
			t.Fatalf("ValidateIPv4Config(%q, %q) unexpected err: %v", tc.addr, tc.gw, err)
		}
		if gotA != tc.wantAddr || gotG != tc.wantGW {
			t.Fatalf("got (%q, %q), want (%q, %q)", gotA, gotG, tc.wantAddr, tc.wantGW)
		}
	}

	invalidCases := []struct {
		name     string
		addr, gw string
	}{
		{"empty", "", "192.168.8.1"},
		{"no prefix", "192.168.8.41", "192.168.8.1"},
		{"ipv6", "fd00::1/64", "fd00::2"},
		{"prefix /7 too short", "10.0.0.2/7", "10.0.0.1"},
		{"prefix /31 too long", "192.168.8.1/31", "192.168.8.0"},
		{"prefix /32 too long", "192.168.8.1/32", "192.168.8.2"},
		{"host is network addr", "192.168.8.0/24", "192.168.8.1"},
		{"host is broadcast addr", "192.168.8.255/24", "192.168.8.1"},
		{"loopback", "127.0.0.2/8", "127.0.0.1"},
		{"link-local", "169.254.1.10/16", "169.254.1.1"},
		{"multicast", "224.0.0.2/24", "224.0.0.1"},
		{"unspecified 0.0.0.0", "0.0.0.0/24", "0.0.0.1"},
		{"unspecified 0.0.0.0/8", "0.0.0.1/24", "0.0.0.2"},
		{"gw invalid", "192.168.8.41/24", "not-an-ip"},
		{"gw different subnet", "192.168.8.41/24", "192.168.9.1"},
		{"gw equals host", "192.168.8.41/24", "192.168.8.41"},
		{"gw is network addr", "192.168.8.41/24", "192.168.8.0"},
		{"gw is broadcast addr", "192.168.8.41/24", "192.168.8.255"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ValidateIPv4Config(tc.addr, tc.gw); !errors.Is(err, ErrInvalidNetwork) {
				t.Fatalf("expected ErrInvalidNetwork for %s (%q, %q), got %v", tc.name, tc.addr, tc.gw, err)
			}
		})
	}

	for _, badIf := range []string{"", "lo", "dae0", "-bad", "bad/if", "too-long-interface-name"} {
		if _, err := ValidateInterfaceName(badIf); !errors.Is(err, ErrInvalidNetwork) {
			t.Fatalf("expected ErrInvalidNetwork for iface %q, got %v", badIf, err)
		}
	}
}

func TestDetectBackend(t *testing.T) {
	t.Run("ifupdown when networking active", func(t *testing.T) {
		dir := t.TempDir()
		ifPath := filepath.Join(dir, "interfaces")
		_ = os.WriteFile(ifPath, []byte("auto lo\n"), 0o644)

		info := DetectBackend(context.Background(), BackendProbeOptions{
			InterfacesPath:    ifPath,
			NetplanDir:        filepath.Join(dir, "netplan"),
			SystemdNetworkDir: filepath.Join(dir, "network"),
			LookPath:          func(string) (string, error) { return "/usr/bin/systemctl", nil },
			Runner: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if len(args) == 2 && args[0] == "is-active" && args[1] == "networking" {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), errors.New("inactive")
			},
		})
		if info.Backend != BackendIfupdown || !info.Supported || info.Reason != "" {
			t.Fatalf("unexpected backend info: %+v", info)
		}
	})

	t.Run("networkmanager active", func(t *testing.T) {
		dir := t.TempDir()
		info := DetectBackend(context.Background(), BackendProbeOptions{
			InterfacesPath:    filepath.Join(dir, "interfaces"),
			NetplanDir:        filepath.Join(dir, "netplan"),
			SystemdNetworkDir: filepath.Join(dir, "network"),
			LookPath:          func(string) (string, error) { return "/usr/bin/systemctl", nil },
			Runner: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if len(args) == 2 && args[1] == "NetworkManager" {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), errors.New("inactive")
			},
		})
		if info.Backend != BackendNetworkManager || info.Supported || info.Reason == "" {
			t.Fatalf("unexpected backend info: %+v", info)
		}
	})

	t.Run("netplan yaml detected", func(t *testing.T) {
		dir := t.TempDir()
		npDir := filepath.Join(dir, "netplan")
		_ = os.MkdirAll(npDir, 0o755)
		_ = os.WriteFile(filepath.Join(npDir, "01-netcfg.yaml"), []byte("network:\n"), 0o644)

		info := DetectBackend(context.Background(), BackendProbeOptions{
			InterfacesPath:    filepath.Join(dir, "interfaces"),
			NetplanDir:        npDir,
			SystemdNetworkDir: filepath.Join(dir, "network"),
			LookPath:          func(string) (string, error) { return "", errors.New("missing") },
		})
		if info.Backend != BackendNetplan || info.Supported {
			t.Fatalf("unexpected backend info: %+v", info)
		}
	})

	t.Run("systemd-networkd active", func(t *testing.T) {
		dir := t.TempDir()
		info := DetectBackend(context.Background(), BackendProbeOptions{
			InterfacesPath:    filepath.Join(dir, "interfaces"),
			NetplanDir:        filepath.Join(dir, "netplan"),
			SystemdNetworkDir: filepath.Join(dir, "network"),
			LookPath:          func(string) (string, error) { return "/usr/bin/systemctl", nil },
			Runner: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if len(args) == 2 && args[1] == "systemd-networkd" {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), errors.New("inactive")
			},
		})
		if info.Backend != BackendSystemdNetworkd || info.Supported {
			t.Fatalf("unexpected backend info: %+v", info)
		}
	})

	t.Run("unknown when nothing matches", func(t *testing.T) {
		dir := t.TempDir()
		info := DetectBackend(context.Background(), BackendProbeOptions{
			InterfacesPath:    filepath.Join(dir, "missing"),
			NetplanDir:        filepath.Join(dir, "netplan"),
			SystemdNetworkDir: filepath.Join(dir, "network"),
			LookPath:          func(string) (string, error) { return "", errors.New("missing") },
		})
		if info.Backend != BackendUnknown || info.Supported {
			t.Fatalf("unexpected backend info: %+v", info)
		}
	})
}

const sampleInterfaces = `source /etc/network/interfaces.d/*

auto lo
iface lo inet loopback

auto ens192
iface ens192 inet static
    address 192.168.8.41/24
    gateway 192.168.8.2
    dns-nameservers 127.0.0.1
`

func newTestManager(t *testing.T, ifContent string, clk *fakeClock, rec *cmdRecorder, svc *stubServiceCtrl) (*Manager, string, string, string) {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "etc", "honk")
	dataDir := filepath.Join(root, "var", "lib", "honk")
	systemdDir := filepath.Join(root, "etc", "systemd", "system")
	ifPath := filepath.Join(root, "etc", "network", "interfaces")

	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ifPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(systemdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cfgDir, "config.dae"), []byte("global {\n    lan_interface: ens192\n}\n"), 0o600)
	_ = os.WriteFile(ifPath, []byte(ifContent), 0o644)
	_ = os.WriteFile(filepath.Join(systemdDir, DefaultRouteTuneUnit), []byte("[Unit]\n"), 0o644)

	if rec.fn == nil {
		rec.fn = func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" && args[1] == "networking" {
				return []byte("active\n"), nil
			}
			if name == "ip" && len(args) >= 4 && args[1] == "-o" && args[2] == "addr" {
				return []byte("2: ens192    inet 192.168.8.41/24 brd 192.168.8.255 scope global ens192\n"), nil
			}
			if name == "ip" && len(args) >= 4 && args[1] == "route" && args[2] == "show" {
				return []byte("default via 192.168.8.2 dev ens192\n"), nil
			}
			return nil, nil
		}
	}

	mgr := NewManager(ManagerOptions{
		InterfacesPath:    ifPath,
		NetplanDir:        filepath.Join(root, "etc", "netplan"),
		SystemdNetworkDir: filepath.Join(root, "etc", "systemd", "network"),
		SystemdDir:        systemdDir,
		ConfigDir:         cfgDir,
		DataDir:           dataDir,
		HonkServiceMgr:    svc,
		ApplyDelay:        -1, // immediate async goroutine in unit tests
		RollbackTimeout:   60 * time.Second,
		Runner:            rec.Run,
		LookPath:          func(name string) (string, error) { return "/usr/bin/" + name, nil },
		ListInterfaces: func() ([]doctor.InterfaceInfo, error) {
			return []doctor.InterfaceInfo{
				{Name: "dae0", Up: true, IPv4: []string{"10.255.0.1/24"}},
				{Name: "ens192", Up: true, IPv4: []string{"192.168.8.41/24"}},
			}, nil
		},
		Clock: clk,
	})

	return mgr, ifPath, dataDir, cfgDir
}

func TestManagerDryRunAndNoChange(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 29, 1, 10, 0, 0, time.UTC))
	rec := &cmdRecorder{}
	svc := &stubServiceCtrl{}
	mgr, ifPath, dataDir, _ := newTestManager(t, sampleInterfaces, clk, rec, svc)

	// no_change
	_, err := mgr.Apply(context.Background(), ApplyRequest{
		Address: "192.168.8.41/24",
		Gateway: "192.168.8.2",
	})
	if !errors.Is(err, ErrNoChange) {
		t.Fatalf("expected ErrNoChange, got %v", err)
	}

	// dry_run
	res, err := mgr.Apply(context.Background(), ApplyRequest{
		Address: "192.168.8.50/24",
		Gateway: "192.168.8.2",
		DryRun:  true,
	})
	if err != nil {
		t.Fatalf("dry_run failed: %v", err)
	}
	if !res.OK || !res.DryRun || res.Interface != "ens192" {
		t.Fatalf("unexpected dry_run result: %+v", res)
	}
	if !strings.Contains(res.Before, "192.168.8.41/24") || !strings.Contains(res.After, "192.168.8.50/24") {
		t.Fatalf("unexpected dry_run diff: before=%q after=%q", res.Before, res.After)
	}

	// Disk unchanged & no pending file
	raw, _ := os.ReadFile(ifPath)
	if string(raw) != sampleInterfaces {
		t.Fatal("dry_run modified interfaces file")
	}
	if _, err := os.Stat(filepath.Join(dataDir, DefaultPendingFilename)); !os.IsNotExist(err) {
		t.Fatal("dry_run created pending file")
	}
}

func TestManagerApplyConfirmNonceAndBearer(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 29, 1, 10, 0, 0, time.UTC))
	rec := &cmdRecorder{}
	svc := &stubServiceCtrl{}
	mgr, ifPath, dataDir, _ := newTestManager(t, sampleInterfaces, clk, rec, svc)

	res, err := mgr.Apply(context.Background(), ApplyRequest{
		Address: "192.168.8.50/24",
		Gateway: "192.168.8.2",
	})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !res.OK || res.DryRun || res.ConfirmNonce == "" || res.RollbackAfterSec != 60 {
		t.Fatalf("unexpected Apply result: %+v", res)
	}
	if res.ConfirmURL != "http://192.168.8.50:9528/ui/?network_confirm="+res.ConfirmNonce {
		t.Fatalf("unexpected confirm_url: %q", res.ConfirmURL)
	}

	// Wait for async switch to finish
	if err := mgr.waitApplyDone(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Second apply while pending must return ErrNetworkPending
	_, err = mgr.Apply(context.Background(), ApplyRequest{
		Address: "192.168.8.51/24",
		Gateway: "192.168.8.2",
	})
	if !errors.Is(err, ErrNetworkPending) {
		t.Fatalf("expected ErrNetworkPending, got %v", err)
	}

	// Pending JSON on disk must store SHA256, never plaintext nonce
	pendingBytes, err := os.ReadFile(filepath.Join(dataDir, DefaultPendingFilename))
	if err != nil {
		t.Fatalf("expected pending file on disk: %v", err)
	}
	if strings.Contains(string(pendingBytes), res.ConfirmNonce) {
		t.Fatal("plaintext nonce must not be stored in pending file")
	}
	sum := sha256.Sum256([]byte(res.ConfirmNonce))
	if !strings.Contains(string(pendingBytes), hex.EncodeToString(sum[:])) {
		t.Fatal("expected sha256(nonce) in pending file")
	}

	// Verify runtime commands executed
	if !rec.HasCall("ip", "-4 addr replace 192.168.8.50/24 dev ens192") ||
		!rec.HasCall("ip", "-4 route replace default via 192.168.8.2 dev ens192") ||
		!rec.HasCall("ip", "-4 addr del 192.168.8.41/24 dev ens192") ||
		!rec.HasCall("systemctl", "restart honk-route-tune.service") {
		t.Fatalf("missing expected runtime commands; got: %+v", rec.calls)
	}

	// Wrong nonce returns ErrUnauthorized
	if err := mgr.Confirm(context.Background(), "0000badnonce", false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for bad nonce, got %v", err)
	}

	// Valid nonce confirms, stops timer, removes pending, keeps backup & new interfaces
	if err := mgr.Confirm(context.Background(), res.ConfirmNonce, false); err != nil {
		t.Fatalf("Confirm with valid nonce failed: %v", err)
	}
	if clk.ActiveTimers() != 0 {
		t.Fatalf("expected 0 active timers after confirm, got %d", clk.ActiveTimers())
	}
	if _, err := os.Stat(filepath.Join(dataDir, DefaultPendingFilename)); !os.IsNotExist(err) {
		t.Fatal("expected pending file removed after confirm")
	}
	updated, _ := os.ReadFile(ifPath)
	if !strings.Contains(string(updated), "192.168.8.50/24") {
		t.Fatal("expected updated interfaces file preserved")
	}

	// Confirming again returns ErrNoPending
	if err := mgr.Confirm(context.Background(), "", true); !errors.Is(err, ErrNoPending) {
		t.Fatalf("expected ErrNoPending, got %v", err)
	}

	// Bearer confirmation also works on a new apply
	res2, err := mgr.Apply(context.Background(), ApplyRequest{
		Address: "192.168.8.52/24",
		Gateway: "192.168.8.2",
	})
	if err != nil {
		t.Fatalf("second Apply failed: %v", err)
	}
	_ = res2
	if err := mgr.Confirm(context.Background(), "", true); err != nil {
		t.Fatalf("Bearer confirm failed: %v", err)
	}
}

func TestManagerTimeoutAutoRollback(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 29, 1, 10, 0, 0, time.UTC))
	rec := &cmdRecorder{}
	svc := &stubServiceCtrl{fail: true} // test reload failure falling back to restart
	mgr, ifPath, dataDir, _ := newTestManager(t, sampleInterfaces, clk, rec, svc)

	if _, err := mgr.Apply(context.Background(), ApplyRequest{
		Address: "192.168.8.50/24",
		Gateway: "192.168.8.1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.waitApplyDone(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Advance 30s -> still pending
	clk.Advance(30 * time.Second)
	if st := mgr.Status(context.Background()); st.Pending == nil || st.Pending.RemainingSec != 30 {
		t.Fatalf("expected pending with 30s remaining, got %+v", st.Pending)
	}

	// Advance remaining 30s -> auto rollback triggers
	clk.Advance(30 * time.Second)
	if st := mgr.Status(context.Background()); st.Pending != nil {
		t.Fatalf("expected pending cleared after auto rollback, got %+v", st.Pending)
	}
	restored, _ := os.ReadFile(ifPath)
	if string(restored) != sampleInterfaces {
		t.Fatalf("expected original interfaces restored, got:\n%s", string(restored))
	}
	if _, err := os.Stat(filepath.Join(dataDir, DefaultPendingFilename)); !os.IsNotExist(err) {
		t.Fatal("expected pending file removed after rollback")
	}
	if !rec.HasCall("ip", "-4 addr replace 192.168.8.41/24 dev ens192") ||
		!rec.HasCall("ip", "-4 route replace default via 192.168.8.2 dev ens192") ||
		!rec.HasCall("ip", "-4 addr del 192.168.8.50/24 dev ens192") {
		t.Fatalf("missing rollback ip commands: %+v", rec.calls)
	}
	svc.mu.Lock()
	actions := strings.Join(svc.actions, ",")
	svc.mu.Unlock()
	if !strings.Contains(actions, "reload,restart") {
		t.Fatalf("expected reload fallback to restart, got %q", actions)
	}
}

func TestManagerRuntimeFailureTriggersImmediateRollback(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 29, 1, 10, 0, 0, time.UTC))
	rec := &cmdRecorder{}
	rec.fn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" && args[1] == "networking" {
			return []byte("active\n"), nil
		}
		if name == "ip" && len(args) >= 4 && args[1] == "-o" && args[2] == "addr" {
			return []byte("2: ens192    inet 192.168.8.41/24 scope global ens192\n"), nil
		}
		if name == "ip" && len(args) >= 4 && args[1] == "route" && args[2] == "show" {
			return []byte("default via 192.168.8.2 dev ens192\n"), nil
		}
		// Fail on `ip -4 route replace default via 192.168.8.99 ...`
		if name == "ip" && strings.Contains(strings.Join(args, " "), "route replace default via 192.168.8.99") {
			return []byte("RTNETLINK answers: Network is unreachable"), errors.New("exit status 2")
		}
		return nil, nil
	}
	svc := &stubServiceCtrl{}
	mgr, ifPath, dataDir, _ := newTestManager(t, sampleInterfaces, clk, rec, svc)

	if _, err := mgr.Apply(context.Background(), ApplyRequest{
		Address: "192.168.8.50/24",
		Gateway: "192.168.8.99",
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.waitApplyDone(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Must have rolled back immediately
	restored, _ := os.ReadFile(ifPath)
	if string(restored) != sampleInterfaces {
		t.Fatalf("expected immediate rollback of interfaces file, got:\n%s", string(restored))
	}
	if _, err := os.Stat(filepath.Join(dataDir, DefaultPendingFilename)); !os.IsNotExist(err) {
		t.Fatal("expected pending file deleted after failure rollback")
	}
	if clk.ActiveTimers() != 0 {
		t.Fatalf("expected no rollback timer armed after failure rollback, got %d", clk.ActiveTimers())
	}
}

func TestManagerRecoverExpiredAndUnexpired(t *testing.T) {
	t.Run("expired pending rolls back immediately on Recover", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 29, 1, 10, 0, 0, time.UTC))
		rec := &cmdRecorder{}
		svc := &stubServiceCtrl{}
		mgr, ifPath, dataDir, _ := newTestManager(t, "auto ens192\niface ens192 inet static\n    address 192.168.8.50/24\n    gateway 192.168.8.1\n", clk, rec, svc)

		bakPath := ifPath + ".honk-bak-20261129T010800Z"
		if err := os.WriteFile(bakPath, []byte(sampleInterfaces), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			t.Fatal(err)
		}
		ps := pendingState{
			ID:              "20261129T010800Z-aaaa",
			Interface:       "ens192",
			CreatedAt:       clk.Now().Add(-2 * time.Minute),
			Deadline:        clk.Now().Add(-1 * time.Minute),
			Previous:        AddressGateway{Address: "192.168.8.41/24", Gateway: "192.168.8.2"},
			RuntimePrevious: AddressGateway{Address: "192.168.8.41/24", Gateway: "192.168.8.2"},
			Applied:         AddressGateway{Address: "192.168.8.50/24", Gateway: "192.168.8.1"},
			BackupPath:      bakPath,
			NonceSHA256:     "deadbeef",
			NewUIURL:        "http://192.168.8.50:9528/ui/",
		}
		raw, _ := json.Marshal(ps)
		if err := os.WriteFile(filepath.Join(dataDir, DefaultPendingFilename), raw, 0o600); err != nil {
			t.Fatal(err)
		}

		if err := mgr.Recover(context.Background()); err != nil {
			t.Fatalf("Recover failed: %v", err)
		}
		restored, _ := os.ReadFile(ifPath)
		if string(restored) != sampleInterfaces {
			t.Fatalf("expected expired pending rolled back, got:\n%s", string(restored))
		}
		if _, err := os.Stat(filepath.Join(dataDir, DefaultPendingFilename)); !os.IsNotExist(err) {
			t.Fatal("expected pending file deleted")
		}
	})

	t.Run("unexpired pending rearms timer for remaining duration", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 11, 29, 1, 10, 0, 0, time.UTC))
		rec := &cmdRecorder{}
		svc := &stubServiceCtrl{}
		mgr, ifPath, dataDir, _ := newTestManager(t, "auto ens192\niface ens192 inet static\n    address 192.168.8.50/24\n    gateway 192.168.8.1\n", clk, rec, svc)

		bakPath := ifPath + ".honk-bak-20261129T010940Z"
		_ = os.WriteFile(bakPath, []byte(sampleInterfaces), 0o644)
		_ = os.MkdirAll(dataDir, 0o755)
		ps := pendingState{
			ID:              "20261129T010940Z-bbbb",
			Interface:       "ens192",
			CreatedAt:       clk.Now().Add(-20 * time.Second),
			Deadline:        clk.Now().Add(40 * time.Second),
			Previous:        AddressGateway{Address: "192.168.8.41/24", Gateway: "192.168.8.2"},
			RuntimePrevious: AddressGateway{Address: "192.168.8.41/24", Gateway: "192.168.8.2"},
			Applied:         AddressGateway{Address: "192.168.8.50/24", Gateway: "192.168.8.1"},
			BackupPath:      bakPath,
			NonceSHA256:     "deadbeef",
			NewUIURL:        "http://192.168.8.50:9528/ui/",
		}
		raw, _ := json.Marshal(ps)
		_ = os.WriteFile(filepath.Join(dataDir, DefaultPendingFilename), raw, 0o600)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := mgr.Recover(ctx); err != nil {
			t.Fatalf("Recover failed: %v", err)
		}
		if clk.ActiveTimers() != 1 {
			t.Fatalf("expected 1 active timer, got %d", clk.ActiveTimers())
		}

		clk.Advance(20 * time.Second)
		if st := mgr.Status(context.Background()); st.Pending == nil || st.Pending.RemainingSec != 20 {
			t.Fatalf("expected 20s remaining, got %+v", st.Pending)
		}

		clk.Advance(20 * time.Second)
		if st := mgr.Status(context.Background()); st.Pending != nil {
			t.Fatalf("expected rollback after remaining 40s elapsed, got %+v", st.Pending)
		}
		restored, _ := os.ReadFile(ifPath)
		if string(restored) != sampleInterfaces {
			t.Fatalf("expected original interfaces restored, got:\n%s", string(restored))
		}
	})
}

func TestManagerRollbackBeforeDelayedSwitchAndInterfaceResolution(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 29, 1, 10, 0, 0, time.UTC))
	rec := &cmdRecorder{}
	svc := &stubServiceCtrl{}

	root := t.TempDir()
	cfgDir := filepath.Join(root, "etc", "honk")
	dataDir := filepath.Join(root, "var", "lib", "honk")
	ifPath := filepath.Join(root, "etc", "network", "interfaces")
	_ = os.MkdirAll(cfgDir, 0o755)
	_ = os.MkdirAll(filepath.Dir(ifPath), 0o755)
	// No config.dae -> resolves via default route (excluding dae0)
	_ = os.WriteFile(ifPath, []byte("auto enp1s0\niface enp1s0 inet dhcp\n"), 0o644)

	rec.fn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" && args[1] == "networking" {
			return []byte("active\n"), nil
		}
		if name == "ip" && len(args) >= 4 && args[1] == "-o" && args[2] == "addr" {
			return []byte("2: enp1s0    inet 192.168.10.20/24 scope global enp1s0\n"), nil
		}
		if name == "ip" && len(args) >= 4 && args[1] == "route" && args[2] == "show" {
			return []byte("default via 192.168.10.1 dev enp1s0\n"), nil
		}
		return nil, nil
	}

	mgr := NewManager(ManagerOptions{
		InterfacesPath:    ifPath,
		NetplanDir:        filepath.Join(root, "etc", "netplan"),
		SystemdNetworkDir: filepath.Join(root, "etc", "systemd", "network"),
		SystemdDir:        filepath.Join(root, "etc", "systemd", "system"),
		ConfigDir:         cfgDir,
		DataDir:           dataDir,
		HonkServiceMgr:    svc,
		ListenAddr:        ":9528",
		ApplyDelay:        200 * time.Millisecond,
		Runner:            rec.Run,
		LookPath:          func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Clock:             clk,
	})

	st := mgr.Status(context.Background())
	if st.Interface != "enp1s0" || st.Method != "dhcp" || st.Address != "192.168.10.20/24" || st.Gateway != "192.168.10.1" {
		t.Fatalf("unexpected dhcp status: %+v", st)
	}

	if _, err := mgr.Apply(context.Background(), ApplyRequest{
		Address: "192.168.10.30/24",
		Gateway: "192.168.10.1",
	}); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	// Cancel before 200ms delay fires
	if err := mgr.Rollback(context.Background()); err != nil {
		t.Fatalf("Rollback before switch failed: %v", err)
	}
	if rec.HasCall("ip", "-4 addr replace") {
		t.Fatal("expected delayed switch cancelled before ip addr replace ran")
	}
	if stAfter := mgr.Status(context.Background()); stAfter.Pending != nil {
		t.Fatalf("expected pending cleared, got %+v", stAfter.Pending)
	}
}
