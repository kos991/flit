package netbird

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"honkd/internal/bundle"
	"honkd/internal/service"
)

type fakeSvcMgr struct {
	actions []string
}

func (f *fakeSvcMgr) Do(_ context.Context, action string) (service.ActionResult, error) {
	f.actions = append(f.actions, action)
	return service.ActionResult{OK: true}, nil
}

func TestEnsureConfigDAEWt0(t *testing.T) {
	orig := "global {\n    wan_interface: auto\n    lan_interface: ens192\n}\n"

	added, changed := EnsureConfigDAEWt0(orig, true)
	if !changed {
		t.Fatal("expected change when adding wt0")
	}
	if !strings.Contains(added, "    lan_interface: ens192, wt0\n") {
		t.Fatalf("unexpected added config:\n%s", added)
	}
	if !HasConfigDAEWt0(added) {
		t.Fatal("expected HasConfigDAEWt0=true")
	}

	if _, changedAgain := EnsureConfigDAEWt0(added, true); changedAgain {
		t.Fatal("expected idempotent no-op when wt0 already present")
	}

	removed, changed := EnsureConfigDAEWt0(added, false)
	if !changed {
		t.Fatal("expected change when removing wt0")
	}
	if removed != orig {
		t.Fatalf("expected original restored, got:\n%s", removed)
	}
}

func TestEnsureRoutingNetbirdBypass(t *testing.T) {
	orig := `# managed: routing rules
routing {
    pname(oxidns) -> direct(must)
    pname(nexttrace) -> direct(must)
    dip(192.168.0.142) -> direct(must)
    fallback: Proxy
}
`
	withNB, changed := EnsureRoutingNetbirdBypass(orig, true, "nb.example.com")
	if !changed {
		t.Fatal("expected bypass injection")
	}
	for _, want := range []string{
		"pname(netbird) -> direct(must) # managed: netbird-bypass",
		"dip(100.64.0.0/10) -> direct(must) # managed: netbird-bypass",
		"domain(full:nb.example.com) -> direct(must) # managed: netbird-bypass",
	} {
		if !strings.Contains(withNB, want) {
			t.Fatalf("missing %q in:\n%s", want, withNB)
		}
	}
	if strings.Index(withNB, "pname(netbird)") > strings.Index(withNB, "dip(192.168.0.142)") {
		t.Fatalf("expected netbird rules above dip(192.168.0.142):\n%s", withNB)
	}

	if _, changedAgain := EnsureRoutingNetbirdBypass(withNB, true, "nb.example.com"); changedAgain {
		t.Fatal("expected idempotent bypass")
	}

	cleared, changed := EnsureRoutingNetbirdBypass(withNB, false, "nb.example.com")
	if !changed {
		t.Fatal("expected clean removal")
	}
	if cleared != orig {
		t.Fatalf("expected original restored, got:\n%s", cleared)
	}
}

func TestParseNetbirdStatusJSON(t *testing.T) {
	raw := []byte(`{
  "cliVersion": "0.84.1",
  "daemonVersion": "0.84.1",
  "daemonStatus": "Connected",
  "management": {"url": "https://nb.example.com:443", "connected": true},
  "netbirdIp": "100.88.1.10/16",
  "fqdn": "gw-142.netbird.selfhosted",
  "peers": {
    "total": 2,
    "connected": 1,
    "details": [
      {"fqdn": "phone.netbird.selfhosted", "netbirdIp": "100.88.1.11", "status": "Connected", "connectionType": "P2P", "latency": 12400000},
      {"fqdn": "gw-82.netbird.selfhosted", "netbirdIp": "100.88.1.12", "status": "Disconnected", "connectionType": "", "latency": "0s"}
    ]
  }
}`)
	st, err := ParseNetbirdStatusJSON(raw)
	if err != nil {
		t.Fatalf("ParseNetbirdStatusJSON: %v", err)
	}
	if !st.Connected || st.Wt0IP != "100.88.1.10" || st.PeersTotal != 2 || st.PeersConnected != 1 {
		t.Fatalf("unexpected parsed status: %+v", st)
	}
	if len(st.Peers) != 2 || st.Peers[0].Name != "phone" || st.Peers[0].LatencyMs == nil || *st.Peers[0].LatencyMs != 12.4 {
		t.Fatalf("unexpected peers: %+v", st.Peers)
	}
}

func TestManagerUpAndDownLifecycle(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "etc")
	dataDir := filepath.Join(dir, "var")
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.dae"), []byte("global {\n    lan_interface: ens192\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"), []byte("routing {\n    pname(oxidns) -> direct(must)\n    fallback: Proxy\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := &fakeSvcMgr{}
	wt0Up := false
	var cmds [][]string

	mgr := NewManager(ManagerOptions{
		ConfigDir:       cfgDir,
		DataDir:         dataDir,
		HonkServiceMgr:  svc,
		LookPath:        func(string) (string, error) { return "/usr/bin/netbird", nil },
		ServiceActive:   func(context.Context, string) bool { return true },
		IfaceExists:     func(name string) bool { return name == "wt0" && wt0Up },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmds = append(cmds, append([]string{name}, args...))
			isNB := filepath.Base(name) == "netbird"
			if isNB && len(args) > 0 && args[0] == "up" {
				// Bypass must already exist in 30-routing.dae when `netbird up` runs.
				routingBytes, _ := os.ReadFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"))
				if !strings.Contains(string(routingBytes), "domain(full:nb.selfhosted.org) -> direct(must)") {
					return nil, errors.New("routing bypass missing before netbird up")
				}
				wt0Up = true
				return nil, nil
			}
			if isNB && len(args) > 0 && args[0] == "down" {
				// wt0 must already be detached from config.dae before `netbird down`.
				daeBytes, _ := os.ReadFile(filepath.Join(cfgDir, "config.dae"))
				if HasConfigDAEWt0(string(daeBytes)) {
					return nil, errors.New("wt0 still in config.dae during netbird down")
				}
				wt0Up = false
				return nil, nil
			}
			if isNB && len(args) >= 2 && args[0] == "status" {
				if wt0Up {
					return []byte(`{"daemonVersion":"0.84.1","daemonStatus":"Connected","management":{"url":"https://nb.selfhosted.org","connected":true},"netbirdIp":"100.88.0.2/16","peers":{"total":0,"connected":0,"details":[]}}`), nil
				}
				return []byte(`{"daemonVersion":"0.84.1","daemonStatus":"NeedsLogin","management":{"url":"https://nb.selfhosted.org","connected":false},"netbirdIp":"","peers":{"total":0,"connected":0,"details":[]}}`), nil
			}
			return nil, nil
		},
	})

	secretKey := "AAAA-SECRET-SETUP-KEY-9999"
	st, err := mgr.Up(context.Background(), UpRequest{
		ManagementURL: "https://nb.selfhosted.org",
		SetupKey:      secretKey,
		Hostname:      "honk-142",
	})
	if err != nil {
		t.Fatalf("Up failed: %v", err)
	}
	if !st.Connected || !st.Wt0InLan || st.Wt0IP != "100.88.0.2" {
		t.Fatalf("unexpected Up status: %+v", st)
	}

	// Verify setup_key was never written to disk.
	cfgBytes, _ := os.ReadFile(filepath.Join(dataDir, configFilename))
	if strings.Contains(string(cfgBytes), secretKey) {
		t.Fatal("setup_key must never be persisted to disk")
	}

	stDown, err := mgr.Down(context.Background())
	if err != nil {
		t.Fatalf("Down failed: %v", err)
	}
	if stDown.Connected || stDown.Wt0InLan {
		t.Fatalf("expected disconnected and wt0 detached after Down: %+v", stDown)
	}
	if len(cmds) < 2 || len(svc.actions) < 3 {
		t.Fatalf("unexpected command/service counts: cmds=%d svc=%v", len(cmds), svc.actions)
	}
}

func makeNetbirdTarGz(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	hdr := &tar.Header{
		Name: "netbird",
		Mode: 0o755,
		Size: int64(len(payload)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestManagerInstallFromBundle(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	systemdDir := filepath.Join(dir, "systemd")
	logDir := filepath.Join(dir, "log")

	var serviceRunning bool
	var cmds []string
	mgr := NewManager(ManagerOptions{
		ConfigDir:  filepath.Join(dir, "etc"),
		DataDir:    filepath.Join(dir, "var"),
		BinDir:     binDir,
		SystemdDir: systemdDir,
		LogDir:     logDir,
		GOOS:       "linux",
		GOARCH:     "amd64",
		LookPath: func(name string) (string, error) {
			if name == "systemctl" {
				return "/bin/systemctl", nil
			}
			return "", errors.New("not found")
		},
		ServiceActive: func(context.Context, string) bool { return serviceRunning },
		BundleHasAsset: func(name string) bool { return name == "netbird" },
		BundleExtract: func(name string, opts bundle.ExtractOptions) ([]bundle.ExtractStep, error) {
			dst := filepath.Join(opts.BinDir, "netbird")
			if err := writeFileAtomic(dst, []byte("NETBIRD_BUNDLE_BIN"), 0o755); err != nil {
				return nil, err
			}
			return []bundle.ExtractStep{{Name: "netbird", Path: dst, Action: "extracted", Kind: "file"}}, nil
		},
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if name == "systemctl" && len(args) >= 3 && args[0] == "enable" {
				serviceRunning = true
				return nil, nil
			}
			if filepath.Base(name) == "netbird" && len(args) >= 2 && args[0] == "status" {
				return []byte(`{"daemonVersion":"0.84.1","daemonStatus":"NeedsLogin","management":{"url":"","connected":false},"peers":{"total":0,"connected":0,"details":[]}}`), nil
			}
			return nil, nil
		},
	})

	res, err := mgr.Install(context.Background())
	if err != nil {
		t.Fatalf("Install from bundle failed: %v", err)
	}
	if !res.OK || res.Method != "bundle" || !res.ServiceActive || res.Version != "0.84.1" {
		t.Fatalf("unexpected bundle install result: %+v", res)
	}
	unitBytes, err := os.ReadFile(filepath.Join(systemdDir, "netbird.service"))
	if err != nil || !strings.Contains(string(unitBytes), "service run") {
		t.Fatalf("expected rendered netbird.service, err=%v content=%s", err, string(unitBytes))
	}
	if len(cmds) < 2 {
		t.Fatalf("expected systemctl commands, got %v", cmds)
	}
}

func TestManagerInstallFromGitHub(t *testing.T) {
	tarball := makeNetbirdTarGz(t, []byte("NETBIRD_GH_ELF"))
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"v0.84.1","assets":[{"name":"netbird_0.84.1_linux_amd64.tar.gz","browser_download_url":"` + srv.URL + `/dl/netbird_0.84.1_linux_amd64.tar.gz"}]}`))
		case "/dl/netbird_0.84.1_linux_amd64.tar.gz":
			_, _ = w.Write(tarball)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	systemdDir := filepath.Join(dir, "systemd")
	logDir := filepath.Join(dir, "log")

	serviceRunning := false
	mgr := NewManager(ManagerOptions{
		ConfigDir:      filepath.Join(dir, "etc"),
		DataDir:        filepath.Join(dir, "var"),
		BinDir:         binDir,
		SystemdDir:     systemdDir,
		LogDir:         logDir,
		GOOS:           "linux",
		GOARCH:         "amd64",
		HTTPClient:     srv.Client(),
		ReleaseAPIURL:  srv.URL + "/releases/latest",
		BundleHasAsset: func(string) bool { return false },
		LookPath: func(name string) (string, error) {
			if name == "systemctl" {
				return "/bin/systemctl", nil
			}
			return "", errors.New("not found")
		},
		ServiceActive: func(context.Context, string) bool { return serviceRunning },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 3 && args[0] == "enable" {
				serviceRunning = true
				return nil, nil
			}
			if filepath.Base(name) == "netbird" && len(args) >= 2 && args[0] == "status" {
				return []byte(`{"daemonVersion":"0.84.1","daemonStatus":"NeedsLogin","management":{"url":"","connected":false},"peers":{"total":0,"connected":0,"details":[]}}`), nil
			}
			return nil, nil
		},
	})

	res, err := mgr.Install(context.Background())
	if err != nil {
		t.Fatalf("Install from GitHub failed: %v", err)
	}
	if !res.OK || res.Method != "github" || !res.ServiceActive {
		t.Fatalf("unexpected github install result: %+v", res)
	}
	got, err := os.ReadFile(filepath.Join(binDir, "netbird"))
	if err != nil || string(got) != "NETBIRD_GH_ELF" {
		t.Fatalf("unexpected installed binary: err=%v data=%q", err, string(got))
	}
}
