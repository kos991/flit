package bootstrap

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"honkd/internal/installer"
	"honkd/internal/tune"
)

func TestIsDebianFamily(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{"debian13", "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n", true},
		{"ubuntu", "ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n", true},
		{"armbian", "ID=armbian\nID_LIKE=debian\nPRETTY_NAME=\"Armbian 25\"\n", true},
		{"derivative", "ID=raspbian\nID_LIKE=\"debian\"\n", true},
		{"alpine", "ID=alpine\nPRETTY_NAME=\"Alpine Linux v3.21\"\n", false},
		{"rocky", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := IsDebianFamily(tc.raw)
			if got != tc.want {
				t.Fatalf("IsDebianFamily(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func fakeFileInfo() os.FileInfo {
	fi, _ := os.Stat(".")
	return fi
}

func TestRunWithEnvFullDebianPipeline(t *testing.T) {
	var healthHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sys/health" {
			http.NotFound(w, r)
			return
		}
		if atomic.AddInt32(&healthHits, 1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok","upstream_ok":true,"version":"0.1.0-beta.7"}`))
	}))
	defer srv.Close()

	var cmds []string
	var selfCopied bool
	var extrasCalled bool
	var cakeCalled bool
	var netbirdCalled bool

	systemdDir := "/etc/systemd/system"
	env := Env{
		GOOS:    "linux",
		GetEUID: func() int { return 0 },
		ReadFile: func(p string) ([]byte, error) {
			if p == "/etc/os-release" {
				return []byte("ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n"), nil
			}
			return nil, os.ErrNotExist
		},
		Stat: func(p string) (os.FileInfo, error) {
			switch filepath.ToSlash(p) {
			case "/sys/kernel/btf/vmlinux",
				"/etc/ssl/certs/ca-certificates.crt",
				systemdDir + "/honk-quic-reject.service",
				systemdDir + "/honk-route-tune.service",
				systemdDir + "/honk-cake.service",
				systemdDir + "/honk-oxidns.service":
				return fakeFileInfo(), nil
			default:
				return nil, os.ErrNotExist
			}
		},
		Executable: func() (string, error) { return "/tmp/honkd-linux-amd64", nil },
		LookPath: func(name string) (string, error) {
			if name == "nft" || name == "ethtool" {
				return "", errors.New("not found")
			}
			return "/usr/bin/" + name, nil
		},
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if name == "systemctl" && len(args) == 2 && args[0] == "is-enabled" && args[1] == "honk-oxidns" {
				return []byte("enabled\n"), nil
			}
			return nil, nil
		},
		HTTPClient: srv.Client(),
		Now:        time.Now,
		Sleep:      func(time.Duration) {},
		SelfInstallCopy: func(src, dst string) error {
			selfCopied = (src == filepath.Clean("/tmp/honkd-linux-amd64") && dst == filepath.Clean("/usr/local/bin/honkd"))
			return nil
		},
		InstallFiles: func(opts installer.Options) (*installer.Result, error) {
			return &installer.Result{
				LanInterface: "ens192",
				Steps:        []installer.Step{{Path: "/usr/local/bin/honk-core", Action: "overwritten", Kind: "file"}},
			}, nil
		},
		ApplyTune: func(opts tune.ApplyOptions) (*tune.ApplyResult, error) {
			return &tune.ApplyResult{Profile: "balanced"}, nil
		},
		ApplyExtras: func(_ context.Context, opts tune.StackExtrasApplyOptions) (tune.StackExtrasApplyResult, error) {
			extrasCalled = opts.RouteTune != nil && *opts.RouteTune && opts.QuicReject != nil && *opts.QuicReject
			return tune.StackExtrasApplyResult{Applied: true, Changes: []string{"route_tune: enabled", "quic_reject: enabled"}}, nil
		},
		ApplyCAKE: func(_ context.Context, opts tune.CakeApplyOptions) (tune.CakeApplyResult, error) {
			cakeCalled = (opts.Interface == "ens192")
			return tune.CakeApplyResult{Applied: true, Interface: "ens192", Message: "CAKE ok"}, nil
		},
		InstallNetbird: func(_ context.Context, opts Options) (string, error) {
			netbirdCalled = true
			return "NetBird v0.84.1 已就绪（来源：项目内置离线包）", nil
		},
	}

	res, err := RunWithEnv(context.Background(), Options{
		Listen:        srv.URL,
		ForceBin:      true,
		HealthTimeout: 5 * time.Second,
	}, env)
	if err != nil {
		t.Fatalf("RunWithEnv failed: %v", err)
	}
	if !selfCopied {
		t.Fatalf("expected SelfInstallCopy to be invoked")
	}
	if !extrasCalled || !cakeCalled || !netbirdCalled {
		t.Fatalf("expected extras (%v), cake (%v), and netbird (%v) to be called", extrasCalled, cakeCalled, netbirdCalled)
	}
	if !res.Healthy {
		t.Fatalf("expected Healthy=true, got %+v", res)
	}

	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "apt-get update -qq") || !strings.Contains(joined, "apt-get install -y --no-install-recommends nftables ethtool") {
		t.Fatalf("expected apt-get to install missing nftables & ethtool, got:\n%s", joined)
	}

	// Verify strict service restart order: extras/cake -> honk-core -> honk-oxidns -> honkd
	idxQuic := strings.Index(joined, "systemctl restart honk-quic-reject")
	idxCore := strings.Index(joined, "systemctl restart honk-core")
	idxOxi := strings.Index(joined, "systemctl restart honk-oxidns")
	idxHonkd := strings.Index(joined, "systemctl restart honkd")
	if !(idxQuic >= 0 && idxQuic < idxCore && idxCore < idxOxi && idxOxi < idxHonkd) {
		t.Fatalf("unexpected service restart order:\n%s", joined)
	}
}

func TestRunWithEnvSkipsAptWhenAllDepsPresent(t *testing.T) {
	var aptCalled bool
	env := Env{
		GOOS:    "linux",
		GetEUID: func() int { return 0 },
		ReadFile: func(p string) ([]byte, error) {
			return []byte("ID=debian\nPRETTY_NAME=\"Debian 13\"\n"), nil
		},
		Stat: func(p string) (os.FileInfo, error) {
			return fakeFileInfo(), nil
		},
		Executable: func() (string, error) { return "/usr/local/bin/honkd", nil },
		LookPath:   func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "apt-get" {
				aptCalled = true
			}
			return nil, nil
		},
		InstallFiles: func(opts installer.Options) (*installer.Result, error) {
			return &installer.Result{LanInterface: "eth0"}, nil
		},
		ApplyTune: func(opts tune.ApplyOptions) (*tune.ApplyResult, error) {
			return &tune.ApplyResult{Profile: "balanced"}, nil
		},
		ApplyExtras: func(_ context.Context, opts tune.StackExtrasApplyOptions) (tune.StackExtrasApplyResult, error) {
			return tune.StackExtrasApplyResult{Applied: true}, nil
		},
		ApplyCAKE: func(_ context.Context, opts tune.CakeApplyOptions) (tune.CakeApplyResult, error) {
			return tune.CakeApplyResult{Applied: true}, nil
		},
	}

	_, err := RunWithEnv(context.Background(), Options{SkipHealthCheck: true}, env)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if aptCalled {
		t.Fatalf("apt-get should not be called when all dependencies are already installed")
	}
}

func TestRunWithEnvPreflightRejectsAlpineAndMissingBTF(t *testing.T) {
	alpineEnv := Env{
		GOOS:    "linux",
		GetEUID: func() int { return 0 },
		ReadFile: func(p string) ([]byte, error) {
			return []byte("ID=alpine\nPRETTY_NAME=\"Alpine Linux v3.21\"\n"), nil
		},
		Stat:     func(p string) (os.FileInfo, error) { return fakeFileInfo(), nil },
		LookPath: func(name string) (string, error) { return "/bin/" + name, nil },
	}
	if _, err := RunWithEnv(context.Background(), Options{}, alpineEnv); err == nil || !strings.Contains(err.Error(), "only Debian-family") {
		t.Fatalf("expected Alpine rejection, got %v", err)
	}

	noBTFEnv := Env{
		GOOS:    "linux",
		GetEUID: func() int { return 0 },
		ReadFile: func(p string) ([]byte, error) {
			return []byte("ID=debian\nPRETTY_NAME=\"Debian 13\"\n"), nil
		},
		Stat:     func(p string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		LookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil },
	}
	if _, err := RunWithEnv(context.Background(), Options{}, noBTFEnv); err == nil || !strings.Contains(err.Error(), "BTF") {
		t.Fatalf("expected BTF rejection, got %v", err)
	}
}

func TestRunWithEnvDryRunHasNoSideEffects(t *testing.T) {
	env := Env{
		GOOS:    "linux",
		GetEUID: func() int { return 1000 }, // dry-run allowed as non-root
		ReadFile: func(p string) ([]byte, error) {
			return []byte("ID=debian\nPRETTY_NAME=\"Debian 13\"\n"), nil
		},
		Stat: func(p string) (os.FileInfo, error) {
			if filepath.ToSlash(p) == "/sys/kernel/btf/vmlinux" {
				return fakeFileInfo(), nil
			}
			return nil, os.ErrNotExist
		},
		Executable: func() (string, error) { return "/tmp/honkd-linux-amd64", nil },
		LookPath: func(name string) (string, error) {
			if name == "nft" {
				return "", errors.New("missing")
			}
			return "/usr/bin/" + name, nil
		},
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			t.Fatalf("dry-run must not execute %s %v", name, args)
			return nil, nil
		},
		SelfInstallCopy: func(src, dst string) error {
			t.Fatalf("dry-run must not copy binary")
			return nil
		},
		InstallFiles: func(opts installer.Options) (*installer.Result, error) {
			if !opts.DryRun {
				t.Fatalf("expected installer DryRun=true")
			}
			return &installer.Result{DryRun: true, LanInterface: "ens192"}, nil
		},
		ApplyTune: func(opts tune.ApplyOptions) (*tune.ApplyResult, error) {
			if !opts.DryRun {
				t.Fatalf("expected tune DryRun=true")
			}
			return &tune.ApplyResult{Profile: "balanced"}, nil
		},
		ApplyExtras: func(_ context.Context, opts tune.StackExtrasApplyOptions) (tune.StackExtrasApplyResult, error) {
			t.Fatalf("dry-run must not call ApplyExtras")
			return tune.StackExtrasApplyResult{}, nil
		},
		ApplyCAKE: func(_ context.Context, opts tune.CakeApplyOptions) (tune.CakeApplyResult, error) {
			if !opts.DryRun {
				t.Fatalf("expected cake DryRun=true")
			}
			return tune.CakeApplyResult{Message: "[dry-run] cake"}, nil
		},
	}

	res, err := RunWithEnv(context.Background(), Options{DryRun: true}, env)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !strings.Contains(res.FormatText(), "honkd bootstrap [DRY-RUN]") {
		t.Fatalf("unexpected dry-run text:\n%s", res.FormatText())
	}
}
