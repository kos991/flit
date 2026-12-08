package tune

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyCAKESuccessAndUnitWritten(t *testing.T) {
	tmpDir := t.TempDir()
	var cmds []string

	env := cakeEnv{
		goos:       "linux",
		systemdDir: tmpDir,
		lookPath: func(name string) (string, error) {
			switch name {
			case "tc":
				return "/usr/sbin/tc", nil
			case "modprobe":
				return "/usr/sbin/modprobe", nil
			case "systemctl":
				return "/usr/bin/systemctl", nil
			case "ip":
				return "/usr/sbin/ip", nil
			default:
				return "", errors.New("not found")
			}
		},
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			cmds = append(cmds, cmd)
			if name == "ip" {
				return []byte("default via 192.168.8.2 dev ens192 proto static\n"), nil
			}
			if name == "systemctl" && len(args) >= 1 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			if strings.HasSuffix(name, "tc") && len(args) >= 2 && args[0] == "qdisc" && args[1] == "show" {
				return []byte("qdisc cake 8001: root refcnt 2 unlimited besteffort dual-srchost nonat nowash ack-filter no-split-gso rtt 100ms noatm overhead 38 mpu 84\n"), nil
			}
			return nil, nil
		},
		writeFile: func(path string, data []byte, perm uint32) error {
			return os.WriteFile(path, data, 0o644)
		},
	}

	res, err := applyCAKEWithEnv(context.Background(), CakeApplyOptions{}, env)
	if err != nil {
		t.Fatalf("applyCAKEWithEnv failed: %v", err)
	}
	if !res.Applied || res.Skipped {
		t.Fatalf("expected Applied=true Skipped=false, got %+v", res)
	}
	if res.Interface != "ens192" {
		t.Fatalf("expected auto-detected iface ens192, got %q", res.Interface)
	}

	unitBytes, err := os.ReadFile(filepath.Join(tmpDir, "honk-cake.service"))
	if err != nil {
		t.Fatalf("read honk-cake.service: %v", err)
	}
	unit := string(unitBytes)
	if !strings.Contains(unit, "ExecStart=/usr/sbin/tc qdisc replace dev ens192 root cake unlimited besteffort dual-srchost nonat nowash ack-filter no-split-gso rtt 100ms noatm overhead 38 mpu 84") {
		t.Fatalf("unexpected unit content:\n%s", unit)
	}
	if !strings.Contains(unit, "ExecStartPre=-/usr/sbin/modprobe sch_cake") {
		t.Fatalf("expected modprobe ExecStartPre in unit:\n%s", unit)
	}

	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "systemctl enable honk-cake") || !strings.Contains(joined, "systemctl restart honk-cake") {
		t.Fatalf("expected systemctl enable & restart, got:\n%s", joined)
	}
}

func TestApplyCAKEGracefulFallbackWhenUnsupported(t *testing.T) {
	env := cakeEnv{
		goos:       "linux",
		systemdDir: t.TempDir(),
		lookPath: func(name string) (string, error) {
			return "/usr/sbin/" + name, nil
		},
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if strings.HasSuffix(name, "tc") && len(args) >= 2 && args[0] == "qdisc" && args[1] == "replace" {
				return []byte("RTNETLINK answers: No such file or directory"), errors.New("exit status 2")
			}
			return nil, nil
		},
		writeFile: func(path string, data []byte, perm uint32) error {
			t.Fatalf("should not write systemd unit when CAKE is unsupported")
			return nil
		},
	}

	res, err := applyCAKEWithEnv(context.Background(), CakeApplyOptions{Interface: "eth0"}, env)
	if err != nil {
		t.Fatalf("expected graceful nil error when CAKE unsupported, got %v", err)
	}
	if res.Applied || !res.Skipped {
		t.Fatalf("expected Applied=false Skipped=true, got %+v", res)
	}
	if !strings.Contains(res.Warning, "不支持 CAKE") {
		t.Fatalf("expected unsupported warning, got %q", res.Warning)
	}
}

func TestApplyCAKEDryRun(t *testing.T) {
	env := cakeEnv{
		goos:       "linux",
		systemdDir: "/etc/systemd/system",
		lookPath: func(name string) (string, error) {
			return "/usr/sbin/" + name, nil
		},
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if strings.HasSuffix(name, "tc") && len(args) >= 2 && args[0] == "qdisc" && args[1] == "replace" {
				t.Fatalf("dry-run must not run tc qdisc replace")
			}
			return nil, nil
		},
		writeFile: func(path string, data []byte, perm uint32) error {
			t.Fatalf("dry-run must not write unit file")
			return nil
		},
	}

	res, err := applyCAKEWithEnv(context.Background(), CakeApplyOptions{
		Interface: "ens192",
		DryRun:    true,
	}, env)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if res.Applied || res.Skipped {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}
	if !strings.Contains(res.Message, "[dry-run]") {
		t.Fatalf("expected dry-run message, got %q", res.Message)
	}
}
