package tune

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseDefaultRouteAttrsAndBuildRouteTuneStatus(t *testing.T) {
	tunedOutput := "default via 192.168.1.1 dev eth0 proto static metric 100 initcwnd 32 initrwnd 32 quickack 1 fastopen_no_cookie 1\n"
	st := buildRouteTuneStatus("active", tunedOutput)
	if !st.Active {
		t.Fatalf("expected Active=true, got %+v", st)
	}
	if st.InitCWND != 32 || st.InitRWND != 32 || !st.QuickACK || !st.FastopenNoCookie {
		t.Fatalf("unexpected parsed route attrs: %+v", st)
	}
	if !strings.Contains(st.Detail, "initcwnd=32") || !strings.Contains(st.Detail, "initrwnd=32") || !strings.Contains(st.Detail, "quickack=1") || !strings.Contains(st.Detail, "fastopen_no_cookie=1") {
		t.Fatalf("unexpected Detail: %q", st.Detail)
	}

	plainOutput := "default via 10.0.0.1 dev ens18 proto dhcp metric 100\n"
	stOff := buildRouteTuneStatus("inactive", plainOutput)
	if stOff.Active || stOff.InitCWND != 0 || stOff.InitRWND != 0 || stOff.QuickACK || stOff.FastopenNoCookie {
		t.Fatalf("expected inactive route tune status, got %+v", stOff)
	}

	tokens, hadAttrs := stripRouteTuneTokens(tunedOutput)
	if !hadAttrs {
		t.Fatalf("expected hadAttrs=true")
	}
	stripped := strings.Join(tokens, " ")
	if stripped != "default via 192.168.1.1 dev eth0 proto static metric 100" {
		t.Fatalf("unexpected stripped route line: %q", stripped)
	}

	plainTokens, hadPlain := stripRouteTuneTokens(plainOutput)
	if hadPlain || strings.Join(plainTokens, " ") != strings.TrimSpace(plainOutput) {
		t.Fatalf("unexpected plain strip: hadPlain=%v tokens=%v", hadPlain, plainTokens)
	}
}

func TestDetectStackExtrasNonLinux(t *testing.T) {
	st := detectStackExtrasWithEnv(context.Background(), extrasEnv{goos: "windows"})
	if st == nil {
		t.Fatalf("expected non-nil StackExtrasStatus on non-Linux")
	}
	if st.RouteTune.Active || st.PktQoS.Active || st.QuicReject.Active {
		t.Fatalf("expected all extras inactive on non-Linux, got %+v", st)
	}
	if st.RouteTune.ServiceState != "unavailable" || st.PktQoS.ServiceState != "unavailable" || st.QuicReject.ServiceState != "unavailable" {
		t.Fatalf("expected unavailable service states on non-Linux, got %+v", st)
	}
}

func TestApplyAndDetectStackExtrasLinuxLifecycle(t *testing.T) {
	base := t.TempDir()
	env := extrasEnv{
		goos:              "linux",
		routeScriptPath:   filepath.Join(base, "usr", "local", "sbin", "honk-route-tune.sh"),
		pktQoSNftPath:     filepath.Join(base, "etc", "honk", "pkt-qos.nft"),
		quicRejectNftPath: filepath.Join(base, "etc", "honk", "quic-reject.nft"),
		systemdDir:        filepath.Join(base, "etc", "systemd", "system"),
		lookPath: func(name string) (string, error) {
			return "/usr/sbin/" + name, nil
		},
	}

	activeUnits := map[string]bool{}
	nftTables := map[string]bool{}
	defaultRoute := "default via 192.168.1.1 dev eth0 proto static metric 100"
	lanRoute := "192.168.1.0/24 proto kernel scope link src 192.168.1.2"
	var cmds []string

	env.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmdLine := name + " " + strings.Join(args, " ")
		cmds = append(cmds, cmdLine)

		switch name {
		case "systemctl":
			if len(args) >= 2 && args[0] == "is-active" {
				if activeUnits[args[1]] {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), errors.New("exit status 3")
			}
			if len(args) >= 3 && args[0] == "enable" && args[1] == "--now" {
				unit := args[2]
				activeUnits[unit] = true
				switch unit {
				case routeTuneServiceName:
					defaultRoute = "default via 192.168.1.1 dev eth0 proto static metric 100 initcwnd 32 initrwnd 32 quickack 1 fastopen_no_cookie 1"
					lanRoute = "192.168.1.0/24 proto kernel scope link src 192.168.1.2 initcwnd 32 initrwnd 32 quickack 1 fastopen_no_cookie 1"
				case pktQoSServiceName:
					nftTables["honk_pkt_qos"] = true
				case quicRejectService:
					nftTables["honk_quic_reject"] = true
				}
				return nil, nil
			}
			if len(args) >= 3 && args[0] == "disable" && args[1] == "--now" {
				unit := args[2]
				activeUnits[unit] = false
				return nil, nil
			}
			return nil, nil

		case "ip":
			if strings.Contains(cmdLine, "route show default") {
				return []byte(defaultRoute + "\n"), nil
			}
			if strings.Contains(cmdLine, "route show dev eth0 scope link") {
				return []byte(lanRoute + "\n"), nil
			}
			if strings.Contains(cmdLine, "route replace default") {
				defaultRoute = strings.Join(args[3:], " ")
				return nil, nil
			}
			if strings.Contains(cmdLine, "route replace 192.168.1.0/24") {
				lanRoute = strings.Join(args[3:], " ")
				return nil, nil
			}
			return nil, nil

		case "nft":
			if len(args) >= 4 && args[0] == "list" && args[1] == "table" && args[2] == "inet" {
				if nftTables[args[3]] {
					return []byte("table inet " + args[3] + " {}\n"), nil
				}
				return []byte("Error: No such file or directory\n"), errors.New("exit status 1")
			}
			if len(args) >= 4 && args[0] == "delete" && args[1] == "table" && args[2] == "inet" {
				delete(nftTables, args[3])
				return nil, nil
			}
			return nil, nil
		}
		return nil, nil
	}

	// Empty options must return ErrInvalidOption.
	if _, err := applyStackExtrasWithEnv(context.Background(), StackExtrasApplyOptions{}, env); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("expected ErrInvalidOption for empty options, got %v", err)
	}

	// Enable all three extras.
	tVal := true
	resEnable, err := applyStackExtrasWithEnv(context.Background(), StackExtrasApplyOptions{
		RouteTune:  &tVal,
		PktQoS:     &tVal,
		QuicReject: &tVal,
	}, env)
	if err != nil {
		t.Fatalf("enable extras failed: %v", err)
	}
	if !resEnable.Applied || resEnable.Status == nil {
		t.Fatalf("expected Applied=true and non-nil Status, got %+v", resEnable)
	}
	if !resEnable.Status.RouteTune.Active || resEnable.Status.RouteTune.InitCWND != 32 || resEnable.Status.RouteTune.InitRWND != 32 || !resEnable.Status.RouteTune.QuickACK || !resEnable.Status.RouteTune.FastopenNoCookie {
		t.Fatalf("expected active route_tune status, got %+v", resEnable.Status.RouteTune)
	}
	if !resEnable.Status.PktQoS.Active || !resEnable.Status.QuicReject.Active {
		t.Fatalf("expected active pkt_qos and quic_reject, got %+v", resEnable.Status)
	}

	// Verify generated files exist with expected contents.
	scriptBytes, err := os.ReadFile(env.routeScriptPath)
	if err != nil || !strings.Contains(string(scriptBytes), "quickack 1 fastopen_no_cookie 1") {
		t.Fatalf("unexpected route script (err=%v):\n%s", err, string(scriptBytes))
	}
	qosBytes, err := os.ReadFile(env.pktQoSNftPath)
	if err != nil || !strings.Contains(string(qosBytes), "table inet honk_pkt_qos") || !strings.Contains(string(qosBytes), "meta priority set 0:7") {
		t.Fatalf("unexpected pkt-qos.nft (err=%v):\n%s", err, string(qosBytes))
	}
	quicBytes, err := os.ReadFile(env.quicRejectNftPath)
	if err != nil || !strings.Contains(string(quicBytes), "table inet honk_quic_reject") || !strings.Contains(string(quicBytes), "icmpx type port-unreachable") {
		t.Fatalf("unexpected quic-reject.nft (err=%v):\n%s", err, string(quicBytes))
	}
	for _, unit := range []string{"honk-route-tune.service", "honk-pkt-qos.service", "honk-quic-reject.service"} {
		if _, err := os.Stat(filepath.Join(env.systemdDir, unit)); err != nil {
			t.Fatalf("expected unit file %s: %v", unit, err)
		}
	}

	// Disable all three extras.
	fVal := false
	resDisable, err := applyStackExtrasWithEnv(context.Background(), StackExtrasApplyOptions{
		RouteTune:  &fVal,
		PktQoS:     &fVal,
		QuicReject: &fVal,
	}, env)
	if err != nil {
		t.Fatalf("disable extras failed: %v", err)
	}
	if resDisable.Status.RouteTune.Active || resDisable.Status.PktQoS.Active || resDisable.Status.QuicReject.Active {
		t.Fatalf("expected all extras inactive after disable, got %+v", resDisable.Status)
	}
	if strings.Contains(defaultRoute, "initcwnd") {
		t.Fatalf("expected default route attrs to be stripped, got %q", defaultRoute)
	}
	if strings.Contains(lanRoute, "initcwnd") {
		t.Fatalf("expected LAN route attrs to be stripped, got %q", lanRoute)
	}
}

func TestStatusWithPathIncludesStackExtras(t *testing.T) {
	st := StatusWithPath(filepath.Join(t.TempDir(), "99-honk-tcp.conf"))
	if st.StackExtras == nil {
		t.Fatalf("expected StatusWithPath to populate StackExtras")
	}
}
