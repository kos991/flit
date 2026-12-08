package tune

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	routeTuneScriptPath  = "/usr/local/sbin/honk-route-tune.sh"
	routeTuneServiceName = "honk-route-tune"
	pktQoSNftPath        = "/etc/honk/pkt-qos.nft"
	pktQoSServiceName    = "honk-pkt-qos"
	quicRejectNftPath    = "/etc/honk/quic-reject.nft"
	quicRejectService    = "honk-quic-reject"
	defaultSystemdDir    = "/etc/systemd/system"

	defaultRouteInitCWND = 32
	defaultRouteInitRWND = 32
)

// RouteTuneStatus describes the runtime state of TCP route-level tuning
// (initcwnd / initrwnd / quickack / fastopen_no_cookie).
type RouteTuneStatus struct {
	Active           bool   `json:"active"`
	ServiceState     string `json:"service_state"`
	InitCWND         int    `json:"initcwnd,omitempty"`
	InitRWND         int    `json:"initrwnd,omitempty"`
	QuickACK         bool   `json:"quickack"`
	FastopenNoCookie bool   `json:"fastopen_no_cookie"`
	Detail           string `json:"detail"`
}

// SimpleExtraStatus describes the runtime state of an auxiliary network-stack feature.
type SimpleExtraStatus struct {
	Active       bool   `json:"active"`
	ServiceState string `json:"service_state"`
	Detail       string `json:"detail"`
}

// StackExtrasStatus aggregates runtime status of optional Linux network stack extras.
type StackExtrasStatus struct {
	Cake       CakeStatus        `json:"cake"`
	RouteTune  RouteTuneStatus   `json:"route_tune"`
	PktQoS     SimpleExtraStatus `json:"pkt_qos"`
	QuicReject SimpleExtraStatus `json:"quic_reject"`
}

// StackExtrasApplyOptions specifies which optional network stack extras to enable or disable.
type StackExtrasApplyOptions struct {
	Cake          *bool    `json:"cake,omitempty"`
	RouteTune     *bool    `json:"route_tune,omitempty"`
	PktQoS        *bool    `json:"pkt_qos,omitempty"`
	QuicReject    *bool    `json:"quic_reject,omitempty"`
	QuicExemptIPs []string `json:"quic_exempt_ips,omitempty"`
}

// StackExtrasApplyResult summarizes changes applied to Linux network stack extras.
type StackExtrasApplyResult struct {
	Applied  bool               `json:"applied"`
	Changes  []string           `json:"changes"`
	Warnings []string           `json:"warnings,omitempty"`
	Status   *StackExtrasStatus `json:"status"`
	Message  string             `json:"message"`
}

type extrasRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

type extrasEnv struct {
	goos              string
	run               extrasRunner
	lookPath          func(string) (string, error)
	routeScriptPath   string
	pktQoSNftPath     string
	quicRejectNftPath string
	systemdDir        string
}

func defaultExtrasEnv() extrasEnv {
	return extrasEnv{
		goos:              runtime.GOOS,
		run:               defaultExtrasRunner,
		lookPath:          exec.LookPath,
		routeScriptPath:   routeTuneScriptPath,
		pktQoSNftPath:     pktQoSNftPath,
		quicRejectNftPath: quicRejectNftPath,
		systemdDir:        defaultSystemdDir,
	}
}

func defaultExtrasRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

// DetectStackExtras probes the host for route_tune, pkt_qos, and quic_reject status.
// On non-Linux systems it returns graceful inactive defaults.
func DetectStackExtras(ctx context.Context) *StackExtrasStatus {
	return detectStackExtrasWithEnv(ctx, defaultExtrasEnv())
}

func (e extrasEnv) toCakeEnv() cakeEnv {
	return cakeEnv{
		goos:       e.goos,
		run:        e.run,
		lookPath:   e.lookPath,
		systemdDir: e.systemdDir,
		writeFile: func(path string, data []byte, perm uint32) error {
			return writeFileAtomic(path, data, 0o644)
		},
	}
}

func detectStackExtrasWithEnv(ctx context.Context, env extrasEnv) *StackExtrasStatus {
	if env.goos != "linux" {
		return &StackExtrasStatus{
			Cake: CakeStatus{
				Supported:    false,
				Active:       false,
				ServiceState: "unavailable",
				Detail:       "仅支持 Linux 宿主机",
			},
			RouteTune: RouteTuneStatus{
				Active:       false,
				ServiceState: "unavailable",
				Detail:       "仅支持 Linux 宿主机",
			},
			PktQoS: SimpleExtraStatus{
				Active:       false,
				ServiceState: "unavailable",
				Detail:       "仅支持 Linux 宿主机",
			},
			QuicReject: SimpleExtraStatus{
				Active:       false,
				ServiceState: "unavailable",
				Detail:       "仅支持 Linux 宿主机",
			},
		}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// 0. cake qdisc
	cakeSt := detectCAKEWithEnv(dctx, "", env.toCakeEnv())

	// 1. route_tune
	rtSvcState := querySystemctlIsActive(dctx, env, routeTuneServiceName)
	var routeOut string
	if _, err := env.lookPath("ip"); err == nil {
		out, _ := env.run(dctx, "ip", "route", "show", "default")
		routeOut = string(out)
	}
	routeSt := buildRouteTuneStatus(rtSvcState, routeOut)

	// 2. pkt_qos
	qosSvcState := querySystemctlIsActive(dctx, env, pktQoSServiceName)
	qosNftLoaded := checkNftTableExists(dctx, env, "honk_pkt_qos")
	qosSt := buildSimpleExtraStatus(qosSvcState, qosNftLoaded, "inet honk_pkt_qos")

	// 3. quic_reject
	quicSvcState := querySystemctlIsActive(dctx, env, quicRejectService)
	quicNftLoaded := checkNftTableExists(dctx, env, "honk_quic_reject")
	quicSt := buildSimpleExtraStatus(quicSvcState, quicNftLoaded, "inet honk_quic_reject")

	return &StackExtrasStatus{
		Cake:       cakeSt,
		RouteTune:  routeSt,
		PktQoS:     qosSt,
		QuicReject: quicSt,
	}
}

func querySystemctlIsActive(ctx context.Context, env extrasEnv, unit string) string {
	if _, err := env.lookPath("systemctl"); err != nil {
		return "unavailable"
	}
	out, _ := env.run(ctx, "systemctl", "is-active", unit)
	state := strings.TrimSpace(string(out))
	if idx := strings.IndexByte(state, '\n'); idx >= 0 {
		state = strings.TrimSpace(state[:idx])
	}
	if state == "" {
		return "unknown"
	}
	return state
}

func checkNftTableExists(ctx context.Context, env extrasEnv, table string) bool {
	if _, err := env.lookPath("nft"); err != nil {
		return false
	}
	_, err := env.run(ctx, "nft", "list", "table", "inet", table)
	return err == nil
}

type parsedDefaultRoute struct {
	Dev              string
	InitCWND         int
	InitRWND         int
	QuickACK         bool
	FastopenNoCookie bool
}

func parseDefaultRouteAttrs(output string) parsedDefaultRoute {
	var best parsedDefaultRoute
	found := false

	for _, rawLine := range strings.Split(output, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		var cur parsedDefaultRoute
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "dev":
				if i+1 < len(fields) {
					cur.Dev = fields[i+1]
					i++
				}
			case "initcwnd":
				if i+1 < len(fields) {
					if v, err := strconv.Atoi(fields[i+1]); err == nil && v > 0 {
						cur.InitCWND = v
					}
					i++
				}
			case "initrwnd":
				if i+1 < len(fields) {
					if v, err := strconv.Atoi(fields[i+1]); err == nil && v > 0 {
						cur.InitRWND = v
					}
					i++
				}
			case "quickack":
				if i+1 < len(fields) {
					cur.QuickACK = fields[i+1] != "0"
					i++
				}
			case "fastopen_no_cookie":
				if i+1 < len(fields) {
					cur.FastopenNoCookie = fields[i+1] != "0"
					i++
				}
			}
		}

		if !found {
			best = cur
			found = true
		}
		if cur.InitCWND > 0 || cur.InitRWND > 0 || cur.QuickACK || cur.FastopenNoCookie {
			return cur
		}
	}

	return best
}

func buildRouteTuneStatus(svcState, routeOutput string) RouteTuneStatus {
	parsed := parseDefaultRouteAttrs(routeOutput)
	hasAttrs := parsed.InitCWND > 0 || parsed.InitRWND > 0 || parsed.QuickACK || parsed.FastopenNoCookie
	active := svcState == "active" || hasAttrs

	var parts []string
	if parsed.InitCWND > 0 {
		parts = append(parts, fmt.Sprintf("initcwnd=%d", parsed.InitCWND))
	}
	if parsed.InitRWND > 0 {
		parts = append(parts, fmt.Sprintf("initrwnd=%d", parsed.InitRWND))
	}
	if parsed.QuickACK {
		parts = append(parts, "quickack=1")
	}
	if parsed.FastopenNoCookie {
		parts = append(parts, "fastopen_no_cookie=1")
	}

	detail := "未启用"
	if len(parts) > 0 {
		detail = strings.Join(parts, " ")
		if parsed.Dev != "" {
			detail += fmt.Sprintf(" (%s)", parsed.Dev)
		}
	} else if svcState == "active" {
		detail = "systemd 服务运行中（默认路由未检测到属性）"
	}

	return RouteTuneStatus{
		Active:           active,
		ServiceState:     svcState,
		InitCWND:         parsed.InitCWND,
		InitRWND:         parsed.InitRWND,
		QuickACK:         parsed.QuickACK,
		FastopenNoCookie: parsed.FastopenNoCookie,
		Detail:           detail,
	}
}

func buildSimpleExtraStatus(svcState string, nftLoaded bool, tableLabel string) SimpleExtraStatus {
	active := svcState == "active" || nftLoaded
	detail := "未启用"
	switch {
	case nftLoaded && svcState == "active":
		detail = fmt.Sprintf("nftables %s 已加载 · systemd 服务已启用", tableLabel)
	case nftLoaded:
		detail = fmt.Sprintf("nftables %s 已加载", tableLabel)
	case svcState == "active":
		detail = "systemd 服务运行中"
	}
	return SimpleExtraStatus{
		Active:       active,
		ServiceState: svcState,
		Detail:       detail,
	}
}

// ApplyStackExtras enables or disables optional Linux network stack extras
// (route_tune, pkt_qos, quic_reject).
func ApplyStackExtras(ctx context.Context, opts StackExtrasApplyOptions) (StackExtrasApplyResult, error) {
	return applyStackExtrasWithEnv(ctx, opts, defaultExtrasEnv())
}

func applyStackExtrasWithEnv(ctx context.Context, opts StackExtrasApplyOptions, env extrasEnv) (StackExtrasApplyResult, error) {
	if opts.Cake == nil && opts.RouteTune == nil && opts.PktQoS == nil && opts.QuicReject == nil {
		return StackExtrasApplyResult{}, fmt.Errorf("%w: at least one of cake, route_tune, pkt_qos, or quic_reject must be specified", ErrInvalidOption)
	}
	if env.goos != "linux" {
		return StackExtrasApplyResult{
			Status: detectStackExtrasWithEnv(ctx, env),
		}, fmt.Errorf("stack extras are only supported on Linux (current OS: %s)", env.goos)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var changes []string
	var warnings []string

	if opts.Cake != nil {
		if *opts.Cake {
			cakeRes, err := applyCAKEWithEnv(ctx, CakeApplyOptions{}, env.toCakeEnv())
			if cakeRes.Warning != "" {
				warnings = append(warnings, cakeRes.Warning)
			}
			if err != nil {
				return StackExtrasApplyResult{
					Changes:  changes,
					Warnings: warnings,
					Status:   detectStackExtrasWithEnv(ctx, env),
				}, err
			}
			if cakeRes.Applied {
				changes = append(changes, "cake: enabled")
			} else {
				changes = append(changes, "cake: skipped")
			}
		} else {
			w, err := disableCAKEWithEnv(ctx, "", env.toCakeEnv())
			warnings = append(warnings, w...)
			if err != nil {
				return StackExtrasApplyResult{
					Changes:  changes,
					Warnings: warnings,
					Status:   detectStackExtrasWithEnv(ctx, env),
				}, err
			}
			changes = append(changes, "cake: disabled")
		}
	}

	if opts.RouteTune != nil {
		if *opts.RouteTune {
			if err := enableRouteTune(ctx, env); err != nil {
				return StackExtrasApplyResult{
					Changes:  changes,
					Warnings: warnings,
					Status:   detectStackExtrasWithEnv(ctx, env),
				}, err
			}
			changes = append(changes, "route_tune: enabled")
		} else {
			w, err := disableRouteTune(ctx, env)
			warnings = append(warnings, w...)
			if err != nil {
				return StackExtrasApplyResult{
					Changes:  changes,
					Warnings: warnings,
					Status:   detectStackExtrasWithEnv(ctx, env),
				}, err
			}
			changes = append(changes, "route_tune: disabled")
		}
	}

	if opts.PktQoS != nil {
		if *opts.PktQoS {
			if err := enableNftExtra(ctx, env, pktQoSServiceName, env.pktQoSNftPath, pktQoSNftContent, "honk_pkt_qos", "honk nftables small-packet QoS priority marking"); err != nil {
				return StackExtrasApplyResult{
					Changes:  changes,
					Warnings: warnings,
					Status:   detectStackExtrasWithEnv(ctx, env),
				}, err
			}
			changes = append(changes, "pkt_qos: enabled")
		} else {
			w, err := disableNftExtra(ctx, env, pktQoSServiceName, "honk_pkt_qos")
			warnings = append(warnings, w...)
			if err != nil {
				return StackExtrasApplyResult{
					Changes:  changes,
					Warnings: warnings,
					Status:   detectStackExtrasWithEnv(ctx, env),
				}, err
			}
			changes = append(changes, "pkt_qos: disabled")
		}
	}

	if opts.QuicReject != nil {
		if *opts.QuicReject {
			nftBody := RenderQuicRejectNft(opts.QuicExemptIPs)
			if err := enableNftExtra(ctx, env, quicRejectService, env.quicRejectNftPath, nftBody, "honk_quic_reject", "honk nftables external QUIC (UDP/443) fast reject"); err != nil {
				return StackExtrasApplyResult{
					Changes:  changes,
					Warnings: warnings,
					Status:   detectStackExtrasWithEnv(ctx, env),
				}, err
			}
			changes = append(changes, "quic_reject: enabled")
		} else {
			w, err := disableNftExtra(ctx, env, quicRejectService, "honk_quic_reject")
			warnings = append(warnings, w...)
			if err != nil {
				return StackExtrasApplyResult{
					Changes:  changes,
					Warnings: warnings,
					Status:   detectStackExtrasWithEnv(ctx, env),
				}, err
			}
			changes = append(changes, "quic_reject: disabled")
		}
	}

	status := detectStackExtrasWithEnv(ctx, env)
	return StackExtrasApplyResult{
		Applied:  true,
		Changes:  changes,
		Warnings: warnings,
		Status:   status,
		Message:  "已应用协议栈增强配置：" + strings.Join(changes, "，"),
	}, nil
}

func enableRouteTune(ctx context.Context, env extrasEnv) error {
	if err := writeFileAtomic(env.routeScriptPath, []byte(renderRouteTuneScript()), 0o755); err != nil {
		return fmt.Errorf("write %s: %w", env.routeScriptPath, err)
	}
	unitPath := filepath.Join(env.systemdDir, routeTuneServiceName+".service")
	if err := writeFileAtomic(unitPath, []byte(renderRouteTuneUnit(env.routeScriptPath)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", unitPath, err)
	}
	if err := runSystemctlStrict(ctx, env, "daemon-reload"); err != nil {
		return err
	}
	if err := runSystemctlStrict(ctx, env, "enable", "--now", routeTuneServiceName); err != nil {
		return err
	}
	// Restart ensures the oneshot script executes immediately even if the unit was already active.
	if err := runSystemctlStrict(ctx, env, "restart", routeTuneServiceName); err != nil {
		return err
	}
	return nil
}

func disableRouteTune(ctx context.Context, env extrasEnv) ([]string, error) {
	var warnings []string

	if err := disableSystemdUnitBestEffort(ctx, env, routeTuneServiceName); err != nil {
		return warnings, err
	}

	if _, err := env.lookPath("ip"); err != nil {
		warnings = append(warnings, "ip 命令不可用，跳过清理默认路由属性")
		return warnings, nil
	}

	out, err := env.run(ctx, "ip", "-4", "route", "show", "default")
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("查询默认路由失败: %v", err))
		return warnings, nil
	}

	var defaultDev string
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "default ") {
			continue
		}
		if defaultDev == "" {
			defaultDev = parseDefaultRouteAttrs(line).Dev
		}
		baseTokens, hadAttrs := stripRouteTuneTokens(line)
		if !hadAttrs || len(baseTokens) == 0 {
			continue
		}
		args := append([]string{"-4", "route", "replace"}, baseTokens...)
		if rout, rerr := env.run(ctx, "ip", args...); rerr != nil {
			warnings = append(warnings, fmt.Sprintf("重置默认路由属性失败: %v (%s)", rerr, strings.TrimSpace(string(rout))))
		}
	}

	if defaultDev != "" {
		if lanOut, lerr := env.run(ctx, "ip", "-4", "route", "show", "dev", defaultDev, "scope", "link"); lerr == nil {
			for _, rawLine := range strings.Split(string(lanOut), "\n") {
				line := strings.TrimSpace(rawLine)
				if line == "" {
					continue
				}
				baseTokens, hadAttrs := stripRouteTuneTokens(line)
				if !hadAttrs || len(baseTokens) == 0 {
					continue
				}
				// Ensure dev <defaultDev> is included when ip route show dev omits "dev <name>"
				if !containsToken(baseTokens, "dev") {
					baseTokens = append(baseTokens, "dev", defaultDev)
				}
				args := append([]string{"-4", "route", "replace"}, baseTokens...)
				if rout, rerr := env.run(ctx, "ip", args...); rerr != nil {
					warnings = append(warnings, fmt.Sprintf("重置 LAN 路由属性失败: %v (%s)", rerr, strings.TrimSpace(string(rout))))
				}
			}
		}
	}

	return warnings, nil
}

func enableNftExtra(ctx context.Context, env extrasEnv, svcName, nftPath, nftContent, tableName, description string) error {
	if err := writeFileAtomic(nftPath, []byte(nftContent), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", nftPath, err)
	}
	nftBin := "/usr/sbin/nft"
	if found, err := env.lookPath("nft"); err == nil && strings.TrimSpace(found) != "" {
		nftBin = found
	}
	unitPath := filepath.Join(env.systemdDir, svcName+".service")
	if err := writeFileAtomic(unitPath, []byte(renderNftUnit(description, nftBin, nftPath, tableName)), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", unitPath, err)
	}
	if err := runSystemctlStrict(ctx, env, "daemon-reload"); err != nil {
		return err
	}
	if err := runSystemctlStrict(ctx, env, "enable", "--now", svcName); err != nil {
		return err
	}
	if err := runSystemctlStrict(ctx, env, "restart", svcName); err != nil {
		return err
	}
	return nil
}

func disableNftExtra(ctx context.Context, env extrasEnv, svcName, tableName string) ([]string, error) {
	var warnings []string

	if err := disableSystemdUnitBestEffort(ctx, env, svcName); err != nil {
		return warnings, err
	}

	if _, err := env.lookPath("nft"); err != nil {
		warnings = append(warnings, fmt.Sprintf("nft 命令不可用，无法删除 table inet %s", tableName))
		return warnings, nil
	}

	out, err := env.run(ctx, "nft", "delete", "table", "inet", tableName)
	if err != nil {
		lmsg := strings.ToLower(strings.TrimSpace(string(out)) + " " + err.Error())
		if !strings.Contains(lmsg, "no such file or directory") && !strings.Contains(lmsg, "does not exist") {
			warnings = append(warnings, fmt.Sprintf("删除 nft 表 inet %s 失败: %v (%s)", tableName, err, strings.TrimSpace(string(out))))
		}
	}
	return warnings, nil
}

func runSystemctlStrict(ctx context.Context, env extrasEnv, args ...string) error {
	if _, err := env.lookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl unavailable: %w", err)
	}
	out, err := env.run(ctx, "systemctl", args...)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func disableSystemdUnitBestEffort(ctx context.Context, env extrasEnv, unit string) error {
	if _, err := env.lookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl unavailable: %w", err)
	}
	out, err := env.run(ctx, "systemctl", "disable", "--now", unit)
	if err != nil {
		lmsg := strings.ToLower(strings.TrimSpace(string(out)) + " " + err.Error())
		if strings.Contains(lmsg, "does not exist") ||
			strings.Contains(lmsg, "not loaded") ||
			strings.Contains(lmsg, "not-found") ||
			strings.Contains(lmsg, "no such file") {
			return nil
		}
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("systemctl disable --now %s: %w: %s", unit, err, msg)
		}
		return fmt.Errorf("systemctl disable --now %s: %w", unit, err)
	}
	return nil
}

func stripRouteTuneTokens(routeLine string) ([]string, bool) {
	fields := strings.Fields(routeLine)
	out := make([]string, 0, len(fields))
	hadAttrs := false
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "initcwnd", "initrwnd", "quickack", "fastopen_no_cookie":
			hadAttrs = true
			if i+1 < len(fields) {
				i++
			}
		default:
			out = append(out, fields[i])
		}
	}
	return out, hadAttrs
}

func containsToken(tokens []string, want string) bool {
	for _, t := range tokens {
		if t == want {
			return true
		}
	}
	return false
}

func renderRouteTuneScript() string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

strip_route_attrs() {
    awk '{
        out=""
        for (i=1; i<=NF; i++) {
            if ($i=="initcwnd" || $i=="initrwnd" || $i=="quickack" || $i=="fastopen_no_cookie") {
                i++
                continue
            }
            out = (out=="" ? $i : out " " $i)
        }
        print out
    }'
}

DEFAULT_ROUTE="$(ip -4 route show default | head -n1 || true)"
if [ -n "$DEFAULT_ROUTE" ]; then
    DEFAULT_DEV="$(printf '%%s\n' "$DEFAULT_ROUTE" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    BASE_DEF="$(printf '%%s\n' "$DEFAULT_ROUTE" | strip_route_attrs)"
    # shellcheck disable=SC2086
    ip -4 route change $BASE_DEF quickack 1 fastopen_no_cookie 1

    if [ -n "${DEFAULT_DEV:-}" ]; then
        while IFS= read -r lan_route; do
            [ -z "$lan_route" ] && continue
            BASE_LAN="$(printf '%%s\n' "$lan_route" | strip_route_attrs)"
            case " $BASE_LAN " in
                *" dev "*) ;;
                *) BASE_LAN="$BASE_LAN dev $DEFAULT_DEV" ;;
            esac
            # shellcheck disable=SC2086
            ip -4 route change $BASE_LAN quickack 1 fastopen_no_cookie 1 || true
        done < <(ip -4 route show dev "$DEFAULT_DEV" scope link || true)
    fi
fi
`)
}

func renderRouteTuneUnit(scriptPath string) string {
	return fmt.Sprintf(`[Unit]
Description=honk TCP route attribute tuning (initcwnd/initrwnd/quickack/tfo)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s

[Install]
WantedBy=multi-user.target
`, filepath.ToSlash(scriptPath))
}

func renderNftUnit(description, nftBin, nftPath, tableName string) string {
	return fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-%s delete table inet %s
ExecStart=%s -f %s
ExecStop=-%s delete table inet %s

[Install]
WantedBy=multi-user.target
`, description, filepath.ToSlash(nftBin), tableName, filepath.ToSlash(nftBin), filepath.ToSlash(nftPath), filepath.ToSlash(nftBin), tableName)
}

const pktQoSNftContent = `table inet honk_pkt_qos {
    chain classify_small {
        # DNS (port 53) -> fq highprio (TC_PRIO_CONTROL = 0:7 -> band 0 + internal highprio)
        udp dport 53 counter meta priority set 0:7 accept
        udp sport 53 counter meta priority set 0:7 accept
        tcp dport 53 counter meta priority set 0:7 accept
        tcp sport 53 counter meta priority set 0:7 accept

        # ICMP / ICMPv6 -> fq highprio
        meta l4proto { icmp, ipv6-icmp } counter meta priority set 0:7 accept

        # TCP handshake & control (SYN/FIN/RST) -> fq highprio
        tcp flags & (syn | fin | rst) != 0 counter meta priority set 0:7 accept

        # Pure TCP ACKs & tiny interactive packets (<=128B) -> fq highprio
        meta l4proto tcp meta length <= 128 counter meta priority set 0:7 accept

        # Initial flow handshake burst (TLS/Reality ClientHello/ServerHello, first 16KB, <=512B) -> fq highprio
        meta l4proto tcp ct bytes < 16384 meta length <= 512 counter meta priority set 0:7 accept
    }

    chain output {
        type filter hook output priority mangle; policy accept;
        jump classify_small
    }

    chain postrouting {
        type filter hook postrouting priority mangle; policy accept;
        jump classify_small
    }
}
`

// RenderQuicRejectNft renders the inet honk_quic_reject nftables ruleset.
// LAN client QUIC (forward chain) is always rejected so browsers fall back to TCP/HTTP2;
// gateway-originated output exempts RFC1918/loopback AND any configured UDP-443 proxy node IPs
// (such as Hysteria2 / TUIC / Juicity servers listening on UDP/443) so honk-core never self-blocks.
func RenderQuicRejectNft(exemptIPs []string) string {
	v4Set := make(map[string]struct{})
	v6Set := make(map[string]struct{})
	for _, raw := range exemptIPs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if ip := net.ParseIP(trimmed); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				v4Set[v4.String()] = struct{}{}
			} else {
				v6Set[ip.String()] = struct{}{}
			}
			continue
		}
		if _, cidr, err := net.ParseCIDR(trimmed); err == nil && cidr != nil {
			if cidr.IP.To4() != nil {
				v4Set[cidr.String()] = struct{}{}
			} else {
				v6Set[cidr.String()] = struct{}{}
			}
		}
	}
	v4List := make([]string, 0, 4+len(v4Set))
	v4List = append(v4List, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
	extraV4 := make([]string, 0, len(v4Set))
	for ip := range v4Set {
		extraV4 = append(extraV4, ip)
	}
	sort.Strings(extraV4)
	v4List = append(v4List, extraV4...)

	var sb strings.Builder
	sb.WriteString("table inet honk_quic_reject {\n")
	sb.WriteString("    chain output {\n")
	sb.WriteString("        type filter hook output priority 0; policy accept;\n")
	fmt.Fprintf(&sb, "        ip daddr != { %s } udp dport 443 reject with icmpx type port-unreachable\n", strings.Join(v4List, ", "))
	if len(v6Set) > 0 {
		extraV6 := make([]string, 0, len(v6Set))
		for ip := range v6Set {
			extraV6 = append(extraV6, ip)
		}
		sort.Strings(extraV6)
		v6List := append([]string{"::1", "fe80::/10", "fc00::/7"}, extraV6...)
		fmt.Fprintf(&sb, "        ip6 daddr != { %s } udp dport 443 reject with icmpx type port-unreachable\n", strings.Join(v6List, ", "))
	}
	sb.WriteString("    }\n")
	sb.WriteString("    chain forward {\n")
	sb.WriteString("        type filter hook forward priority 0; policy accept;\n")
	sb.WriteString("        ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } udp dport 443 reject with icmpx type port-unreachable\n")
	sb.WriteString("    }\n")
	sb.WriteString("}\n")
	return sb.String()
}

// SyncQuicRejectExemptIPs updates /etc/honk/quic-reject.nft and reloads honk-quic-reject
// ONLY if honk-quic-reject is currently active and the exemption rules actually changed.
func SyncQuicRejectExemptIPs(ctx context.Context, exemptIPs []string) (bool, error) {
	return syncQuicRejectExemptIPsWithEnv(ctx, defaultExtrasEnv(), exemptIPs)
}

func syncQuicRejectExemptIPsWithEnv(ctx context.Context, env extrasEnv, exemptIPs []string) (bool, error) {
	if env.goos != "linux" {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	st := detectStackExtrasWithEnv(ctx, env)
	if st == nil || !st.QuicReject.Active {
		return false, nil
	}
	desired := RenderQuicRejectNft(exemptIPs)
	if cur, err := os.ReadFile(env.quicRejectNftPath); err == nil && string(cur) == desired {
		return false, nil
	}
	if err := enableNftExtra(ctx, env, quicRejectService, env.quicRejectNftPath, desired, "honk_quic_reject", "honk nftables external QUIC (UDP/443) fast reject"); err != nil {
		return false, err
	}
	return true, nil
}
