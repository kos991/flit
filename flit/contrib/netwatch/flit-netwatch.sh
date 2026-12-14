#!/usr/bin/env bash
# flit-netwatch: read-only gateway health recorder.
# Probes DNS / captive / proxy / core stats every 5s; on any failure writes an
# incident snapshot to /var/log/flit-netwatch/. Never changes forwarding state.
set -u

LOG_DIR=/var/log/flit-netwatch
HB="$LOG_DIR/heartbeat.log"
INTERVAL=5
HB_EVERY=60
SNAP_MIN_GAP=60
SNAP_KEEP=200
HB_MAX_BYTES=$((5 * 1024 * 1024))

# Auto-detect active Flit Rust services vs legacy .142 naming, with independent env overrides.
if systemctl is-active --quiet flit-core.service 2>/dev/null; then
    DEF_CORE_UNIT=flit-core
    DEF_DNS_UNIT=flit-oxidns
    DEF_PANEL_UNIT=flit-panel
elif systemctl is-active --quiet core7.service 2>/dev/null; then
    DEF_CORE_UNIT=core7
    DEF_DNS_UNIT=honk-oxidns
    DEF_PANEL_UNIT=honkd
elif systemctl list-unit-files flit-core.service --no-legend 2>/dev/null | grep -q 'flit-core\.service'; then
    DEF_CORE_UNIT=flit-core
    DEF_DNS_UNIT=flit-oxidns
    DEF_PANEL_UNIT=flit-panel
else
    DEF_CORE_UNIT=core7
    DEF_DNS_UNIT=honk-oxidns
    DEF_PANEL_UNIT=honkd
fi
CORE_UNIT="${FLIT_NETWATCH_CORE_UNIT:-$DEF_CORE_UNIT}"
DNS_UNIT="${FLIT_NETWATCH_DNS_UNIT:-$DEF_DNS_UNIT}"
PANEL_UNIT="${FLIT_NETWATCH_PANEL_UNIT:-$DEF_PANEL_UNIT}"
STATS_URL="${FLIT_NETWATCH_STATS_URL:-http://127.0.0.1:19529/stats}"
PROJ_STATS_URL="${FLIT_NETWATCH_PROJ_STATS_URL:-http://127.0.0.1:9526/stats}"
SERVICES="${FLIT_NETWATCH_SERVICES:-$CORE_UNIT $DNS_UNIT $PANEL_UNIT}"

mkdir -p "$LOG_DIR" || echo "flit-netwatch: warn: failed to create $LOG_DIR" >&2

ms_now() { awk '{printf "%.0f\n", $1*1000}' /proc/uptime 2>/dev/null || date +%s%3N; }
mono_sec() { awk '{print int($1)}' /proc/uptime 2>/dev/null || date +%s; }

probe() {
    # sets globals: R_* (result) and T_* (ms)
    local t0
    t0=$(ms_now); R_DNS_CN=$(dig @127.0.0.1 www.baidu.com +time=2 +tries=1 +short 2>/dev/null | grep -Em1 '^[0-9.]+$'); T_DNS_CN=$(( $(ms_now) - t0 ))
    t0=$(ms_now); R_DNS_GL=$(dig @127.0.0.1 www.google.com +time=2 +tries=1 +short 2>/dev/null | grep -Em1 '^[0-9.]+$'); T_DNS_GL=$(( $(ms_now) - t0 ))
    t0=$(ms_now); R_CAPTIVE=$(curl -s -m3 -o /dev/null -w '%{http_code}' http://captive.apple.com/hotspot-detect.html 2>/dev/null); T_CAPTIVE=$(( $(ms_now) - t0 ))
    t0=$(ms_now); R_PROXY=$(curl -s -m5 -o /dev/null -w '%{http_code}' https://www.google.com/generate_204 2>/dev/null); T_PROXY=$(( $(ms_now) - t0 ))
    local R_STATS_OK=0
    if R_STATS=$(curl -fsS -m2 "$STATS_URL" 2>/dev/null); then
        R_STATS_OK=1
    else
        R_STATS=""
    fi
    R_NODE=$(printf '%s' "$R_STATS" | grep -o '"active_node":"[^"]*"' | cut -d'"' -f4)
    R_POOL=$(printf '%s' "$R_STATS" | grep -o '"warm_pool":{[^}]*}' | sed 's/"warm_pool"://')
    R_ROUTE=$(ip route show default 2>/dev/null | head -1)

    local svc_ok=1 svc_count=0 svc_states="" st=""
    for svc in $SERVICES; do
        svc_count=$((svc_count + 1))
        st=$(systemctl is-active "$svc" 2>/dev/null || true)
        [ -n "$st" ] || st="unknown"
        svc_states="${svc_states:+$svc_states,}$st"
        [ "$st" = "active" ] || svc_ok=0
    done
    [ "$svc_count" -gt 0 ] || svc_ok=0
    R_SVC="$svc_states"

    FAILS=""
    [ -n "$R_DNS_CN" ] || FAILS="$FAILS dns_cn"
    [ -n "$R_DNS_GL" ] || FAILS="$FAILS dns_global"
    [ "$R_CAPTIVE" = "200" ] || FAILS="$FAILS captive"
    [ "$R_PROXY" = "204" ] || FAILS="$FAILS proxy"
    local stats_valid=0
    if [ "$R_STATS_OK" -eq 1 ] && [ -n "$R_STATS" ] && [ -n "$R_NODE" ]; then
        if command -v python3 >/dev/null 2>&1; then
            if printf '%s' "$R_STATS" | python3 -c 'import json,sys; d=json.load(sys.stdin); v=isinstance(d,dict) and d.get("datapath_ready"); sys.exit(0 if (v is True or (type(v) is int and v==1)) and isinstance(d.get("active_node"),str) and bool(d.get("active_node")) else 1)' 2>/dev/null; then
                stats_valid=1
            fi
        elif command -v jq >/dev/null 2>&1; then
            if printf '%s' "$R_STATS" | jq -se 'length == 1 and (.[0] | type == "object" and (.datapath_ready == 1 or .datapath_ready == true) and ((.active_node // "") | (type == "string" and length > 0)))' >/dev/null 2>&1; then
                stats_valid=1
            fi
        fi
    fi
    if [ "$stats_valid" -eq 1 ]; then
        :
    else
        FAILS="$FAILS core_stats"
    fi
    [ -n "$R_ROUTE" ] || FAILS="$FAILS default_route"
    [ "$svc_ok" -eq 1 ] || FAILS="$FAILS services"
    FAILS="${FAILS# }"
}

summary_line() {
    printf '%s dns_cn=%s(%sms) dns_gl=%s(%sms) captive=%s(%sms) proxy=%s(%sms) node=%s pool=%s svc=%s fails=[%s]\n' \
        "$(date '+%F %T')" "${R_DNS_CN:-FAIL}" "$T_DNS_CN" "${R_DNS_GL:-FAIL}" "$T_DNS_GL" \
        "${R_CAPTIVE:-000}" "$T_CAPTIVE" "${R_PROXY:-000}" "$T_PROXY" \
        "${R_NODE:-?}" "${R_POOL:-?}" "${R_SVC:-?}" "$FAILS"
}

rotate_hb() {
    [ -f "$HB" ] || return 0
    local sz
    sz=$(stat -c %s "$HB" 2>/dev/null || echo 0)
    if [ "$sz" -gt "$HB_MAX_BYTES" ]; then
        rm -f "$HB.3"; [ -f "$HB.2" ] && mv "$HB.2" "$HB.3"; [ -f "$HB.1" ] && mv "$HB.1" "$HB.2"; mv "$HB" "$HB.1"
    fi
}

section() { printf '\n===== %s =====\n' "$1"; }

snapshot() {
    local reason="$1" f tmp
    mkdir -p "$LOG_DIR" || return 1
    tmp=$(mktemp "$LOG_DIR/.tmp-incident-XXXXXX") || return 1
    {
        echo "flit-netwatch incident  reason: $reason"
        section "probe summary"; summary_line
        section "default route"; echo "$R_ROUTE"
        section "/stats"; echo "$R_STATS"
        section "/stats (projection)"; curl -fsS -m2 "$PROJ_STATS_URL" 2>/dev/null || echo "(unavailable)"
        section "journalctl $CORE_UNIT (-2min)"; journalctl -u "$CORE_UNIT" --since '-2min' --no-pager 2>&1 | tail -300
        section "journalctl $DNS_UNIT (-2min)"; journalctl -u "$DNS_UNIT" --since '-2min' --no-pager 2>&1 | tail -200
        section "tc -s qdisc"; tc -s qdisc 2>&1
        section "ss -s"; ss -s 2>&1
        section "ip rule"; ip rule 2>&1
        section "ip route show table all"; ip route show table all 2>&1 | head -100
        section "bpftool net show"; bpftool net show 2>/dev/null
        section "loadavg"; cat /proc/loadavg
        section "free -m"; free -m
        echo "===== END ====="
    } > "$tmp" 2>&1 || true
    f="$LOG_DIR/incident-$(date +%Y%m%d-%H%M%S)-$$-${tmp##*-}.txt"
    if [ -s "$tmp" ] && grep -q '^===== END =====$' "$tmp" && mv -f "$tmp" "$f"; then
        ls -1t "$LOG_DIR"/incident-*.txt 2>/dev/null | tail -n +$((SNAP_KEEP + 1)) | xargs -r rm -f
        echo "$f"
        return 0
    fi
    rm -f "$tmp"
    return 1
}

if [ "${1:-}" = "--snapshot" ]; then
    probe
    if snapshot "manual${FAILS:+ (fails: $FAILS)}"; then
        exit 0
    fi
    echo "flit-netwatch: failed to write snapshot in $LOG_DIR" >&2
    exit 1
fi

last_hb=0
last_snap=0
while true; do
    probe
    now=$(mono_sec)
    if [ -n "$FAILS" ]; then
        rotate_hb
        { printf 'FAIL '; summary_line; } >> "$HB" 2>/dev/null || true
        if [ $((now - last_snap)) -ge "$SNAP_MIN_GAP" ]; then
            if snapshot "probe failed: $FAILS" >/dev/null; then
                last_snap=$now
            fi
        fi
    elif [ $((now - last_hb)) -ge "$HB_EVERY" ]; then
        rotate_hb
        if { printf 'OK   '; summary_line; } >> "$HB" 2>/dev/null; then
            last_hb=$now
        fi
    fi
    sleep "$INTERVAL"
done
