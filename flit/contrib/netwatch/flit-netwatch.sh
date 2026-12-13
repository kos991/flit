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

# Auto-detect native Flit Rust services vs legacy .142 naming, with env overrides.
if [ -n "${FLIT_NETWATCH_CORE_UNIT:-}" ]; then
    CORE_UNIT="$FLIT_NETWATCH_CORE_UNIT"
    DNS_UNIT="${FLIT_NETWATCH_DNS_UNIT:-flit-oxidns}"
    PANEL_UNIT="${FLIT_NETWATCH_PANEL_UNIT:-flit-panel}"
    STATS_URL="${FLIT_NETWATCH_STATS_URL:-http://127.0.0.1:9526/stats}"
elif systemctl list-unit-files flit-core.service --no-legend 2>/dev/null | grep -q 'flit-core\.service'; then
    CORE_UNIT=flit-core
    DNS_UNIT=flit-oxidns
    PANEL_UNIT=flit-panel
    STATS_URL="${FLIT_NETWATCH_STATS_URL:-http://127.0.0.1:9526/stats}"
else
    CORE_UNIT=core7
    DNS_UNIT=honk-oxidns
    PANEL_UNIT=honkd
    STATS_URL="${FLIT_NETWATCH_STATS_URL:-http://127.0.0.1:19529/stats}"
fi
SERVICES="${FLIT_NETWATCH_SERVICES:-$CORE_UNIT $DNS_UNIT $PANEL_UNIT}"

mkdir -p "$LOG_DIR"

ms_now() { date +%s%3N; }

probe() {
    # sets globals: R_* (result) and T_* (ms)
    local t0
    t0=$(ms_now); R_DNS_CN=$(dig @127.0.0.1 www.baidu.com +time=2 +tries=1 +short 2>/dev/null | grep -Em1 '^[0-9.]+$'); T_DNS_CN=$(( $(ms_now) - t0 ))
    t0=$(ms_now); R_DNS_GL=$(dig @127.0.0.1 www.google.com +time=2 +tries=1 +short 2>/dev/null | grep -Em1 '^[0-9.]+$'); T_DNS_GL=$(( $(ms_now) - t0 ))
    t0=$(ms_now); R_CAPTIVE=$(curl -s -m3 -o /dev/null -w '%{http_code}' http://captive.apple.com/hotspot-detect.html 2>/dev/null); T_CAPTIVE=$(( $(ms_now) - t0 ))
    t0=$(ms_now); R_PROXY=$(curl -s -m5 -o /dev/null -w '%{http_code}' https://www.google.com/generate_204 2>/dev/null); T_PROXY=$(( $(ms_now) - t0 ))
    R_STATS=$(curl -s -m2 "$STATS_URL" 2>/dev/null)
    R_NODE=$(printf '%s' "$R_STATS" | grep -o '"active_node":"[^"]*"' | cut -d'"' -f4)
    R_POOL=$(printf '%s' "$R_STATS" | grep -o '"warm_pool":{[^}]*}' | sed 's/"warm_pool"://')
    R_ROUTE=$(ip route show default 2>/dev/null | head -1)
    # shellcheck disable=SC2086
    R_SVC=$(systemctl is-active $SERVICES 2>/dev/null | tr '\n' ',' | sed 's/,$//')

    FAILS=""
    [ -n "$R_DNS_CN" ] || FAILS="$FAILS dns_cn"
    [ -n "$R_DNS_GL" ] || FAILS="$FAILS dns_global"
    [ "$R_CAPTIVE" = "200" ] || FAILS="$FAILS captive"
    [ "$R_PROXY" = "204" ] || FAILS="$FAILS proxy"
    [ -n "$R_STATS" ] || FAILS="$FAILS core_stats"
    [ -n "$R_ROUTE" ] || FAILS="$FAILS default_route"
    [ "$R_SVC" = "active,active,active" ] || FAILS="$FAILS services"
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
    local reason="$1" f
    f="$LOG_DIR/incident-$(date +%Y%m%d-%H%M%S).txt"
    {
        echo "flit-netwatch incident  reason: $reason"
        section "probe summary"; summary_line
        section "default route"; echo "$R_ROUTE"
        section "/stats"; echo "$R_STATS"
        section "journalctl $CORE_UNIT (-2min)"; journalctl -u "$CORE_UNIT" --since '-2min' --no-pager 2>&1 | tail -300
        section "journalctl $DNS_UNIT (-2min)"; journalctl -u "$DNS_UNIT" --since '-2min' --no-pager 2>&1 | tail -200
        section "tc -s qdisc"; tc -s qdisc 2>&1
        section "ss -s"; ss -s 2>&1
        section "ip rule"; ip rule 2>&1
        section "ip route show table all"; ip route show table all 2>&1 | head -100
        section "bpftool net show"; bpftool net show 2>/dev/null
        section "loadavg"; cat /proc/loadavg
        section "free -m"; free -m
    } > "$f" 2>&1
    # retention
    ls -1t "$LOG_DIR"/incident-*.txt 2>/dev/null | tail -n +$((SNAP_KEEP + 1)) | xargs -r rm -f
    echo "$f"
}

if [ "${1:-}" = "--snapshot" ]; then
    probe
    snapshot "manual${FAILS:+ (fails: $FAILS)}"
    exit 0
fi

last_hb=0
last_snap=0
while true; do
    probe
    now=$(date +%s)
    if [ -n "$FAILS" ]; then
        rotate_hb
        { printf 'FAIL '; summary_line; } >> "$HB"
        if [ $((now - last_snap)) -ge "$SNAP_MIN_GAP" ]; then
            snapshot "probe failed: $FAILS" >/dev/null
            last_snap=$now
        fi
    elif [ $((now - last_hb)) -ge "$HB_EVERY" ]; then
        rotate_hb
        { printf 'OK   '; summary_line; } >> "$HB"
        last_hb=$now
    fi
    sleep "$INTERVAL"
done
