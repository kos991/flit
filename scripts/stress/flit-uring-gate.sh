#!/usr/bin/env bash
# Same-day A/B and 200->5000 concurrency sweep gate for Flit io_uring Relay v2
# + live verification of GET /api/v1/devices/traffic on 192.168.0.128.
set -euo pipefail

BENCH_SCRIPT="${BENCH_SCRIPT:-/opt/bench-peers/flit-peer-bench.sh}"
FLIT_CORE_BIN="${FLIT_CORE_BIN:-/usr/lib/flit/flit-core}"
OUT_JSON="${OUT_JSON:-/opt/bench-peers/results-uring-v2-gate.json}"
WORK_DIR="${BENCH_WORK_DIR:-/tmp/flit-bench}"
SETTLE_SECS="${SETTLE_SECS:-15}"
LAN_IF="veth-gw-lan"
CLIENT_NS="client_ns"
DIRECT_IP="223.6.6.10"
PROXY_IP="93.184.216.10"
SWEEP_TIERS=(200 400 700 1000 2000 5000)

TOKIO_DIR="/tmp/flit-gate-tokio"
URING_DIR="/tmp/flit-gate-uring"
rm -rf "$TOKIO_DIR" "$URING_DIR"
mkdir -p "$TOKIO_DIR" "$URING_DIR"

cleanup() {
  echo "[gate] restoring lab and flitd..."
  for pidfile in "${TOKIO_DIR}/flit-core-sweep.pid" "${URING_DIR}/flit-core-sweep.pid"; do
    if [ -r "$pidfile" ]; then
      local spid
      spid="$(cat "$pidfile" 2>/dev/null || true)"
      if [ -n "$spid" ] && kill -0 "$spid" 2>/dev/null; then
        kill -TERM "$spid" 2>/dev/null || true
        for _ in $(seq 1 15); do
          kill -0 "$spid" 2>/dev/null || break
          sleep 0.2
        done
      fi
    fi
  done
  "$BENCH_SCRIPT" teardown-lab >/dev/null 2>&1 || true
  systemctl start flitd >/dev/null 2>&1 || true
}
trap cleanup EXIT

parse_wrk_rps() {
  python3 - "$1" <<'PY'
import re, sys
txt = open(sys.argv[1], 'r', errors='replace').read()
m = re.search(r'Requests/sec:\s*([0-9.]+)', txt)
print(float(m.group(1)) if m else 0.0)
PY
}

sample_stats() {
  curl -fsS --max-time 3 http://127.0.0.1:19529/stats 2>/dev/null || echo '{}'
}

verify_device_traffic() {
  local out_file="$1"
  local tok=""
  if [ -r /var/lib/flit/state/guardian.token ]; then
    tok="$(tr -d '[:space:]' </var/lib/flit/state/guardian.token)"
  elif [ -r /var/lib/honk/state/guardian.token ]; then
    tok="$(tr -d '[:space:]' </var/lib/honk/state/guardian.token)"
  fi
  if [ -z "$tok" ]; then
    echo '{"ok":false,"reason":"missing_guardian_token"}' >"$out_file"
    return 0
  fi
  curl -fsS --max-time 5 -H "Authorization: Bearer ${tok}" \
    http://127.0.0.1:9527/api/v1/devices/traffic >"$out_file" 2>/dev/null \
    || echo '{"ok":false,"reason":"api_unreachable"}' >"$out_file"
}

run_sweep() {
  local label="$1"
  local env_kv="$2"
  local out_dir="$3"
  echo "[gate] === ${label}: full peer bench (${env_kv}) ==="
  env ${env_kv} BENCH_OUT_DIR="$out_dir" BENCH_WORK_DIR="$WORK_DIR" \
    FLIT_CORE_BIN="$FLIT_CORE_BIN" SETTLE_SECS="$SETTLE_SECS" \
    "$BENCH_SCRIPT" run-peer flit
  env BENCH_OUT_DIR="$out_dir" BENCH_WORK_DIR="$WORK_DIR" \
    "$BENCH_SCRIPT" collect >/dev/null

  echo "[gate] === ${label}: concurrency sweep (${SWEEP_TIERS[*]}) ==="
  if [ ! -r "${WORK_DIR}/flit/config.dae" ]; then
    echo "[gate] ERROR: missing ${WORK_DIR}/flit/config.dae" >&2
    return 1
  fi

  ulimit -n 65535
  nohup env ${env_kv} DAE_LOCATION_ASSET=/var/lib/flit MALLOC_ARENA_MAX=2 MALLOC_MMAP_THRESHOLD_=131072 \
    "$FLIT_CORE_BIN" gateway "$LAN_IF" 10.200.1.1 "${WORK_DIR}/flit/config.dae" bench_vless \
    >"${out_dir}/flit-core-sweep.log" 2>&1 &
  local spid=$!
  echo "$spid" > "${out_dir}/flit-core-sweep.pid"

  local ready=0
  for _ in $(seq 1 40); do
    if curl -fsS --max-time 1 http://127.0.0.1:19529/stats 2>/dev/null | grep -q '"datapath_ready":1'; then
      ready=1
      break
    fi
    sleep 0.25
  done
  if [ "$ready" != "1" ]; then
    echo "[gate] ERROR: flit-core sweep instance failed to become ready" >&2
    tail -n 30 "${out_dir}/flit-core-sweep.log" >&2 || true
    kill -TERM "$spid" 2>/dev/null || true
    wait "$spid" 2>/dev/null || true
    return 1
  fi

  # Generate a quick direct LAN->WAN flow so flit_lan_traffic records both directions.
  ip netns exec "$CLIENT_NS" iperf3 -c "$DIRECT_IP" -p 5201 -t 2 -J >/dev/null 2>&1 || true

  local sweep_lines=""
  for c in "${SWEEP_TIERS[@]}"; do
    local log="${out_dir}/wrk_c${c}.txt"
    ip netns exec "$CLIENT_NS" bash -c "ulimit -n 65535; wrk -t2 -c${c} -d10s --timeout 5s http://${PROXY_IP}:8080/1k" >"$log" 2>&1 || true
    local rps
    rps="$(parse_wrk_rps "$log")"
    echo "[gate]   ${label} c=${c}: ${rps} rps"
    sweep_lines="${sweep_lines}${c}:${rps}\n"
  done
  printf "%b" "$sweep_lines" > "${out_dir}/sweep.txt"

  sample_stats > "${out_dir}/stats.json"
  verify_device_traffic "${out_dir}/devices_traffic.json"

  # Graceful stop so GatewayRoute cleans up table 177.
  kill -TERM "$spid" 2>/dev/null || true
  for _ in $(seq 1 25); do
    kill -0 "$spid" 2>/dev/null || break
    sleep 0.2
  done
  wait "$spid" 2>/dev/null || true
  rm -f "${out_dir}/flit-core-sweep.pid"
}

echo "[gate] Setting up isolated lab..."
env BENCH_WORK_DIR="$WORK_DIR" "$BENCH_SCRIPT" setup-lab

run_sweep "tokio" "FLIT_DISABLE_URING=1" "$TOKIO_DIR"
run_sweep "uring_v2" "FLIT_ENABLE_URING=1" "$URING_DIR"

python3 - "$TOKIO_DIR" "$URING_DIR" "$OUT_JSON" <<'PY'
import json, os, sys

tokio_dir, uring_dir, out_path = sys.argv[1:4]

def load_json(p):
    try:
        return json.load(open(p))
    except Exception:
        return {}

def load_sweep(p):
    out = {}
    if not os.path.exists(p):
        return out
    for line in open(p):
        line = line.strip()
        if ':' in line:
            k, v = line.split(':', 1)
            out[int(k)] = float(v)
    return out

def metric(d, *keys):
    cur = d
    for k in keys:
        if isinstance(cur, dict) and k in cur:
            cur = cur[k]
        else:
            return None
    return float(cur) if isinstance(cur, (int, float)) else None

t_rep = load_json(os.path.join(tokio_dir, 'report.json'))
u_rep = load_json(os.path.join(uring_dir, 'report.json'))
t_peer = t_rep.get('peers', {}).get('flit', {})
u_peer = u_rep.get('peers', {}).get('flit', {})
t_sweep = load_sweep(os.path.join(tokio_dir, 'sweep.txt'))
u_sweep = load_sweep(os.path.join(uring_dir, 'sweep.txt'))
u_stats = load_json(os.path.join(uring_dir, 'stats.json'))
t_stats = load_json(os.path.join(tokio_dir, 'stats.json'))
t_dev = load_json(os.path.join(tokio_dir, 'devices_traffic.json'))
u_dev = load_json(os.path.join(uring_dir, 'devices_traffic.json'))

def pct(u, t):
    if u is None or t is None or t == 0:
        return None
    return round((u - t) / t * 100.0, 2)

checks = []
def check(name, passed, detail):
    checks.append({"name": name, "passed": bool(passed), "detail": detail})

p1_t, p1_u = metric(t_peer, 'proxy_1s', 'mbps'), metric(u_peer, 'proxy_1s', 'mbps')
p4_t, p4_u = metric(t_peer, 'proxy_4s', 'mbps'), metric(u_peer, 'proxy_4s', 'mbps')
w1k_t, w1k_u = metric(t_peer, 'wrk_1000c', 'rps'), metric(u_peer, 'wrk_1000c', 'rps')
d1_t, d1_u = metric(t_peer, 'direct_1s', 'mbps'), metric(u_peer, 'direct_1s', 'mbps')
d4_t, d4_u = metric(t_peer, 'direct_4s', 'mbps'), metric(u_peer, 'direct_4s', 'mbps')
u6_t, u6_u = metric(t_peer, 'udp_600m', 'mbps'), metric(u_peer, 'udp_600m', 'mbps')
rss_t, rss_u = metric(t_peer, 'resources', 'peak_rss_mib'), metric(u_peer, 'resources', 'peak_rss_mib')

core_deltas = [pct(p1_u, p1_t), pct(p4_u, p4_t), pct(w1k_u, w1k_t)]
if all(d is not None for d in core_deltas):
    check("proxy_no_regression_gt_3pct", all(d >= -3.0 for d in core_deltas), f"proxy_1s={p1_t}->{p1_u} proxy_4s={p4_t}->{p4_u} wrk_1000c={w1k_t}->{w1k_u} deltas={core_deltas}")
    check("proxy_at_least_one_win_5pct", any(d >= 5.0 for d in core_deltas), f"deltas={core_deltas}")
else:
    check("proxy_metrics_present", False, f"p1=({p1_t},{p1_u}) p4=({p4_t},{p4_u}) w1k=({w1k_t},{w1k_u})")

tiers = sorted(set(t_sweep.keys()) | set(u_sweep.keys()))
prev_u = None
sweep_ok = len(tiers) > 0
sweep_notes = []
for c in tiers:
    tu = t_sweep.get(c, 0.0)
    uu = u_sweep.get(c, 0.0)
    if prev_u and uu < 0.70 * prev_u:
        sweep_ok = False
        sweep_notes.append(f"c={c} cliff {uu:.1f} < 0.70*{prev_u:.1f}")
    if tu > 0 and uu < 0.97 * tu:
        sweep_ok = False
        sweep_notes.append(f"c={c} below tokio {uu:.1f} < 0.97*{tu:.1f}")
    prev_u = uu
check("sweep_200_5000_no_cliff_and_ge_97pct_tokio", sweep_ok, "; ".join(sweep_notes) or "ok")

if rss_t is not None and rss_u is not None:
    check("peak_rss_delta_le_16mib", rss_u <= rss_t + 16.0, f"uring={rss_u} tokio={rss_t} delta={round(rss_u - rss_t, 2)}")
else:
    check("peak_rss_present", False, f"uring={rss_u} tokio={rss_t}")

for lbl, tv, uv in [("direct_1s", d1_t, d1_u), ("direct_4s", d4_t, d4_u), ("udp_600m", u6_t, u6_u)]:
    d = pct(uv, tv)
    if d is not None:
        check(f"{lbl}_within_3pct", abs(d) <= 3.0, f"uring={uv} tokio={tv} delta={d}%")

def find_client_bytes(dev_doc):
    for row in dev_doc.get('devices', []) if isinstance(dev_doc, dict) else []:
        if row.get('ip') == '10.200.1.2':
            return int(row.get('upload_bytes', 0)), int(row.get('download_bytes', 0))
    return 0, 0

t_up, t_dn = find_client_bytes(t_dev)
u_up, u_dn = find_client_bytes(u_dev)
dev_ok = (max(t_up, u_up) > 0) and (max(t_dn, u_dn) > 0)
check("lan_device_traffic_nonzero", dev_ok, f"tokio=({t_up},{t_dn}) uring=({u_up},{u_dn})")

all_passed = all(c["passed"] for c in checks)
report = {
    "verdict": "PASS" if all_passed else "FAIL_STOP_LOSS",
    "checks": checks,
    "tokio_peer": t_peer,
    "uring_v2_peer": u_peer,
    "tokio_sweep": t_sweep,
    "uring_v2_sweep": u_sweep,
    "tokio_stats": t_stats,
    "uring_v2_stats": u_stats,
    "devices_traffic_tokio": t_dev,
    "devices_traffic_uring": u_dev,
}
with open(out_path, 'w') as f:
    json.dump(report, f, indent=2)
print(json.dumps({
    "verdict": report["verdict"],
    "checks": checks,
    "tokio_sweep": t_sweep,
    "uring_v2_sweep": u_sweep,
    "uring_v2_stats": {k: u_stats.get(k) for k in ("uring_enabled", "uring_shards", "uring_pbuf_bufs_total", "uring_pbuf_bufs_inflight", "uring_pbuf_enobufs", "uring_fallback_sends", "uring_zc_sends", "uring_regular_sends", "uring_active_conns_per_shard")},
}, indent=2))
sys.exit(0 if all_passed else 1)
PY
