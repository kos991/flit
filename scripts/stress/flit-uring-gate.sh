#!/usr/bin/env bash
# Same-day A/B and 200->5000 concurrency sweep gate for Flit io_uring Relay v2
# + live verification of GET /api/v1/devices/traffic on 192.168.0.128.
set -euo pipefail

BENCH_SCRIPT="${BENCH_SCRIPT:-/opt/bench-peers/flit-peer-bench.sh}"
FLIT_CORE_BIN="${FLIT_CORE_BIN:-/usr/lib/flit/flit-core}"
OUT_JSON="${OUT_JSON:-/opt/bench-peers/results-uring-v2-gate.json}"
WORK_DIR="${WORK_DIR:-/opt/bench-peers/work}"
SWEEP_TIERS=(200 400 700 1000 2000 5000)

TOKIO_DIR="/tmp/flit-gate-tokio"
URING_DIR="/tmp/flit-gate-uring"
rm -rf "$TOKIO_DIR" "$URING_DIR"
mkdir -p "$TOKIO_DIR" "$URING_DIR"

cleanup() {
  echo "[gate] restoring lab and flitd..."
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
  local env_extra="$2"
  local out_dir="$3"
  echo "[gate] === ${label}: full peer bench ==="
  env FLIT_CORE_BIN="$FLIT_CORE_BIN" FLIT_CORE_EXTRA_ARGS="$env_extra" \
    OUT_DIR="$out_dir" "$BENCH_SCRIPT" run-peer flit

  # Ensure flit-core is up for sweep + stats + device traffic check.
  local peer_json="${out_dir}/flit.json"
  echo "[gate] === ${label}: concurrency sweep (${SWEEP_TIERS[*]}) ==="
  env FLIT_CORE_BIN="$FLIT_CORE_BIN" FLIT_CORE_EXTRA_ARGS="$env_extra" \
    "$BENCH_SCRIPT" start-flit-only >/dev/null 2>&1 || true

  # Wait briefly for :19529/stats if start-flit-only is unsupported; fall back to direct launch.
  local started_direct=0
  if ! curl -fsS --max-time 2 http://127.0.0.1:19529/stats >/dev/null 2>&1; then
    if [ -r "${WORK_DIR}/flit/config.dae" ]; then
      env $env_extra nohup "$FLIT_CORE_BIN" gateway bench-lan 10.200.1.1 "${WORK_DIR}/flit/config.dae" bench-proxy \
        >"${out_dir}/flit-core-sweep.log" 2>&1 &
      echo $! > "${out_dir}/flit-core-sweep.pid"
      started_direct=1
      for _ in $(seq 1 40); do
        if curl -fsS --max-time 1 http://127.0.0.1:19529/stats >/dev/null 2>&1; then
          break
        fi
        sleep 0.25
      done
    fi
  fi

  local sweep_lines=""
  for c in "${SWEEP_TIERS[@]}"; do
    local log="${out_dir}/wrk_c${c}.txt"
    ip netns exec bench-client wrk -t2 -c"$c" -d10s --timeout 5s http://10.200.2.10:8080/1k >"$log" 2>&1 || true
    local rps
    rps="$(parse_wrk_rps "$log")"
    echo "[gate]   ${label} c=${c}: ${rps} rps"
    sweep_lines="${sweep_lines}${c}:${rps}\n"
  done
  printf "%b" "$sweep_lines" > "${out_dir}/sweep.txt"

  sample_stats > "${out_dir}/stats.json"
  verify_device_traffic "${out_dir}/devices_traffic.json"

  if [ "$started_direct" = "1" ] && [ -r "${out_dir}/flit-core-sweep.pid" ]; then
    kill "$(cat "${out_dir}/flit-core-sweep.pid")" >/dev/null 2>&1 || true
    sleep 0.5
    kill -9 "$(cat "${out_dir}/flit-core-sweep.pid")" >/dev/null 2>&1 || true
  fi
  if [ -r "$peer_json" ]; then
    cp "$peer_json" "${out_dir}/peer.json"
  fi
}

echo "[gate] Setting up isolated lab..."
"$BENCH_SCRIPT" setup-lab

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

t_peer = load_json(os.path.join(tokio_dir, 'peer.json'))
u_peer = load_json(os.path.join(uring_dir, 'peer.json'))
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

p1_t, p1_u = metric(t_peer, 'proxy_1s_mbps'), metric(u_peer, 'proxy_1s_mbps')
p4_t, p4_u = metric(t_peer, 'proxy_4s_mbps'), metric(u_peer, 'proxy_4s_mbps')
w1k_t, w1k_u = metric(t_peer, 'wrk_1000c_rps'), metric(u_peer, 'wrk_1000c_rps')
d1_t, d1_u = metric(t_peer, 'direct_1s_mbps'), metric(u_peer, 'direct_1s_mbps')
d4_t, d4_u = metric(t_peer, 'direct_4s_mbps'), metric(u_peer, 'direct_4s_mbps')
u6_t, u6_u = metric(t_peer, 'udp_600m_mbps'), metric(u_peer, 'udp_600m_mbps')
rss_t, rss_u = metric(t_peer, 'peak_rss_mib'), metric(u_peer, 'peak_rss_mib')

# Core proxy throughput gate: none < -3%, >= 1 at >= +5%
core_deltas = [pct(p1_u, p1_t), pct(p4_u, p4_t), pct(w1k_u, w1k_t)]
if all(d is not None for d in core_deltas):
    check("proxy_no_regression_gt_3pct", all(d >= -3.0 for d in core_deltas), f"deltas={core_deltas}")
    check("proxy_at_least_one_win_5pct", any(d >= 5.0 for d in core_deltas), f"deltas={core_deltas}")
else:
    check("proxy_metrics_present", False, f"deltas={core_deltas}")

# Concurrency sweep 200 -> 5000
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

# Peak RSS <= Tokio + 16 MiB
if rss_t is not None and rss_u is not None:
    check("peak_rss_delta_le_16mib", rss_u <= rss_t + 16.0, f"uring={rss_u} tokio={rss_t} delta={round(rss_u - rss_t, 2)}")
else:
    check("peak_rss_present", False, f"uring={rss_u} tokio={rss_t}")

# Direct / UDP within +-3%
for lbl, tv, uv in [("direct_1s", d1_t, d1_u), ("direct_4s", d4_t, d4_u), ("udp_600m", u6_t, u6_u)]:
    d = pct(uv, tv)
    if d is not None:
        check(f"{lbl}_within_3pct", abs(d) <= 3.0, f"uring={uv} tokio={tv} delta={d}%")

# Track B live LAN device traffic verification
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
print(json.dumps({"verdict": report["verdict"], "checks": checks, "tokio_sweep": t_sweep, "uring_v2_sweep": u_sweep}, indent=2))
sys.exit(0 if all_passed else 1)
PY
