#!/usr/bin/env bash
set -euo pipefail

# Flit M2 real-host & A/B verification harness (Debian 13 / Linux 6.12 LTS vs 7.x).
MODE="verify"
CORE_ORIGIN="${FLIT_CORE_ORIGIN:-http://127.0.0.1:9527}"
PROJ_ORIGIN="${FLIT_PROJ_ORIGIN:-http://127.0.0.1:9526}"
PANEL_ORIGIN="${FLIT_PANEL_ORIGIN:-http://127.0.0.1:80}"
TOKEN="${FLIT_API_TOKEN:-}"
OUT_FILE="/tmp/flit-m2-report.json"
PING_TARGET="${FLIT_PING_TARGET:-223.5.5.5}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2:-verify}"; shift 2 ;;
    --out) OUT_FILE="${2:-$OUT_FILE}"; shift 2 ;;
    --core-origin) CORE_ORIGIN="${2:-$CORE_ORIGIN}"; shift 2 ;;
    --proj-origin) PROJ_ORIGIN="${2:-$PROJ_ORIGIN}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --ping-target) PING_TARGET="${2:-$PING_TARGET}"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || { echo "Missing required command: $1" >&2; exit 1; }
}

need_cmd uname
need_cmd curl
need_cmd jq

KERNEL_REL="$(uname -r)"
BTF_PRESENT="false"
[[ -e /sys/kernel/btf/vmlinux ]] && BTF_PRESENT="true"

BPF_CHECK="skipped"
if command -v flit-core >/dev/null 2>&1; then
  if flit-core check-gateway-load >/tmp/flit-bpf-check.log 2>&1; then
    BPF_CHECK="ok"
  else
    BPF_CHECK="failed"
  fi
fi

auth_args=()
[[ -n "$TOKEN" ]] && auth_args=(-H "Authorization: Bearer $TOKEN")

CAP_JSON="$(curl -fsS --max-time 3 "${auth_args[@]}" "${CORE_ORIGIN}/api/v1/capabilities" 2>/dev/null || echo '{}')"
RT_JSON="$(curl -fsS --max-time 3 "${auth_args[@]}" "${CORE_ORIGIN}/api/v1/runtime" 2>/dev/null || echo '{}')"
PROJ_JSON="$(curl -fsS --max-time 3 "${PROJ_ORIGIN}/stats" 2>/dev/null || echo '{}')"

TC_CAKE_JSON="[]"
if command -v tc >/dev/null 2>&1; then
  TC_CAKE_JSON="$(tc -s -j qdisc show 2>/dev/null || echo '[]')"
fi

PING_P95_MS="null"
HTTP_SAMPLES="[]"
if [[ "$MODE" == "bench" || "$MODE" == "ab" ]]; then
  if command -v ping >/dev/null 2>&1; then
    PING_RAW="$(ping -c 10 -i 0.2 -W 1 "$PING_TARGET" 2>/dev/null | sed -n 's/.*time=\([0-9.]*\).*/\1/p' | sort -n)"
    if [[ -n "$PING_RAW" ]]; then
      PING_P95_MS="$(echo "$PING_RAW" | awk 'BEGIN{n=0}{a[++n]=$1} END{if(n>0){idx=int((n*95+99)/100); if(idx<1)idx=1; print a[idx]} else print "null"}')"
    fi
  fi
  if command -v python3 >/dev/null 2>&1; then
    HTTP_SAMPLES="$(python3 -c '
import json, time, urllib.request
urls = ["https://www.baidu.com", "https://www.qq.com", "https://www.cloudflare.com"]
out = []
for u in urls:
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(urllib.request.Request(u, method="HEAD"), timeout=3) as r:
            out.append({"url": u, "status": r.status, "ms": round((time.monotonic()-t0)*1000, 1)})
    except Exception as e:
        out.append({"url": u, "error": str(e), "ms": round((time.monotonic()-t0)*1000, 1)})
print(json.dumps(out))
' 2>/dev/null || echo '[]')"
  fi
fi

jq -n \
  --arg mode "$MODE" \
  --arg kernel "$KERNEL_REL" \
  --argjson btf "$BTF_PRESENT" \
  --arg bpf_check "$BPF_CHECK" \
  --argjson ping_p95_ms "$PING_P95_MS" \
  --argjson capabilities "$CAP_JSON" \
  --argjson runtime "$RT_JSON" \
  --argjson projection_stats "$PROJ_JSON" \
  --argjson tc_qdiscs "$TC_CAKE_JSON" \
  --argjson http_samples "$HTTP_SAMPLES" \
  '{
    mode: $mode,
    kernel: $kernel,
    btf_available: $btf,
    bpf_gateway_load_check: $bpf_check,
    ping_p95_ms: $ping_p95_ms,
    capabilities: $capabilities,
    runtime: {
      state: ($runtime.state // null),
      core7_arena: ($runtime.core7_arena // null),
      udp_datapath: ($runtime.udp_datapath // null),
      qos_datapath: ($runtime.qos_datapath // null),
      quadrant_health: ($runtime.quadrant_health // null)
    },
    projection_stats: $projection_stats,
    cake_qdiscs: [$tc_qdiscs[]? | select(.kind == "cake")],
    http_samples: $http_samples
  }' >"$OUT_FILE"

echo "Flit M2 report written to $OUT_FILE (kernel=$KERNEL_REL bpf=$BPF_CHECK)"
