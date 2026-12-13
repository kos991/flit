#!/usr/bin/env bash
set -euo pipefail

# Flit Phase 3 (M3) live verification script (pure python3 + curl, zero jq dependency).
CORE_ORIGIN="${FLIT_CORE_ORIGIN:-http://127.0.0.1:9527}"
PANEL_ORIGIN="${FLIT_PANEL_ORIGIN:-}"
TOKEN="${FLIT_API_TOKEN:-}"
OUT_FILE="/tmp/flit-m3-report.json"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --core-origin) CORE_ORIGIN="${2:-$CORE_ORIGIN}"; shift 2 ;;
    --panel-origin) PANEL_ORIGIN="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --out) OUT_FILE="${2:-$OUT_FILE}"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$TOKEN" && -r /var/lib/flit/state/guardian.token ]]; then
  TOKEN="$(tr -d '\r\n' </var/lib/flit/state/guardian.token)"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required for flit-m3-verify.sh" >&2
  exit 1
fi

CORE_ORIGIN="$CORE_ORIGIN" PANEL_ORIGIN="$PANEL_ORIGIN" TOKEN="$TOKEN" OUT_FILE="$OUT_FILE" python3 - <<'PY'
import json
import os
import sys
import urllib.error
import urllib.request

core = os.environ["CORE_ORIGIN"].rstrip("/")
panel = os.environ.get("PANEL_ORIGIN", "").rstrip("/")
token = os.environ.get("TOKEN", "")
out_file = os.environ["OUT_FILE"]

def req(method, url, body=None):
    data = None
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(r, timeout=5) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw) if raw else {}

report = {"ok": True, "checks": {}}

# 1. Capabilities honesty (AG-06)
_, caps = req("GET", f"{core}/api/v1/capabilities")
states = {s["name"]: s for s in caps.get("capability_states", [])}
qdisc_note = (states.get("bpf_qdisc", {}).get("note") or "")
assert "CAKE active" not in qdisc_note, f"misleading bpf_qdisc note: {qdisc_note}"
report["checks"]["capabilities"] = {
    "bpf_qdisc_note": qdisc_note,
    "sk_lookup": states.get("sk_lookup"),
    "udp_tproxy": states.get("udp_tproxy"),
}

# 2. Runtime honesty (lan_tcx_rx_pkts / protection)
_, runtime = req("GET", f"{core}/api/v1/runtime")
arena = runtime.get("core7_arena", {})
assert "lan_tcx_rx_pkts" in arena, "missing lan_tcx_rx_pkts in core7_arena"
assert arena.get("netkit_active") is False, f"unexpected netkit_active: {arena.get('netkit_active')}"
report["checks"]["runtime"] = {
    "lan_tcx_rx_pkts": arena.get("lan_tcx_rx_pkts"),
    "netkit_active": arena.get("netkit_active"),
    "protection": runtime.get("protection"),
}

# 3. Protection GET / PUT / DISARM round-trip
_, prot_before = req("GET", f"{core}/api/v1/protection")
test_policy = {
    "policy_generation": int(prot_before.get("policy", {}).get("policy_generation", 0)) + 1,
    "heartbeat_timeout_ms": 5000,
    "allow_lan_management": True,
    "devices": [
        {
            "device_key": "m3-verify-dummy",
            "cidr": "198.51.100.77/32",
            "mac": "02:aa:bb:cc:dd:77",
            "fail_mode": "fail_closed",
            "strict_dns": True,
            "reason": "m3 verify",
        }
    ],
}
_, prot_put = req("PUT", f"{core}/api/v1/protection", test_policy)
assert prot_put.get("snapshot", {}).get("fail_closed_count", 0) >= 1
_, prot_disarm = req("POST", f"{core}/api/v1/protection/disarm", {})
assert prot_disarm.get("snapshot", {}).get("fail_closed_count", -1) == 0
report["checks"]["protection_roundtrip"] = {
    "applied_count": prot_put.get("snapshot", {}).get("fail_closed_count"),
    "disarmed_count": prot_disarm.get("snapshot", {}).get("fail_closed_count"),
}

# 4. DNS override upsert / list / delete
ov_req = {
    "domain": "m3-override.example.test",
    "ips": ["203.0.113.55"],
    "ttl_secs": 30,
    "reason": "m3 verify",
}
_, ov_created = req("POST", f"{core}/api/v1/dns/overrides", ov_req)
_, ov_list = req("GET", f"{core}/api/v1/dns/overrides")
domains = [item.get("domain") for item in ov_list.get("overrides", [])]
assert "m3-override.example.test" in domains, f"override missing in list: {domains}"
_, ov_del = req("DELETE", f"{core}/api/v1/dns/overrides/m3-override.example.test")
assert ov_del.get("removed") is True
report["checks"]["dns_overrides"] = {"created": ov_created, "deleted": ov_del}

# 5. DNS degradations list
_, deg = req("GET", f"{core}/api/v1/dns/degradations")
report["checks"]["dns_degradations_count"] = len(deg.get("degradations", []))

# 6. Egress hygiene evaluate + GET invariant (auto_ban_allowed MUST be false)
egress_in = {
    "ipv4": {"ip": "203.0.113.10", "asn": "AS64512", "country": "HK", "isp": "TestA"},
    "ipv6": {"ip": "2001:db8::10", "asn": "AS64513", "country": "CN", "isp": "LocalISP"},
    "expected_proxy_asn": "AS64512",
    "expected_proxy_country": "HK",
    "sources": [
        {"source": "srcA", "ip": "203.0.113.10", "asn": "AS64512", "country": "HK", "isp": "TestA", "risk_score": 99},
        {"source": "srcB", "ip": "203.0.113.10", "asn": "AS64519", "country": "US", "isp": "TestB", "risk_score": 100},
    ],
}
_, egress_eval = req("POST", f"{core}/api/v1/diagnostics/egress/evaluate", egress_in)
assert egress_eval.get("auto_ban_allowed") is False, "auto_ban_allowed must ALWAYS be false"
assert egress_eval.get("conflict_degraded") is True, "conflicting sources must mark conflict_degraded=true"
assert egress_eval.get("dual_stack") == "ipv6_leak", f"unexpected dual_stack: {egress_eval.get('dual_stack')}"
_, egress_get = req("GET", f"{core}/api/v1/diagnostics/egress")
assert egress_get.get("report", {}).get("auto_ban_allowed") is False
report["checks"]["egress_hygiene"] = egress_eval

if panel:
    _, sys_prot = req("GET", f"{panel}/sys/protection")
    _, sys_deg = req("GET", f"{panel}/sys/dns/degradations")
    report["checks"]["panel_sys_proxy"] = {"protection_ok": "policy" in sys_prot, "degradations_ok": "degradations" in sys_deg}

with open(out_file, "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)
print(json.dumps(report, indent=2))
PY
