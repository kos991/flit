#!/usr/bin/env bash
set -euo pipefail

# Flit vs Peers Isolated Stress Benchmark Suite
# Runs in isolated namespaces (client_ns <-> host netns <-> server_ns) so external WAN/LAN stays untouched.
# Subcommands:
#   setup-lab
#   run-peer <flit|dae|sing-box|mihomo>
#   run-dns  <oxidns|sing-box|mihomo>
#   run-all
#   teardown-lab

PEER_DIR="${BENCH_PEER_DIR:-/opt/bench-peers}"
BIN_DIR="${PEER_DIR}/bin"
RULE_DIR="${PEER_DIR}/rules"
WORK_DIR="${BENCH_WORK_DIR:-/tmp/flit-bench}"
OUT_DIR="${BENCH_OUT_DIR:-${PEER_DIR}/results}"
FLIT_CORE_BIN="${FLIT_CORE_BIN:-/usr/lib/flit/flit-core}"

LAN_IF="veth-gw-lan"
WAN_IF="veth-gw-wan"
CLIENT_NS="client_ns"
SERVER_NS="server_ns"
DIRECT_IP="223.6.6.10"
PROXY_IP="93.184.216.10"
PROXY_PORT="1443"
UUID="11111111-2222-3333-4444-555555555555"

DURATION_TPUT="${DURATION_TPUT:-10}"
DURATION_WRK="${DURATION_WRK:-15}"
DURATION_UDP="${DURATION_UDP:-10}"
DURATION_DNS="${DURATION_DNS:-10}"
DURATION_RELOAD="${DURATION_RELOAD:-18}"
SETTLE_SECS="${SETTLE_SECS:-60}"

log() {
  printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" >&2
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

require_cmds() {
  local missing=0
  for c in ip nft iperf3 wrk dnsperf dig nginx gcc openssl jq python3 curl; do
    if ! command -v "$c" >/dev/null 2>&1; then
      echo "Missing command: $c" >&2
      missing=1
    fi
  done
  for b in xray dae sing-box mihomo; do
    if [[ ! -x "${BIN_DIR}/${b}" ]]; then
      echo "Missing peer binary: ${BIN_DIR}/${b}" >&2
      missing=1
    fi
  done
  [[ -x "${FLIT_CORE_BIN}" ]] || { echo "Missing ${FLIT_CORE_BIN}" >&2; missing=1; }
  [[ -x /usr/lib/flit/oxidns ]] || { echo "Missing /usr/lib/flit/oxidns" >&2; missing=1; }
  [[ "$missing" -eq 0 ]] || exit 1
}

stop_flit_systemd() {
  log "Stopping systemd flit units for clean isolated benchmark..."
  systemctl stop flitd 2>/dev/null || true
  systemctl stop flit-panel flit-oxidns flit-core flit-single-arm-nat flit-netwatch 2>/dev/null || true
  rm -f /sys/fs/bpf/flit_tcx_lan 2>/dev/null || true
}

start_flit_systemd() {
  log "Restoring systemd flit units..."
  systemctl start flitd 2>/dev/null || systemctl start flit-core flit-oxidns flit-panel flit-single-arm-nat flit-netwatch 2>/dev/null || true
}

cleanup_peer_state() {
  if [[ -f "${WORK_DIR}/gateway.pid" ]]; then
    local gpid
    gpid=$(cat "${WORK_DIR}/gateway.pid")
    kill -TERM "$gpid" 2>/dev/null || true
    for _ in $(seq 1 15); do
      kill -0 "$gpid" 2>/dev/null || break
      sleep 0.2
    done
    kill -9 "$gpid" 2>/dev/null || true
    rm -f "${WORK_DIR}/gateway.pid"
  fi
  for p in flit-core dae sing-box mihomo oxidns; do
    pkill -TERM -x "$p" 2>/dev/null || true
  done
  sleep 0.5
  for p in flit-core dae sing-box mihomo oxidns; do
    pkill -9 -x "$p" 2>/dev/null || true
  done
  if [[ -f "${WORK_DIR}/dns.pid" ]]; then
    kill -9 "$(cat "${WORK_DIR}/dns.pid")" 2>/dev/null || true
    rm -f "${WORK_DIR}/dns.pid"
  fi
  rm -f /sys/fs/bpf/flit_tcx_lan /run/flit/core7-projection.sock 2>/dev/null || true
  nft delete table inet flit_bench_tproxy 2>/dev/null || true
  ip -4 rule del pref 177 2>/dev/null || true
  ip -4 route flush table 177 2>/dev/null || true
  ip -6 rule del pref 177 2>/dev/null || true
  ip -6 route flush table 177 2>/dev/null || true
  sleep 2
}

teardown_lab() {
  cleanup_peer_state
  if [[ -d "${WORK_DIR}" ]]; then
    for pidf in "${WORK_DIR}"/*.pid; do
      [[ -f "$pidf" ]] || continue
      kill -9 "$(cat "$pidf")" 2>/dev/null || true
    done
  fi
  ip netns exec "${SERVER_NS}" pkill -9 -f 'bench_dns_mock|nginx|iperf3|xray' 2>/dev/null || true
  ip route del "${DIRECT_IP}/32" 2>/dev/null || true
  ip route del "${PROXY_IP}/32" 2>/dev/null || true
  ip link del "${LAN_IF}" 2>/dev/null || true
  ip link del "${WAN_IF}" 2>/dev/null || true
  ip netns del "${CLIENT_NS}" 2>/dev/null || true
  ip netns del "${SERVER_NS}" 2>/dev/null || true
  rm -rf "${WORK_DIR}"
  log "Isolated benchmark lab torn down."
}

compile_dns_mock() {
  cat > "${WORK_DIR}/dns_mock.c" <<'EOF'
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *bind_ip = (argc > 1) ? argv[1] : "10.200.2.2";
    int port = (argc > 2) ? atoi(argv[2]) : 5353;
    const char *ans_ip = (argc > 3) ? argv[3] : "93.184.216.10";

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, bind_ip, &addr.sin_addr);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) return 2;

    uint32_t ans_be = 0;
    inet_pton(AF_INET, ans_ip, &ans_be);

    uint8_t buf[1500];
    for (;;) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&cli, &clen);
        if (n < 12 || (size_t)n + 16 > sizeof(buf)) continue;

        /* Walk QNAME after 12-byte header */
        ssize_t off = 12;
        while (off < n && buf[off] != 0) {
            if ((buf[off] & 0xC0) != 0) { off = n; break; }
            off += 1 + buf[off];
        }
        if (off + 5 > n) continue;
        uint16_t qtype = (uint16_t)((buf[off + 1] << 8) | buf[off + 2]);
        ssize_t qend = off + 5;

        buf[2] = (uint8_t)(0x81 | (buf[2] & 0x01));
        buf[3] = 0x80;
        buf[6] = 0x00; buf[7] = (qtype == 1) ? 0x01 : 0x00;
        buf[8] = 0x00; buf[9] = 0x00;
        buf[10] = 0x00; buf[11] = 0x00;

        ssize_t out_len = qend;
        if (qtype == 1) {
            static const uint8_t rr[12] = {
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
                0x00, 0x00, 0x01, 0x2C, 0x00, 0x04
            };
            memcpy(buf + out_len, rr, 12);
            memcpy(buf + out_len + 12, &ans_be, 4);
            out_len += 16;
        }
        sendto(fd, buf, (size_t)out_len, 0, (struct sockaddr *)&cli, clen);
    }
}
EOF
  gcc -O2 -Wall -Wextra -o "${WORK_DIR}/bench_dns_mock" "${WORK_DIR}/dns_mock.c"
}

setup_lab() {
  require_cmds
  teardown_lab
  stop_flit_systemd

  mkdir -p "${WORK_DIR}"/{xray,nginx,flit,dae,singbox,mihomo,oxidns,queries} "${OUT_DIR}"
  ulimit -n 65535 || true

  ip netns add "${CLIENT_NS}"
  ip netns add "${SERVER_NS}"

  ip link add veth-c type veth peer name "${LAN_IF}"
  ip link set veth-c netns "${CLIENT_NS}"

  ip link add "${WAN_IF}" type veth peer name veth-s
  ip link set veth-s netns "${SERVER_NS}"

  ip link set "${LAN_IF}" up
  ip link set "${WAN_IF}" up
  ip addr add 10.200.1.1/24 dev "${LAN_IF}"
  ip addr add 10.200.2.1/24 dev "${WAN_IF}"

  sysctl -qw net.ipv4.ip_forward=1
  sysctl -qw net.ipv4.conf.all.rp_filter=0
  sysctl -qw "net.ipv4.conf.${LAN_IF}.rp_filter=0"
  sysctl -qw "net.ipv4.conf.${WAN_IF}.rp_filter=0"
  sysctl -qw net.ipv4.tcp_tw_reuse=2

  ip route replace "${DIRECT_IP}/32" via 10.200.2.2 dev "${WAN_IF}"
  ip route replace "${PROXY_IP}/32" via 10.200.2.2 dev "${WAN_IF}"

  ip netns exec "${CLIENT_NS}" bash -c "
    set -euo pipefail
    ip link set lo up
    ip link set veth-c up
    ip addr add 10.200.1.2/24 dev veth-c
    ip route add default via 10.200.1.1 dev veth-c
    sysctl -qw net.ipv4.ip_local_port_range='10000 65000'
    sysctl -qw net.ipv4.tcp_tw_reuse=1
  "

  ip netns exec "${SERVER_NS}" bash -c "
    set -euo pipefail
    ip link set lo up
    ip link set veth-s up
    ip addr add 10.200.2.2/24 dev veth-s
    ip addr add ${DIRECT_IP}/32 dev lo
    ip addr add ${PROXY_IP}/32 dev lo
    ip route add 10.200.1.0/24 via 10.200.2.1 dev veth-s
    sysctl -qw net.ipv4.ip_local_port_range='10000 65000'
    sysctl -qw net.ipv4.tcp_tw_reuse=1
    sysctl -qw net.ipv4.conf.all.rp_filter=0
  "

  # 1. Self-signed ECDSA TLS cert for local VLESS+TLS server
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -keyout "${WORK_DIR}/xray/server.key" -out "${WORK_DIR}/xray/server.crt" \
    -subj "/CN=bench.local" -addext "subjectAltName=DNS:bench.local" >/dev/null 2>&1

  # 2. Xray VLESS+TLS server in server_ns with StatsService API
  cat > "${WORK_DIR}/xray/config.json" <<EOF
{
  "log": {"loglevel": "warning"},
  "stats": {},
  "api": {"tag": "api", "services": ["StatsService"]},
  "policy": {
    "levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}},
    "system": {"statsInboundUplink": true, "statsInboundDownlink": true}
  },
  "inbounds": [
    {
      "tag": "vless-in",
      "listen": "10.200.2.2",
      "port": ${PROXY_PORT},
      "protocol": "vless",
      "settings": {
        "clients": [{"id": "${UUID}", "level": 0}],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
          "certificates": [
            {"certificateFile": "${WORK_DIR}/xray/server.crt", "keyFile": "${WORK_DIR}/xray/server.key"}
          ]
        }
      }
    },
    {
      "tag": "api-in",
      "listen": "127.0.0.1",
      "port": 10085,
      "protocol": "dokodemo-door",
      "settings": {"address": "127.0.0.1"}
    }
  ],
  "outbounds": [
    {"protocol": "freedom", "tag": "direct"}
  ],
  "routing": {
    "rules": [
      {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}
    ]
  }
}
EOF

  ip netns exec "${SERVER_NS}" bash -c "ulimit -n 65535; nohup ${BIN_DIR}/xray run -c ${WORK_DIR}/xray/config.json >${WORK_DIR}/xray/xray.log 2>&1 & echo \$! > ${WORK_DIR}/xray.pid"

  # 3. iperf3 server in server_ns
  ip netns exec "${SERVER_NS}" bash -c "ulimit -n 65535; nohup iperf3 -s -p 5201 >${WORK_DIR}/iperf3.log 2>&1 & echo \$! > ${WORK_DIR}/iperf3.pid"

  # 4. nginx in server_ns (returns 1KB at /1k and 16B at /ok)
  python3 -c "print('A' * 1023)" > "${WORK_DIR}/nginx/1k"
  printf 'BENCH_OK_123456\n' > "${WORK_DIR}/nginx/ok"
  cat > "${WORK_DIR}/nginx/nginx.conf" <<EOF
worker_processes 2;
pid ${WORK_DIR}/nginx/nginx.pid;
error_log ${WORK_DIR}/nginx/error.log warn;
events {
  worker_connections 8192;
  multi_accept on;
}
http {
  access_log off;
  sendfile on;
  tcp_nopush on;
  tcp_nodelay on;
  keepalive_timeout 65;
  keepalive_requests 100000;
  server {
    listen 8080 reuseport backlog=8192;
    root ${WORK_DIR}/nginx;
    location = /1k { default_type text/plain; }
    location = /ok { default_type text/plain; }
  }
}
EOF
  ip netns exec "${SERVER_NS}" bash -c "ulimit -n 65535; nginx -c ${WORK_DIR}/nginx/nginx.conf"

  # 5. Fast C UDP DNS mock upstream on 10.200.2.2:5353
  compile_dns_mock
  ip netns exec "${SERVER_NS}" bash -c "ulimit -n 65535; nohup ${WORK_DIR}/bench_dns_mock 10.200.2.2 5353 ${PROXY_IP} >${WORK_DIR}/dns_mock.log 2>&1 & echo \$! > ${WORK_DIR}/dns_mock.pid"

  # 6. Pre-generate shared dnsperf query files
  python3 - <<PY
with open("${WORK_DIR}/queries/hot.q", "w") as f:
    for r in range(500):
        for i in range(100):
            f.write(f"h{i:02d}.hot.bench.test A\n")

with open("${RULE_DIR}/domains_50k.txt") as rf:
    ads = [l.strip() for l in rf if l.strip()][:100]
with open("${WORK_DIR}/queries/adblock.q", "w") as f:
    for r in range(500):
        for d in ads:
            f.write(f"{d} A\n")

with open("${WORK_DIR}/queries/miss50k.q", "w") as f:
    for i in range(250000):
        f.write(f"u{i}.miss.bench.test A\n")
PY

  sleep 1
  # Verify baseline routing in lab without proxy
  ip netns exec "${CLIENT_NS}" curl -fsS "http://${DIRECT_IP}:8080/ok" >/dev/null || die "baseline direct connectivity failed"
  ip netns exec "${CLIENT_NS}" curl -fsS "http://${PROXY_IP}:8080/ok" >/dev/null || die "baseline proxy-target connectivity failed"
  ip netns exec "${SERVER_NS}" "${BIN_DIR}/xray" api statsquery --server=127.0.0.1:10085 >/dev/null || die "xray stats API unavailable"
  dig @10.200.2.2 -p 5353 +short +timeout=2 probe.bench.test A | grep -q "^${PROXY_IP}$" || die "dns mock failed"

  log "Isolated benchmark lab ready."
}

xray_uplink_bytes() {
  ip netns exec "${SERVER_NS}" "${BIN_DIR}/xray" api statsquery --server=127.0.0.1:10085 2>/dev/null \
    | jq -r '[.stat[]? | select(.name == "inbound>>>vless-in>>>traffic>>>uplink" or .name == "inbound>>>vless-in>>>traffic>>>downlink") | (.value // 0 | tonumber)] | add // 0' 2>/dev/null || echo 0
}

sample_proc_metrics() {
  local pid="$1" out_file="$2" stop_file="$3"
  : > "$out_file"
  while [[ ! -f "$stop_file" ]]; do
    if [[ -d "/proc/${pid}" ]]; then
      local rss_kb fds utime stime
      rss_kb=$(awk '/^VmRSS:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || echo 0)
      fds=$(ls -1 "/proc/${pid}/fd" 2>/dev/null | wc -l || echo 0)
      read -r utime stime < <(awk '{print $14, $15}' "/proc/${pid}/stat" 2>/dev/null || echo "0 0")
      printf '%s %s %s %s %s\n' "$(date +%s.%N)" "${rss_kb:-0}" "${fds:-0}" "${utime:-0}" "${stime:-0}" >> "$out_file" 2>/dev/null || true
    fi
    sleep 0.5
  done
}

install_tproxy_nft() {
  nft delete table inet flit_bench_tproxy 2>/dev/null || true
  ip -4 route replace local default dev lo table 177
  ip -4 rule del fwmark 0x200/0x200 lookup 177 pref 177 2>/dev/null || true
  ip -4 rule add fwmark 0x200/0x200 lookup 177 pref 177
  nft -f - <<EOF
table inet flit_bench_tproxy {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    iifname "${LAN_IF}" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 224.0.0.0/4 } return
    iifname "${LAN_IF}" meta l4proto { tcp, udp } meta mark set 0x200 tproxy ip to 127.0.0.1:12346 accept
  }
}
EOF
}

start_peer() {
  local peer="$1"
  cleanup_peer_state

  case "$peer" in
    flit)
      cat > "${WORK_DIR}/flit/config.dae" <<EOF
global {
  wan_interface: ${WAN_IF}
  lan_interface: ${LAN_IF}
  log_level: warn
  dial_mode: ip
  auto_config_kernel_parameter: false
  preconnect_node_count: 16
  udp_warm_node_count: 2
  max_concurrent_dials: 256
  mux_warm_carriers: 8
}
node {
  bench_vless: 'vless://${UUID}@10.200.2.2:${PROXY_PORT}?encryption=none&security=tls&sni=bench.local&allowInsecure=1'
}
group {
  Proxy {
    filter: name(bench_vless)
    policy: fixed(0)
  }
}
routing {
  dip(geoip:private) -> direct(must)
  dip(geoip:cn) -> direct
  fallback: Proxy
}
EOF
      # Match flit-core.service production memory allocator + asset environment
      ulimit -n 65535
      nohup env DAE_LOCATION_ASSET=/var/lib/flit MALLOC_ARENA_MAX=2 MALLOC_MMAP_THRESHOLD_=131072 \
        "${FLIT_CORE_BIN}" gateway "${LAN_IF}" 10.200.1.1 "${WORK_DIR}/flit/config.dae" bench_vless ${FLIT_CORE_EXTRA_ARGS:-} >"${WORK_DIR}/flit/flit.log" 2>&1 &
      echo $! > "${WORK_DIR}/gateway.pid"
      for _ in $(seq 1 40); do
        if curl -fsS http://127.0.0.1:19529/stats 2>/dev/null | grep -q '"datapath_ready":1'; then
          break
        fi
        sleep 0.25
      done
      ;;

    dae)
      cat > "${WORK_DIR}/dae/config.dae" <<EOF
global {
  tproxy_port: 12345
  tproxy_port_protect: true
  lan_interface: ${LAN_IF}
  wan_interface: ${WAN_IF}
  log_level: warn
  auto_config_kernel_parameter: true
  dial_mode: ip
  allow_insecure: true
  check_interval: 300s
  check_tolerance: 50ms
}
node {
  bench_vless: 'vless://${UUID}@10.200.2.2:${PROXY_PORT}?encryption=none&security=tls&sni=bench.local&allowInsecure=1'
}
dns {
  upstream {
    localdns: 'udp://10.200.2.2:5353'
  }
  routing {
    request {
      fallback: localdns
    }
  }
}
group {
  proxy {
    policy: fixed(0)
  }
}
routing {
  dip(geoip:private) -> direct
  dip(geoip:cn) -> direct
  fallback: proxy
}
EOF
      chmod 600 "${WORK_DIR}/dae/config.dae"
      ulimit -n 65535
      nohup env DAE_LOCATION_ASSET=/var/lib/flit "${BIN_DIR}/dae" run -c "${WORK_DIR}/dae/config.dae" >"${WORK_DIR}/dae/dae.log" 2>&1 &
      echo $! > "${WORK_DIR}/gateway.pid"
      sleep 3
      ;;

    sing-box)
      install_tproxy_nft
      cat > "${WORK_DIR}/singbox/config.json" <<EOF
{
  "log": {"level": "warn"},
  "inbounds": [
    {"type": "tproxy", "tag": "tproxy-in", "listen": "127.0.0.1", "listen_port": 12346}
  ],
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {
      "type": "vless",
      "tag": "proxy",
      "server": "10.200.2.2",
      "server_port": ${PROXY_PORT},
      "uuid": "${UUID}",
      "tls": {"enabled": true, "server_name": "bench.local", "insecure": true}
    }
  ],
  "route": {
    "default_mark": 255,
    "rules": [
      {"ip_cidr": ["${DIRECT_IP}/32"], "outbound": "direct"}
    ],
    "final": "proxy"
  }
}
EOF
      "${BIN_DIR}/sing-box" check -c "${WORK_DIR}/singbox/config.json" >/dev/null
      ulimit -n 65535
      nohup "${BIN_DIR}/sing-box" run -c "${WORK_DIR}/singbox/config.json" >"${WORK_DIR}/singbox/singbox.log" 2>&1 &
      echo $! > "${WORK_DIR}/gateway.pid"
      sleep 2
      ;;

    mihomo)
      install_tproxy_nft
      cat > "${WORK_DIR}/mihomo/config.yaml" <<EOF
tproxy-port: 12346
allow-lan: true
mode: rule
log-level: warning
routing-mark: 255
external-controller: 127.0.0.1:9090
proxies:
  - name: bench_vless
    type: vless
    server: 10.200.2.2
    port: ${PROXY_PORT}
    uuid: ${UUID}
    udp: true
    tls: true
    servername: bench.local
    skip-cert-verify: true
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - bench_vless
rules:
  - IP-CIDR,${DIRECT_IP}/32,DIRECT,no-resolve
  - MATCH,PROXY
EOF
      "${BIN_DIR}/mihomo" -t -d "${WORK_DIR}/mihomo" >/dev/null
      ulimit -n 65535
      nohup "${BIN_DIR}/mihomo" -d "${WORK_DIR}/mihomo" >"${WORK_DIR}/mihomo/mihomo.log" 2>&1 &
      echo $! > "${WORK_DIR}/gateway.pid"
      sleep 2
      ;;

    *)
      die "Unknown peer: $peer"
      ;;
  esac
}

verify_routing_gate() {
  local peer="$1"
  local b0 b1 b2 b3
  b0=$(xray_uplink_bytes)
  ip netns exec "${CLIENT_NS}" curl -fsS --max-time 4 "http://${DIRECT_IP}:8080/ok" >/dev/null \
    || die "${peer}: direct HTTP probe to ${DIRECT_IP} failed"
  b1=$(xray_uplink_bytes)
  if [[ $((b1 - b0)) -ne 0 ]]; then
    die "${peer}: direct traffic leaked into xray (delta=$((b1 - b0)))"
  fi

  ip netns exec "${CLIENT_NS}" curl -fsS --max-time 4 "http://${PROXY_IP}:8080/ok" >/dev/null \
    || die "${peer}: proxy HTTP probe to ${PROXY_IP} failed"
  b2=$(xray_uplink_bytes)
  if [[ $((b2 - b1)) -le 0 ]]; then
    die "${peer}: proxy TCP traffic did NOT enter xray (delta=$((b2 - b1)))"
  fi

  ip netns exec "${CLIENT_NS}" iperf3 -c "${PROXY_IP}" -p 5201 -u -b 5M -t 1 -J >/dev/null 2>&1 \
    || die "${peer}: proxy UDP probe to ${PROXY_IP} failed"
  b3=$(xray_uplink_bytes)
  if [[ $((b3 - b2)) -le 0 ]]; then
    die "${peer}: proxy UDP traffic did NOT enter xray (delta=$((b3 - b2)))"
  fi
  log "${peer}: routing gate PASSED (direct_delta=0, proxy_tcp_delta=$((b2 - b1)), proxy_udp_delta=$((b3 - b2)))"
}

trigger_reload() {
  local peer="$1"
  case "$peer" in
    flit)
      if [[ -s /var/lib/flit/state/guardian.token ]]; then
        curl -fsS -X POST -H "Authorization: Bearer $(tr -d '[:space:]' < /var/lib/flit/state/guardian.token)" -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:9527/api/v1/operations/reload >/dev/null
        return $?
      fi
      if [[ -n "${FLIT_ADMIN_USER:-}" && -n "${FLIT_ADMIN_PASS:-}" ]]; then
        local tok
        tok=$(curl -fsS -X POST -H 'Content-Type: application/json' \
          -d "{\"username\":\"${FLIT_ADMIN_USER}\",\"password\":\"${FLIT_ADMIN_PASS}\"}" \
          http://127.0.0.1:9527/api/v1/auth/login | jq -r '.token // empty')
        [[ -n "$tok" ]] || return 1
        curl -fsS -X POST -H "Authorization: Bearer ${tok}" http://127.0.0.1:9527/api/v1/operations/reload >/dev/null
      else
        # Unauthenticated reload won't pass; record skipped if credentials missing
        return 2
      fi
      ;;
    dae)
      "${BIN_DIR}/dae" reload >/dev/null
      ;;
    sing-box)
      local pid
      pid=$(cat "${WORK_DIR}/gateway.pid")
      kill -HUP "$pid"
      sleep 0.2
      kill -0 "$pid" 2>/dev/null
      ;;
    mihomo)
      curl -fsS -X PUT -H 'Content-Type: application/json' \
        -d "{\"path\":\"${WORK_DIR}/mihomo/config.yaml\"}" \
        "http://127.0.0.1:9090/configs?force=true" >/dev/null
      ;;
  esac
}

run_peer() {
  local peer="$1"
  mkdir -p "${OUT_DIR}/${peer}"
  local pdir="${OUT_DIR}/${peer}"

  log "=== Starting Peer Benchmark: ${peer} ==="
  start_peer "$peer"
  local pid
  pid=$(cat "${WORK_DIR}/gateway.pid")
  kill -0 "$pid" 2>/dev/null || die "${peer} process died on start"

  verify_routing_gate "$peer"

  # 5a Idle sample (wait 5s so initial warm-up completes)
  sleep 5
  local idle_rss_kb idle_fds
  idle_rss_kb=$(awk '/^VmRSS:/ {print $2}' "/proc/${pid}/status")
  idle_fds=$(ls -1 "/proc/${pid}/fd" | wc -l)
  printf '%s %s\n' "$idle_rss_kb" "$idle_fds" > "${pdir}/idle.txt"
  if [[ "$peer" == "flit" ]]; then
    curl -fsS http://127.0.0.1:19529/stats > "${pdir}/flit_stats_before.json" || true
  fi

  # Background sampler across Suites 1-3
  rm -f "${WORK_DIR}/sample.stop"
  sample_proc_metrics "$pid" "${pdir}/samples.log" "${WORK_DIR}/sample.stop" &
  local samp_pid=$!

  # Suite 1: Direct Bypass
  log "${peer}: Suite 1 Direct iperf3 (1 stream + 4 streams)..."
  ip netns exec "${CLIENT_NS}" iperf3 -c "${DIRECT_IP}" -p 5201 -t "${DURATION_TPUT}" -J > "${pdir}/direct_1s.json"
  ip netns exec "${CLIENT_NS}" iperf3 -c "${DIRECT_IP}" -p 5201 -P 4 -t "${DURATION_TPUT}" -J > "${pdir}/direct_4s.json"

  # Suite 2a: VLESS+TLS Proxy Throughput
  log "${peer}: Suite 2a Proxy VLESS+TLS iperf3 (1 stream + 4 streams)..."
  ip netns exec "${CLIENT_NS}" iperf3 -c "${PROXY_IP}" -p 5201 -t "${DURATION_TPUT}" -J > "${pdir}/proxy_1s.json"
  ip netns exec "${CLIENT_NS}" iperf3 -c "${PROXY_IP}" -p 5201 -P 4 -t "${DURATION_TPUT}" -J > "${pdir}/proxy_4s.json"

  # Suite 2b: 1,000 Concurrent Keep-Alive HTTP
  log "${peer}: Suite 2b Proxy wrk 1,000 keep-alive..."
  ip netns exec "${CLIENT_NS}" bash -c "ulimit -n 65535; wrk -t2 -c1000 -d${DURATION_WRK}s --latency http://${PROXY_IP}:8080/1k" > "${pdir}/wrk_1000c.txt" 2>&1

  # Suite 2c: Short-Connection Churn (>=10,000 reqs)
  log "${peer}: Suite 2c Proxy wrk short-connection churn..."
  ip netns exec "${CLIENT_NS}" bash -c "ulimit -n 65535; wrk -t2 -c100 -d${DURATION_WRK}s -H 'Connection: close' --latency http://${PROXY_IP}:8080/ok" > "${pdir}/wrk_churn.txt" 2>&1

  # Suite 3: UDP Burst (4 streams x 150M = 600M @ 1200B ~ 62.5k PPS)
  log "${peer}: Suite 3 Proxy UDP burst (4 streams x 150M = 600M)..."
  ip netns exec "${CLIENT_NS}" iperf3 -c "${PROXY_IP}" -p 5201 -u -l 1200 -b 150M -P 4 -t "${DURATION_UDP}" -J > "${pdir}/udp_600m.json"

  touch "${WORK_DIR}/sample.stop"
  wait "$samp_pid" 2>/dev/null || true

  if [[ "$peer" == "flit" ]]; then
    curl -fsS http://127.0.0.1:19529/stats > "${pdir}/flit_stats_after.json" || true
  fi

  # 5a Settled RSS after quiesce
  log "${peer}: Suite 5a Waiting ${SETTLE_SECS}s to measure settled RSS & FDs..."
  sleep "${SETTLE_SECS}"
  local settled_rss_kb settled_fds
  settled_rss_kb=$(awk '/^VmRSS:/ {print $2}' "/proc/${pid}/status")
  settled_fds=$(ls -1 "/proc/${pid}/fd" | wc -l)
  printf '%s %s\n' "$settled_rss_kb" "$settled_fds" > "${pdir}/settled.txt"

  # 5b Hot reload under 200-concurrent active load + 20ms probe loop
  log "${peer}: Suite 5b Live hot-reload under active 200-conn load..."
  ip netns exec "${CLIENT_NS}" bash -c "ulimit -n 65535; wrk -t2 -c200 -d${DURATION_RELOAD}s --latency http://${PROXY_IP}:8080/1k" > "${pdir}/reload_wrk.txt" 2>&1 &
  local rwrk_pid=$!

  rm -f "${WORK_DIR}/probe.stop"
  ip netns exec "${CLIENT_NS}" python3 - <<PY > "${pdir}/reload_probe.json" &
import time, urllib.request, json
ok = 0
fail = 0
lat_ms = []
max_gap_ms = 0.0
fail_streak_start = None
while not __import__('os').path.exists("${WORK_DIR}/probe.stop"):
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen("http://${PROXY_IP}:8080/ok", timeout=1.5) as r:
            r.read()
        dt = (time.monotonic() - t0) * 1000.0
        lat_ms.append(dt)
        ok += 1
        if fail_streak_start is not None:
            max_gap_ms = max(max_gap_ms, (time.monotonic() - fail_streak_start) * 1000.0)
            fail_streak_start = None
    except Exception:
        fail += 1
        if fail_streak_start is None:
            fail_streak_start = t0
    time.sleep(0.02)
print(json.dumps({"ok": ok, "fail": fail, "max_outage_ms": round(max_gap_ms, 1), "p99_ms": round(sorted(lat_ms)[int(0.99*len(lat_ms))] if lat_ms else 0, 1)}))
PY
  local probe_pid=$!

  local reload_status="ok" reload_notes=""
  for iter in 1 2 3; do
    sleep 4
    local rc=0
    trigger_reload "$peer" || rc=$?
    if [[ "$rc" -eq 2 ]]; then
      reload_status="skipped_no_auth"
      reload_notes="FLIT_ADMIN_USER/PASS not provided"
      break
    elif [[ "$rc" -ne 0 ]]; then
      reload_status="failed"
      reload_notes="reload #${iter} exited rc=${rc}"
    fi
  done

  wait "$rwrk_pid" 2>/dev/null || true
  touch "${WORK_DIR}/probe.stop"
  wait "$probe_pid" 2>/dev/null || true
  printf '%s|%s\n' "$reload_status" "$reload_notes" > "${pdir}/reload_status.txt"

  cleanup_peer_state
  log "=== Finished Peer Benchmark: ${peer} ==="
}

run_dns() {
  local engine="$1"
  mkdir -p "${OUT_DIR}/dns_${engine}"
  local ddir="${OUT_DIR}/dns_${engine}"
  cleanup_peer_state

  log "=== Starting DNS Benchmark: ${engine} ==="
  case "$engine" in
    oxidns)
      cat > "${WORK_DIR}/oxidns/oxidns.yaml" <<EOF
log:
  level: warn
plugins:
  - tag: adguard_50k
    type: adguard_rule
    args:
      files:
        - ${RULE_DIR}/adguard_50k.txt
  - tag: block_ads
    type: black_hole
    args:
      mode: nxdomain
      short_circuit: true
  - tag: main_cache
    type: cache
    args:
      size: 32768
      cache_negative: true
      lazy_cache_ttl: 86400
  - tag: forward_mock
    type: forward
    args:
      concurrent: 1
      upstreams:
        - addr: 10.200.2.2:5353
  - tag: seq_main
    type: sequence
    args:
      - matches: qname \$adguard_50k
        exec: \$block_ads
      - exec: \$main_cache
      - matches: has_resp
        exec: accept
      - exec: \$forward_mock
      - exec: accept
  - tag: udp_bench
    type: udp_server
    args:
      entry: seq_main
      listen: 127.0.0.1:15353
EOF
      ulimit -n 65535
      nohup /usr/lib/flit/oxidns start -c "${WORK_DIR}/oxidns/oxidns.yaml" >"${WORK_DIR}/oxidns/oxidns.log" 2>&1 &
      echo $! > "${WORK_DIR}/dns.pid"
      ;;

    sing-box)
      cat > "${WORK_DIR}/singbox/dns_bench.json" <<EOF
{
  "log": {"level": "warn"},
  "dns": {
    "servers": [
      {"tag": "upstream", "type": "udp", "server": "10.200.2.2", "server_port": 5353}
    ],
    "rules": [
      {"rule_set": "adblock", "action": "reject"}
    ],
    "final": "upstream"
  },
  "inbounds": [
    {"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 15353}
  ],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rule_set": [
      {"tag": "adblock", "type": "local", "format": "binary", "path": "${RULE_DIR}/singbox_adblock.srs"}
    ],
    "rules": [
      {"inbound": "dns-in", "action": "hijack-dns"}
    ]
  }
}
EOF
      "${BIN_DIR}/sing-box" check -c "${WORK_DIR}/singbox/dns_bench.json" >/dev/null
      ulimit -n 65535
      nohup "${BIN_DIR}/sing-box" run -c "${WORK_DIR}/singbox/dns_bench.json" >"${WORK_DIR}/singbox/dns.log" 2>&1 &
      echo $! > "${WORK_DIR}/dns.pid"
      ;;

    mihomo)
      mkdir -p "${WORK_DIR}/mihomo_dns"
      cp "${RULE_DIR}/mihomo_adblock.yaml" "${WORK_DIR}/mihomo_dns/mihomo_adblock.yaml"
      cat > "${WORK_DIR}/mihomo_dns/config.yaml" <<EOF
allow-lan: true
mode: rule
log-level: warning
dns:
  enable: true
  listen: 127.0.0.1:15353
  enhanced-mode: normal
  nameserver:
    - 10.200.2.2:5353
  nameserver-policy:
    "rule-set:adblock": "rcode://name_error"
rule-providers:
  adblock:
    type: file
    behavior: domain
    format: yaml
    path: ./mihomo_adblock.yaml
rules:
  - RULE-SET,adblock,REJECT
  - MATCH,DIRECT
EOF
      "${BIN_DIR}/mihomo" -t -d "${WORK_DIR}/mihomo_dns" >/dev/null
      ulimit -n 65535
      nohup "${BIN_DIR}/mihomo" -d "${WORK_DIR}/mihomo_dns" >"${WORK_DIR}/mihomo_dns/mihomo.log" 2>&1 &
      echo $! > "${WORK_DIR}/dns.pid"
      ;;

    *)
      die "Unknown DNS engine: $engine"
      ;;
  esac

  local pid
  pid=$(cat "${WORK_DIR}/dns.pid")
  sleep 2
  kill -0 "$pid" 2>/dev/null || die "DNS engine ${engine} died on start"

  # DNS Pre-test Gate
  local sample_ad ad_status forward_ans
  sample_ad=$(head -n1 "${RULE_DIR}/domains_50k.txt")
  ad_status=$(dig @127.0.0.1 -p 15353 +tries=2 +time=2 "${sample_ad}" A | awk '/status:/ {gsub(/,/, "", $6); print $6}')
  [[ "$ad_status" == "NXDOMAIN" || "$ad_status" == "REFUSED" ]] || die "DNS ${engine}: expected adblock reject on ${sample_ad}, got ${ad_status}"
  forward_ans=$(dig @127.0.0.1 -p 15353 +short +tries=2 +time=2 probe.bench.test A | head -n1)
  [[ "$forward_ans" == "${PROXY_IP}" ]] || die "DNS ${engine}: forward probe expected ${PROXY_IP}, got ${forward_ans}"
  log "DNS ${engine}: gate PASSED (${sample_ad}=${ad_status}, probe.bench.test=${forward_ans})"

  # Warm hot cache with 100 hot domains for 2s
  dnsperf -s 127.0.0.1 -p 15353 -d "${WORK_DIR}/queries/hot.q" -c 8 -T 2 -l 2 >/dev/null 2>&1 || true
  sleep 1
  awk '/^VmRSS:/ {print $2}' "/proc/${pid}/status" > "${ddir}/idle_rss_kb.txt"

  rm -f "${WORK_DIR}/dns_sample.stop"
  sample_proc_metrics "$pid" "${ddir}/samples.log" "${WORK_DIR}/dns_sample.stop" &
  local samp_pid=$!

  log "DNS ${engine}: 4a Hot Cache..."
  dnsperf -s 127.0.0.1 -p 15353 -d "${WORK_DIR}/queries/hot.q" -c 16 -T 2 -l "${DURATION_DNS}" > "${ddir}/hot.txt" 2>&1

  log "DNS ${engine}: 4b 50k AdBlock Match..."
  dnsperf -s 127.0.0.1 -p 15353 -d "${WORK_DIR}/queries/adblock.q" -c 16 -T 2 -l "${DURATION_DNS}" > "${ddir}/adblock.txt" 2>&1

  log "DNS ${engine}: 4c 50k Uncached Random Subdomain Thrash..."
  dnsperf -s 127.0.0.1 -p 15353 -d "${WORK_DIR}/queries/miss50k.q" -c 16 -T 2 -l "${DURATION_DNS}" > "${ddir}/miss50k.txt" 2>&1

  touch "${WORK_DIR}/dns_sample.stop"
  wait "$samp_pid" 2>/dev/null || true

  sleep "${SETTLE_SECS}"
  awk '/^VmRSS:/ {print $2}' "/proc/${pid}/status" > "${ddir}/settled_rss_kb.txt"

  cleanup_peer_state
  log "=== Finished DNS Benchmark: ${engine} ==="
}

collect_report() {
  python3 - <<PY > "${OUT_DIR}/report.json"
import json, os, re

out_dir = "${OUT_DIR}"
report = {"meta": {}, "peers": {}, "dns": {}}

def parse_iperf(path):
    if not os.path.exists(path): return {}
    with open(path) as f:
        d = json.load(f)
    end = d.get("end", {})
    if "lost_packets" in end.get("sum", {}):
        s = end["sum"]
        secs = max(float(s.get("seconds", 1.0)), 0.001)
        pkts = int(s.get("packets", 0))
        lost = int(s.get("lost_packets", 0))
        rx_s = end.get("sum_received", {})
        mbps = round(rx_s.get("bits_per_second", s.get("bits_per_second", 0)) / 1e6, 2)
        return {
            "mbps": mbps,
            "jitter_ms": round(s.get("jitter_ms", 0), 3),
            "lost_packets": lost,
            "packets": pkts,
            "lost_percent": round(s.get("lost_percent", 0), 3),
            "pps": round((pkts - lost) / secs, 1),
        }
    if "sum_received" in end:
        s = end["sum_received"]
        return {
            "mbps": round(s.get("bits_per_second", 0) / 1e6, 2),
            "bytes": s.get("bytes", 0),
            "retransmits": end.get("sum_sent", {}).get("retransmits", 0),
        }
    return {}

def parse_wrk(path):
    if not os.path.exists(path): return {}
    txt = open(path).read()
    res = {}
    m = re.search(r'Requests/sec:\s+([\d.]+)', txt)
    if m: res["rps"] = float(m.group(1))
    m = re.search(r'(\d+)\s+requests in\s+([\d.]+\w+)', txt)
    if m: res["requests"] = int(m.group(1))
    m = re.search(r'Socket errors:\s+connect\s+(\d+),\s+read\s+(\d+),\s+write\s+(\d+),\s+timeout\s+(\d+)', txt)
    if m:
        res["socket_errors"] = {"connect": int(m.group(1)), "read": int(m.group(2)), "write": int(m.group(3)), "timeout": int(m.group(4))}
    else:
        res["socket_errors"] = {"connect": 0, "read": 0, "write": 0, "timeout": 0}
    m = re.search(r'Non-2xx or 3xx responses:\s+(\d+)', txt)
    res["non_2xx"] = int(m.group(1)) if m else 0
    for p in ("50%", "90%", "99%"):
        m = re.search(rf'\s+{re.escape(p)}\s+([\d.]+)(us|ms|s)', txt)
        if m:
            val, unit = float(m.group(1)), m.group(2)
            ms = val / 1000.0 if unit == "us" else (val * 1000.0 if unit == "s" else val)
            res[f"p{p[:-1]}_ms"] = round(ms, 3)
    return res

def parse_samples(path):
    if not os.path.exists(path): return {}
    peak_rss, peak_fd = 0, 0
    ts0 = ts1 = cpu0 = cpu1 = None
    for line in open(path):
        parts = line.strip().split()
        if len(parts) < 5: continue
        t, rss, fd, ut, st = float(parts[0]), int(parts[1]), int(parts[2]), int(parts[3]), int(parts[4])
        peak_rss = max(peak_rss, rss)
        peak_fd = max(peak_fd, fd)
        if ts0 is None: ts0, cpu0 = t, ut + st
        ts1, cpu1 = t, ut + st
    cpu_pct = 0.0
    if ts0 is not None and ts1 > ts0:
        # 100 ticks/sec => CPU% of 1 core (can reach 400% on 4 vCPU)
        cpu_pct = round(((cpu1 - cpu0) / (ts1 - ts0)), 1)
    return {"peak_rss_mib": round(peak_rss / 1024.0, 2), "peak_fds": peak_fd, "avg_cpu_pct": cpu_pct}

def parse_dnsperf(path):
    if not os.path.exists(path): return {}
    txt = open(path).read()
    res = {}
    for k, pat in [
        ("sent", r'Queries sent:\s+(\d+)'),
        ("completed", r'Queries completed:\s+(\d+)'),
        ("lost", r'Queries lost:\s+(\d+)'),
    ]:
        m = re.search(pat, txt)
        if m: res[k] = int(m.group(1))
    for k, pat in [
        ("qps", r'Queries per second:\s+([\d.]+)'),
        ("avg_lat_ms", r'Average Latency \(s\):\s+([\d.]+)'),
        ("max_lat_ms", r'Average Latency \(s\):.*?max\s+([\d.]+)'),
    ]:
        m = re.search(pat, txt)
        if m:
            val = float(m.group(1))
            res[k] = round(val * 1000.0 if "lat" in k else val, 2)
    res["rcodes"] = {rc: int(cnt) for rc, cnt in re.findall(r'([A-Z]+)\s+(\d+)\s+\(', txt)}
    return res

for peer in ("flit", "dae", "sing-box", "mihomo"):
    pdir = os.path.join(out_dir, peer)
    if not os.path.isdir(pdir): continue
    idle_parts = open(os.path.join(pdir, "idle.txt")).read().split() if os.path.exists(os.path.join(pdir, "idle.txt")) else ["0", "0"]
    set_parts = open(os.path.join(pdir, "settled.txt")).read().split() if os.path.exists(os.path.join(pdir, "settled.txt")) else ["0", "0"]
    rel_status = open(os.path.join(pdir, "reload_status.txt")).read().strip() if os.path.exists(os.path.join(pdir, "reload_status.txt")) else ""
    rel_probe = json.load(open(os.path.join(pdir, "reload_probe.json"))) if os.path.exists(os.path.join(pdir, "reload_probe.json")) else {}
    entry = {
        "direct_1s": parse_iperf(os.path.join(pdir, "direct_1s.json")),
        "direct_4s": parse_iperf(os.path.join(pdir, "direct_4s.json")),
        "proxy_1s": parse_iperf(os.path.join(pdir, "proxy_1s.json")),
        "proxy_4s": parse_iperf(os.path.join(pdir, "proxy_4s.json")),
        "wrk_1000c": parse_wrk(os.path.join(pdir, "wrk_1000c.txt")),
        "wrk_churn": parse_wrk(os.path.join(pdir, "wrk_churn.txt")),
        "udp_600m": parse_iperf(os.path.join(pdir, "udp_600m.json")),
        "resources": {
            "idle_rss_mib": round(int(idle_parts[0]) / 1024.0, 2),
            "idle_fds": int(idle_parts[1]),
            "settled_rss_mib": round(int(set_parts[0]) / 1024.0, 2),
            "settled_fds": int(set_parts[1]),
            **parse_samples(os.path.join(pdir, "samples.log")),
        },
        "reload": {
            "status": rel_status,
            "wrk": parse_wrk(os.path.join(pdir, "reload_wrk.txt")),
            "probe": rel_probe,
        },
    }
    if peer == "flit" and os.path.exists(os.path.join(pdir, "flit_stats_after.json")):
        entry["flit_stats_after"] = json.load(open(os.path.join(pdir, "flit_stats_after.json")))
    report["peers"][peer] = entry

for eng in ("oxidns", "sing-box", "mihomo"):
    ddir = os.path.join(out_dir, f"dns_{eng}")
    if not os.path.isdir(ddir): continue
    idle_kb = int(open(os.path.join(ddir, "idle_rss_kb.txt")).read().strip()) if os.path.exists(os.path.join(ddir, "idle_rss_kb.txt")) else 0
    set_kb = int(open(os.path.join(ddir, "settled_rss_kb.txt")).read().strip()) if os.path.exists(os.path.join(ddir, "settled_rss_kb.txt")) else 0
    report["dns"][eng] = {
        "hot": parse_dnsperf(os.path.join(ddir, "hot.txt")),
        "adblock": parse_dnsperf(os.path.join(ddir, "adblock.txt")),
        "miss50k": parse_dnsperf(os.path.join(ddir, "miss50k.txt")),
        "resources": {
            "idle_rss_mib": round(idle_kb / 1024.0, 2),
            "settled_rss_mib": round(set_kb / 1024.0, 2),
            **parse_samples(os.path.join(ddir, "samples.log")),
        },
    }

print(json.dumps(report, indent=2))
PY
  log "Report written to ${OUT_DIR}/report.json"
}

run_all() {
  setup_lab
  for peer in flit dae sing-box mihomo; do
    run_peer "$peer"
  done
  for eng in oxidns sing-box mihomo; do
    run_dns "$eng"
  done
  collect_report
  teardown_lab
  start_flit_systemd
}

cmd="${1:-}"
case "$cmd" in
  setup-lab) setup_lab ;;
  run-peer) [[ -n "${2:-}" ]] || die "usage: $0 run-peer <flit|dae|sing-box|mihomo>"; run_peer "$2" ;;
  run-dns) [[ -n "${2:-}" ]] || die "usage: $0 run-dns <oxidns|sing-box|mihomo>"; run_dns "$2" ;;
  collect) collect_report ;;
  run-all) run_all ;;
  teardown-lab) teardown_lab; start_flit_systemd ;;
  *)
    echo "Usage: $0 {setup-lab|run-peer <name>|run-dns <name>|collect|run-all|teardown-lab}" >&2
    exit 2
    ;;
esac
