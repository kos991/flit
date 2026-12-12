#!/bin/bash
# Disposable Debian QEMU guest only. Requires a veth module, synthetic fixture,
# old.deb and new.deb in / and the netbird fixture installed in /usr/bin.
test -f /fixture/flit.db && test -f /old.deb && test -f /new.deb || exit 90
test "$(systemd-detect-virt --vm)" = qemu && test "$(ls /sys/class/net)" = lo || exit 91
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
trap 'rc=$?; echo VM-EXIT=$rc; if [ $rc != 0 ];then journalctl --no-pager -n 18;fi' EXIT
echo VM-SYSTEMD-START
systemctl start polkit.service
systemctl is-active polkit.service
apt-get -y --no-install-recommends install /old.deb
echo VM-APT9-PASS
trap 'rc=$?; echo VM-EXIT=$rc line=$LINENO; if [ $rc != 0 ];then journalctl --no-pager -u flit-core -u flit-panel -u flit-oxidns -n 22;fi' EXIT
install -dm700 /var/lib/flit/packages
cp /old.deb /var/lib/flit/packages/installed.deb
insmod /veth.ko
ip link add test-lan type veth peer name test-client
ip link set test-lan up
ip link set test-client up
ip addr add 192.168.74.1/24 dev test-lan
install -dm700 /var/lib/flit/state /etc/flit
printf 'FLIT_LAN_INTERFACE=test-lan\nFLIT_GATEWAY_IPV4=192.168.74.1\n' >/etc/flit/gateway.env
install -m600 /fixture/flit.db /var/lib/flit/state/
install -m600 /fixture/{config.dae,oxidns.yaml} /etc/flit/
systemctl start flit-panel
for i in {1..30};do curl -fs http://127.0.0.1/login >/dev/null && break;sleep 1;done
as_panel(){ runuser -u flit-panel -- systemctl --no-ask-password "$@"; }
as_panel start flit-oxidns.service
sleep 5; systemctl is-active flit-panel flit-core flit-oxidns
if flit upgrade apply /new.deb "$(printf %064d 0)"; then exit 9;fi
echo VM-CHECKSUM-REJECTED
flit upgrade apply /new.deb "$(sha256sum /new.deb|cut -d' ' -f1)"
dpkg-query -W flit-gateway
echo VM-UPGRADE-PASS
if as_panel restart flit-core.service; then exit 7;fi
echo VM-POLKIT-PASS
sleep 4
token=$(curl -fsS --max-time 25 -H 'Content-Type: application/json' -d '{"username":"vmadmin","password":"vm-test-only"}' http://127.0.0.1:9527/api/v1/auth/login | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
test -n "$token"
post(){ curl -sS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d "$2" "$1" -w ' HTTP=%{http_code}\n'; }
url=http://127.0.0.1:9527/api/v1/x-flit/admin-operation
test "$(curl -s -d '{}' "$url" -w '%{http_code}' -o /dev/null)" = 401
echo VM-401-PASS; before=$(cat /proc/sys/net/core/rmem_max)
test "$(systemd-detect-virt --vm)" = qemu || exit 91
guard=$(cat /var/lib/flit/state/guardian.token)
test "$(curl -sS -H "Authorization: Bearer $guard" -d '{}' "$url" -w '%{http_code}' -o /dev/null)" = 403
echo VM-GUARDIAN-403
api=http://127.0.0.1/sys/netbird
post "$api/up" '{"management_url":"http://nb.example.test"}' |grep -o HTTP=400
post "$api/up" '{"management_url":"https://nb.example.test","setup_key":"synthetic-only","disable_dns":true}' |grep -o HTTP=200
test -e /run/mock-connected
prefs=/var/lib/flit-panel/netbird.json
if grep -q synthetic-only "$prefs"; then exit 44; fi
grep -q 'https://nb.example.test' "$prefs"
post "$api/down" '{}' |grep -o HTTP=200
test ! -e /run/mock-connected
echo VM-MOCK-NETBIRD-PASS
post "$url" '{"action":"rollback","extra":"no"}' |grep HTTP=422
post http://127.0.0.1/sys/tune/apply '{"profile":"balanced","cc":"cubic","qdisc":"fq_codel"}' |grep -o HTTP=200
test -s /etc/sysctl.d/99-flit-tcp.conf; test -s /var/lib/flit/state/tuning.json
post http://127.0.0.1/sys/tune/rollback '{}'
post http://127.0.0.1/sys/dns-engine/config '{"cache_size_main":4096}' |grep -o HTTP=200
test ! -e /etc/sysctl.d/99-flit-tcp.conf; test "$(cat /proc/sys/net/core/rmem_max)" = "$before"; echo VM-TUNE-PASS
grep 4096 /etc/flit/oxidns.yaml; echo VM-DNS-PASS
test "$(systemd-detect-virt --vm)" = qemu || exit 95
post "$url" '{"action":"kernel","flavor":"xanmod","level":"v2","branch":"main","yes":false,"reboot":false}' | grep HTTP=422
post "$url" '{"action":"extras","unit":"ssh.service","cake":true}' | grep HTTP=422
for mod in nf_tables nft_ct nft_reject_inet sch_cake ifb;do modprobe "$mod" || echo "MODULE-FAILED $mod"; done
extras=http://127.0.0.1/sys/tune/extras
ip route add default via 192.168.74.2 dev test-lan
old=$(ip route show default)
post "$extras" '{"route_tune":true,"pkt_qos":true,"quic_reject":true}'
ip route show default
nft list tables
nft list table inet flit_quic >/dev/null
nft list table inet flit_packets >/dev/null
echo VM-NFT-PASS
for f in route quic packets;do systemctl is-enabled "flit-extra@$f.service";done
post "$extras" '{"route_tune":false,"pkt_qos":false,"quic_reject":false}'
test "$(ip route show default)" = "$old"
test -z "$(nft list tables |grep 'inet flit_' || true)"
echo VM-ROUTE-RESTORED
post "$extras" '{"cake":true}' | grep HTTP=409
printf 'interface: test-lan\nupload_kbit: 50000\ndownload_kbit: 50000\n' >/etc/flit/qos.yaml
post "$extras" '{"cake":true}'
tc qdisc show dev test-lan |grep 'cake f110:'
post "$extras" '{"cake":false}'
if tc qdisc show dev test-lan | grep 'cake f110:';then exit 86;fi
echo VM-CAKE-PASS
journalctl --no-pager -u 'flit-extra@*' -u flit-cake -n 30
post http://127.0.0.1/sys/dns-engine/disable '{}' | grep -o HTTP=200
post http://127.0.0.1/sys/dns-engine/enable '{}' | grep -o HTTP=200
flit upgrade rollback
dpkg-query -W flit-gateway
systemctl is-active flit-panel flit-core flit-oxidns; echo VM-ROLLBACK-PASS
