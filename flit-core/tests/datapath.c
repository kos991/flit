#include <assert.h>
#include <stddef.h>
#include <arpa/inet.h>
#include <string.h>
#include "../ebpf/core7_shared.h"

_Static_assert(CORE7_ARENA_VERSION == 7, "ABI v7");
_Static_assert(sizeof(struct core7_arena_layout) == 473552, "ABI v7 size");
_Static_assert(sizeof(struct core7_arena_header) == 448, "header size");
_Static_assert(sizeof(struct core7_device) == 32, "device size");
_Static_assert(sizeof(struct core7_carrier_entry) == 64, "carrier size");
_Static_assert(offsetof(struct core7_arena_header, heartbeat_ns) == 240, "heartbeat offset");
_Static_assert(offsetof(struct core7_arena_layout, devices) == 405968, "device offset");
_Static_assert(offsetof(struct core7_arena_layout, carriers) == 408016, "carrier offset");

static void protection(void)
{
    static struct core7_arena_layout a;
    unsigned char mac[] = {2,0,0,0,0,1}, open[] = {2,0,0,0,0,2};
    unsigned int src = inet_addr("192.168.1.7"), dst = inet_addr("203.0.113.10");
    struct core7_device *d = &a.devices[CORE7_DEVICE_MAX - 1];
    d->has_mac = 1;
    memcpy(d->mac, mac, sizeof(mac));
    d->action = DEVICE_FLAG_FAIL_CLOSED;
    d->network = inet_addr("192.168.1.0");
    d->mask = inet_addr("255.255.255.0");
    a.hdr.gw_ip4_be = inet_addr("198.51.100.1");
    a.hdr.protection_flags = CORE7_PROT_ALLOW_LAN_MGMT;
    a.hdr.datapath_ready = 1;
    a.hdr.heartbeat_ns = 100;
    a.hdr.heartbeat_timeout_ns = 50;
    a.hdr.fail_closed_count = 1;

    assert(!core7_is_unhealthy(&a.hdr, 99));
    assert(!core7_is_unhealthy(&a.hdr, 150));
    assert(!core7_fail_closed_verdict_v4(&a, 0, src, mac, dst, 6, 443));
    assert(!core7_fail_closed_verdict_v6(&a, 0, mac, 0x20));
    assert(core7_is_unhealthy(&a.hdr, 151));
    assert(core7_fail_closed_verdict_v4(&a, core7_is_unhealthy(&a.hdr, 151),
                                        src, mac, dst, 6, 443));
    a.hdr.heartbeat_timeout_ns = 0;
    assert(!core7_is_unhealthy(&a.hdr, 151));
    a.hdr.exit_guard_triggered_ns = 110;
    int bad = core7_is_unhealthy(&a.hdr, 111);
    assert(bad);
    assert(core7_account_fail_closed(&a, core7_fail_closed_verdict_v4(&a, bad, src, mac, dst, 6, 443)));
    assert(core7_account_fail_closed(&a, core7_fail_closed_verdict_v6(&a, bad, mac, 0x3f)));
    assert(!core7_account_fail_closed(&a, core7_fail_closed_verdict_v4(&a, bad, src, open, dst, 6, 443)));
    assert(!core7_fail_closed_verdict_v6(&a, bad, open, 0x20));
    assert(a.hdr.fail_closed_drops == 2);
    assert(!core7_fail_closed_verdict_v4(&a, bad, inet_addr("192.168.9.7"), mac, dst, 6, 443));
    const char *lan[] = {"10.0.0.1","127.0.0.1","172.31.255.254","192.168.0.1","169.254.0.1","198.51.100.1"};
    for (unsigned i = 0; i < sizeof(lan)/sizeof(*lan); i++)
        assert(!core7_fail_closed_verdict_v4(&a, bad, src, mac, inet_addr(lan[i]), 6, 80));
    assert(!core7_fail_closed_verdict_v4(&a, bad, src, mac, dst, 17, 67));
    assert(!core7_fail_closed_verdict_v4(&a, bad, src, mac, dst, 17, 68));
    assert(core7_fail_closed_verdict_v4(&a, bad, src, mac, dst, 6, 67));
    assert(core7_fail_closed_verdict_v4(&a, bad, src, mac, dst, 17, 53));
    a.hdr.protection_flags = 0;
    assert(core7_fail_closed_verdict_v4(&a, bad, src, mac, a.hdr.gw_ip4_be, 17, 67));
    assert(!core7_fail_closed_verdict_v6(&a, bad, mac, 0xfe));
    assert(!core7_fail_closed_verdict_v6(&a, bad, mac, 0xff));
    assert(!core7_fail_closed_verdict_v6(&a, bad, mac, 0xfc));
    assert(!core7_fail_closed_verdict_v6(&a, bad, mac, 0xfd));
    a.hdr.datapath_ready = 0;
    a.hdr.exit_guard_triggered_ns = 0;
    a.policy_seq = 1; /* A dead writer must not disable protection. */
    assert(core7_is_unhealthy(&a.hdr, 111));
    assert(core7_fail_closed_verdict_v6(&a, 1, mac, 0x20));
    d->has_mac = 0;
    assert(core7_fail_closed_verdict_v4(&a, 1, src, open, dst, 17, 443));
    assert(!core7_fail_closed_verdict_v6(&a, 1, open, 0x20));
    d->has_mac = 1;
    a.hdr.fail_closed_count = 0;
    assert(!core7_fail_closed_verdict_v4(&a, 1, src, mac, dst, 6, 443));
    assert(!core7_fail_closed_verdict_v6(&a, 1, mac, 0x20));
}

int main(void)
{
    protection();
    assert(core7_tproxy_mark(0x80030001U) == 0x80030201U);
    assert(core7_tproxy_mark(0x200U) == 0x200U);
    assert(core7_remaining_ttl(0, 0) == 0);
    assert(core7_remaining_ttl(30000000000ULL, 10000000001ULL) == 19);
    assert(core7_remaining_ttl(30000000000ULL, 29000000000ULL) == 1);
    assert(core7_remaining_ttl(30000000000ULL, 29000000001ULL) == 0);
    assert(core7_remaining_ttl(30000000000ULL, 30000000000ULL) == 0);
    assert(core7_remaining_ttl(30000000000ULL, 30000000001ULL) == 0);

    /* Only Proxy and Userspace may proceed to SYN admission. */
    assert(core7_lan_action(0, CORE7_OUT_DIRECT) == DEVICE_DIRECT);
    assert(core7_lan_action(0, -1) == DEVICE_USER);
    assert(core7_lan_action(DEVICE_PROXY, CORE7_OUT_DIRECT) == DEVICE_PROXY);
    assert(core7_lan_action(DEVICE_USER, CORE7_OUT_DIRECT) == DEVICE_USER);
    assert(core7_lan_action(DEVICE_BLOCK, CORE7_OUT_DIRECT) == DEVICE_BLOCK);
    assert(core7_lan_action(DEVICE_DIRECT, CORE7_OUT_PROXY_BASE) == DEVICE_DIRECT);

    static struct core7_arena_layout a;
    unsigned char mac[] = {1,2,3,4,5,6};
    unsigned int ip = inet_addr("192.168.1.8");
    unsigned int other = inet_addr("192.168.2.8");
    assert(device_action(&a, ip, mac) == 0);
    a.device_count = 2;
    a.devices[0].has_mac = 1;
    memcpy(a.devices[0].mac, mac, sizeof(mac));
    a.devices[0].action = DEVICE_PROXY;
    a.devices[0].network = inet_addr("192.168.1.0");
    a.devices[0].mask = inet_addr("255.255.255.0");
    a.devices[1] = a.devices[0];
    a.devices[1].has_mac = 0;
    a.devices[1].action = DEVICE_BLOCK;
    assert(device_action(&a, ip, mac) == DEVICE_PROXY);
    assert(device_action(&a, other, mac) == 0);
    mac[0] = 2;
    assert(device_action(&a, ip, mac) == DEVICE_BLOCK);
    a.devices[1].action = DEVICE_DIRECT;
    assert(device_action(&a, ip, mac) == DEVICE_DIRECT);
    a.policy_seq = 1;
    assert(device_action(&a, ip, mac) == DEVICE_USER);
    a.policy_seq = 2;
    a.hdr.userspace_policy = 1;
    assert(device_action(&a, other, mac) == DEVICE_USER);
    /* Raw selector ignores userspace_policy so Rule Mode QUIC keeps CN/direct exemptions. */
    assert(core7_device_action_raw(&a, other, mac) == 0);
    assert(core7_device_action_raw(&a, ip, mac) == DEVICE_DIRECT);
    /* qos_tier-only entry (action == 0) must not override later routing rules. */
    a.hdr.userspace_policy = 0;
    a.device_count = 3;
    a.devices[2] = a.devices[1];
    a.devices[0].action = 0;
    a.devices[0].qos_tier = 1;
    a.devices[0].has_mac = 0;
    a.devices[1].action = DEVICE_PROXY;
    a.devices[1].has_mac = 0;
    assert(device_action(&a, ip, mac) == DEVICE_PROXY);
    assert(core7_device_action_raw(&a, ip, mac) == DEVICE_PROXY);
    /* MAC-scoped qos_tier-only entry (action == 0) must not return DEVICE_USER when mac == NULL. */
    a.devices[0].has_mac = 1;
    a.devices[0].network = 0;
    a.devices[0].mask = 0;
    a.devices[0].action = 0;
    a.devices[0].qos_tier = 1;
    assert(device_action(&a, ip, NULL) == DEVICE_PROXY);
    assert(core7_device_action_raw(&a, ip, NULL) == DEVICE_PROXY);
    a.devices[1].action = DEVICE_DIRECT;
    assert(device_action(&a, ip, NULL) == DEVICE_DIRECT);
    assert(core7_device_action_raw(&a, ip, NULL) == DEVICE_DIRECT);
    /* Carrier degradation threshold helpers. */
    assert(core7_eval_carrier_retrans_degraded(3, 2, 100000, 0) == 0);
    assert(core7_eval_carrier_retrans_degraded(4, 3, 100000, 0) == CARRIER_DEG_RETRANS_BURST);
    assert(core7_eval_carrier_retrans_degraded(4, 10, 400000, 0) == CARRIER_DEG_RETRANS_BURST);
    unsigned char f = core7_eval_carrier_rtt_degraded(40000, 460000, 2, 1400, 2, 0);
    assert(f == CARRIER_DEG_RTT_COLLAPSE);
    assert(core7_eval_carrier_rtt_degraded(40000, 90000, 10, 1400, 0, f) == 0);

    /* Per-device qos_tier lookup skips zero-tier routing rules and honors policy_seq. */
    a.policy_seq = 2;
    a.device_count = 3;
    a.devices[0].network = inet_addr("192.168.1.0");
    a.devices[0].mask = inet_addr("255.255.255.0");
    a.devices[0].has_mac = 0;
    a.devices[0].action = DEVICE_PROXY;
    a.devices[0].qos_tier = 0;
    a.devices[1].network = inet_addr("192.168.1.8");
    a.devices[1].mask = inet_addr("255.255.255.255");
    a.devices[1].has_mac = 1;
    memcpy(a.devices[1].mac, mac, sizeof(mac));
    a.devices[1].action = 0;
    a.devices[1].qos_tier = 1;
    a.devices[2].network = inet_addr("192.168.1.0");
    a.devices[2].mask = inet_addr("255.255.255.0");
    a.devices[2].has_mac = 0;
    a.devices[2].action = 0;
    a.devices[2].qos_tier = 3;
    assert(core7_device_qos_tier(&a, ip, mac) == 1U);
    assert(core7_device_qos_tier(&a, inet_addr("192.168.1.9"), mac) == 3U);
    assert(core7_device_qos_tier(&a, ip, NULL) == 3U);
    assert(core7_device_qos_tier(&a, other, mac) == 0U);
    assert(core7_device_qos_tier_v6(&a, mac) == 1U);
    assert(core7_device_qos_tier_v6(&a, NULL) == 0U);
    a.policy_seq = 3;
    assert(core7_device_qos_tier(&a, ip, mac) == 0U);
    assert(core7_device_qos_tier_v6(&a, mac) == 0U);

    /* 3-band qdisc priority mapping + DRR fairness + Band 0 burst cap + jumbo packet. */
    assert(core7_qdisc_prio_to_band(7U) == 0);
    assert(core7_qdisc_prio_to_band(5U) == 1);
    assert(core7_qdisc_prio_to_band(3U) == 2);
    assert(core7_qdisc_prio_to_band(0U) == 1);
    unsigned int hi_burst = 0, turn = 0;
    int mdef = 0, ldef = 0, med_cnt = 0, lo_cnt = 0;
    for (int i = 0; i < 50; i++) {
        int b = core7_qdisc_pick_band(0, 50, 50, 1500, 1500, &hi_burst, &turn, &mdef, &ldef);
        if (b == 1) med_cnt++; else if (b == 2) lo_cnt++; else assert(0);
    }
    assert(med_cnt == 40 && lo_cnt == 10);
    /* Single-band drain clears stale DRR deficits so next dual-band burst starts fresh. */
    assert(core7_qdisc_pick_band(0, 10, 0, 1500, 0, &hi_burst, &turn, &mdef, &ldef) == 1);
    assert(turn == 0U && mdef == 0 && ldef == 0);
    /* 9000B jumbo packet in Band 2 is served after 6 rounds (36000B med = 4:1 byte ratio). */
    med_cnt = 0; lo_cnt = 0;
    for (int i = 0; i < 25; i++) {
        int b = core7_qdisc_pick_band(0, 50, 1, 1500, 9000, &hi_burst, &turn, &mdef, &ldef);
        if (b == 1) med_cnt++; else if (b == 2) lo_cnt++; else assert(0);
    }
    assert(med_cnt == 24 && lo_cnt == 1);
}
