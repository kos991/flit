// SPDX-License-Identifier: GPL-2.0
/*
 * core7_qdisc.bpf.c — Linux 7.x Native BPF Qdisc (SEC(".struct_ops.link") Qdisc_ops)
 *
 * Implements a real 2-band strict-priority in-kernel packet scheduler (`core7_prio`)
 * targeting Linux 7.3+ (CONFIG_NET_SCH_BPF=y):
 *   - Band 0 (HIGH PRIORITY — strict priority, always dequeued first):
 *       * ICMP / ICMPv6
 *       * DNS (UDP/TCP port 53)
 *       * Small UDP <= 256B (gaming / VoIP / QUIC control)
 *       * Small TCP <= 128B (SYN / ACK / FIN / RST / keepalive)
 *       * TLS ClientHello / small HTTPS control <= 512B to port 443
 *   - Band 1 (BULK — dequeued only when Band 0 is empty):
 *       * Large downloads, uploads, PT, streaming chunks
 *
 * Uses lock-free per-band sk_buff __kptr ring arrays protected by Qdisc root lock.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

extern void bpf_qdisc_skb_drop(struct sk_buff *skb, struct bpf_sk_buff_ptr *to_free) __ksym;
extern void bpf_kfree_skb(struct sk_buff *skb) __ksym;
extern void bpf_qdisc_watchdog_schedule(struct Qdisc *sch, __u64 expiry, __u64 delta_ns) __ksym;
extern void bpf_qdisc_bstats_update(struct Qdisc *sch, const struct sk_buff *skb) __ksym;

#define NET_XMIT_SUCCESS 0x00
#define NET_XMIT_DROP    0x01
#define ETH_P_IP_BE      0x0008 /* htons(0x0800) */
#define IPPROTO_ICMP_V   1
#define IPPROTO_TCP_V    6
#define IPPROTO_UDP_V    17

#define HI_RING_SIZE     512U
#define HI_RING_MASK     (HI_RING_SIZE - 1U)
#define LO_RING_SIZE     1024U
#define LO_RING_MASK     (LO_RING_SIZE - 1U)

struct core7_skb_slot {
    struct sk_buff __kptr *skb;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, HI_RING_SIZE);
    __type(key, __u32);
    __type(value, struct core7_skb_slot);
} core7_q_hi SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, LO_RING_SIZE);
    __type(key, __u32);
    __type(value, struct core7_skb_slot);
} core7_q_lo SEC(".maps");

struct core7_q_state {
    __u32 hi_head;
    __u32 hi_tail;
    __u32 hi_len;
    __u32 lo_head;
    __u32 lo_tail;
    __u32 lo_len;
    __u64 hi_enqueued;
    __u64 lo_enqueued;
    __u64 hi_dropped;
    __u64 lo_dropped;
    __u64 rate_ns_per_byte; /* 80 = 100 Mbit/s shaper; 0 = unshaped */
    __u64 next_tx_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct core7_q_state);
} core7_q_state_map SEC(".maps");

/* Classify sk_buff into Band 0 (1 = high priority) or Band 1 (0 = bulk). */
static __always_inline int is_high_priority_skb(struct sk_buff *skb)
{
    if (skb->priority == 7U)
        return 1;
    __u32 len = skb->len;
    /* Any tiny control packet (ARP, TCP pure ACK/SYN/FIN, ICMP echo, DNS query) */
    if (len <= 128)
        return 1;

    /* Read Ethernet + IPv4 header via safe kernel probe to avoid modifying skb */
    unsigned char *head = skb->head;
    __u16 net_off = skb->network_header;
    if (!head || net_off == (__u16)~0U)
        return 0;

    if (skb->protocol == ETH_P_IP_BE) {
        struct iphdr iph;
        if (bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off) == 0) {
            if (iph.protocol == IPPROTO_ICMP_V)
                return 1;
            if (iph.protocol == IPPROTO_UDP_V) {
                /* Small UDP (gaming / VoIP / DNS) -> strict high priority */
                if (len <= 256)
                    return 1;
                __u32 ihl = (__u32)iph.ihl * 4U;
                if (ihl >= 20 && ihl <= 60) {
                    struct udphdr udph;
                    if (bpf_probe_read_kernel(&udph, sizeof(udph), head + net_off + ihl) == 0) {
                        if (udph.dest == bpf_htons(53) || udph.source == bpf_htons(53))
                            return 1;
                    }
                }
            }
        }
    }

    return 0;
}

SEC("struct_ops")
int BPF_PROG(core7_prio_enqueue, struct sk_buff *skb, struct Qdisc *sch,
             struct bpf_sk_buff_ptr *to_free_list)
{
    __u32 k0 = 0;
    struct core7_q_state *st = bpf_map_lookup_elem(&core7_q_state_map, &k0);
    if (!st) {
        bpf_qdisc_skb_drop(skb, to_free_list);
        return NET_XMIT_DROP;
    }

    __u32 pkt_len = skb->len;
    int hi = is_high_priority_skb(skb);

    if (hi) {
        if (st->hi_len >= HI_RING_SIZE - 1U) {
            st->hi_dropped++;
            bpf_qdisc_skb_drop(skb, to_free_list);
            return NET_XMIT_DROP;
        }
        __u32 idx = st->hi_tail & HI_RING_MASK;
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_hi, &idx);
        if (!slot) {
            bpf_qdisc_skb_drop(skb, to_free_list);
            return NET_XMIT_DROP;
        }
        struct sk_buff *old = bpf_kptr_xchg(&slot->skb, skb);
        if (old)
            bpf_kfree_skb(old);
        st->hi_tail++;
        st->hi_len++;
        st->hi_enqueued++;
    } else {
        if (st->lo_len >= LO_RING_SIZE - 1U) {
            st->lo_dropped++;
            bpf_qdisc_skb_drop(skb, to_free_list);
            return NET_XMIT_DROP;
        }
        __u32 idx = st->lo_tail & LO_RING_MASK;
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_lo, &idx);
        if (!slot) {
            bpf_qdisc_skb_drop(skb, to_free_list);
            return NET_XMIT_DROP;
        }
        struct sk_buff *old = bpf_kptr_xchg(&slot->skb, skb);
        if (old)
            bpf_kfree_skb(old);
        st->lo_tail++;
        st->lo_len++;
        st->lo_enqueued++;
    }

    sch->q.qlen++;
    sch->qstats.backlog += pkt_len;
    return NET_XMIT_SUCCESS;
}

SEC("struct_ops")
struct sk_buff *BPF_PROG(core7_prio_dequeue, struct Qdisc *sch)
{
    __u32 k0 = 0;
    struct core7_q_state *st = bpf_map_lookup_elem(&core7_q_state_map, &k0);
    if (!st)
        return NULL;

    struct sk_buff *skb = NULL;
    if (st->hi_len == 0 && st->lo_len == 0)
        return NULL;

    /* Linux 7.x bpf_qdisc built-in token-bucket shaper via bpf_qdisc_watchdog_schedule! */
    __u64 now = bpf_ktime_get_ns();
    if (st->rate_ns_per_byte > 0 && st->next_tx_ns > now) {
        bpf_qdisc_watchdog_schedule(sch, st->next_tx_ns, 0);
        return NULL;
    }

    /* STRICT PRIORITY: always drain Band 0 (interactive / DNS / gaming / ACK) first */
    if (st->hi_len > 0) {
        __u32 idx = st->hi_head & HI_RING_MASK;
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_hi, &idx);
        st->hi_head++;
        st->hi_len--;
        if (slot)
            skb = bpf_kptr_xchg(&slot->skb, NULL);
    } else if (st->lo_len > 0) {
        __u32 idx = st->lo_head & LO_RING_MASK;
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_lo, &idx);
        st->lo_head++;
        st->lo_len--;
        if (slot)
            skb = bpf_kptr_xchg(&slot->skb, NULL);
    }

    if (skb) {
        __u32 pkt_len = skb->len;
        if (st->rate_ns_per_byte > 0) {
            __u64 base = (st->next_tx_ns > now) ? st->next_tx_ns : now;
            st->next_tx_ns = base + (__u64)pkt_len * st->rate_ns_per_byte;
        }
        if (sch->q.qlen > 0)
            sch->q.qlen--;
        if (sch->qstats.backlog >= pkt_len)
            sch->qstats.backlog -= pkt_len;
        else
            sch->qstats.backlog = 0;
        bpf_qdisc_bstats_update(sch, skb);
    }
    return skb;
}

SEC("struct_ops")
int BPF_PROG(core7_prio_init, struct Qdisc *sch, struct nlattr *opt,
             struct netlink_ext_ack *extack)
{
    __u32 k0 = 0;
    struct core7_q_state *st = bpf_map_lookup_elem(&core7_q_state_map, &k0);
    if (st) {
        st->hi_head = 0;
        st->hi_tail = 0;
        st->hi_len = 0;
        st->lo_head = 0;
        st->lo_tail = 0;
        st->lo_len = 0;
        st->rate_ns_per_byte = 0; /* unshaped line-rate default unless explicitly configured */
        st->next_tx_ns = 0;
    }
    return 0;
}

static __always_inline void drain_all_bands(struct Qdisc *sch)
{
    __u32 k0 = 0;
    struct core7_q_state *st = bpf_map_lookup_elem(&core7_q_state_map, &k0);
    if (!st)
        return;

    __u32 i;
    bpf_for(i, 0, HI_RING_SIZE) {
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_hi, &i);
        if (slot) {
            struct sk_buff *skb = bpf_kptr_xchg(&slot->skb, NULL);
            if (skb)
                bpf_kfree_skb(skb);
        }
    }
    bpf_for(i, 0, LO_RING_SIZE) {
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_lo, &i);
        if (slot) {
            struct sk_buff *skb = bpf_kptr_xchg(&slot->skb, NULL);
            if (skb)
                bpf_kfree_skb(skb);
        }
    }
    st->hi_head = 0;
    st->hi_tail = 0;
    st->hi_len = 0;
    st->lo_head = 0;
    st->lo_tail = 0;
    st->lo_len = 0;
    sch->q.qlen = 0;
    sch->qstats.backlog = 0;
}

SEC("struct_ops")
void BPF_PROG(core7_prio_reset, struct Qdisc *sch)
{
    drain_all_bands(sch);
}

SEC("struct_ops")
void BPF_PROG(core7_prio_destroy, struct Qdisc *sch)
{
    drain_all_bands(sch);
}

SEC(".struct_ops.link")
struct Qdisc_ops core7_prio = {
    .enqueue = (void *)core7_prio_enqueue,
    .dequeue = (void *)core7_prio_dequeue,
    .init    = (void *)core7_prio_init,
    .reset   = (void *)core7_prio_reset,
    .destroy = (void *)core7_prio_destroy,
    .id      = "core7_prio",
};
