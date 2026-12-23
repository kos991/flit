// SPDX-License-Identifier: GPL-2.0
/*
 * core7_qdisc.bpf.c — Linux 7.x Native BPF Qdisc (SEC(".struct_ops.link") Qdisc_ops)
 *
 * Implements a 3-band bounded strict-priority + DRR in-kernel packet scheduler
 * (`core7_prio`) targeting Linux 7.3+ (CONFIG_NET_SCH_BPF=y):
 *   - Band 0 (HIGH PRIORITY, 0:7, burst-capped at 8 consecutive pkts when lower bands pending):
 *       * skb->priority == 7 (from core7_egress_qos)
 *       * Fallback: ICMP, DNS (:53), TCP SYN/FIN/RST, pkts <= 128B, UDP <= 256B
 *   - Band 1 (NORMAL/DEFAULT, 0:5, DRR weight 4 = 6000B quantum):
 *       * skb->priority == 5 or unmarked normal traffic
 *   - Band 2 (BULK, 0:3, DRR weight 1 = 1500B quantum):
 *       * skb->priority == 3 (bulk / qos_tier == 3)
 *
 * Uses per-band sk_buff __kptr ring arrays protected by Qdisc root lock.
 * No cross-BPF-object arena sharing.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "core7_shared.h"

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

struct core7_skb_slot {
    struct sk_buff __kptr *skb;
    __u32 pkt_len;
    __u32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CORE7_Q_HI_RING_SIZE);
    __type(key, __u32);
    __type(value, struct core7_skb_slot);
} core7_q_hi SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CORE7_Q_MED_RING_SIZE);
    __type(key, __u32);
    __type(value, struct core7_skb_slot);
} core7_q_med SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CORE7_Q_LO_RING_SIZE);
    __type(key, __u32);
    __type(value, struct core7_skb_slot);
} core7_q_lo SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct core7_q_state);
} core7_q_state_map SEC(".maps");

/* Classify sk_buff into Band 0 (hi), Band 1 (med), or Band 2 (lo). */
static __always_inline int classify_skb_band(struct sk_buff *skb)
{
    __u32 prio = skb->priority;
    if (prio == 7U || prio == 5U || prio == 3U)
        return core7_qdisc_prio_to_band(prio);

    __u32 len = skb->len;
    if (len <= 128U)
        return 0;

    unsigned char *head = skb->head;
    __u16 net_off = skb->network_header;
    if (!head || net_off == (__u16)~0U)
        return 1;

    if (skb->protocol == ETH_P_IP_BE) {
        struct iphdr iph;
        if (bpf_probe_read_kernel(&iph, sizeof(iph), head + net_off) == 0) {
            if (iph.protocol == IPPROTO_ICMP_V)
                return 0;
            if (iph.protocol == IPPROTO_UDP_V) {
                if (len <= 256U)
                    return 0;
                __u32 ihl = (__u32)iph.ihl * 4U;
                if (ihl >= 20U && ihl <= 60U) {
                    struct udphdr udph;
                    if (bpf_probe_read_kernel(&udph, sizeof(udph), head + net_off + ihl) == 0) {
                        if (udph.dest == bpf_htons(53) || udph.source == bpf_htons(53))
                            return 0;
                    }
                }
            } else if (iph.protocol == IPPROTO_TCP_V) {
                __u32 ihl = (__u32)iph.ihl * 4U;
                if (ihl >= 20U && ihl <= 60U) {
                    struct tcphdr tcph;
                    if (bpf_probe_read_kernel(&tcph, sizeof(tcph), head + net_off + ihl) == 0) {
                        if (tcph.dest == bpf_htons(53) || tcph.source == bpf_htons(53) ||
                            tcph.syn || tcph.fin || tcph.rst)
                            return 0;
                    }
                }
            }
        }
    }

    return 1;
}

static __always_inline int enqueue_band_slot(void *ring_map, __u32 idx,
                                             struct sk_buff *skb, __u32 pkt_len,
                                             struct bpf_sk_buff_ptr *to_free_list)
{
    struct core7_skb_slot *slot = bpf_map_lookup_elem(ring_map, &idx);
    if (!slot) {
        bpf_qdisc_skb_drop(skb, to_free_list);
        return NET_XMIT_DROP;
    }
    slot->pkt_len = pkt_len;
    struct sk_buff *old = bpf_kptr_xchg(&slot->skb, skb);
    if (old)
        bpf_kfree_skb(old);
    return NET_XMIT_SUCCESS;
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
    int band = classify_skb_band(skb);

    if (band == 0) {
        if (st->hi_len >= CORE7_Q_HI_RING_SIZE - 1U) {
            st->hi_dropped++;
            bpf_qdisc_skb_drop(skb, to_free_list);
            return NET_XMIT_DROP;
        }
        if (enqueue_band_slot(&core7_q_hi, st->hi_tail & CORE7_Q_HI_RING_MASK,
                              skb, pkt_len, to_free_list) != NET_XMIT_SUCCESS)
            return NET_XMIT_DROP;
        st->hi_tail++;
        st->hi_len++;
        st->hi_enqueued++;
    } else if (band == 2) {
        if (st->lo_len >= CORE7_Q_LO_RING_SIZE - 1U) {
            st->lo_dropped++;
            bpf_qdisc_skb_drop(skb, to_free_list);
            return NET_XMIT_DROP;
        }
        if (enqueue_band_slot(&core7_q_lo, st->lo_tail & CORE7_Q_LO_RING_MASK,
                              skb, pkt_len, to_free_list) != NET_XMIT_SUCCESS)
            return NET_XMIT_DROP;
        st->lo_tail++;
        st->lo_len++;
        st->lo_enqueued++;
    } else {
        if (st->med_len >= CORE7_Q_MED_RING_SIZE - 1U) {
            st->med_dropped++;
            bpf_qdisc_skb_drop(skb, to_free_list);
            return NET_XMIT_DROP;
        }
        if (enqueue_band_slot(&core7_q_med, st->med_tail & CORE7_Q_MED_RING_MASK,
                              skb, pkt_len, to_free_list) != NET_XMIT_SUCCESS)
            return NET_XMIT_DROP;
        st->med_tail++;
        st->med_len++;
        st->med_enqueued++;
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

    if (st->hi_len == 0U && st->med_len == 0U && st->lo_len == 0U) {
        st->hi_burst_run = 0U;
        st->drr_turn = 0U;
        st->med_deficit = 0;
        st->lo_deficit = 0;
        return NULL;
    }

    /* Optional token-bucket shaper via bpf_qdisc_watchdog_schedule (0 = unshaped). */
    __u64 now = bpf_ktime_get_ns();
    if (st->rate_ns_per_byte > 0 && st->next_tx_ns > now) {
        bpf_qdisc_watchdog_schedule(sch, st->next_tx_ns, 0);
        return NULL;
    }

    __u32 med_head_len = 0U;
    __u32 lo_head_len = 0U;
    if (st->med_len > 0U && st->lo_len > 0U) {
        __u32 midx = st->med_head & CORE7_Q_MED_RING_MASK;
        struct core7_skb_slot *mslot = bpf_map_lookup_elem(&core7_q_med, &midx);
        if (mslot)
            med_head_len = mslot->pkt_len;
        __u32 lidx = st->lo_head & CORE7_Q_LO_RING_MASK;
        struct core7_skb_slot *lslot = bpf_map_lookup_elem(&core7_q_lo, &lidx);
        if (lslot)
            lo_head_len = lslot->pkt_len;
    }

    unsigned int hi_burst = st->hi_burst_run;
    unsigned int drr_turn = st->drr_turn;
    int med_def = st->med_deficit;
    int lo_def = st->lo_deficit;
    int band = core7_qdisc_pick_band(st->hi_len, st->med_len, st->lo_len,
                                     med_head_len, lo_head_len,
                                     &hi_burst, &drr_turn, &med_def, &lo_def);
    st->hi_burst_run = hi_burst;
    st->drr_turn = drr_turn;
    st->med_deficit = med_def;
    st->lo_deficit = lo_def;

    struct sk_buff *skb = NULL;
    if (band == 0) {
        __u32 idx = st->hi_head & CORE7_Q_HI_RING_MASK;
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_hi, &idx);
        st->hi_head++;
        st->hi_len--;
        if (slot) {
            slot->pkt_len = 0U;
            skb = bpf_kptr_xchg(&slot->skb, NULL);
        }
    } else if (band == 1) {
        __u32 idx = st->med_head & CORE7_Q_MED_RING_MASK;
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_med, &idx);
        st->med_head++;
        st->med_len--;
        if (slot) {
            slot->pkt_len = 0U;
            skb = bpf_kptr_xchg(&slot->skb, NULL);
        }
    } else if (band == 2) {
        __u32 idx = st->lo_head & CORE7_Q_LO_RING_MASK;
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_lo, &idx);
        st->lo_head++;
        st->lo_len--;
        if (slot) {
            slot->pkt_len = 0U;
            skb = bpf_kptr_xchg(&slot->skb, NULL);
        }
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
        st->hi_head = 0U;
        st->hi_tail = 0U;
        st->hi_len = 0U;
        st->med_head = 0U;
        st->med_tail = 0U;
        st->med_len = 0U;
        st->lo_head = 0U;
        st->lo_tail = 0U;
        st->lo_len = 0U;
        st->hi_burst_run = 0U;
        st->drr_turn = 0U;
        st->drr_pad = 0U;
        st->med_deficit = 0;
        st->lo_deficit = 0;
        /* Preserve rate_ns_per_byte configured via `flit-core qdisc register --rate-ns` (0 by default). */
        st->next_tx_ns = 0ULL;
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
    bpf_for(i, 0, CORE7_Q_HI_RING_SIZE) {
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_hi, &i);
        if (slot) {
            slot->pkt_len = 0U;
            struct sk_buff *skb = bpf_kptr_xchg(&slot->skb, NULL);
            if (skb)
                bpf_kfree_skb(skb);
        }
    }
    bpf_for(i, 0, CORE7_Q_MED_RING_SIZE) {
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_med, &i);
        if (slot) {
            slot->pkt_len = 0U;
            struct sk_buff *skb = bpf_kptr_xchg(&slot->skb, NULL);
            if (skb)
                bpf_kfree_skb(skb);
        }
    }
    bpf_for(i, 0, CORE7_Q_LO_RING_SIZE) {
        struct core7_skb_slot *slot = bpf_map_lookup_elem(&core7_q_lo, &i);
        if (slot) {
            slot->pkt_len = 0U;
            struct sk_buff *skb = bpf_kptr_xchg(&slot->skb, NULL);
            if (skb)
                bpf_kfree_skb(skb);
        }
    }
    st->hi_head = 0U;
    st->hi_tail = 0U;
    st->hi_len = 0U;
    st->med_head = 0U;
    st->med_tail = 0U;
    st->med_len = 0U;
    st->lo_head = 0U;
    st->lo_tail = 0U;
    st->lo_len = 0U;
    st->hi_burst_run = 0U;
    st->drr_turn = 0U;
    st->drr_pad = 0U;
    st->med_deficit = 0;
    st->lo_deficit = 0;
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
