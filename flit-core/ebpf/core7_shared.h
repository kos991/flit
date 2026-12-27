#ifndef CORE7_SHARED_H
#define CORE7_SHARED_H

/* Shared Linux 7.x zero-copy bpf_arena ABI between core7.bpf.c and Rust userspace. */

#define CORE7_ARENA_MAGIC       0x37434F52U /* "COR7" */
#define CORE7_ARENA_VERSION     7U
#define CORE7_ARENA_PAGES       256U        /* 1 MiB shared virtual memory */
#define CORE7_ARENA_ALLOC_PAGES 128U        /* 512 KiB initial layout allocation */

#define CORE7_PROJ_SLOTS        8192U       /* Power of 2: IPv4 -> domain/action table */
#define CORE7_PROJ_MASK         (CORE7_PROJ_SLOTS - 1U)

#define CORE7_DNS_L1_SLOTS      1024U       /* Power of 2: L1 in-kernel UDP:53 cache */
#define CORE7_DNS_L1_MASK       (CORE7_DNS_L1_SLOTS - 1U)
#define CORE7_DNS_QNAME_MAX     60U

#define CORE7_HEALTH_MAX        256U        /* 4-quadrant kernel health table */

/* Built-in outbound IDs inside bpf_arena projection table */
#define CORE7_OUT_DIRECT        0U
#define CORE7_OUT_BLOCK         1U
#define CORE7_OUT_REJECT_RST    2U
#define CORE7_OUT_REJECT_ICMP   3U
#define CORE7_OUT_PROXY_BASE    4U

/* Flags for proj entries */
#define CORE7_PROJ_FLAG_HAS_DOMAIN  (1U << 0)
#define CORE7_PROJ_FLAG_PERSISTED   (1U << 1)

/* Shared header at offset 0 of page 0 in BPF_MAP_TYPE_ARENA */
struct core7_arena_header {
    unsigned int magic;
    unsigned int version;
    unsigned long long generation;
    unsigned int datapath_ready;          /* 0 = degraded, consult device protection */
    unsigned int armed_pid;               /* PID guarded by sched_process_exit */
    unsigned long long exit_guard_triggered_ns;
    unsigned long long dns_l1_hits;
    unsigned long long dns_l1_misses;
    unsigned long long dynptr_tls_sni_hits;
    unsigned long long dynptr_quic_hits;
    unsigned long long proj_hits;
    unsigned long long proj_misses;
    unsigned long long netkit_tx_pkts;
    unsigned long long netkit_tx_bytes;
    unsigned long long sock_destroyed_count;
    unsigned long long last_sni_hash;
    unsigned int last_decision_outbound;
    unsigned int last_decision_healthy;
    /* Milestone 2 telemetry: sk_lookup + bpf_crypto kernel offload */
    unsigned long long sk_lookup_assigns;
    unsigned long long crypto_enc_ops;
    unsigned long long crypto_dec_ops;
    unsigned long long crypto_bytes;
    /* Milestone 3 hot-path config & telemetry */
    unsigned int gw_ip4_be;               /* Gateway local IPv4 skipped by sk_lookup */
    unsigned int tproxy_port_host;        /* Host cgroup/connect4 redirect port (default 12345) */
    unsigned long long sockmap_redirect_pkts;
    unsigned long long sockmap_redirect_bytes;
    unsigned long long netkit_dns_l1_replies;
    /* Milestone 4 live gateway telemetry */
    unsigned long long cgroup_direct_bypasses;
    unsigned long long cgroup_proxy_redirects;
    unsigned long long cn_lpm_hits;
    unsigned long long lan_tproxy_marks;
    unsigned int userspace_policy;
    unsigned int gateway_sk_lookup;
    unsigned long long gateway_netns_cookie;
    unsigned long long tls_sni_kernel_uses;
    unsigned long long heartbeat_ns;
    unsigned long long heartbeat_timeout_ns;
    unsigned int fail_closed_count;
    unsigned int protection_flags;
    unsigned long long fail_closed_drops;
    /* ABI v6: dynamic feature toggles, routing mode, eBPF telemetry & io_uring stats */
    unsigned int feature_flags;
    unsigned int ebpf_datapath_flags;
    unsigned int routing_mode;            /* 0 = Rule, 1 = Direct, 2 = GlobalProxy */
    unsigned int abi_pad;
    unsigned long long quic_icmp_rejects;
    unsigned long long nf_quic_drops;
    unsigned long long egress_qos_hi_pkts;
    unsigned long long carrier_retrans_events;
    unsigned long long carrier_degraded_evictions;
    unsigned long long uring_zc_tx_bytes;
    unsigned long long uring_zc_sends;
    unsigned long long uring_regular_sends;
    unsigned long long uring_rx_bytes;
    /* ABI v7: control-plane handshake, topology/qdisc modes, UDP/qdisc/sockmap telemetry */
    unsigned long long control_generation;
    unsigned int topology_mode;              /* 0 = single_arm, 1 = transit_pbr */
    unsigned int qdisc_mode;                 /* 0 = cake, 1 = core7_qdisc */
    unsigned long long udp_batch_rx_pkts;
    unsigned long long udp_batch_tx_pkts;
    unsigned long long udp_fastpath_direct_pkts;
    unsigned long long udp_fastpath_proxy_pkts;
    unsigned long long qdisc_hi_pkts;
    unsigned long long qdisc_med_pkts;
    unsigned long long qdisc_lo_pkts;
    unsigned long long qdisc_drops;
    unsigned long long sockmap_active_pairs;
};

#define CORE7_FEAT_QUIC_REJECT  (1U << 0)
#define CORE7_FEAT_PKT_QOS      (1U << 1)
#define CORE7_FEAT_SOCKMAP      (1U << 2)
#define CORE7_FEAT_URING_RELAY  (1U << 3)
#define CORE7_FEAT_ICMP_GATE    (1U << 4)

#define CORE7_ATTACHED_TCX_INGRESS (1U << 0)
#define CORE7_ATTACHED_TCX_EGRESS  (1U << 1)
#define CORE7_ATTACHED_NF_QUIC     (1U << 2)
#define CORE7_ATTACHED_SOCKMAP     (1U << 3)
#define CORE7_ATTACHED_SOCKOPS     (1U << 4)
#define CORE7_ACTIVE_URING         (1U << 5)

#define CORE7_ROUTE_MODE_RULE   0U
#define CORE7_ROUTE_MODE_DIRECT 1U
#define CORE7_ROUTE_MODE_GLOBAL 2U

#define CORE7_CARRIER_SLOTS 1024U
#define CORE7_CARRIER_MASK  (CORE7_CARRIER_SLOTS - 1U)

/* Scatter sequential Linux SO_COOKIE values uniformly across 1024 slots. */
static inline __attribute__((always_inline)) unsigned int
core7_carrier_hash(unsigned long long cookie)
{
    unsigned int x = (unsigned int)(cookie ^ (cookie >> 32));
    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return x & CORE7_CARRIER_MASK;
}

#define CARRIER_DEG_CLOSE_WAIT    (1U << 0)
#define CARRIER_DEG_RETRANS_BURST (1U << 1)
#define CARRIER_DEG_RTT_COLLAPSE  (1U << 2)

/* 64-byte sockops carrier telemetry entry (de-gwd mux1 + Vision + warm pool). */
struct core7_carrier_entry {
    unsigned long long cookie;          /* 0 = empty; socket cookie */
    unsigned int dst_ip4_be;            /* proxy server IPv4 */
    unsigned short dst_port_host;       /* proxy server port */
    unsigned char tcp_state;            /* BPF_TCP_* */
    unsigned char degraded_flags;       /* CARRIER_DEG_* bitmask */
    unsigned int srtt_us;               /* smoothed RTT in us (skops->srtt_us >> 3) */
    unsigned int min_rtt_us;            /* observed minimum srtt_us */
    unsigned int snd_cwnd;              /* current congestion window in pkts */
    unsigned int mss_cache;             /* current effective MSS */
    unsigned int total_retrans;         /* cumulative TCP retransmits */
    unsigned int window_retrans;        /* retransmits inside active 2s window */
    unsigned int acked_lo32;            /* low 32 bits of skops->bytes_acked */
    unsigned int reserved_pad;          /* explicit alignment pad */
    unsigned long long window_start_ns; /* start ktime_ns of 2s retransmit window */
    unsigned long long last_active_ns;  /* ktime_ns of last real ACK advance or retrans */
};

/* Network-order endpoints for a live LAN TCP session. */
struct core7_lan_tcp_key {
    unsigned int src_ip;
    unsigned int dst_ip;
    unsigned short src_port;
    unsigned short dst_port;
};

struct core7_lan_sni_hint {
    unsigned long long expires_ns;
    unsigned char len;
    unsigned char name[63];
    unsigned short prefix_len;
    unsigned char prefix[256];
};

/* 32-byte IPv4 -> domain/scope/outbound projection slot in bpf_arena */
struct core7_proj_entry {
    unsigned int ip4_be;                  /* 0 = empty slot */
    unsigned short outbound_id;
    unsigned short scope_id;              /* 0 = global, >0 = isolated outbound scope */
    unsigned long long domain_hash;       /* FNV-1a 64-bit hash of normalized domain */
    unsigned long long expires_ns;        /* 0 = never expires (168h hydrated) */
    unsigned int flags;
    unsigned int hit_count;
};

/* 96-byte L1 in-kernel UDP:53 DNS cache entry in bpf_arena */
struct core7_dns_l1_entry {
    unsigned long long qname_hash;        /* FNV-1a 64-bit of lowercased wire qname; 0 = empty */
    unsigned int ip4_be;                  /* Cached IPv4 A record in network byte order */
    unsigned int ttl_secs;                /* original TTL for diagnostics only */
    unsigned long long expires_ns;        /* monotonic deadline, zero is a miss */
    unsigned long long hits;
    unsigned char qname_wire_len;         /* Exact wire qname byte length incl. trailing 0 */
    unsigned char valid;
    unsigned short flags;
    unsigned char qname_wire[CORE7_DNS_QNAME_MAX];
};

/* 32-byte 4-quadrant kernel health entry (tcp4/tcp6/udp4/udp6 + generation lease) */
struct core7_health_entry {
    unsigned char tcp4_alive;
    unsigned char tcp6_alive;
    unsigned char udp4_alive;
    unsigned char udp6_alive;
    unsigned int generation;
    unsigned long long cooldown_until_ns;
    unsigned int ewma_rtt_us;
    unsigned int fail_count;
    unsigned long long last_ok_ns;
};

/* Keep in sync with contracts.rs. Preserve CAKE and policy bits on ingress. */
#define QOS_ROUTING_MARK_TPROXY 0x200U
static inline unsigned int core7_tproxy_mark(unsigned int mark)
{
    return mark | QOS_ROUTING_MARK_TPROXY;
}

#define CORE7_PROT_ALLOW_LAN_MGMT (1U << 0)
#define DEVICE_FLAG_FAIL_CLOSED 0x40U /* bit 6 of action (avoids BPF_MEMSX on bit 7) */
#define CORE7_DEVICE_MAX 64
#define DEVICE_DIRECT 1
#define DEVICE_BLOCK 2
#define DEVICE_PROXY 3
#define DEVICE_USER 4
struct core7_device {
    unsigned int network, mask;
    unsigned char mac[6], has_mac, action;
    /* ABI v7 */
    unsigned char qos_tier;          /* 0 = default, 1 = interactive(hi), 2 = normal(med), 3 = bulk(lo) */
    unsigned char device_flags;
    unsigned short reserved_u16;
    unsigned int rate_limit_kbps;
    unsigned long long reserved_u64;
};
struct core7_arena_layout {
    struct core7_arena_header hdr;
    struct core7_proj_entry proj[CORE7_PROJ_SLOTS];
    struct core7_dns_l1_entry dns_l1[CORE7_DNS_L1_SLOTS];
    struct core7_health_entry health[CORE7_HEALTH_MAX];
    unsigned int proj_seq[CORE7_PROJ_SLOTS];
    unsigned int dns_seq[CORE7_DNS_L1_SLOTS];
    unsigned int policy_seq, device_count;
    unsigned long long policy_generation;
    struct core7_device devices[CORE7_DEVICE_MAX];
    struct core7_carrier_entry carriers[CORE7_CARRIER_SLOTS];
};

_Static_assert(sizeof(struct core7_arena_header) == 448, "arena ABI v7 header size");
_Static_assert(sizeof(struct core7_device) == 32, "arena ABI v7 device size");
_Static_assert(sizeof(struct core7_carrier_entry) == 64, "carrier entry size");
_Static_assert(__builtin_offsetof(struct core7_arena_layout, devices) == 405968, "arena ABI v7 devices offset");
_Static_assert(sizeof(struct core7_arena_layout) == 473552, "arena ABI v7 size");
_Static_assert(sizeof(struct core7_arena_layout) <= CORE7_ARENA_ALLOC_PAGES * 4096, "arena overflow");

static inline __attribute__((always_inline)) unsigned char
core7_eval_carrier_rtt_degraded(unsigned int min_rtt_us, unsigned int srtt_us,
                                unsigned int snd_cwnd, unsigned int mss_cache,
                                unsigned int window_retrans, unsigned char cur_flags)
{
    unsigned char flags = cur_flags;
    if (min_rtt_us > 0 && srtt_us > 450000U && srtt_us > min_rtt_us * 4U &&
        (snd_cwnd <= 2U || mss_cache < 536U) && window_retrans >= 2U) {
        flags |= CARRIER_DEG_RTT_COLLAPSE;
    } else if (min_rtt_us > 0 && srtt_us < min_rtt_us * 2U + 50000U && snd_cwnd >= 6U) {
        flags &= (unsigned char)(~CARRIER_DEG_RTT_COLLAPSE);
        if (window_retrans == 0U) {
            flags &= (unsigned char)(~CARRIER_DEG_RETRANS_BURST);
        }
    }
    return flags;
}

static inline __attribute__((always_inline)) unsigned char
core7_eval_carrier_retrans_degraded(unsigned int window_retrans, unsigned int snd_cwnd,
                                    unsigned int srtt_us, unsigned char cur_flags)
{
    unsigned char flags = cur_flags;
    if (window_retrans >= 4U && (snd_cwnd <= 3U || srtt_us > 350000U)) {
        flags |= CARRIER_DEG_RETRANS_BURST;
    }
    return flags;
}

/* Shared by the BPF program and the native ABI tests. */
static inline __attribute__((always_inline)) unsigned int
core7_remaining_ttl(unsigned long long expires, unsigned long long now)
{
    if (expires <= now)
        return 0;
    unsigned long long seconds = (expires - now) / 1000000000ULL;
    return seconds <= 0xffffffffULL ? (unsigned int)seconds : 0;
}

/* TCX must settle the route before creating an sk_lookup admission token.
 * Zero device action means the shared projection is applicable. */
static inline __attribute__((always_inline)) int
core7_lan_action(int device, int projection)
{
    if (device)
        return device;
    return projection == CORE7_OUT_DIRECT ? DEVICE_DIRECT : DEVICE_USER;
}

#ifndef __arena
#define __arena
#define CORE7_NATIVE_ARENA
#endif

/* TSO needs only compiler barriers. On weaker architectures use a full
 * atomic RMW, as v4 BPF has no portable acquire-load instruction. */
static inline __attribute__((always_inline)) unsigned int
sequence(volatile unsigned int __arena *p)
{
#if defined(__TARGET_ARCH_x86) || defined(CORE7_NATIVE_ARENA)
    asm volatile("" ::: "memory");
    unsigned int value = *p;
    asm volatile("" ::: "memory");
    return value;
#else
    return __sync_fetch_and_add(p, 0);
#endif
}

static inline __attribute__((always_inline)) int is_private_or_special_ip4(unsigned int ip_be)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    unsigned int ip = __builtin_bswap32(ip_be);
#else
    unsigned int ip = ip_be;
#endif
    unsigned int first = ip >> 24;
    if (first == 0 || first == 10 || first == 127 || first >= 224)
        return 1;
    if ((ip & 0xFFFF0000U) == 0xC0A80000U) /* 192.168.0.0/16 */
        return 1;
    if ((ip & 0xFFF00000U) == 0xAC100000U) /* 172.16.0.0/12 */
        return 1;
    if ((ip & 0xFFFF0000U) == 0xA9FE0000U) /* 169.254.0.0/16 */
        return 1;
    if ((ip & 0xFFC00000U) == 0x64400000U) /* 100.64.0.0/10 CGNAT */
        return 1;
    return 0;
}

static inline __attribute__((always_inline)) int
core7_is_unhealthy(const struct core7_arena_header __arena *hdr, unsigned long long now_ns)
{
    unsigned long long timeout = hdr->heartbeat_timeout_ns;
    unsigned long long last = hdr->heartbeat_ns;
    return !hdr->datapath_ready || hdr->exit_guard_triggered_ns ||
           (timeout && now_ns > last && now_ns - last > timeout);
}

static inline __attribute__((always_inline)) int
core7_mac_matches(const struct core7_device __arena *d, const unsigned char *mac)
{
    return mac && d->mac[0] == mac[0] && d->mac[1] == mac[1] &&
           d->mac[2] == mac[2] && d->mac[3] == mac[3] &&
           d->mac[4] == mac[4] && d->mac[5] == mac[5];
}

/* Routing occupies the prefix; protection-only selectors grow from the end.
 * During a crash policy_seq may stay odd indefinitely. Never treat that as
 * permission to bypass an armed selector. Each flag publishes its own slot. */
static inline __attribute__((always_inline)) int
core7_protected_source(const struct core7_arena_layout __arena *a,
                       unsigned int src, const unsigned char *mac, int ipv6)
{
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int i = 0; i < CORE7_DEVICE_MAX; i++) {
        const struct core7_device __arena *d = &a->devices[CORE7_DEVICE_MAX - 1 - i];
        if (!(d->action & DEVICE_FLAG_FAIL_CLOSED))
            continue;
        if (ipv6) {
            if (d->has_mac && core7_mac_matches(d, mac))
                return 1;
        } else if ((src & d->mask) == d->network &&
                   (!d->has_mac || core7_mac_matches(d, mac))) {
            return 1;
        }
    }
    return 0;
}

/* IPv4 addresses in network byte order, UDP destination port in host order. */
static inline __attribute__((always_inline)) int
core7_fail_closed_verdict_v4(const struct core7_arena_layout __arena *a, int unhealthy,
                            unsigned int src, const unsigned char *mac, unsigned int dst,
                            unsigned char protocol, unsigned short dport)
{
    if (!unhealthy || !a->hdr.fail_closed_count)
        return 0;
    if ((a->hdr.protection_flags & CORE7_PROT_ALLOW_LAN_MGMT) &&
        (dst == a->hdr.gw_ip4_be || is_private_or_special_ip4(dst) ||
         (protocol == 17 && (dport == 67 || dport == 68))))
        return 0;
    return core7_protected_source(a, src, mac, 0);
}

static inline __attribute__((always_inline)) int
core7_fail_closed_verdict_v6(const struct core7_arena_layout __arena *a, int unhealthy,
                            const unsigned char *mac, unsigned char dst_first)
{
    /* Only 2000::/3 is global unicast. This leaves NDP, ULA and link-local intact. */
    if (!unhealthy || !a->hdr.fail_closed_count || (dst_first & 0xe0) != 0x20)
        return 0;
    return core7_protected_source(a, 0, mac, 1);
}

static inline __attribute__((always_inline)) int
core7_account_fail_closed(struct core7_arena_layout __arena *a, int drop)
{
    if (drop)
        __sync_fetch_and_add(&a->hdr.fail_closed_drops, 1);
    return drop;
}

/* Raw per-device rule lookup ignoring userspace_policy (for QUIC exemption matrix). */
static inline __attribute__((always_inline)) int
core7_device_action_raw(struct core7_arena_layout __arena *a,
                        unsigned int src, const unsigned char *mac)
{
    unsigned int seq = sequence(&a->policy_seq);
    unsigned int count = a->device_count;
    if ((seq & 1) || count > CORE7_DEVICE_MAX)
        return DEVICE_USER;
    int action = 0;
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int i = 0; i < CORE7_DEVICE_MAX; i++) {
        if (i >= count)
            break;
        struct core7_device __arena *d = &a->devices[i];
        int entry_action = d->action & ~DEVICE_FLAG_FAIL_CLOSED;
        if (!entry_action)
            continue;
        if ((src & d->mask) != d->network)
            continue;
        if (d->has_mac) {
            if (!mac)
                return DEVICE_USER;
            if (d->mac[0] != mac[0] || d->mac[1] != mac[1] ||
                d->mac[2] != mac[2] || d->mac[3] != mac[3] ||
                d->mac[4] != mac[4] || d->mac[5] != mac[5])
                continue;
        }
        action = entry_action;
        break;
    }
    return sequence(&a->policy_seq) == seq ? action : DEVICE_USER;
}

static inline __attribute__((always_inline)) int device_action(struct core7_arena_layout __arena *a,
                                         unsigned int src, const unsigned char *mac)
{
    unsigned int seq = sequence(&a->policy_seq);
    unsigned int count = a->device_count;
    if ((seq & 1) || count > CORE7_DEVICE_MAX)
        return DEVICE_USER;
    int action = a->hdr.userspace_policy ? DEVICE_USER : 0;
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int i = 0; i < CORE7_DEVICE_MAX; i++) {
        if (i >= count)
            break;
        struct core7_device __arena *d = &a->devices[i];
        int entry_action = d->action & ~DEVICE_FLAG_FAIL_CLOSED;
        if (!entry_action)
            continue;
        if ((src & d->mask) != d->network)
            continue;
        if (d->has_mac) {
            if (!mac)
                return DEVICE_USER;
            if (d->mac[0] != mac[0] || d->mac[1] != mac[1] ||
                d->mac[2] != mac[2] || d->mac[3] != mac[3] ||
                d->mac[4] != mac[4] || d->mac[5] != mac[5])
                continue;
        }
        action = entry_action;
        break;
    }
    return sequence(&a->policy_seq) == seq ? action : DEVICE_USER;
}

/* Per-device QoS tier lookup using policy_seq seqlock (0=default, 1=hi, 2=med, 3=lo).
 * Zero-tier entries are skipped so routing-only rules do not mask tier rules. */
static inline __attribute__((always_inline)) unsigned int
core7_device_qos_tier(struct core7_arena_layout __arena *a,
                      unsigned int src, const unsigned char *mac)
{
    unsigned int seq = sequence(&a->policy_seq);
    unsigned int count = a->device_count;
    if ((seq & 1) || count > CORE7_DEVICE_MAX)
        return 0U;
    unsigned int tier = 0U;
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int i = 0; i < CORE7_DEVICE_MAX; i++) {
        if (i >= count)
            break;
        struct core7_device __arena *d = &a->devices[i];
        unsigned int entry_tier = d->qos_tier;
        if (!entry_tier || entry_tier > 3U)
            continue;
        if ((src & d->mask) != d->network)
            continue;
        if (d->has_mac) {
            if (!mac || !core7_mac_matches(d, mac))
                continue;
        }
        tier = entry_tier;
        break;
    }
    return sequence(&a->policy_seq) == seq ? tier : 0U;
}

/* MAC-only QoS tier lookup for IPv6 LAN clients (ignores CIDR-only IPv4 rules). */
static inline __attribute__((always_inline)) unsigned int
core7_device_qos_tier_v6(struct core7_arena_layout __arena *a,
                         const unsigned char *mac)
{
    if (!mac)
        return 0U;
    unsigned int seq = sequence(&a->policy_seq);
    unsigned int count = a->device_count;
    if ((seq & 1) || count > CORE7_DEVICE_MAX)
        return 0U;
    unsigned int tier = 0U;
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int i = 0; i < CORE7_DEVICE_MAX; i++) {
        if (i >= count)
            break;
        struct core7_device __arena *d = &a->devices[i];
        unsigned int entry_tier = d->qos_tier;
        if (!entry_tier || entry_tier > 3U || !d->has_mac)
            continue;
        if (!core7_mac_matches(d, mac))
            continue;
        tier = entry_tier;
        break;
    }
    return sequence(&a->policy_seq) == seq ? tier : 0U;
}

/* 3-band bounded strict-priority + DRR core7_qdisc constants and shared state ABI. */
#define CORE7_Q_HI_RING_SIZE     512U
#define CORE7_Q_HI_RING_MASK     (CORE7_Q_HI_RING_SIZE - 1U)
#define CORE7_Q_MED_RING_SIZE    1024U
#define CORE7_Q_MED_RING_MASK    (CORE7_Q_MED_RING_SIZE - 1U)
#define CORE7_Q_LO_RING_SIZE     1024U
#define CORE7_Q_LO_RING_MASK     (CORE7_Q_LO_RING_SIZE - 1U)
#define CORE7_Q_HI_BURST_CAP     8U
#define CORE7_Q_DRR_MED_QUANTUM  6000U /* 4 * 1500B MTU */
#define CORE7_Q_DRR_LO_QUANTUM   1500U /* 1 * 1500B MTU */
#define CORE7_Q_DRR_MAX_STEPS    96

struct core7_q_state {
    unsigned int hi_head;
    unsigned int hi_tail;
    unsigned int hi_len;
    unsigned int med_head;
    unsigned int med_tail;
    unsigned int med_len;
    unsigned int lo_head;
    unsigned int lo_tail;
    unsigned int lo_len;
    unsigned int hi_burst_run;
    unsigned int drr_turn;           /* 0=med refill, 1=med active, 2=lo refill, 3=lo active */
    unsigned int drr_pad;
    int med_deficit;
    int lo_deficit;
    unsigned long long hi_enqueued;
    unsigned long long med_enqueued;
    unsigned long long lo_enqueued;
    unsigned long long hi_dropped;
    unsigned long long med_dropped;
    unsigned long long lo_dropped;
    unsigned long long rate_ns_per_byte;
    unsigned long long next_tx_ns;
};
_Static_assert(sizeof(struct core7_q_state) == 120U, "core7_q_state ABI size");

/* Map Linux tc skb->priority (0:7 -> Band 0, 0:5 -> Band 1, 0:3 -> Band 2). */
static inline __attribute__((always_inline)) int
core7_qdisc_prio_to_band(unsigned int priority)
{
    if (priority == 7U)
        return 0;
    if (priority == 3U)
        return 2;
    return 1;
}

/* Pure 3-band bounded strict-priority + 4:1 DRR dequeue scheduler.
 * Returns 0 (hi), 1 (med), 2 (lo), or -1 (all bands empty). */
static inline __attribute__((always_inline)) int
core7_qdisc_pick_band(unsigned int hi_len, unsigned int med_len, unsigned int lo_len,
                      unsigned int med_head_len, unsigned int lo_head_len,
                      unsigned int *hi_burst_run, unsigned int *drr_turn,
                      int *med_deficit, int *lo_deficit)
{
    if (!hi_len && !med_len && !lo_len) {
        *hi_burst_run = 0U;
        *drr_turn = 0U;
        *med_deficit = 0;
        *lo_deficit = 0;
        return -1;
    }

    int lower_pending = (med_len > 0U || lo_len > 0U);
    if (hi_len > 0U && (!lower_pending || *hi_burst_run < CORE7_Q_HI_BURST_CAP)) {
        *hi_burst_run = lower_pending ? (*hi_burst_run + 1U) : 0U;
        return 0;
    }

    *hi_burst_run = 0U;

    if (med_len > 0U && !lo_len) {
        *med_deficit = 0;
        *lo_deficit = 0;
        *drr_turn = 0U;
        return 1;
    }
    if (lo_len > 0U && !med_len) {
        *med_deficit = 0;
        *lo_deficit = 0;
        *drr_turn = 2U;
        return 2;
    }

    int mlen = (int)(med_head_len ? med_head_len : 1U);
    int llen = (int)(lo_head_len ? lo_head_len : 1U);
    if (mlen > 65535)
        mlen = 65535;
    if (llen > 65535)
        llen = 65535;

    int mdef = *med_deficit;
    int ldef = *lo_deficit;
    unsigned int turn = *drr_turn & 3U;

#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int step = 0; step < CORE7_Q_DRR_MAX_STEPS; step++) {
        if (turn < 2U) {
            if (turn == 0U) {
                mdef += (int)CORE7_Q_DRR_MED_QUANTUM;
                turn = 1U;
            }
            if (mdef >= mlen) {
                mdef -= mlen;
                *med_deficit = mdef;
                *lo_deficit = ldef;
                *drr_turn = 1U;
                return 1;
            }
            turn = 2U;
        } else {
            if (turn == 2U) {
                ldef += (int)CORE7_Q_DRR_LO_QUANTUM;
                turn = 3U;
            }
            if (ldef >= llen) {
                ldef -= llen;
                *med_deficit = mdef;
                *lo_deficit = ldef;
                *drr_turn = 3U;
                return 2;
            }
            turn = 0U;
        }
    }

    *med_deficit = mdef;
    *lo_deficit = ldef;
    *drr_turn = turn;
    return (turn < 2U) ? 1 : 2;
}

#ifdef CORE7_NATIVE_ARENA
#undef __arena
#undef CORE7_NATIVE_ARENA
#endif

struct flit_lan_metadata {
    unsigned char mac[6];
    unsigned char dscp;
    unsigned char pad;
};

struct flit_lan_traffic_val {
    unsigned long long tx_bytes;
    unsigned long long rx_bytes;
};

struct flit_lan_traffic_row {
    unsigned int ip4_be;
    unsigned int _pad;
    unsigned long long tx_bytes;
    unsigned long long rx_bytes;
};

struct core7_splice_peer {
    unsigned long long peer_cookie;
    unsigned long long bytes;
};

#endif /* CORE7_SHARED_H */
