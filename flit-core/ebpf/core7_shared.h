#ifndef CORE7_SHARED_H
#define CORE7_SHARED_H

/* Shared Linux 7.x zero-copy bpf_arena ABI between core7.bpf.c and Rust userspace. */

#define CORE7_ARENA_MAGIC       0x37434F52U /* "COR7" */
#define CORE7_ARENA_VERSION     4U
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
    unsigned int datapath_ready;          /* 1 = active, 0 = instant direct bypass */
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

#define CORE7_DEVICE_MAX 64
#define DEVICE_DIRECT 1
#define DEVICE_BLOCK 2
#define DEVICE_PROXY 3
#define DEVICE_USER 4
struct core7_device {
    unsigned int network, mask;
    unsigned char mac[6], has_mac, action;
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
};

_Static_assert(sizeof(struct core7_arena_layout) == 406784, "arena ABI v4 size");
_Static_assert(sizeof(struct core7_arena_layout) <= CORE7_ARENA_ALLOC_PAGES * 4096, "arena overflow");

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
        action = d->action;
        break;
    }
    return sequence(&a->policy_seq) == seq ? action : DEVICE_USER;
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

struct core7_splice_peer {
    unsigned long long peer_cookie;
    unsigned long long bytes;
};

#endif /* CORE7_SHARED_H */
