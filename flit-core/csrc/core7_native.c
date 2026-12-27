#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <linux/sockios.h>
#include <linux/tcp.h>
#include <stddef.h>
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>

#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif
#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11U
#endif

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <liburing.h>

#include "core7_shared.h"

struct core7_bpf_handle {
    struct bpf_object *obj;
    struct bpf_link *exit_guard_link;
    struct bpf_link *netkit_link;
    struct bpf_link *netkit_peer_link;
    struct bpf_link *egress_qos_link;
    struct bpf_link *lan_egress_link;
    struct bpf_link *nf_quic_v4_link;
    struct bpf_link *nf_quic_v6_link;
    struct bpf_link *sock_iter_link;
    struct bpf_link *sk_lookup_link;
    struct bpf_link *cgroup_connect_link;
    struct bpf_link *cgroup_sendmsg_link;
    struct bpf_link *cgroup_sockops_link;
    int arena_fd;
    void *arena_mmap;
    size_t arena_size;
    int arena_owned_by_libbpf;
    int ingress_prog_fd;
    int netkit_prog_fd;
    int netkit_peer_prog_fd;
    int egress_qos_prog_fd;
    int lan_egress_prog_fd;
    int nf_quic_prog_fd;
    int iter_prog_fd;
    int crypto_enc_fd;
    int crypto_dec_fd;
    int sockmap_prog_fd;
    int listen_sockmap_fd;
    int splice_sockhash_fd;
    int splice_peer_map_fd;
    int cn_lpm_fd;
    int bypass_ip4_fd;
    int sport_dst_fd;
    int lan_metadata_fd;
    int lan_metadata_v6_fd;
    int lan_traffic_fd;
    int crypto_key_map_fd;
    int bss_map_fd;
    int sockmap_attached;
    char netkit_peer_pin_path[256];
};

static int libbpf_quiet_print(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_WARN)
        return vfprintf(stderr, fmt, args);
    return 0;
}

struct core7_bpf_handle *core7_bpf_load_ex(const void *obj_buf, size_t obj_len, int verbose, int gateway_only)
{
    if (!verbose)
        libbpf_set_print(libbpf_quiet_print);

    struct core7_bpf_handle *h = calloc(1, sizeof(*h));
    if (!h)
        return NULL;
    h->arena_fd = -1;
    h->ingress_prog_fd = -1;
    h->netkit_prog_fd = -1;
    h->netkit_peer_prog_fd = -1;
    h->egress_qos_prog_fd = -1;
    h->lan_egress_prog_fd = -1;
    h->nf_quic_prog_fd = -1;
    h->iter_prog_fd = -1;
    h->crypto_enc_fd = -1;
    h->crypto_dec_fd = -1;
    h->sockmap_prog_fd = -1;
    h->listen_sockmap_fd = -1;
    h->splice_sockhash_fd = -1;
    h->splice_peer_map_fd = -1;
    h->cn_lpm_fd = -1;
    h->bypass_ip4_fd = -1;
    h->sport_dst_fd = -1;
    h->crypto_key_map_fd = -1;
    h->bss_map_fd = -1;

    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    h->obj = bpf_object__open_mem(obj_buf, obj_len, &open_opts);
    if (!h->obj || libbpf_get_error(h->obj)) {
        fprintf(stderr, "core7: bpf_object__open_mem failed: %ld\n", libbpf_get_error(h->obj));
        h->obj = NULL;
        free(h);
        return NULL;
    }

    /* Reserve a page-aligned VA range BEFORE bpf_object__load() and pass it via map_extra,
     * per Linux BPF_MAP_TYPE_ARENA ABI (kernel/bpf/arena.c). */
    long page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0)
        page_sz = 4096;
    h->arena_size = (size_t)CORE7_ARENA_PAGES * (size_t)page_sz;
    void *reserved_va = mmap(NULL, h->arena_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reserved_va == MAP_FAILED) {
        fprintf(stderr, "core7: reserve arena VA failed: %s\n", strerror(errno));
        bpf_object__close(h->obj);
        free(h);
        return NULL;
    }

    struct bpf_map *arena_map = bpf_object__find_map_by_name(h->obj, "core7_arena");
    if (!arena_map) {
        fprintf(stderr, "core7: core7_arena map missing\n");
        munmap(reserved_va, h->arena_size);
        bpf_object__close(h->obj);
        free(h);
        return NULL;
    }
    bpf_map__set_map_extra(arena_map, (uint64_t)(uintptr_t)reserved_va);

    /* In production gateway mode, skip loading selftest-only programs for < 0.5s cold start! */
    if (gateway_only) {
        static const char *const skip_progs[] = {
            "core7_ingress_classify",
            "core7_netkit_primary",
            "core7_crypto_init",
            "core7_crypto_encrypt_tc",
            "core7_crypto_decrypt_tc",
        };
        for (size_t i = 0; i < sizeof(skip_progs) / sizeof(skip_progs[0]); i++) {
            struct bpf_program *sp = bpf_object__find_program_by_name(h->obj, skip_progs[i]);
            if (sp)
                bpf_program__set_autoload(sp, false);
        }
    }

    /* Disable core7_nf_quic_guard autoload ONLY on older kernels lacking bpf_nf_link_attach
     * or bpf_dynptr_from_skb. */
    {
        struct bpf_program *nf = bpf_object__find_program_by_name(h->obj, "core7_nf_quic_guard");
        if (nf) {
            int has_nf_link = 0;
            int has_dynptr_skb = 0;
            FILE *kf = fopen("/proc/kallsyms", "r");
            if (kf) {
                char line[256];
                while (fgets(line, sizeof(line), kf)) {
                    if (!has_nf_link && (strstr(line, " bpf_nf_link_attach\n") || strstr(line, " bpf_nf_link_attach ")))
                        has_nf_link = 1;
                    if (!has_dynptr_skb && (strstr(line, " bpf_dynptr_from_skb\n") || strstr(line, " bpf_dynptr_from_skb ")))
                        has_dynptr_skb = 1;
                    if (has_nf_link && has_dynptr_skb)
                        break;
                }
                fclose(kf);
            }
            if (!has_nf_link || !has_dynptr_skb)
                bpf_program__set_autoload(nf, false);
        }
    }

    int err = bpf_object__load(h->obj);
    if (err) {
        fprintf(stderr, "core7: bpf_object__load failed: %d (%s)\n", err, strerror(-err));
        munmap(reserved_va, h->arena_size);
        bpf_object__close(h->obj);
        free(h);
        return NULL;
    }

    /* 1. Map BPF_MAP_TYPE_ARENA onto the exact reserved_va (MAP_SHARED | MAP_FIXED). */
    h->arena_fd = bpf_map__fd(arena_map);
    h->arena_mmap = mmap(reserved_va, h->arena_size, PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_FIXED, h->arena_fd, 0);
    if (h->arena_mmap == MAP_FAILED) {
        fprintf(stderr, "core7: mmap(core7_arena, va=%p, sz=%zu, fd=%d) failed: %s\n",
                reserved_va, h->arena_size, h->arena_fd, strerror(errno));
        munmap(reserved_va, h->arena_size);
        h->arena_mmap = NULL;
        goto fail;
    }
    h->arena_owned_by_libbpf = 0;

    /* 2. NOW run SEC("syscall") core7_arena_init to allocate contiguous shared pages at offset 0 */
    struct bpf_program *init_prog = bpf_object__find_program_by_name(h->obj, "core7_arena_init");
    if (!init_prog) {
        fprintf(stderr, "core7: core7_arena_init program missing\n");
        goto fail;
    }
    LIBBPF_OPTS(bpf_test_run_opts, topts);
    err = bpf_prog_test_run_opts(bpf_program__fd(init_prog), &topts);
    if (err || topts.retval != 0) {
        fprintf(stderr, "core7: core7_arena_init failed: err=%d retval=%u\n", err, topts.retval);
        goto fail;
    }

    /* 3. Locate datapath, crypto, sk_lookup & iterator programs + maps */
    struct bpf_program *ing = bpf_object__find_program_by_name(h->obj, "core7_ingress_classify");
    struct bpf_program *nk  = bpf_object__find_program_by_name(h->obj, "core7_netkit_primary");
    struct bpf_program *nkp = bpf_object__find_program_by_name(h->obj, "core7_netkit_peer");
    struct bpf_program *eq  = bpf_object__find_program_by_name(h->obj, "core7_egress_qos");
    struct bpf_program *le  = bpf_object__find_program_by_name(h->obj, "core7_lan_egress");
    struct bpf_program *nfq = bpf_object__find_program_by_name(h->obj, "core7_nf_quic_guard");
    struct bpf_program *it  = bpf_object__find_program_by_name(h->obj, "core7_sock_destroy_iter");
    struct bpf_program *ce  = bpf_object__find_program_by_name(h->obj, "core7_crypto_encrypt_tc");
    struct bpf_program *cd  = bpf_object__find_program_by_name(h->obj, "core7_crypto_decrypt_tc");
    struct bpf_program *sm  = bpf_object__find_program_by_name(h->obj, "core7_sockmap_verdict");
    if (ing && bpf_program__autoload(ing)) h->ingress_prog_fd = bpf_program__fd(ing);
    if (nk  && bpf_program__autoload(nk))  h->netkit_prog_fd  = bpf_program__fd(nk);
    if (nkp && bpf_program__autoload(nkp)) h->netkit_peer_prog_fd = bpf_program__fd(nkp);
    if (eq  && bpf_program__autoload(eq))  h->egress_qos_prog_fd = bpf_program__fd(eq);
    if (le  && bpf_program__autoload(le))  h->lan_egress_prog_fd = bpf_program__fd(le);
    if (nfq && bpf_program__autoload(nfq)) h->nf_quic_prog_fd = bpf_program__fd(nfq);
    if (it  && bpf_program__autoload(it))  h->iter_prog_fd    = bpf_program__fd(it);
    if (ce  && bpf_program__autoload(ce))  h->crypto_enc_fd   = bpf_program__fd(ce);
    if (cd  && bpf_program__autoload(cd))  h->crypto_dec_fd   = bpf_program__fd(cd);
    if (sm  && bpf_program__autoload(sm))  h->sockmap_prog_fd = bpf_program__fd(sm);

    struct bpf_map *flt_map = bpf_object__find_map_by_name(h->obj, "core7_destroy_filter_map");
    if (flt_map)
        h->bss_map_fd = bpf_map__fd(flt_map);
    struct bpf_map *lsm_map = bpf_object__find_map_by_name(h->obj, "core7_listen_sockmap");
    if (lsm_map)
        h->listen_sockmap_fd = bpf_map__fd(lsm_map);
    struct bpf_map *sh_map = bpf_object__find_map_by_name(h->obj, "core7_splice_sockhash");
    if (sh_map)
        h->splice_sockhash_fd = bpf_map__fd(sh_map);
    struct bpf_map *sp_map = bpf_object__find_map_by_name(h->obj, "core7_splice_peer_map");
    if (sp_map)
        h->splice_peer_map_fd = bpf_map__fd(sp_map);
    struct bpf_map *cn_map = bpf_object__find_map_by_name(h->obj, "core7_cn_ip4_lpm");
    if (cn_map)
        h->cn_lpm_fd = bpf_map__fd(cn_map);
    struct bpf_map *bp_map = bpf_object__find_map_by_name(h->obj, "core7_bypass_ip4_map");
    if (bp_map)
        h->bypass_ip4_fd = bpf_map__fd(bp_map);
    struct bpf_map *sd_map = bpf_object__find_map_by_name(h->obj, "core7_sport_dst_map");
    struct bpf_map *lan_map = bpf_object__find_map_by_name(h->obj, "flit_src_l2");
    h->lan_metadata_fd = lan_map ? bpf_map__fd(lan_map) : -1;
    struct bpf_map *lan_v6_map = bpf_object__find_map_by_name(h->obj, "flit_src_l2_v6");
    h->lan_metadata_v6_fd = lan_v6_map ? bpf_map__fd(lan_v6_map) : -1;
    struct bpf_map *lt_map = bpf_object__find_map_by_name(h->obj, "flit_lan_traffic");
    h->lan_traffic_fd = lt_map ? bpf_map__fd(lt_map) : -1;
    if (sd_map)
        h->sport_dst_fd = bpf_map__fd(sd_map);
    struct bpf_map *ck_map = bpf_object__find_map_by_name(h->obj, "core7_crypto_key_map");
    if (ck_map)
        h->crypto_key_map_fd = bpf_map__fd(ck_map);

    /* 4. Attach tp/sched/sched_process_exit SIGKILL bypass failsafe */
    struct bpf_program *eg = bpf_object__find_program_by_name(h->obj, "core7_exit_guard");
    if (eg) {
        h->exit_guard_link = bpf_program__attach_tracepoint(eg, "sched", "sched_process_exit");
        if (libbpf_get_error(h->exit_guard_link)) {
            fprintf(stderr, "core7: warn: attach sched_process_exit failed: %ld\n",
                    libbpf_get_error(h->exit_guard_link));
            h->exit_guard_link = NULL;
        }
    }

    /* 5. Attach iter/tcp program (creates link ready for bpf_iter_create) */
    if (it) {
        h->sock_iter_link = bpf_program__attach_iter(it, NULL);
        if (libbpf_get_error(h->sock_iter_link)) {
            fprintf(stderr, "core7: warn: attach iter/tcp failed: %ld\n",
                    libbpf_get_error(h->sock_iter_link));
            h->sock_iter_link = NULL;
        }
    }

    return h;

fail:
    if (h->arena_mmap && !h->arena_owned_by_libbpf)
        munmap(h->arena_mmap, h->arena_size);
    if (h->obj)
        bpf_object__close(h->obj);
    free(h);
    return NULL;
}

struct core7_bpf_handle *core7_bpf_load(const void *obj_buf, size_t obj_len, int verbose)
{
    return core7_bpf_load_ex(obj_buf, obj_len, verbose, 0);
}

void *core7_bpf_arena_ptr(struct core7_bpf_handle *h)
{
    return h ? h->arena_mmap : NULL;
}

int core7_bpf_has_exit_guard(struct core7_bpf_handle *h)
{
    return (h && h->exit_guard_link != NULL) ? 1 : 0;
}

/* Test-run core7_ingress_classify on a raw Ethernet frame (returns tc verdict & mutated output). */
int core7_bpf_test_ingress(struct core7_bpf_handle *h,
                           const uint8_t *in_pkt, uint32_t in_len,
                           uint8_t *out_pkt, uint32_t *out_len_inout,
                           uint32_t repeat,
                           uint32_t *retval_out,
                           uint32_t *duration_ns_out)
{
    if (!h || h->ingress_prog_fd < 0)
        return -EINVAL;

    LIBBPF_OPTS(bpf_test_run_opts, opts,
        .data_in = in_pkt,
        .data_size_in = in_len,
        .data_out = out_pkt,
        .data_size_out = out_len_inout ? *out_len_inout : 0,
        .repeat = repeat ? repeat : 1,
    );

    int err = bpf_prog_test_run_opts(h->ingress_prog_fd, &opts);
    if (err)
        return err;

    if (out_len_inout)
        *out_len_inout = opts.data_size_out;
    if (retval_out)
        *retval_out = opts.retval;
    if (duration_ns_out)
        *duration_ns_out = opts.duration;
    return 0;
}

/* Attach core7_netkit_primary to a Linux 7.x netkit interface by ifindex. */
int core7_bpf_attach_netkit(struct core7_bpf_handle *h, int ifindex)
{
    if (!h || h->netkit_prog_fd < 0 || ifindex <= 0)
        return -EINVAL;
    if (h->netkit_link) {
        bpf_link__destroy(h->netkit_link);
        h->netkit_link = NULL;
    }
    struct bpf_program *nk = bpf_object__find_program_by_name(h->obj, "core7_netkit_primary");
    if (!nk)
        return -ENOENT;
    LIBBPF_OPTS(bpf_netkit_opts, nk_opts);
    h->netkit_link = bpf_program__attach_netkit(nk, ifindex, &nk_opts);
    if (libbpf_get_error(h->netkit_link)) {
        int err = (int)libbpf_get_error(h->netkit_link);
        h->netkit_link = NULL;
        return err;
    }
    return 0;
}

void core7_bpf_detach_netkit(struct core7_bpf_handle *h)
{
    if (h && h->netkit_link) {
        bpf_link__destroy(h->netkit_link);
        h->netkit_link = NULL;
    }
}

/* Attach core7_netkit_peer (TCX_INGRESS L1 UDP:53 + Fail-Closed guard) on gateway ifindex,
 * optionally pinning the TCX link into bpffs so Fail-Closed devices stay protected across SIGKILL. */
int core7_bpf_attach_netkit_peer_pinned(struct core7_bpf_handle *h, int ifindex, const char *pin_path)
{
    if (!h || h->netkit_peer_prog_fd < 0 || ifindex <= 0)
        return -EINVAL;
    struct bpf_program *nkp = bpf_object__find_program_by_name(h->obj, "core7_netkit_peer");
    if (!nkp)
        return -ENOENT;

    LIBBPF_OPTS(bpf_tcx_opts, tcx_opts);
    struct bpf_link *new_link = bpf_program__attach_tcx(nkp, ifindex, &tcx_opts);
    if (libbpf_get_error(new_link)) {
        return (int)libbpf_get_error(new_link);
    }

    int old_pinned_fd = -1;
    char new_pin_path[256] = {0};
    if (pin_path && pin_path[0] && strlen(pin_path) < sizeof(new_pin_path)) {
        const char *slash = strrchr(pin_path, '/');
        char parent[256];
        int parent_ok = 0;
        if (slash && slash > pin_path && (size_t)(slash - pin_path) < sizeof(parent)) {
            size_t plen = (size_t)(slash - pin_path);
            memcpy(parent, pin_path, plen);
            parent[plen] = '\0';
            if (mkdir(parent, 0700) == 0 || errno == EEXIST) {
                struct statfs sfs;
                if (statfs(parent, &sfs) == 0 && (unsigned long)sfs.f_type == BPF_FS_MAGIC) {
                    parent_ok = 1;
                } else {
                    fprintf(stderr, "core7: warn: %s is not bpffs (magic=%#lx); continuing TCX link unpinned\n",
                            parent, (unsigned long)sfs.f_type);
                }
            } else {
                fprintf(stderr, "core7: warn: mkdir(%s) failed: %s; continuing TCX link unpinned\n",
                        parent, strerror(errno));
            }
        }
        if (parent_ok) {
            old_pinned_fd = bpf_obj_get(pin_path);
            if (unlink(pin_path) != 0 && errno != ENOENT) {
                fprintf(stderr, "core7: warn: unlink(%s) failed: %s\n", pin_path, strerror(errno));
            }
            int pin_err = bpf_link__pin(new_link, pin_path);
            if (pin_err == 0) {
                snprintf(new_pin_path, sizeof(new_pin_path), "%s", pin_path);
                if (old_pinned_fd >= 0) {
                    close(old_pinned_fd);
                    old_pinned_fd = -1;
                }
            } else {
                fprintf(stderr, "core7: warn: bpf_link__pin(%s) failed: %d (%s); continuing unpinned\n",
                        pin_path, pin_err, strerror(-pin_err));
                if (old_pinned_fd >= 0) {
                    close(old_pinned_fd);
                    old_pinned_fd = -1;
                }
            }
        }
    }

    if (h->netkit_peer_link) {
        if (h->netkit_peer_pin_path[0] &&
            (!new_pin_path[0] || strcmp(h->netkit_peer_pin_path, new_pin_path) != 0)) {
            unlink(h->netkit_peer_pin_path);
        }
        bpf_link__destroy(h->netkit_peer_link);
        h->netkit_peer_link = NULL;
    }
    h->netkit_peer_link = new_link;
    snprintf(h->netkit_peer_pin_path, sizeof(h->netkit_peer_pin_path), "%s", new_pin_path);
    if (h->arena_mmap) {
        struct core7_arena_layout *a = (struct core7_arena_layout *)h->arena_mmap;
        __sync_fetch_and_or(&a->hdr.ebpf_datapath_flags, CORE7_ATTACHED_TCX_INGRESS);
    }
    return 0;
}

int core7_bpf_attach_egress_qos(struct core7_bpf_handle *h, int ifindex)
{
    if (!h || h->egress_qos_prog_fd < 0 || ifindex <= 0)
        return -EINVAL;
    struct bpf_program *eq = bpf_object__find_program_by_name(h->obj, "core7_egress_qos");
    if (!eq)
        return -ENOENT;
    LIBBPF_OPTS(bpf_tcx_opts, tcx_opts);
    struct bpf_link *new_link = bpf_program__attach_tcx(eq, ifindex, &tcx_opts);
    if (libbpf_get_error(new_link))
        return (int)libbpf_get_error(new_link);
    if (h->egress_qos_link)
        bpf_link__destroy(h->egress_qos_link);
    h->egress_qos_link = new_link;
    if (h->arena_mmap) {
        struct core7_arena_layout *a = (struct core7_arena_layout *)h->arena_mmap;
        __sync_fetch_and_or(&a->hdr.ebpf_datapath_flags, CORE7_ATTACHED_TCX_EGRESS);
    }
    return 0;
}

int core7_bpf_attach_lan_egress(struct core7_bpf_handle *h, int ifindex)
{
    if (!h || h->lan_egress_prog_fd < 0 || ifindex <= 0)
        return -EINVAL;
    struct bpf_program *le = bpf_object__find_program_by_name(h->obj, "core7_lan_egress");
    if (!le)
        return -ENOENT;
    LIBBPF_OPTS(bpf_tcx_opts, tcx_opts);
    struct bpf_link *new_link = bpf_program__attach_tcx(le, ifindex, &tcx_opts);
    if (libbpf_get_error(new_link))
        return (int)libbpf_get_error(new_link);
    if (h->lan_egress_link)
        bpf_link__destroy(h->lan_egress_link);
    h->lan_egress_link = new_link;
    return 0;
}

int core7_bpf_test_lan_egress(struct core7_bpf_handle *h,
                              const uint8_t *in_pkt,
                              uint32_t in_len,
                              uint32_t *retval_out)
{
    if (!h || h->lan_egress_prog_fd < 0)
        return -EINVAL;
    uint8_t out_buf[2048];
    LIBBPF_OPTS(bpf_test_run_opts, opts,
        .data_in = in_pkt,
        .data_size_in = in_len,
        .data_out = out_buf,
        .data_size_out = sizeof(out_buf),
        .repeat = 1,
    );
    int err = bpf_prog_test_run_opts(h->lan_egress_prog_fd, &opts);
    if (err)
        return err;
    if (retval_out)
        *retval_out = opts.retval;
    return 0;
}

int core7_bpf_dump_lan_traffic(struct core7_bpf_handle *h,
                               struct flit_lan_traffic_row *out,
                               uint32_t max_out)
{
    if (!h || h->lan_traffic_fd < 0 || !out || max_out == 0)
        return 0;
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0)
        return -EINVAL;
    struct flit_lan_traffic_val *vals = calloc((size_t)ncpus, sizeof(*vals));
    if (!vals)
        return -ENOMEM;

    uint32_t key = 0, next_key = 0;
    int has_key = 0;
    uint32_t count = 0;
    uint32_t visited = 0;
    while (visited < 1024U && count < max_out) {
        int rc = bpf_map_get_next_key(h->lan_traffic_fd, has_key ? &key : NULL, &next_key);
        if (rc != 0)
            break;
        has_key = 1;
        key = next_key;
        visited++;
        if (bpf_map_lookup_elem(h->lan_traffic_fd, &key, vals) != 0)
            continue;
        unsigned long long tx = 0, rx = 0;
        for (int i = 0; i < ncpus; i++) {
            tx += vals[i].tx_bytes;
            rx += vals[i].rx_bytes;
        }
        out[count].ip4_be = key;
        out[count]._pad = 0;
        out[count].tx_bytes = tx;
        out[count].rx_bytes = rx;
        count++;
    }
    free(vals);
    return (int)count;
}

int core7_bpf_attach_nf_quic_guard(struct core7_bpf_handle *h)
{
    if (!h || h->nf_quic_prog_fd < 0)
        return -EOPNOTSUPP;
    struct bpf_program *nfq = bpf_object__find_program_by_name(h->obj, "core7_nf_quic_guard");
    if (!nfq)
        return -ENOENT;

    LIBBPF_OPTS(bpf_netfilter_opts, v4_opts,
        .pf = 2 /* NFPROTO_IPV4 */,
        .hooknum = 2 /* NF_INET_FORWARD */,
        .priority = 0,
    );
    struct bpf_link *l4 = bpf_program__attach_netfilter(nfq, &v4_opts);
    if (libbpf_get_error(l4))
        return (int)libbpf_get_error(l4);

    LIBBPF_OPTS(bpf_netfilter_opts, v6_opts,
        .pf = 10 /* NFPROTO_IPV6 */,
        .hooknum = 2 /* NF_INET_FORWARD */,
        .priority = 0,
    );
    struct bpf_link *l6 = bpf_program__attach_netfilter(nfq, &v6_opts);
    if (libbpf_get_error(l6)) {
        int err = (int)libbpf_get_error(l6);
        bpf_link__destroy(l4);
        return err;
    }

    if (h->nf_quic_v4_link)
        bpf_link__destroy(h->nf_quic_v4_link);
    if (h->nf_quic_v6_link)
        bpf_link__destroy(h->nf_quic_v6_link);
    h->nf_quic_v4_link = l4;
    h->nf_quic_v6_link = l6;
    if (h->arena_mmap) {
        struct core7_arena_layout *a = (struct core7_arena_layout *)h->arena_mmap;
        __sync_fetch_and_or(&a->hdr.ebpf_datapath_flags, CORE7_ATTACHED_NF_QUIC);
    }
    return 0;
}

int core7_bpf_test_netkit_peer(struct core7_bpf_handle *h,
                               uint32_t ifindex,
                               const uint8_t *in_pkt, uint32_t in_len,
                               uint8_t *out_pkt, uint32_t *out_len_inout,
                               uint32_t *retval_out,
                               uint32_t *duration_ns_out)
{
    if (!h || h->netkit_peer_prog_fd < 0)
        return -EINVAL;
    struct __sk_buff skb_in = { .ifindex = ifindex };
    LIBBPF_OPTS(bpf_test_run_opts, opts,
        .data_in = in_pkt,
        .data_size_in = in_len,
        .data_out = out_pkt,
        .data_size_out = out_len_inout ? *out_len_inout : 0,
        .ctx_in = &skb_in,
        .ctx_size_in = sizeof(skb_in),
        .repeat = 1,
    );
    int err = bpf_prog_test_run_opts(h->netkit_peer_prog_fd, &opts);
    if (err)
        return err;
    if (out_len_inout)
        *out_len_inout = opts.data_size_out;
    if (retval_out)
        *retval_out = opts.retval;
    if (duration_ns_out)
        *duration_ns_out = opts.duration;
    return 0;
}

int core7_bpf_test_egress_qos(struct core7_bpf_handle *h,
                              const uint8_t *in_pkt, uint32_t in_len,
                              uint32_t *priority_out,
                              uint32_t *retval_out)
{
    if (!h || h->egress_qos_prog_fd < 0)
        return -EINVAL;
    struct __sk_buff skb_in = {};
    struct __sk_buff skb_out = {};
    LIBBPF_OPTS(bpf_test_run_opts, opts,
        .data_in = in_pkt,
        .data_size_in = in_len,
        .ctx_in = &skb_in,
        .ctx_size_in = sizeof(skb_in),
        .ctx_out = &skb_out,
        .ctx_size_out = sizeof(skb_out),
        .repeat = 1,
    );
    int err = bpf_prog_test_run_opts(h->egress_qos_prog_fd, &opts);
    if (err)
        return err;
    if (priority_out)
        *priority_out = skb_out.priority;
    if (retval_out)
        *retval_out = opts.retval;
    return 0;
}

int core7_bpf_attach_netkit_peer(struct core7_bpf_handle *h, int ifindex)
{
    return core7_bpf_attach_netkit_peer_pinned(h, ifindex, NULL);
}

void core7_bpf_unpin_netkit_peer(struct core7_bpf_handle *h)
{
    if (h && h->netkit_peer_pin_path[0]) {
        unlink(h->netkit_peer_pin_path);
        h->netkit_peer_pin_path[0] = '\0';
    }
}

int core7_bpf_is_netkit_peer_pinned(struct core7_bpf_handle *h)
{
    return (h && h->netkit_peer_pin_path[0] != '\0') ? 1 : 0;
}

void core7_bpf_detach_netkit_peer(struct core7_bpf_handle *h)
{
    if (h) {
        core7_bpf_unpin_netkit_peer(h);
        if (h->netkit_peer_link) {
            bpf_link__destroy(h->netkit_peer_link);
            h->netkit_peer_link = NULL;
        }
    }
}

/* Attach core7_sockmap_verdict to core7_splice_sockhash for zero-userspace TCP splicing. */
int core7_bpf_attach_sockmap(struct core7_bpf_handle *h)
{
    if (!h || h->sockmap_prog_fd < 0 || h->splice_sockhash_fd < 0)
        return -EINVAL;
    if (h->sockmap_attached)
        return 0;
    if (bpf_prog_attach(h->sockmap_prog_fd, h->splice_sockhash_fd,
                        BPF_SK_SKB_STREAM_VERDICT, 0) != 0)
        return -errno;
    h->sockmap_attached = 1;
    if (h->arena_mmap) {
        struct core7_arena_layout *a = (struct core7_arena_layout *)h->arena_mmap;
        __sync_fetch_and_or(&a->hdr.ebpf_datapath_flags, CORE7_ATTACHED_SOCKMAP);
    }
    return 0;
}

static int get_sock_cookie(int fd, uint64_t *out)
{
    socklen_t len = sizeof(*out);
    if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, out, &len) != 0)
        return -errno;
    return 0;
}

int core7_bpf_splice_pair(struct core7_bpf_handle *h, int fd_a, int fd_b)
{
    if (!h || h->splice_sockhash_fd < 0 || h->splice_peer_map_fd < 0)
        return -EINVAL;
    if (!h->sockmap_attached) {
        int err = core7_bpf_attach_sockmap(h);
        if (err)
            return err;
    }
    uint64_t ca = 0, cb = 0;
    int err = get_sock_cookie(fd_a, &ca);
    if (err) return err;
    err = get_sock_cookie(fd_b, &cb);
    if (err) return err;

    /* Populate peer map BEFORE inserting sockets so first packet already finds its peer */
    struct core7_splice_peer pa = { .peer_cookie = cb, .bytes = 0 };
    struct core7_splice_peer pb = { .peer_cookie = ca, .bytes = 0 };
    if (bpf_map_update_elem(h->splice_peer_map_fd, &ca, &pa, BPF_ANY) != 0)
        return -errno;
    if (bpf_map_update_elem(h->splice_peer_map_fd, &cb, &pb, BPF_ANY) != 0) {
        int saved = errno;
        bpf_map_delete_elem(h->splice_peer_map_fd, &ca);
        return -saved;
    }

    uint64_t va = (uint64_t)fd_a;
    uint64_t vb = (uint64_t)fd_b;
    if (bpf_map_update_elem(h->splice_sockhash_fd, &ca, &va, BPF_ANY) != 0) {
        int saved = errno;
        bpf_map_delete_elem(h->splice_peer_map_fd, &ca);
        bpf_map_delete_elem(h->splice_peer_map_fd, &cb);
        return -saved;
    }
    if (bpf_map_update_elem(h->splice_sockhash_fd, &cb, &vb, BPF_ANY) != 0) {
        int saved = errno;
        bpf_map_delete_elem(h->splice_sockhash_fd, &ca);
        bpf_map_delete_elem(h->splice_peer_map_fd, &ca);
        bpf_map_delete_elem(h->splice_peer_map_fd, &cb);
        return -saved;
    }
    return 0;
}

int core7_bpf_take_lan_sni(struct core7_bpf_handle *h, uint32_t src_ip,
                           uint32_t dst_ip, uint16_t src_port, uint16_t dst_port,
                           uint64_t now_ns, const unsigned char *peek,
                           size_t peek_len, unsigned char *name)
{
    struct bpf_map *map = bpf_object__find_map_by_name(h->obj, "core7_lan_sni_map");
    if (!map)
        return 0;
    struct core7_lan_tcp_key key = {src_ip, dst_ip, src_port, dst_port};
    struct core7_lan_sni_hint hint = {};
    if (bpf_map_lookup_and_delete_elem(bpf_map__fd(map), &key, &hint) ||
        hint.expires_ns <= now_ns || hint.len == 0 || hint.len > sizeof(hint.name) ||
        hint.prefix_len < 44 || hint.prefix_len > sizeof(hint.prefix) ||
        peek_len < hint.prefix_len || memcmp(peek, hint.prefix, hint.prefix_len))
        return 0;
    memcpy(name, hint.name, hint.len);
    return hint.len;
}

int core7_bpf_socket_cookie(int fd, uint64_t *cookie_out)
{
    if (fd < 0 || !cookie_out)
        return -EINVAL;
    return get_sock_cookie(fd, cookie_out);
}

int core7_bpf_splice_bytes(struct core7_bpf_handle *h, uint64_t cookie, uint64_t *bytes_out)
{
    if (!h || h->splice_peer_map_fd < 0 || !bytes_out)
        return -EINVAL;
    struct core7_splice_peer peer;
    if (bpf_map_lookup_elem(h->splice_peer_map_fd, &cookie, &peer) != 0)
        return -ENOENT;
    *bytes_out = peer.bytes;
    return 0;
}

void core7_bpf_unsplice_pair(struct core7_bpf_handle *h, int fd_a, int fd_b)
{
    if (!h || h->splice_sockhash_fd < 0 || h->splice_peer_map_fd < 0)
        return;
    uint64_t ca = 0, cb = 0;
    if (get_sock_cookie(fd_a, &ca) == 0) {
        bpf_map_delete_elem(h->splice_sockhash_fd, &ca);
        bpf_map_delete_elem(h->splice_peer_map_fd, &ca);
    }
    if (get_sock_cookie(fd_b, &cb) == 0) {
        bpf_map_delete_elem(h->splice_sockhash_fd, &cb);
        bpf_map_delete_elem(h->splice_peer_map_fd, &cb);
    }
}

struct core7_tcp_tx_state {
    uint64_t bytes_enqueued_lower;
    uint64_t bytes_enqueued_upper;
    uint32_t tcp_state;
    int32_t so_error;
};

int core7_tcp_tx_state(int fd, struct core7_tcp_tx_state *out)
{
    if (fd < 0 || !out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    const socklen_t min_len = (socklen_t)(offsetof(struct tcp_info, tcpi_bytes_acked) +
                                          sizeof(((struct tcp_info *)0)->tcpi_bytes_acked));
    struct tcp_info info1, info2;
    int outq = 0;
    int ok = 0;
    for (int attempt = 0; attempt < 8; attempt++) {
        memset(&info1, 0, sizeof(info1));
        socklen_t len1 = sizeof(info1);
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info1, &len1) != 0)
            return -errno;
        if (len1 < min_len)
            return -EOPNOTSUPP;
        outq = 0;
        if (ioctl(fd, SIOCOUTQ, &outq) != 0)
            return -errno;
        if (outq < 0)
            outq = 0;
        memset(&info2, 0, sizeof(info2));
        socklen_t len2 = sizeof(info2);
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info2, &len2) != 0)
            return -errno;
        if (len2 < min_len)
            return -EOPNOTSUPP;
        ok = 1;
        if (info1.tcpi_bytes_acked == info2.tcpi_bytes_acked)
            break;
    }
    if (!ok)
        return -EAGAIN;
    int so_err = 0;
    socklen_t err_len = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) != 0)
        so_err = 0;
    out->bytes_enqueued_lower = info1.tcpi_bytes_acked + (uint64_t)outq;
    out->bytes_enqueued_upper = info2.tcpi_bytes_acked + (uint64_t)outq;
    out->tcp_state = info2.tcpi_state;
    out->so_error = so_err;
    return 0;
}

/* Trigger iter/tcp + bpf_sock_destroy() matching (dport, ip4_be, sport). */
int core7_bpf_destroy_tcp_sockets(struct core7_bpf_handle *h,
                                  uint32_t dport_host,
                                  uint32_t ip4_be,
                                  uint32_t sport_host)
{
    if (!h || !h->sock_iter_link || h->bss_map_fd < 0)
        return -EINVAL;

    struct {
        uint32_t dport;
        uint32_t ip4_be;
        uint32_t sport;
    } flt = { dport_host, ip4_be, sport_host };
    uint32_t key = 0;

    if (bpf_map_update_elem(h->bss_map_fd, &key, &flt, BPF_ANY) != 0)
        return -errno;

    int iter_fd = bpf_iter_create(bpf_link__fd(h->sock_iter_link));
    if (iter_fd < 0) {
        int e = -errno;
        memset(&flt, 0, sizeof(flt));
        bpf_map_update_elem(h->bss_map_fd, &key, &flt, BPF_ANY);
        return e;
    }

    char scratch[256];
    while (read(iter_fd, scratch, sizeof(scratch)) > 0) {
        /* draining iter_fd invokes core7_sock_destroy_iter on every TCP socket */
    }
    close(iter_fd);

    memset(&flt, 0, sizeof(flt));
    bpf_map_update_elem(h->bss_map_fd, &key, &flt, BPF_ANY);
    return 0;
}

/* Initialize Linux 7.x bpf_crypto AES-256-CTR context in-kernel via SEC("syscall"). */
int core7_bpf_init_crypto(struct core7_bpf_handle *h, const uint8_t key32[32], const uint8_t iv16[16])
{
    if (!h || h->crypto_key_map_fd < 0)
        return -EINVAL;
    struct {
        uint8_t key[32];
        uint8_t iv[16];
    } cfg;
    memcpy(cfg.key, key32, 32);
    memcpy(cfg.iv, iv16, 16);
    uint32_t k0 = 0;
    if (bpf_map_update_elem(h->crypto_key_map_fd, &k0, &cfg, BPF_ANY) != 0)
        return -errno;

    struct bpf_program *prog = bpf_object__find_program_by_name(h->obj, "core7_crypto_init");
    if (!prog)
        return -ENOENT;
    LIBBPF_OPTS(bpf_test_run_opts, topts);
    int err = bpf_prog_test_run_opts(bpf_program__fd(prog), &topts);
    if (err)
        return err;
    return (int)topts.retval;
}

/* Test-run in-kernel AES-256-CTR encryption (is_decrypt=0) or decryption (is_decrypt=1). */
int core7_bpf_test_crypto(struct core7_bpf_handle *h,
                          int is_decrypt,
                          const uint8_t *in_pkt, uint32_t in_len,
                          uint8_t *out_pkt, uint32_t *out_len_inout,
                          uint32_t repeat,
                          uint32_t *retval_out,
                          uint32_t *duration_ns_out)
{
    if (!h)
        return -EINVAL;
    int fd = is_decrypt ? h->crypto_dec_fd : h->crypto_enc_fd;
    if (fd < 0)
        return -ENOENT;

    LIBBPF_OPTS(bpf_test_run_opts, opts,
        .data_in = in_pkt,
        .data_size_in = in_len,
        .data_out = out_pkt,
        .data_size_out = out_len_inout ? *out_len_inout : 0,
        .repeat = repeat ? repeat : 1,
    );
    int err = bpf_prog_test_run_opts(fd, &opts);
    if (err)
        return err;
    if (out_len_inout) *out_len_inout = opts.data_size_out;
    if (retval_out) *retval_out = opts.retval;
    if (duration_ns_out) *duration_ns_out = opts.duration;
    return 0;
}

/* Register a listening TCP/UDP socket FD in core7_listen_sockmap (slot 0=TCP, 1=UDP). */
int core7_bpf_register_listener(struct core7_bpf_handle *h, uint32_t slot, int sock_fd)
{
    if (!h || h->listen_sockmap_fd < 0 || sock_fd < 0)
        return -EINVAL;
    uint64_t val = (uint64_t)sock_fd;
    if (bpf_map_update_elem(h->listen_sockmap_fd, &slot, &val, BPF_ANY) != 0)
        return -errno;
    return 0;
}

/* Attach core7_sk_lookup to the given network namespace FD. */
int core7_bpf_attach_sk_lookup(struct core7_bpf_handle *h, int netns_fd)
{
    if (!h || netns_fd < 0)
        return -EINVAL;
    if (h->sk_lookup_link) {
        bpf_link__destroy(h->sk_lookup_link);
        h->sk_lookup_link = NULL;
    }
    struct bpf_program *p = bpf_object__find_program_by_name(h->obj, "core7_sk_lookup");
    if (!p)
        return -ENOENT;
    h->sk_lookup_link = bpf_program__attach_netns(p, netns_fd);
    if (libbpf_get_error(h->sk_lookup_link)) {
        int err = (int)libbpf_get_error(h->sk_lookup_link);
        h->sk_lookup_link = NULL;
        return err;
    }
    return 0;
}

void core7_bpf_detach_sk_lookup(struct core7_bpf_handle *h)
{
    if (h && h->sk_lookup_link) {
        bpf_link__destroy(h->sk_lookup_link);
        h->sk_lookup_link = NULL;
    }
}

/* Attach cgroup/connect4 + sockops to root cgroup2 FD for host zero-iptables proxy. */
int core7_bpf_attach_cgroup(struct core7_bpf_handle *h, int cgroup_fd)
{
    if (!h || cgroup_fd < 0)
        return -EINVAL;
    if (h->cgroup_connect_link) {
        bpf_link__destroy(h->cgroup_connect_link);
        h->cgroup_connect_link = NULL;
    }
    if (h->cgroup_sendmsg_link) {
        bpf_link__destroy(h->cgroup_sendmsg_link);
        h->cgroup_sendmsg_link = NULL;
    }
    if (h->cgroup_sockops_link) {
        bpf_link__destroy(h->cgroup_sockops_link);
        h->cgroup_sockops_link = NULL;
    }
    struct bpf_program *p_conn = bpf_object__find_program_by_name(h->obj, "core7_cgroup_connect4");
    struct bpf_program *p_send = bpf_object__find_program_by_name(h->obj, "core7_cgroup_sendmsg4");
    struct bpf_program *p_sops = bpf_object__find_program_by_name(h->obj, "core7_sockops_track");
    if (!p_conn || !p_sops)
        return -ENOENT;

    h->cgroup_sockops_link = bpf_program__attach_cgroup(p_sops, cgroup_fd);
    if (libbpf_get_error(h->cgroup_sockops_link)) {
        int err = (int)libbpf_get_error(h->cgroup_sockops_link);
        h->cgroup_sockops_link = NULL;
        return err;
    }
    h->cgroup_connect_link = bpf_program__attach_cgroup(p_conn, cgroup_fd);
    if (libbpf_get_error(h->cgroup_connect_link)) {
        int err = (int)libbpf_get_error(h->cgroup_connect_link);
        h->cgroup_connect_link = NULL;
        bpf_link__destroy(h->cgroup_sockops_link);
        h->cgroup_sockops_link = NULL;
        return err;
    }
    if (p_send) {
        h->cgroup_sendmsg_link = bpf_program__attach_cgroup(p_send, cgroup_fd);
        if (libbpf_get_error(h->cgroup_sendmsg_link)) {
            int err = (int)libbpf_get_error(h->cgroup_sendmsg_link);
            h->cgroup_sendmsg_link = NULL;
            bpf_link__destroy(h->cgroup_connect_link);
            h->cgroup_connect_link = NULL;
            bpf_link__destroy(h->cgroup_sockops_link);
            h->cgroup_sockops_link = NULL;
            return err;
        }
    }
    if (h->arena_mmap) {
        struct core7_arena_layout *a = (struct core7_arena_layout *)h->arena_mmap;
        __sync_fetch_and_or(&a->hdr.ebpf_datapath_flags, CORE7_ATTACHED_SOCKOPS);
    }
    return 0;
}

int core7_bpf_add_cn_cidr(struct core7_bpf_handle *h, uint32_t ip4_be, uint32_t prefixlen)
{
    if (!h || h->cn_lpm_fd < 0 || prefixlen > 32)
        return -EINVAL;
    struct {
        uint32_t prefixlen;
        uint32_t ip4_be;
    } key = { .prefixlen = prefixlen, .ip4_be = ip4_be };
    uint8_t val = 1;
    if (bpf_map_update_elem(h->cn_lpm_fd, &key, &val, BPF_ANY) != 0)
        return -errno;
    return 0;
}

int core7_bpf_add_bypass_ip4(struct core7_bpf_handle *h, uint32_t ip4_be)
{
    if (!h || h->bypass_ip4_fd < 0)
        return -EINVAL;
    uint8_t val = 1;
    if (bpf_map_update_elem(h->bypass_ip4_fd, &ip4_be, &val, BPF_ANY) != 0)
        return -errno;
    return 0;
}

int core7_bpf_del_bypass_ip4(struct core7_bpf_handle *h, uint32_t ip4_be)
{
    if (!h || h->bypass_ip4_fd < 0)
        return -EINVAL;
    if (bpf_map_delete_elem(h->bypass_ip4_fd, &ip4_be) != 0 && errno != ENOENT)
        return -errno;
    return 0;
}

int core7_bpf_pop_orig_dst(struct core7_bpf_handle *h,
                           uint32_t sport_host,
                           uint32_t *ip4_be_out,
                           uint16_t *port_host_out,
                           char *process_out)
{
    if (!h || h->sport_dst_fd < 0)
        return -EINVAL;
    struct {
        uint32_t ip4_be;
        uint16_t port_be;
        uint16_t pad;
        char process[16];
    } od;
    if (bpf_map_lookup_elem(h->sport_dst_fd, &sport_host, &od) != 0)
        return -ENOENT;
    bpf_map_delete_elem(h->sport_dst_fd, &sport_host);
    if (ip4_be_out) *ip4_be_out = od.ip4_be;
    if (port_host_out) *port_host_out = ntohs(od.port_be);
    if (process_out) memcpy(process_out, od.process, sizeof(od.process));
    return 0;
}

int core7_bpf_lan_metadata(struct core7_bpf_handle *h, const void *source, int ipv6,
                          struct flit_lan_metadata *metadata)
{
    if (!h)
        return -EINVAL;
    int fd = ipv6 ? h->lan_metadata_v6_fd : h->lan_metadata_fd;
    if (fd < 0 || bpf_map_lookup_elem(fd, source, metadata) != 0)
        return -ENOENT;
    return 0;
}

void core7_bpf_close(struct core7_bpf_handle *h)
{
    if (!h)
        return;
    unsigned int keep_pinned = 0;
    if (h->arena_mmap) {
        /* Disarm exit guard cleanly on graceful close; keep TCX pinned only if Fail-Closed armed */
        struct core7_arena_layout *a = (struct core7_arena_layout *)h->arena_mmap;
        keep_pinned = (a->hdr.fail_closed_count > 0);
        a->hdr.armed_pid = 0;
        a->hdr.datapath_ready = 0;
        if (!h->arena_owned_by_libbpf)
            munmap(h->arena_mmap, h->arena_size);
    }
    if (h->sockmap_attached && h->sockmap_prog_fd >= 0 && h->splice_sockhash_fd >= 0) {
        bpf_prog_detach2(h->sockmap_prog_fd, h->splice_sockhash_fd, BPF_SK_SKB_STREAM_VERDICT);
        h->sockmap_attached = 0;
    }
    if (h->cgroup_connect_link)
        bpf_link__destroy(h->cgroup_connect_link);
    if (h->cgroup_sendmsg_link)
        bpf_link__destroy(h->cgroup_sendmsg_link);
    if (h->cgroup_sockops_link)
        bpf_link__destroy(h->cgroup_sockops_link);
    if (h->sk_lookup_link)
        bpf_link__destroy(h->sk_lookup_link);
    if (!keep_pinned && h->netkit_peer_pin_path[0]) {
        unlink(h->netkit_peer_pin_path);
        h->netkit_peer_pin_path[0] = '\0';
    }
    if (h->nf_quic_v4_link)
        bpf_link__destroy(h->nf_quic_v4_link);
    if (h->nf_quic_v6_link)
        bpf_link__destroy(h->nf_quic_v6_link);
    if (h->lan_egress_link)
        bpf_link__destroy(h->lan_egress_link);
    if (h->egress_qos_link)
        bpf_link__destroy(h->egress_qos_link);
    if (h->netkit_peer_link)
        bpf_link__destroy(h->netkit_peer_link);
    if (h->netkit_link)
        bpf_link__destroy(h->netkit_link);
    if (h->sock_iter_link)
        bpf_link__destroy(h->sock_iter_link);
    if (h->exit_guard_link)
        bpf_link__destroy(h->exit_guard_link);
    if (h->obj)
        bpf_object__close(h->obj);
    free(h);
}

/* -------------------------------------------------------------------------
 * Linux 7.x io_uring Engine Self-Benchmark (SINGLE_ISSUER + DEFER_TASKRUN + SEND_ZC)
 * Transfers `total_bytes` over a real TCP loopback socket pair using io_uring
 * (SEND_ZC zero-copy send + async recv) and returns elapsed microseconds.
 * ------------------------------------------------------------------------- */
int core7_uring_tcp_bench(uint32_t total_mb,
                          uint32_t chunk_kb,
                          uint64_t *elapsed_us_out,
                          uint32_t *flags_used_out)
{
    struct io_uring ring;
    struct io_uring_params params;
    memset(&params, 0, sizeof(params));
    params.flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;

    int ret = io_uring_queue_init_params(128, &ring, &params);
    if (ret < 0) {
        memset(&params, 0, sizeof(params));
        ret = io_uring_queue_init_params(128, &ring, &params);
        if (ret < 0)
            return ret;
    }
    if (flags_used_out)
        *flags_used_out = params.flags;

    /* Create loopback TCP server + connected pair */
    int srv = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    int cli = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (srv < 0 || cli < 0) {
        if (srv >= 0) close(srv);
        if (cli >= 0) close(cli);
        io_uring_queue_exit(&ring);
        return -errno;
    }

    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(srv, 4) < 0) {
        int e = -errno;
        close(srv); close(cli); io_uring_queue_exit(&ring);
        return e;
    }
    socklen_t alen = sizeof(addr);
    getsockname(srv, (struct sockaddr *)&addr, &alen);

    connect(cli, (struct sockaddr *)&addr, alen);
    int acc = -1;
    for (int i = 0; i < 100 && acc < 0; i++) {
        acc = accept4(srv, NULL, NULL, SOCK_NONBLOCK);
        if (acc < 0) usleep(1000);
    }
    close(srv);
    if (acc < 0) {
        close(cli); io_uring_queue_exit(&ring);
        return -ETIMEDOUT;
    }

    /* Enable SO_ZEROCOPY on sender for IORING_OP_SEND_ZC */
    setsockopt(cli, SOL_SOCKET, SO_ZEROCOPY, &one, sizeof(one));

    size_t chunk_sz = (size_t)chunk_kb * 1024U;
    uint64_t total_bytes = (uint64_t)total_mb * 1024ULL * 1024ULL;
    uint8_t *tx_buf = malloc(chunk_sz);
    uint8_t *rx_buf = malloc(chunk_sz);
    if (!tx_buf || !rx_buf) {
        free(tx_buf); free(rx_buf); close(cli); close(acc); io_uring_queue_exit(&ring);
        return -ENOMEM;
    }
    memset(tx_buf, 0x5A, chunk_sz);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    uint64_t sent = 0, recvd = 0;
    int tx_inflight = 0, rx_inflight = 0;
    int tx_notif_pending = 0;

    while (recvd < total_bytes || tx_notif_pending > 0) {
        if (!tx_inflight && sent < total_bytes) {
            size_t to_send = (total_bytes - sent < chunk_sz) ? (size_t)(total_bytes - sent) : chunk_sz;
            struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
            io_uring_prep_send_zc(sqe, cli, tx_buf, to_send, 0, 0);
            io_uring_sqe_set_data64(sqe, 1);
            tx_inflight = 1;
        }
        if (!rx_inflight && recvd < total_bytes) {
            struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
            io_uring_prep_recv(sqe, acc, rx_buf, chunk_sz, 0);
            io_uring_sqe_set_data64(sqe, 2);
            rx_inflight = 1;
        }

        ret = io_uring_submit_and_wait(&ring, 1);
        if (ret < 0)
            break;

        struct io_uring_cqe *cqe;
        unsigned head, count = 0;
        io_uring_for_each_cqe(&ring, head, cqe) {
            uint64_t tag = io_uring_cqe_get_data64(cqe);
            if (tag == 1) {
                if (cqe->flags & IORING_CQE_F_NOTIF) {
                    if (tx_notif_pending > 0) tx_notif_pending--;
                } else {
                    tx_inflight = 0;
                    if (cqe->flags & IORING_CQE_F_MORE)
                        tx_notif_pending++;
                    if (cqe->res > 0)
                        sent += (uint64_t)cqe->res;
                }
            } else if (tag == 2) {
                rx_inflight = 0;
                if (cqe->res > 0)
                    recvd += (uint64_t)cqe->res;
            }
            count++;
        }
        io_uring_cq_advance(&ring, count);
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t us = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000ULL +
                  (uint64_t)(t1.tv_nsec - t0.tv_nsec) / 1000ULL;
    if (elapsed_us_out)
        *elapsed_us_out = us;

    free(tx_buf);
    free(rx_buf);
    close(cli);
    close(acc);
    io_uring_queue_exit(&ring);
    return (recvd == total_bytes) ? 0 : -EIO;
}

/* =========================================================================
 * Milestone 3 / v0.2: Linux 7.x BPF Qdisc (SEC(".struct_ops.link") core7_prio)
 * ========================================================================= */
struct core7_qdisc_handle {
    struct bpf_object *obj;
    struct bpf_link *link;
    int state_map_fd;
};

static int build_qdisc_pin_paths(const char *pin_dir,
                                 char *clean_dir, size_t clean_sz,
                                 char *link_path, size_t link_sz,
                                 char *state_path, size_t state_sz)
{
    if (!pin_dir || pin_dir[0] != '/')
        return -EINVAL;
    size_t len = strlen(pin_dir);
    if (len >= clean_sz)
        return -ENAMETOOLONG;
    memcpy(clean_dir, pin_dir, len + 1);
    while (len > 1 && clean_dir[len - 1] == '/') {
        clean_dir[--len] = '\0';
    }
    if (strcmp(clean_dir, "/") == 0)
        return -EINVAL;
    for (const char *p = clean_dir; *p != '\0'; ) {
        while (*p == '/')
            p++;
        const char *start = p;
        while (*p != '\0' && *p != '/')
            p++;
        if ((p - start) == 2 && start[0] == '.' && start[1] == '.')
            return -EINVAL;
    }
    int n1 = snprintf(link_path, link_sz, "%s/core7_prio_link", clean_dir);
    int n2 = snprintf(state_path, state_sz, "%s/core7_q_state_map", clean_dir);
    if (n1 < 0 || (size_t)n1 >= link_sz || n2 < 0 || (size_t)n2 >= state_sz)
        return -ENAMETOOLONG;
    return 0;
}

static void fill_qdisc_stats(const struct core7_q_state *st,
                             uint64_t *hi_enq, uint64_t *med_enq, uint64_t *lo_enq,
                             uint64_t *hi_drop, uint64_t *med_drop, uint64_t *lo_drop,
                             uint64_t *rate_ns)
{
    if (hi_enq)   *hi_enq   = st->hi_enqueued;
    if (med_enq)  *med_enq  = st->med_enqueued;
    if (lo_enq)   *lo_enq   = st->lo_enqueued;
    if (hi_drop)  *hi_drop  = st->hi_dropped;
    if (med_drop) *med_drop = st->med_dropped;
    if (lo_drop)  *lo_drop  = st->lo_dropped;
    if (rate_ns)  *rate_ns  = st->rate_ns_per_byte;
}

struct core7_qdisc_handle *core7_qdisc_load(const void *obj_buf, size_t obj_len, int verbose)
{
    if (!verbose)
        libbpf_set_print(libbpf_quiet_print);

    struct core7_qdisc_handle *qh = calloc(1, sizeof(*qh));
    if (!qh)
        return NULL;
    qh->state_map_fd = -1;

    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    qh->obj = bpf_object__open_mem(obj_buf, obj_len, &open_opts);
    if (!qh->obj || libbpf_get_error(qh->obj)) {
        fprintf(stderr, "core7_qdisc: open_mem failed: %ld\n", libbpf_get_error(qh->obj));
        qh->obj = NULL;
        free(qh);
        return NULL;
    }

    int err = bpf_object__load(qh->obj);
    if (err) {
        fprintf(stderr, "core7_qdisc: bpf_object__load failed: %d (%s)\n", err, strerror(-err));
        bpf_object__close(qh->obj);
        free(qh);
        return NULL;
    }

    struct bpf_map *ops_map = bpf_object__find_map_by_name(qh->obj, "core7_prio");
    if (!ops_map) {
        fprintf(stderr, "core7_qdisc: struct_ops map 'core7_prio' missing\n");
        bpf_object__close(qh->obj);
        free(qh);
        return NULL;
    }

    qh->link = bpf_map__attach_struct_ops(ops_map);
    if (!qh->link || libbpf_get_error(qh->link)) {
        fprintf(stderr, "core7_qdisc: attach_struct_ops failed: %ld\n", libbpf_get_error(qh->link));
        qh->link = NULL;
        bpf_object__close(qh->obj);
        free(qh);
        return NULL;
    }

    struct bpf_map *st_map = bpf_object__find_map_by_name(qh->obj, "core7_q_state_map");
    if (st_map)
        qh->state_map_fd = bpf_map__fd(st_map);

    return qh;
}

int core7_qdisc_stats(struct core7_qdisc_handle *qh,
                      uint64_t *hi_enq, uint64_t *med_enq, uint64_t *lo_enq,
                      uint64_t *hi_drop, uint64_t *med_drop, uint64_t *lo_drop,
                      uint64_t *rate_ns)
{
    if (!qh || qh->state_map_fd < 0)
        return -EINVAL;
    uint32_t k0 = 0;
    struct core7_q_state st;
    memset(&st, 0, sizeof(st));
    if (bpf_map_lookup_elem(qh->state_map_fd, &k0, &st) != 0)
        return -errno;
    fill_qdisc_stats(&st, hi_enq, med_enq, lo_enq, hi_drop, med_drop, lo_drop, rate_ns);
    return 0;
}

void core7_qdisc_close(struct core7_qdisc_handle *qh)
{
    if (!qh)
        return;
    if (qh->link)
        bpf_link__destroy(qh->link);
    if (qh->obj)
        bpf_object__close(qh->obj);
    free(qh);
}

int core7_qdisc_register_pinned(const void *obj_buf, size_t obj_len,
                                const char *pin_dir, uint64_t rate_ns, int verbose)
{
    if (!obj_buf || obj_len == 0)
        return -EINVAL;
    char clean_dir[256], link_path[320], state_path[320];
    int path_err = build_qdisc_pin_paths(pin_dir, clean_dir, sizeof(clean_dir),
                                         link_path, sizeof(link_path),
                                         state_path, sizeof(state_path));
    if (path_err != 0)
        return path_err;

    if (mkdir(clean_dir, 0700) != 0 && errno != EEXIST)
        return -errno;
    struct statfs sfs;
    if (statfs(clean_dir, &sfs) != 0)
        return -errno;
    if ((unsigned long)sfs.f_type != BPF_FS_MAGIC) {
        fprintf(stderr, "core7_qdisc: %s is not bpffs (magic=%#lx)\n",
                clean_dir, (unsigned long)sfs.f_type);
        return -ENOTSUP;
    }

    if (!verbose)
        libbpf_set_print(libbpf_quiet_print);

    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    struct bpf_object *obj = bpf_object__open_mem(obj_buf, obj_len, &open_opts);
    if (!obj || libbpf_get_error(obj)) {
        long err = obj ? libbpf_get_error(obj) : -ENOMEM;
        fprintf(stderr, "core7_qdisc: open_mem failed: %ld\n", err);
        return (int)err;
    }

    int err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "core7_qdisc: bpf_object__load failed: %d (%s)\n", err, strerror(-err));
        bpf_object__close(obj);
        return err;
    }

    struct bpf_map *ops_map = bpf_object__find_map_by_name(obj, "core7_prio");
    struct bpf_map *st_map = bpf_object__find_map_by_name(obj, "core7_q_state_map");
    if (!ops_map || !st_map) {
        fprintf(stderr, "core7_qdisc: required map missing (core7_prio/core7_q_state_map)\n");
        bpf_object__close(obj);
        return -ENOENT;
    }

    /* Reject directory collisions before attaching or modifying any pin path. */
    struct stat pst;
    if (lstat(link_path, &pst) == 0 && S_ISDIR(pst.st_mode)) {
        bpf_object__close(obj);
        return -EISDIR;
    }
    if (lstat(state_path, &pst) == 0 && S_ISDIR(pst.st_mode)) {
        bpf_object__close(obj);
        return -EISDIR;
    }

    struct bpf_link *link = bpf_map__attach_struct_ops(ops_map);
    if (!link || libbpf_get_error(link)) {
        long lerr = link ? libbpf_get_error(link) : -ENOMEM;
        fprintf(stderr, "core7_qdisc: attach_struct_ops failed: %ld\n", lerr);
        bpf_object__close(obj);
        return (int)lerr;
    }

    uint32_t k0 = 0;
    struct core7_q_state st;
    memset(&st, 0, sizeof(st));
    st.rate_ns_per_byte = rate_ns;
    if (bpf_map_update_elem(bpf_map__fd(st_map), &k0, &st, BPF_ANY) != 0) {
        err = -errno;
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return err;
    }

    /* Replaces stale/unattached pin files only: Linux register_qdisc returns -EEXIST
     * above if another core7_prio struct_ops instance is already live. Try pinning
     * directly first and unlink a conflicting stale file only on -EEXIST. */
    err = bpf_link__pin(link, link_path);
    if (err == -EEXIST) {
        if (unlink(link_path) != 0) {
            err = -errno;
            fprintf(stderr, "core7_qdisc: unlink stale link pin %s failed: %s\n",
                    link_path, strerror(errno));
            bpf_link__destroy(link);
            bpf_object__close(obj);
            return err;
        }
        err = bpf_link__pin(link, link_path);
    }
    if (err) {
        fprintf(stderr, "core7_qdisc: bpf_link__pin(%s) failed: %d (%s)\n",
                link_path, err, strerror(-err));
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return err;
    }
    err = bpf_map__pin(st_map, state_path);
    if (err == -EEXIST) {
        if (unlink(state_path) != 0) {
            err = -errno;
            fprintf(stderr, "core7_qdisc: unlink stale state pin %s failed: %s\n",
                    state_path, strerror(errno));
            unlink(link_path);
            bpf_link__destroy(link);
            bpf_object__close(obj);
            return err;
        }
        err = bpf_map__pin(st_map, state_path);
    }
    if (err) {
        fprintf(stderr, "core7_qdisc: bpf_map__pin(%s) failed: %d (%s)\n",
                state_path, err, strerror(-err));
        unlink(link_path);
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return err;
    }

    /* Closing process FDs leaves the pinned struct_ops link and state map live in bpffs. */
    bpf_link__destroy(link);
    bpf_object__close(obj);
    return 0;
}

int core7_qdisc_unregister_pinned(const char *pin_dir)
{
    char clean_dir[256], link_path[320], state_path[320];
    int path_err = build_qdisc_pin_paths(pin_dir, clean_dir, sizeof(clean_dir),
                                         link_path, sizeof(link_path),
                                         state_path, sizeof(state_path));
    if (path_err != 0)
        return path_err;

    struct statfs sfs;
    if (statfs(clean_dir, &sfs) != 0) {
        if (errno == ENOENT)
            return 0;
        return -errno;
    }
    if ((unsigned long)sfs.f_type != BPF_FS_MAGIC) {
        fprintf(stderr, "core7_qdisc: %s is not bpffs (magic=%#lx)\n",
                clean_dir, (unsigned long)sfs.f_type);
        return -ENOTSUP;
    }

    int first_err = 0;
    if (unlink(link_path) != 0 && errno != ENOENT)
        first_err = -errno;
    if (unlink(state_path) != 0 && errno != ENOENT && first_err == 0)
        first_err = -errno;
    if (rmdir(clean_dir) != 0 && errno != ENOENT && errno != ENOTEMPTY && errno != EBUSY && first_err == 0)
        first_err = -errno;
    return first_err;
}

int core7_qdisc_stats_pinned(const char *pin_dir,
                             uint64_t *hi_enq, uint64_t *med_enq, uint64_t *lo_enq,
                             uint64_t *hi_drop, uint64_t *med_drop, uint64_t *lo_drop,
                             uint64_t *rate_ns)
{
    char clean_dir[256], link_path[320], state_path[320];
    int path_err = build_qdisc_pin_paths(pin_dir, clean_dir, sizeof(clean_dir),
                                         link_path, sizeof(link_path),
                                         state_path, sizeof(state_path));
    if (path_err != 0)
        return path_err;

    int fd = bpf_obj_get(state_path);
    if (fd < 0)
        return -errno;
    uint32_t k0 = 0;
    struct core7_q_state st;
    memset(&st, 0, sizeof(st));
    int rc = bpf_map_lookup_elem(fd, &k0, &st);
    int saved_errno = errno;
    close(fd);
    if (rc != 0)
        return -saved_errno;
    fill_qdisc_stats(&st, hi_enq, med_enq, lo_enq, hi_drop, med_drop, lo_drop, rate_ns);
    return 0;
}

/* =========================================================================
 * Milestone 3: Identical 3-Way TCP Proxy Relay Benchmark
 *   client_thread --TCP--> PROXY (main thread) --TCP--> upstream_thread
 *
 * Modes:
 *   0 = Traditional poll/epoll + recv/send (userspace copy, baseline)
 *   1 = Linux 7.x io_uring (SINGLE_ISSUER + DEFER_TASKRUN + SEND_ZC)
 *   2 = Linux 7.x BPF_MAP_TYPE_SOCKHASH (sk_skb/stream_verdict, 0 userspace copy!)
 *
 * Reports both wall-clock elapsed_us (Gbps) AND exact proxy thread CPU time (us).
 * ========================================================================= */
struct relay_peer_arg {
    int fd;
    uint64_t total_bytes;
    size_t chunk_sz;
    int is_sender;
    int status;
};

static void *relay_peer_thread(void *arg)
{
    struct relay_peer_arg *a = (struct relay_peer_arg *)arg;
    uint8_t *buf = malloc(a->chunk_sz);
    if (!buf) {
        a->status = -ENOMEM;
        return NULL;
    }
    memset(buf, 0xA5, a->chunk_sz);

    uint64_t done = 0;
    while (done < a->total_bytes) {
        size_t want = (a->total_bytes - done < a->chunk_sz)
                          ? (size_t)(a->total_bytes - done)
                          : a->chunk_sz;
        ssize_t n = a->is_sender
                        ? send(a->fd, buf, want, MSG_NOSIGNAL)
                        : recv(a->fd, buf, want, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            a->status = -errno;
            break;
        }
        if (n == 0) {
            a->status = (done == a->total_bytes) ? 0 : -ECONNRESET;
            break;
        }
        done += (uint64_t)n;
    }

    if (a->is_sender)
        shutdown(a->fd, SHUT_WR);
    free(buf);
    return NULL;
}

static int make_connected_tcp_pair(int *out_a, int *out_b)
{
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int cli = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0 || cli < 0) {
        if (srv >= 0) close(srv);
        if (cli >= 0) close(cli);
        return -errno;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(srv, 4) < 0) {
        int e = -errno;
        close(srv); close(cli);
        return e;
    }
    socklen_t alen = sizeof(addr);
    getsockname(srv, (struct sockaddr *)&addr, &alen);
    if (connect(cli, (struct sockaddr *)&addr, alen) < 0) {
        int e = -errno;
        close(srv); close(cli);
        return e;
    }
    int acc = accept(srv, NULL, NULL);
    close(srv);
    if (acc < 0) {
        int e = -errno;
        close(cli);
        return e;
    }
    setsockopt(cli, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(acc, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    *out_a = cli;
    *out_b = acc;
    return 0;
}

static uint64_t ts_diff_us(struct timespec t0, struct timespec t1)
{
    int64_t ns = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000000000LL +
                 (int64_t)(t1.tv_nsec - t0.tv_nsec);
    return ns > 0 ? (uint64_t)(ns / 1000LL) : 0;
}

int core7_bench_proxy_relay(struct core7_bpf_handle *h,
                            int mode,
                            uint32_t total_mb,
                            uint32_t chunk_kb,
                            uint64_t *elapsed_us_out,
                            uint64_t *proxy_cpu_us_out)
{
    int cli_fd = -1, p_in = -1;
    int p_out = -1, up_fd = -1;
    if (make_connected_tcp_pair(&cli_fd, &p_in) < 0)
        return -EIO;
    if (make_connected_tcp_pair(&p_out, &up_fd) < 0) {
        close(cli_fd); close(p_in);
        return -EIO;
    }

    size_t chunk_sz = (size_t)chunk_kb * 1024U;
    uint64_t total_bytes = (uint64_t)total_mb * 1024ULL * 1024ULL;

    struct relay_peer_arg sender_arg = {
        .fd = cli_fd, .total_bytes = total_bytes, .chunk_sz = chunk_sz, .is_sender = 1, .status = 0
    };
    struct relay_peer_arg sink_arg = {
        .fd = up_fd, .total_bytes = total_bytes, .chunk_sz = chunk_sz, .is_sender = 0, .status = 0
    };

    if (mode == 2) {
        /* Splice (p_in <-> p_out) inside kernel SOCKHASH BEFORE traffic starts! */
        int serr = core7_bpf_splice_pair(h, p_in, p_out);
        if (serr < 0) {
            close(cli_fd); close(p_in); close(p_out); close(up_fd);
            return serr;
        }
    }

    struct timespec w0, w1, c0, c1;
    clock_gettime(CLOCK_MONOTONIC, &w0);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c0);

    pthread_t t_send, t_sink;
    pthread_create(&t_sink, NULL, relay_peer_thread, &sink_arg);
    pthread_create(&t_send, NULL, relay_peer_thread, &sender_arg);

    int err = 0;
    if (mode == 0) {
        /* Traditional poll + recv + send (userspace copy) */
        uint8_t *buf = malloc(chunk_sz);
        if (!buf) {
            err = -ENOMEM;
        } else {
            for (;;) {
                ssize_t n = recv(p_in, buf, chunk_sz, 0);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    err = -errno;
                    break;
                }
                if (n == 0)
                    break;
                size_t off = 0;
                while (off < (size_t)n) {
                    ssize_t w = send(p_out, buf + off, (size_t)n - off, MSG_NOSIGNAL);
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        err = -errno;
                        break;
                    }
                    off += (size_t)w;
                }
                if (err) break;
            }
            shutdown(p_out, SHUT_WR);
            free(buf);
        }
    } else if (mode == 1) {
        /* Linux 7.x io_uring (SINGLE_ISSUER + DEFER_TASKRUN + SEND_ZC) double-buffered proxy */
        struct io_uring ring;
        struct io_uring_params params;
        memset(&params, 0, sizeof(params));
        params.flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
        int ret = io_uring_queue_init_params(64, &ring, &params);
        if (ret < 0) {
            memset(&params, 0, sizeof(params));
            ret = io_uring_queue_init_params(64, &ring, &params);
        }
        int one = 1;
        setsockopt(p_out, SOL_SOCKET, SO_ZEROCOPY, &one, sizeof(one));
        uint8_t *bufs[2] = { malloc(chunk_sz), malloc(chunk_sz) };
        if (ret < 0 || !bufs[0] || !bufs[1]) {
            err = -ENOMEM;
        } else {
            int buf_zc_busy[2] = { 0, 0 };
            int send_inflight = 0;
            int eof = 0;
            int recv_inflight = 0;
            size_t pending_len = 0;
            size_t pending_off = 0;
            int pending_buf = -1;

            /* Prime first recv into buf 0 */
            struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
            io_uring_prep_recv(sqe, p_in, bufs[0], chunk_sz, 0);
            io_uring_sqe_set_data64(sqe, 10);
            recv_inflight = 1;

            while (!eof || recv_inflight || pending_buf >= 0 || send_inflight ||
                   buf_zc_busy[0] > 0 || buf_zc_busy[1] > 0) {
                if (!send_inflight && pending_buf >= 0) {
                    struct io_uring_sqe *s = io_uring_get_sqe(&ring);
                    io_uring_prep_send_zc(s, p_out, bufs[pending_buf] + pending_off,
                                          pending_len - pending_off, MSG_NOSIGNAL, 0);
                    io_uring_sqe_set_data64(s, 20 + (uint64_t)pending_buf);
                    send_inflight = 1;
                }
                if (!recv_inflight && !eof) {
                    int free_b = -1;
                    for (int cand = 0; cand < 2; cand++) {
                        if (cand != pending_buf && buf_zc_busy[cand] == 0) {
                            free_b = cand;
                            break;
                        }
                    }
                    if (free_b >= 0) {
                        struct io_uring_sqe *r = io_uring_get_sqe(&ring);
                        io_uring_prep_recv(r, p_in, bufs[free_b], chunk_sz, 0);
                        io_uring_sqe_set_data64(r, 10 + (uint64_t)free_b);
                        recv_inflight = 1;
                    }
                }
                if (io_uring_submit_and_wait(&ring, 1) < 0) {
                    err = -errno;
                    break;
                }
                struct io_uring_cqe *cqe;
                unsigned head, cnt = 0;
                io_uring_for_each_cqe(&ring, head, cqe) {
                    uint64_t tag = io_uring_cqe_get_data64(cqe);
                    if (tag >= 10 && tag < 20) {
                        recv_inflight = 0;
                        if (cqe->res <= 0) {
                            eof = 1;
                        } else {
                            pending_buf = (int)(tag - 10);
                            pending_len = (size_t)cqe->res;
                            pending_off = 0;
                        }
                    } else if (tag >= 20 && tag < 30) {
                        int b = (int)(tag - 20);
                        if (cqe->flags & IORING_CQE_F_NOTIF) {
                            if (buf_zc_busy[b] > 0) buf_zc_busy[b]--;
                        } else {
                            send_inflight = 0;
                            if (cqe->flags & IORING_CQE_F_MORE)
                                buf_zc_busy[b]++;
                            if (cqe->res > 0) {
                                pending_off += (size_t)cqe->res;
                                if (pending_off >= pending_len) {
                                    pending_buf = -1;
                                    pending_len = 0;
                                    pending_off = 0;
                                }
                            } else {
                                err = cqe->res ? cqe->res : -EIO;
                                pending_buf = -1;
                                eof = 1;
                            }
                        }
                    }
                    cnt++;
                }
                io_uring_cq_advance(&ring, cnt);
            }
            shutdown(p_out, SHUT_WR);
            io_uring_queue_exit(&ring);
        }
        free(bufs[0]);
        free(bufs[1]);
    } else if (mode == 2) {
        /* BPF SOCKHASH zero-userspace splice: proxy thread literally sleeps until EOF! */
        pthread_join(t_send, NULL);
        /* Wait until sink receives all bytes (kernel SOCKHASH forwards them directly!) */
        pthread_join(t_sink, NULL);
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c1);
        clock_gettime(CLOCK_MONOTONIC, &w1);
        core7_bpf_unsplice_pair(h, p_in, p_out);
        close(cli_fd); close(p_in); close(p_out); close(up_fd);
        if (elapsed_us_out) *elapsed_us_out = ts_diff_us(w0, w1);
        if (proxy_cpu_us_out) *proxy_cpu_us_out = ts_diff_us(c0, c1);
        return (sender_arg.status == 0 && sink_arg.status == 0) ? 0 : -EIO;
    }

    pthread_join(t_send, NULL);
    pthread_join(t_sink, NULL);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c1);
    clock_gettime(CLOCK_MONOTONIC, &w1);

    close(cli_fd); close(p_in); close(p_out); close(up_fd);
    if (elapsed_us_out) *elapsed_us_out = ts_diff_us(w0, w1);
    if (proxy_cpu_us_out) *proxy_cpu_us_out = ts_diff_us(c0, c1);
    return (err == 0 && sender_arg.status == 0 && sink_arg.status == 0) ? 0 : -EIO;
}

/* =========================================================================
 * Phase 2: Dedicated Single-Issuer io_uring Shard (DEFER_TASKRUN + SEND_ZC)
 * Owned strictly by a single OS reactor thread; registered page-aligned slab.
 * ========================================================================= */
struct core7_uring_cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};

struct core7_uring_shard {
    struct io_uring ring;
    uint8_t *slab;
    size_t slab_bytes;
    struct iovec *iovs;
    uint32_t buf_count;
    uint32_t buf_size;
    uint32_t flags_used;
    int bufs_registered;
    struct io_uring_buf_ring *pbuf_ring;
    uint8_t *pbuf_base; /* Owned by Rust Arc<MmapRegion>; C MUST NOT munmap. */
    uint32_t pbuf_count;
    uint32_t pbuf_size;
    uint16_t pbuf_bgid;
    int pbuf_mask;
};

struct core7_uring_shard *core7_uring_shard_create_v2(uint32_t entries,
                                                      uint32_t send_buf_count,
                                                      uint32_t send_buf_size,
                                                      uint8_t *pbuf_base,
                                                      uint32_t pbuf_count,
                                                      uint32_t pbuf_size,
                                                      uint16_t pbuf_bgid,
                                                      uint32_t *flags_out)
{
    if (entries < 16 || send_buf_count == 0 || send_buf_size == 0)
        return NULL;
    if (!pbuf_base || pbuf_count == 0 || (pbuf_count & (pbuf_count - 1U)) != 0 || pbuf_size == 0)
        return NULL;

    struct core7_uring_shard *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->buf_count = send_buf_count;
    s->buf_size = send_buf_size;
    s->pbuf_base = pbuf_base;
    s->pbuf_count = pbuf_count;
    s->pbuf_size = pbuf_size;
    s->pbuf_bgid = pbuf_bgid;

    s->slab_bytes = (size_t)send_buf_count * (size_t)send_buf_size;
    /* Intentionally skip memset: demand-paged mmap avoids touching unused pages. */
    void *mem = mmap(NULL, s->slab_bytes, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        free(s);
        return NULL;
    }
    s->slab = (uint8_t *)mem;

    s->iovs = calloc(send_buf_count, sizeof(struct iovec));
    if (!s->iovs) {
        munmap(s->slab, s->slab_bytes);
        free(s);
        return NULL;
    }
    for (uint32_t i = 0; i < send_buf_count; i++) {
        s->iovs[i].iov_base = s->slab + (size_t)i * (size_t)send_buf_size;
        s->iovs[i].iov_len = send_buf_size;
    }

    struct io_uring_params params;
    memset(&params, 0, sizeof(params));
    params.flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
    int ret = io_uring_queue_init_params(entries, &s->ring, &params);
    if (ret < 0) {
        memset(&params, 0, sizeof(params));
        ret = io_uring_queue_init_params(entries, &s->ring, &params);
        if (ret < 0) {
            free(s->iovs);
            munmap(s->slab, s->slab_bytes);
            free(s);
            return NULL;
        }
    }
    s->flags_used = params.flags;
    if (flags_out)
        *flags_out = params.flags;

    if (io_uring_register_buffers(&s->ring, s->iovs, send_buf_count) == 0) {
        s->bufs_registered = 1;
    }

    int br_err = 0;
    s->pbuf_ring = io_uring_setup_buf_ring(&s->ring, pbuf_count, pbuf_bgid, 0, &br_err);
    if (!s->pbuf_ring) {
        if (s->bufs_registered)
            io_uring_unregister_buffers(&s->ring);
        io_uring_queue_exit(&s->ring);
        free(s->iovs);
        munmap(s->slab, s->slab_bytes);
        free(s);
        return NULL;
    }
    s->pbuf_mask = io_uring_buf_ring_mask(pbuf_count);
    for (uint32_t i = 0; i < pbuf_count; i++) {
        io_uring_buf_ring_add(s->pbuf_ring,
                              pbuf_base + (size_t)i * (size_t)pbuf_size,
                              pbuf_size,
                              (uint16_t)i,
                              s->pbuf_mask,
                              (int)i);
    }
    io_uring_buf_ring_advance(s->pbuf_ring, (int)pbuf_count);
    return s;
}

void core7_uring_shard_destroy_v2(struct core7_uring_shard *s)
{
    if (!s)
        return;
    if (s->pbuf_ring)
        io_uring_free_buf_ring(&s->ring, s->pbuf_ring, s->pbuf_count, s->pbuf_bgid);
    if (s->bufs_registered)
        io_uring_unregister_buffers(&s->ring);
    io_uring_queue_exit(&s->ring);
    free(s->iovs);
    if (s->slab && s->slab_bytes > 0)
        munmap(s->slab, s->slab_bytes);
    free(s);
}

int core7_uring_pbuf_enabled(struct core7_uring_shard *s)
{
    return (s && s->pbuf_ring) ? 1 : 0;
}

int core7_uring_prep_recv_multishot_pbuf(struct core7_uring_shard *s,
                                         int fd,
                                         uint16_t bgid,
                                         uint64_t user_data)
{
    if (!s || !s->pbuf_ring || fd < 0)
        return -EINVAL;
    struct io_uring_sqe *sqe = io_uring_get_sqe(&s->ring);
    if (!sqe)
        return -EAGAIN;
    io_uring_prep_recv_multishot(sqe, fd, NULL, 0, 0);
    sqe->flags |= IOSQE_BUFFER_SELECT;
    sqe->buf_group = bgid;
    io_uring_sqe_set_data64(sqe, user_data);
    return 0;
}

void core7_uring_pbuf_return(struct core7_uring_shard *s, uint16_t buf_id)
{
    if (!s || !s->pbuf_ring || !s->pbuf_base || buf_id >= s->pbuf_count)
        return;
    io_uring_buf_ring_add(s->pbuf_ring,
                          s->pbuf_base + (size_t)buf_id * (size_t)s->pbuf_size,
                          s->pbuf_size,
                          buf_id,
                          s->pbuf_mask,
                          0);
    io_uring_buf_ring_advance(s->pbuf_ring, 1);
}

uint8_t *core7_uring_pbuf_ptr(struct core7_uring_shard *s, uint16_t buf_id)
{
    if (!s || !s->pbuf_base || buf_id >= s->pbuf_count)
        return NULL;
    return s->pbuf_base + (size_t)buf_id * (size_t)s->pbuf_size;
}

uint8_t *core7_uring_shard_buf_ptr(struct core7_uring_shard *s, uint32_t slot)
{
    if (!s || slot >= s->buf_count)
        return NULL;
    return s->slab + (size_t)slot * (size_t)s->buf_size;
}

uint32_t core7_uring_shard_flags(struct core7_uring_shard *s)
{
    return s ? s->flags_used : 0;
}

int core7_uring_shard_bufs_registered(struct core7_uring_shard *s)
{
    return s ? s->bufs_registered : 0;
}

int core7_uring_set_zerocopy(int fd)
{
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_ZEROCOPY, &one, sizeof(one)) != 0)
        return -errno;
    return 0;
}

int core7_uring_prep_send_zc_fixed(struct core7_uring_shard *s,
                                   int fd,
                                   uint32_t slot,
                                   uint32_t offset,
                                   uint32_t len,
                                   uint64_t user_data)
{
    if (!s || slot >= s->buf_count || (uint64_t)offset + (uint64_t)len > s->buf_size)
        return -EINVAL;
    struct io_uring_sqe *sqe = io_uring_get_sqe(&s->ring);
    if (!sqe)
        return -EAGAIN;
    uint8_t *ptr = s->slab + (size_t)slot * (size_t)s->buf_size + offset;
    if (s->bufs_registered) {
        io_uring_prep_send_zc_fixed(sqe, fd, ptr, len, MSG_NOSIGNAL, 0, slot);
    } else {
        io_uring_prep_send_zc(sqe, fd, ptr, len, MSG_NOSIGNAL, 0);
    }
    io_uring_sqe_set_data64(sqe, user_data);
    return 0;
}

int core7_uring_prep_send(struct core7_uring_shard *s,
                          int fd,
                          uint32_t slot,
                          uint32_t offset,
                          uint32_t len,
                          uint64_t user_data)
{
    if (!s || slot >= s->buf_count || (uint64_t)offset + (uint64_t)len > s->buf_size)
        return -EINVAL;
    struct io_uring_sqe *sqe = io_uring_get_sqe(&s->ring);
    if (!sqe)
        return -EAGAIN;
    uint8_t *ptr = s->slab + (size_t)slot * (size_t)s->buf_size + offset;
    io_uring_prep_send(sqe, fd, ptr, len, MSG_NOSIGNAL);
    io_uring_sqe_set_data64(sqe, user_data);
    return 0;
}

int core7_uring_prep_poll_in(struct core7_uring_shard *s, int fd, uint64_t user_data)
{
    if (!s || fd < 0)
        return -EINVAL;
    struct io_uring_sqe *sqe = io_uring_get_sqe(&s->ring);
    if (!sqe)
        return -EAGAIN;
    io_uring_prep_poll_add(sqe, fd, POLLIN);
    io_uring_sqe_set_data64(sqe, user_data);
    return 0;
}

int core7_uring_prep_cancel(struct core7_uring_shard *s,
                            uint64_t target_user_data,
                            uint64_t cancel_user_data)
{
    if (!s)
        return -EINVAL;
    struct io_uring_sqe *sqe = io_uring_get_sqe(&s->ring);
    if (!sqe)
        return -EAGAIN;
    io_uring_prep_cancel64(sqe, target_user_data, 0);
    io_uring_sqe_set_data64(sqe, cancel_user_data);
    return 0;
}

int core7_uring_submit(struct core7_uring_shard *s)
{
    if (!s)
        return -EINVAL;
    return io_uring_submit(&s->ring);
}

int core7_uring_wait_and_drain(struct core7_uring_shard *s,
                               uint32_t timeout_ms,
                               struct core7_uring_cqe *out,
                               uint32_t max_out)
{
    if (!s || !out || max_out == 0)
        return -EINVAL;
    struct __kernel_timespec ts;
    ts.tv_sec = timeout_ms / 1000U;
    ts.tv_nsec = (long long)(timeout_ms % 1000U) * 1000000LL;
    struct io_uring_cqe *first = NULL;
    int ret = io_uring_submit_and_wait_timeout(&s->ring, &first, 1, &ts, NULL);
    if (ret < 0 && ret != -ETIME && ret != -EINTR)
        return ret;

    struct io_uring_cqe *cqe;
    unsigned head;
    uint32_t n = 0;
    io_uring_for_each_cqe(&s->ring, head, cqe) {
        if (n >= max_out)
            break;
        out[n].user_data = io_uring_cqe_get_data64(cqe);
        out[n].res = cqe->res;
        out[n].flags = cqe->flags;
        n++;
    }
    if (n > 0)
        io_uring_cq_advance(&s->ring, n);
    return (int)n;
}
