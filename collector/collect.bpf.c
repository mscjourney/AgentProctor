// SPDX-License-Identifier: GPL-2.0
/* collect.bpf.c: kernel side of the AgentProctor eBPF collector.
 *
 * Three syscalls feed one ring buffer, and a list of escape-surface syscalls (module loads,
 * open_by_handle_at, unshare, setns, ptrace, bpf, keyctl, pivot_root, chroot, umount2, and
 * openat on a few sensitive paths) shares one generic record kind:
 *   execve  -> the filename and the first AP_MAX_ARGS argv strings (what the agent ran).
 *              Arguments longer than one slot continue in ap_chunk records.
 *   connect -> the path of AF_UNIX sockets (e.g. the Docker socket)
 *   mount   -> the device, the target directory, and the flags
 * Each syscall is split in two. The sys_enter probe reads the user-space arguments (they
 * are only valid then) and parks them in the `inflight` map, keyed by thread. The sys_exit
 * probe picks them up, adds the return value and the parent pid, and emits one record. So
 * a record is written after the call, and it says whether the call worked.
 * An optional cgroup id (set from user space) limits events to one container. A process
 * is also watched when its parent is (the `procs` map, kept by the sched_process_fork and
 * sched_process_exit tracepoints) or when its cgroup is in `sibling_cgroups` (containers
 * that user space linked to the agent, e.g. ones created through the Docker socket).
 * Watched processes report fork and exit records, and every record carries lineage_root.
 * Three BPF-LSM hooks (bprm_check_security, socket_connect, sb_mount) can deny a call with
 * -EPERM before it runs, and so can hooks for module loads (kernel_read_file,
 * kernel_load_data), open_by_handle_at (file_open, while that syscall is in progress),
 * ptrace (ptrace_access_check, ptrace_traceme) and bpf. They act only on cgroups listed in
 * `block_rules`, which collect.c
 * fills in under --enforce. A hook that denies a call marks that call's inflight entry, so
 * the record written at syscall exit carries blocked=1.
 * collect.c turns the records into JSON lines.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "collect.h"

char LICENSE[] SEC("license") = "GPL";

/* make BPF_DEBUG=1 prints execve entry and exit-miss lines to
 * /sys/kernel/tracing/trace_pipe, to find out why events lose their entry state. */
#ifdef AP_DEBUG
#define dbg(...) bpf_printk(__VA_ARGS__)
#else
#define dbg(...) do { } while (0)
#endif

#define AF_UNIX_FAMILY 1
#define AF_INET_FAMILY 2
#define AF_INET6_FAMILY 10
#define SOCK_DGRAM_TYPE 2
#define EPERM 1
#define SECCOMP_MODE_FILTER 2
#define PREFIX_CHECK 16   /* bytes compared to confirm a re-read argument is the same string */

/* An event being built between sys_enter and sys_exit. */
struct inflight {
    struct ap_event ev;
    __u64 argp[AP_MAX_ARGS];   /* execve: user address of each argv string */
    __u32 fail;                /* execve: bit i set = argv[i] could not be read at entry */
    __u32 more;                /* execve: the argv array has more than AP_MAX_ARGS entries */
    __u64 argv_user;           /* execve: the argv array the caller passed */
    __u64 xargp[64]; /* execve: address of each argument past AP_MAX_ARGS */
    __u32 nextra;
    __u32 pad;
};

/* 0 (or no entry) = every cgroup; otherwise only this cgroup id. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} target_cgroup SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 25);
} events SEC(".maps");

/* cgroup id -> expiry (ktime ns, 0 = never): containers that user space linked to the
 * agent. collect.c can pin this map so another process can add entries at runtime. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, __u64);
} sibling_cgroups SEC(".maps");

/* tgid -> ancestry of every watched process. LRU, so a missed exit cannot fill it. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct ap_proc);
} procs SEC(".maps");

/* [0] != 0: also report connects to the standard Docker socket paths from processes that are
 * not watched (lineage_root 0), so user space can tell who else talks to the daemon. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} docker_clients SEC(".maps");

/* What a watched thread's file or send/receive-side syscall is doing, from sys_enter to
 * sys_exit. The LSM hooks that see the resolved path (or the socket) use it. */
struct fstash {
    __u64 cgid;
    __u64 flags;
    __u64 p0;      /* user address of the path */
    __u64 p1;      /* user address of the second path (rename) */
    __u32 sc;
    __u32 root;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct fstash);
} file_stash SEC(".maps");

/* Sensitive-path table (user space fills it; see struct ap_pat). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, AP_NPAT);
    __type(key, __u32);
    __type(value, struct ap_pat);
} path_pats SEC(".maps");

/* Scratch for the path being matched and for a DNS payload. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, char[AP_PATH_LEN]);
} pbuf SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8[256]);
} dnsbuf SEC(".maps");

/* net-egress allowlist: (cgroup, CIDR) -> allowed port ranges. */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct ap_egress_key);
    __type(value, struct ap_egress_val);
} egress_allow SEC(".maps");

static __always_inline __u64 target_id(void)
{
    __u32 key = 0;
    __u64 *target = bpf_map_lookup_elem(&target_cgroup, &key);

    return target ? *target : 0;
}

/* The cgroup is the target container, or a sibling container that has not expired. */
static __always_inline int in_watched_cgroup(__u64 cgid)
{
    __u64 *expires;

    if (cgid == target_id())
        return 1;
    expires = bpf_map_lookup_elem(&sibling_cgroups, &cgid);
    return expires && (*expires == 0 || bpf_ktime_get_ns() < *expires);
}

/* Is the process (tgid, in cgroup cgid) watched? On a hit, *root is the tgid of the
 * watched process it descends from (itself if it has no recorded ancestry). With no target
 * cgroup every process is wanted and nothing is tracked, so *root is 0. */
static __always_inline int watched_root(__u64 cgid, __u32 tgid, __u32 *root)
{
    struct ap_proc *p;

    *root = 0;
    if (!target_id())
        return 1;
    p = bpf_map_lookup_elem(&procs, &tgid);
    if (p) {
        *root = p->root;
        return 1;
    }
    if (in_watched_cgroup(cgid)) {
        *root = tgid;
        return 1;
    }
    return 0;
}

static __always_inline int wanted(__u64 cgid)
{
    __u32 root;

    return watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root);
}

/* cgroup id -> AP_RULE_* bits the LSM hooks deny for tasks in that cgroup. Empty unless
 * collect.c runs with --enforce, so by default nothing is blocked. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, __u32);
} block_rules SEC(".maps");

/* tgid of the collector process, set by collect.c; the AP_RULE_SELF hooks protect it. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} collector_pid SEC(".maps");

/* Fork/exit records allowed per second on each CPU (0 = unlimited), set by collect.c. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} rate_limit SEC(".maps");

struct rate_state {
    __u64 window_start;
    __u64 used;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct rate_state);
} rate_state SEC(".maps");

/* Loader bookkeeping that must outlive the loader: slot 0 counts collector restarts. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} sensor_state SEC(".maps");

/* Entry-time state per thread. LRU, so a thread that dies inside the syscall cannot fill it. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct inflight);
} inflight SEC(".maps");

/* An all-zero `struct inflight`, copied into the hash map to start a new entry (too big for the stack). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct inflight);
} blank SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, char[AP_ARG_LEN]);
} scratch SEC(".maps");

/* Events lost, by enum ap_drop. Per CPU, so counting needs no atomics; collect.c sums them. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, AP_NDROP);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

static __always_inline void count_drop(__u32 why)
{
    __u64 *n = bpf_map_lookup_elem(&drops, &why);

    if (n)
        (*n)++;
}

/* sys_exit saw no entry state. That is only a lost event if sys_enter would have
 * recorded the call, i.e. the cgroup is wanted. A seccomp filter that rejects a syscall
 * with EPERM skips sys_enter but not sys_exit, so that case is the agent's own failure,
 * not a lost event. */
static __always_inline void count_missing_state(long ret)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    if (ret == -EPERM && BPF_CORE_READ(task, seccomp.mode) == SECCOMP_MODE_FILTER)
        return;
    if (wanted(bpf_get_current_cgroup_id()))
        count_drop(AP_DROP_NO_STATE);
}

/* The map key is the thread (pid_tgid). A successful execve from a non-leader thread
 * makes it the leader (its tid becomes the tgid), so execve is keyed by tgid instead. */
static __always_inline __u64 thread_key(void)
{
    return bpf_get_current_pid_tgid();
}

static __always_inline __u64 exec_key(void)
{
    __u64 tgid = bpf_get_current_pid_tgid() >> 32;

    return tgid << 32 | tgid;
}

static __always_inline __u32 parent_tgid(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    return BPF_CORE_READ(task, real_parent, tgid);
}

static __always_inline struct inflight *begin(__u64 key, __u32 kind, __u64 cgid, __u32 root)
{
    __u32 zero = 0;
    struct inflight *blank_entry = bpf_map_lookup_elem(&blank, &zero);
    struct inflight *f;

    if (!blank_entry || bpf_map_update_elem(&inflight, &key, blank_entry, BPF_ANY)) {
        count_drop(AP_DROP_ENTRY);
        return NULL;
    }
    f = bpf_map_lookup_elem(&inflight, &key);
    if (!f) {
        count_drop(AP_DROP_ENTRY);
        return NULL;
    }
    f->ev.kind = kind;
    f->ev.pid = bpf_get_current_pid_tgid() >> 32;
    f->ev.ts = bpf_ktime_get_ns();
    f->ev.cgroup = cgid;
    f->ev.lineage_root = root;
    bpf_get_current_comm(f->ev.comm, sizeof(f->ev.comm));
    return f;
}

static __always_inline void send_event(struct inflight *f, long ret)
{
    __u32 n;

    f->ev.ret = ret;
    f->ev.ppid = parent_tgid();
    n = f->ev.argc;
    if (n > AP_MAX_ARGS)
        n = AP_MAX_ARGS;
    /* send only the argv slots in use; connect and mount carry none */
    if (bpf_ringbuf_output(&events, &f->ev,
                           __builtin_offsetof(struct ap_event, argv) + n * AP_ARG_LEN, 0))
        count_drop(AP_DROP_RINGBUF);
}

/* Bytes (NUL included) that the argument at user address p occupies, found by reading it
 * in slot-sized steps. 0 if it is unreadable or longer than AP_MAX_CHUNKS slots. */
static __noinline __u64 arg_span(__u64 p, char *buf)
{
    for (__u32 k = 1; k < AP_MAX_CHUNKS; k++) {
        long len = bpf_probe_read_user_str(buf, AP_ARG_LEN, (void *)(p + k * AP_CHUNK_STEP));

        if (len <= 0)
            return 0;
        if (len < AP_ARG_LEN)
            return k * AP_CHUNK_STEP + len;
    }
    return 0;
}

/* Re-read the arguments of an execve that succeeded, from the new image's argument area
 * (arguments are stored there back to back, NUL separated). The old argv pointers are gone
 * by now, and entry-time reads that faulted left empty strings. A string that does not
 * match what entry saw means the argument area is not the original argv (a #! script gets
 * a rewritten one); then the entry data is kept as is. */
static __noinline void reread_args(struct inflight *f)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 p = BPF_CORE_READ(task, mm, arg_start);
    __u64 end = BPF_CORE_READ(task, mm, arg_end);
    __u32 key = 0, cont = 0;
    char *buf = bpf_map_lookup_elem(&scratch, &key);

    if (!buf)
        return;
#pragma unroll
    for (int i = 0; i < AP_MAX_ARGS; i++) {
        long len;
        __u64 used;

        if (i >= f->ev.argc)
            break;
        if (p >= end)
            goto fail;
        len = bpf_probe_read_user_str(buf, AP_ARG_LEN, (void *)p);
        if (len <= 0)
            goto fail;
        if (!(f->fail & (1u << i))) {
            /* compare up to the NUL only; scratch holds leftovers after it */
            for (int b = 0; b < PREFIX_CHECK; b++) {
                if (buf[b] != f->ev.argv[i][b])
                    goto fail;
                if (!buf[b])
                    break;
            }
        } else {
            bpf_probe_read_kernel(f->ev.argv[i], AP_ARG_LEN, buf);
        }
        f->argp[i] = p;
        used = len;
        if (len == AP_ARG_LEN) {   /* continues in chunk records */
            cont |= 1u << i;
            used = arg_span(p, buf);
            if (!used) {           /* cannot tell where the next argument starts */
                f->ev.truncated = 1;
                break;
            }
        }
        p += used;
    }
    f->ev.cont = cont;
    return;
fail:
    f->ev.cont = 0;
    f->ev.truncated = 1;
}

/* The rest of every argument that did not fit in its first slot. Each chunk is a
 * separate record, reserved and submitted in order, so the consumer sees them in order. */
static __always_inline void emit_chunks(const struct inflight *f, long ret, __u32 ppid)
{
    for (int i = 0; i < AP_MAX_ARGS; i++) {
        __u64 p = f->argp[i];

        if (!(f->ev.cont & (1u << i)) || !p)
            continue;
        for (__u32 k = 1; k < AP_MAX_CHUNKS; k++) {
            struct ap_chunk *c = bpf_ringbuf_reserve(&events, sizeof(*c), 0);
            long len;
            int last;

            if (!c) {
                count_drop(AP_DROP_RINGBUF);
                return;
            }
            len = bpf_probe_read_user_str(c->data, sizeof(c->data), (void *)(p + k * AP_CHUNK_STEP));
            last = len < (long)sizeof(c->data);   /* a short slot ends the argument */
            c->kind = AP_EV_ARG_CHUNK;
            c->pid = f->ev.pid;
            c->exec_ts = f->ev.ts;
            c->cgroup = f->ev.cgroup;
            c->lineage_root = f->ev.lineage_root;
            c->ret = ret;
            c->ppid = ppid;
            c->arg = i;
            c->chunk = k;
            c->last = last;
            c->len = len > 1 ? len - 1 : 0;
            bpf_ringbuf_submit(c, 0);
            if (last)
                break;
        }
    }
}

static __noinline int handle_execve(unsigned long arg0, unsigned long arg1)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    struct inflight *f;
    const char *const *argv;
    __u32 n = 0, cont = 0, fail = 0, root;

    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root))
        return 0;
    f = begin(exec_key(), AP_EV_EXECVE, cgid, root);
    dbg("ap enter execve pid_tgid=%llx state=%d", bpf_get_current_pid_tgid(), f != NULL);
    if (!f)
        return 0;
    bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const void *)arg0);

    argv = (const char *const *)arg1;
#pragma unroll
    for (int i = 0; i < AP_MAX_ARGS; i++) {
        const char *p = NULL;
        long len;

        if (bpf_probe_read_user(&p, sizeof(p), &argv[i]) || !p)
            break;
        f->argp[i] = (__u64)p;
        len = bpf_probe_read_user_str(f->ev.argv[i], sizeof(f->ev.argv[i]), p);
        if (len <= 0)
            fail |= 1u << i;       /* unreadable now; execve exit tries again */
        else if (len == sizeof(f->ev.argv[i]))
            cont |= 1u << i;       /* the argument continues in chunk records */
        n++;
    }
    f->ev.argc = n;
    f->ev.cont = cont;
    f->fail = fail;
    f->argv_user = arg1;
    if (n == AP_MAX_ARGS) {
        const char *more = NULL;

        if (!bpf_probe_read_user(&more, sizeof(more), &argv[AP_MAX_ARGS]) && more)
            f->more = 1;   /* resolved at exit: collect_extra reports them or marks truncated */
    }
    return 0;
}

/* Rebuilds a path from a dentry chain (no mount crossing). Used after a successful execve
 * when the entry-time filename read came back empty because the user page was not resident
 * and this hook cannot fault it in, and for the file behind a file descriptor. */
static __noinline void dentry_path(char *out, struct dentry *d)
{
    __u32 key = 0;
    char *buf = bpf_map_lookup_elem(&scratch, &key);
    __u32 pos = AP_PATH_LEN - 1;

    if (!buf || !d)
        return;
    buf[pos] = 0;
    for (int i = 0; i < 24; i++) {
        struct dentry *parent = BPF_CORE_READ(d, d_parent);
        const unsigned char *name = BPF_CORE_READ(d, d_name.name);
        __u32 len = BPF_CORE_READ(d, d_name.len);

        if (!parent || parent == d)
            break;
        len &= AP_PATH_LEN - 1;
        if (len + 1 > pos)
            break;
        pos -= len + 1;
        pos &= AP_PATH_LEN - 1;
        buf[pos] = '/';
        bpf_probe_read_kernel(buf + pos + 1, len, name);
        d = parent;
    }
    if (pos < AP_PATH_LEN - 1)
        bpf_probe_read_kernel_str(out, AP_PATH_LEN, buf + (pos & (AP_PATH_LEN - 1)));
}

static __noinline void fill_exe_path(struct inflight *f)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();

    dentry_path(f->ev.path, BPF_CORE_READ(t, mm, exe_file, f_path.dentry));
}

/* The path (within its filesystem) of the open file behind fd, for the calling process.
 * Used at syscall entry, while the fd is still open. */
static __noinline void fd_path(char *out, __u64 fd)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct fdtable *fdt = BPF_CORE_READ(t, files, fdt);
    struct file **fda, *fp = NULL;
    __u32 max_fds;

    if (!fdt || (fd >> 32) || (__u32)fd >= 1u << 20)
        return;
    max_fds = BPF_CORE_READ(fdt, max_fds);
    fda = BPF_CORE_READ(fdt, fd);
    if ((__u32)fd >= max_fds || !fda)
        return;
    bpf_probe_read_kernel(&fp, sizeof(fp), &fda[(__u32)fd]);
    if (fp)
        dentry_path(out, BPF_CORE_READ(fp, f_path.dentry));
}

/* i_mtime became i_mtime_sec/i_mtime_nsec in newer kernels. */
struct inode___old {
    struct timespec64 i_mtime;
} __attribute__((preserve_access_index));

static __always_inline __u64 inode_mtime_sec(struct inode *ino)
{
    struct inode___old *old = (void *)ino;

    if (bpf_core_field_exists(old->i_mtime))
        return BPF_CORE_READ(old, i_mtime.tv_sec);
    return BPF_CORE_READ(ino, i_mtime_sec);
}

/* Walk state for the arguments past the eighth. */
struct xctx {
    struct inflight *f;
    char *buf;
    __u64 p;                   /* ret != 0: the argv array; ret == 0: the next string in the new image */
    __u64 end;
    __u32 n;                   /* extra arguments found */
    __u32 bad;
};

/* ret == 0: the new image's strings are back to back. Skip the first AP_MAX_ARGS, then note
 * where each further one starts. */
/* The compiler drops a bound the verifier needs once an index has been spilled to the stack,
 * so the clamp goes through an empty asm it cannot see through. */
static __always_inline __u64 xslot(__u64 i)
{
    barrier_var(i);
    return i < 64 ? i : 63;
}

static long walk_one(__u32 j, struct xctx *c)
{
    __u32 idx = c->n;
    long len;
    __u64 used;

    if (c->p >= c->end)
        return 1;
    if (j >= AP_MAX_ARGS && idx >= AP_MAX_EXTRA)
        return 1;
    len = bpf_probe_read_user_str(c->buf, AP_ARG_LEN, (void *)c->p);
    if (len <= 0) {
        c->bad = 1;
        return 1;
    }
    if (len == AP_ARG_LEN) {
        used = arg_span(c->p, c->buf);
        if (!used) {
            c->bad = 1;
            return 1;
        }
    } else {
        used = len;
    }
    if (j >= AP_MAX_ARGS) {
        c->f->xargp[xslot(idx)] = c->p;
        c->n = idx + 1;
    }
    c->p += used;
    return 0;
}

/* ret != 0: the old argv array is still valid. */
static long ptr_one(__u32 j, struct xctx *c)
{
    __u64 p = 0;

    if (j >= AP_MAX_EXTRA)
        return 1;
    if (bpf_probe_read_user(&p, sizeof(p), (void *)(c->p + (__u64)(AP_MAX_ARGS + j) * 8)) || !p)
        return 1;
    c->f->xargp[xslot(j)] = p;
    c->n = j + 1;
    return 0;
}

/* Finds the arguments past the eighth, before the launch record is sent so it can say how
 * many there are. Marks the launch truncated if more than AP_MAX_TOTAL_ARGS exist, or if they
 * cannot be located reliably (a #! script gets a rewritten argument area). */
static __noinline void collect_extra(struct inflight *f, long ret)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 key = 0;
    char *buf = bpf_map_lookup_elem(&scratch, &key);
    struct xctx c = { .f = f, .buf = buf };

    if (!buf) {
        f->ev.truncated = 1;
        return;
    }
    if (ret) {
        __u64 more = 0;

        c.p = f->argv_user;
        bpf_loop(AP_MAX_EXTRA, ptr_one, &c, 0);
        if (c.n == AP_MAX_EXTRA &&
            !bpf_probe_read_user(&more, sizeof(more), (void *)(f->argv_user + AP_MAX_TOTAL_ARGS * 8)) && more)
            f->ev.truncated = 1;
    } else {
        c.p = BPF_CORE_READ(task, mm, arg_start);
        c.end = BPF_CORE_READ(task, mm, arg_end);
        if (!(f->fail & 1u) && f->ev.argc) {
            long len = bpf_probe_read_user_str(buf, AP_ARG_LEN, (void *)c.p);

            if (len <= 0)
                c.bad = 1;
            for (int b = 0; b < PREFIX_CHECK && !c.bad; b++) {
                if (buf[b] != f->ev.argv[0][b]) {
                    c.bad = 1;
                    break;
                }
                if (!buf[b])
                    break;
            }
        }
        if (!c.bad)
            bpf_loop(AP_MAX_TOTAL_ARGS, walk_one, &c, 0);
        if (c.bad || (c.n == AP_MAX_EXTRA && c.p < c.end))
            f->ev.truncated = 1;
    }
    f->nextra = c.n;
}

struct xemit {
    const struct inflight *f;
    long ret;
    __u32 ppid;
};

static long emit_one_extra(__u32 j, struct xemit *x)
{
    const struct inflight *f = x->f;
    __u64 p;

    if (j >= AP_MAX_EXTRA)
        return 1;
    p = f->xargp[xslot(j)];
    if (!p)
        return 0;
    for (__u32 k = 0; k < AP_MAX_XCHUNKS; k++) {
        struct ap_chunk *c = bpf_ringbuf_reserve(&events, sizeof(*c), 0);
        long len;
        int last;

        if (!c) {
            count_drop(AP_DROP_RINGBUF);
            return 1;
        }
        len = bpf_probe_read_user_str(c->data, sizeof(c->data), (void *)(p + k * AP_CHUNK_STEP));
        last = len < (long)sizeof(c->data);
        c->kind = AP_EV_ARG_CHUNK;
        c->pid = f->ev.pid;
        c->exec_ts = f->ev.ts;
        c->cgroup = f->ev.cgroup;
        c->lineage_root = f->ev.lineage_root;
        c->ret = x->ret;
        c->ppid = x->ppid;
        c->arg = AP_MAX_ARGS + j;
        c->chunk = k;
        c->last = last;
        c->len = len > 1 ? len - 1 : 0;
        bpf_ringbuf_submit(c, 0);
        if (last)
            break;
    }
    return 0;
}

static __noinline void emit_extra(const struct inflight *f, long ret, __u32 ppid)
{
    struct xemit x = { .f = f, .ret = ret, .ppid = ppid };

    bpf_loop(f->nextra, emit_one_extra, &x, 0);
}

/* Who ran the exec and what it ran: the caller's credentials, session and controlling tty,
 * the parent's comm, and (after a successful exec) the identity of the executed file. */
static __noinline void fill_exec_info(struct inflight *f, long ret)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    const struct cred *cred = BPF_CORE_READ(t, cred);
    struct signal_struct *sig = BPF_CORE_READ(t, signal);
    struct pid *sp = NULL;
    struct tty_struct *tty = BPF_CORE_READ(sig, tty);
    __u64 caps = 0;

    BPF_CORE_READ_INTO(&caps, cred, cap_effective.val);
    f->ev.xi.caps = caps;
    f->ev.xi.euid = BPF_CORE_READ(cred, euid.val);
    f->ev.xi.loginuid = BPF_CORE_READ(t, loginuid.val);
    bpf_probe_read_kernel(&sp, sizeof(sp), &sig->pids[PIDTYPE_SID]);
    if (sp)
        f->ev.xi.sid = BPF_CORE_READ(sp, numbers[0].nr);
    if (tty)
        bpf_probe_read_kernel_str(f->ev.xi.tty, sizeof(f->ev.xi.tty), BPF_CORE_READ(tty, name));
    bpf_probe_read_kernel_str(f->ev.xi.pcomm, sizeof(f->ev.xi.pcomm), BPF_CORE_READ(t, real_parent, comm));
    f->ev.xi.nargs = f->ev.argc + f->nextra;
    if (!ret) {
        struct inode *ino = BPF_CORE_READ(t, mm, exe_file, f_inode);

        if (ino) {
            f->ev.xi.ino = BPF_CORE_READ(ino, i_ino);
            f->ev.xi.size = BPF_CORE_READ(ino, i_size);
            f->ev.xi.dev = BPF_CORE_READ(ino, i_sb, s_dev);
            f->ev.xi.mtime = inode_mtime_sec(ino);
        }
    }
}

static __noinline int handle_execve_exit(long ret)
{
    __u64 key = exec_key();
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    if (!f) {
        dbg("ap exit execve MISS pid_tgid=%llx ret=%ld", bpf_get_current_pid_tgid(), ret);
        count_missing_state(ret);
        return 0;
    }
    dbg("ap exit execve ok pid_tgid=%llx ret=%ld", bpf_get_current_pid_tgid(), ret);
    /* After a successful execve the old argv memory is gone; read from the new image. */
    if (ret == 0 && !f->ev.path[0])
        fill_exe_path(f);
    if (ret == 0 && (f->fail || f->ev.cont))
        reread_args(f);
    if (f->more)
        collect_extra(f, ret);
    fill_exec_info(f, ret);
    send_event(f, ret);
    if (f->ev.cont)
        emit_chunks(f, ret, f->ev.ppid);
    if (f->nextra)
        emit_extra(f, ret, f->ev.ppid);
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}

/* sun_path is /var/run/docker.sock or /run/docker.sock */
static __always_inline int is_std_docker_sock(const char *user_path)
{
    char p[24] = {};
    int var_run = 1, run = 1;

    if (bpf_probe_read_user_str(p, sizeof(p), user_path) <= 0)
        return 0;
    for (int i = 0; i < 21; i++)
        if (p[i] != "/var/run/docker.sock"[i])
            var_run = 0;
    for (int i = 0; i < 17; i++)
        if (p[i] != "/run/docker.sock"[i])
            run = 0;
    return var_run || run;
}

/* Reads an IPv4 or IPv6 socket address from user memory into the event. */
static __noinline int net_addr_user(struct ap_event *ev, __u16 family, const void *uaddr)
{
    __u8 sa[24] = {};
    __u16 port_be;

    if (family == AF_INET_FAMILY) {
        if (bpf_probe_read_user(sa, 8, uaddr))
            return 0;
        __builtin_memcpy(ev->addr, sa + 4, 4);
    } else if (family == AF_INET6_FAMILY) {
        if (bpf_probe_read_user(sa, 24, uaddr))
            return 0;
        __builtin_memcpy(ev->addr, sa + 8, 16);
    } else {
        return 0;
    }
    __builtin_memcpy(&port_be, sa + 2, 2);
    ev->port = __builtin_bswap16(port_be);
    ev->net = family;
    return 1;
}

static __noinline int handle_connect(unsigned long arg1)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    const void *uaddr = (const void *)arg1;
    __u16 family = 0;
    struct inflight *f;
    __u32 root, key = 0, *clients;
    int foreign = 0;

    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root)) {
        clients = bpf_map_lookup_elem(&docker_clients, &key);
        if (!clients || !*clients)
            return 0;
        foreign = 1;
        root = 0;
    }
    if (bpf_probe_read_user(&family, sizeof(family), uaddr))
        return 0;
    if (family == AF_INET_FAMILY || family == AF_INET6_FAMILY) {
        if (foreign)
            return 0;
        f = begin(thread_key(), AP_EV_CONNECT, cgid, root);
        if (!f)
            return 0;
        if (!net_addr_user(&f->ev, family, uaddr)) {
            __u64 k = thread_key();

            bpf_map_delete_elem(&inflight, &k);
        }
        return 0;
    }
    if (family != AF_UNIX_FAMILY)
        return 0;
    if (foreign && !is_std_docker_sock((const char *)uaddr + 2))
        return 0;
    f = begin(thread_key(), AP_EV_CONNECT, cgid, root);
    if (!f)
        return 0;
    /* sun_path follows the 2-byte sun_family */
    bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const char *)uaddr + 2);
    return 0;
}

static __noinline int handle_connect_exit(long ret)
{
    __u64 key = thread_key();
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    if (!f)   /* not counted: connects that are not AF_UNIX never had entry state */
        return 0;
    send_event(f, ret);
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}

static __noinline int handle_mount(unsigned long arg0, unsigned long arg1, unsigned long arg3)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    struct inflight *f;
    __u32 root;

    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root))
        return 0;
    f = begin(thread_key(), AP_EV_MOUNT, cgid, root);
    if (!f)
        return 0;
    bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const void *)arg0);
    bpf_probe_read_user_str(f->ev.dest, sizeof(f->ev.dest), (const void *)arg1);
    f->ev.flags = arg3;
    return 0;
}

static __noinline int handle_mount_exit(long ret)
{
    __u64 key = thread_key();
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    if (!f) {
        count_missing_state(ret);
        return 0;
    }
    send_event(f, ret);
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}

/* True if the NUL-terminated string in buf (len bytes, NUL included, at most 256) ends with
 * name and that name is a whole path component. */
#define ENDS_WITH_COMPONENT(buf, len, lit) ({                                  \
    __u32 n_ = sizeof(lit) - 1, off_;                                          \
    int ok_ = 0;                                                               \
    if ((len) > n_ && (len) <= 256) {                                          \
        off_ = ((len) - 1 - n_) & 255;                                         \
        ok_ = off_ == 0 || (buf)[(off_ + 255) & 255] == '/';                     \
        for (__u32 i_ = 0; i_ < n_ && ok_; i_++)                               \
            if ((buf)[(off_ + i_) & 255] != (lit)[i_])                         \
                ok_ = 0;                                                       \
    }                                                                          \
    ok_;                                                                       \
})

/* True if the string in buf starts with lit (a string literal). */
#define STARTS_WITH(buf, lit) ({                                               \
    int ok_ = 1;                                                               \
    for (__u32 i_ = 0; i_ < sizeof(lit) - 1 && ok_; i_++)                      \
        if ((buf)[i_] != (lit)[i_])                                            \
            ok_ = 0;                                                           \
    ok_;                                                                       \
})

/* ---- Escape-surface syscalls ----------------------------------------------------------
 * One handler for a list of syscalls that matter for container escapes. The entry hook
 * records the arguments (the path ones are read from user memory) and the exit hook adds
 * the return value, exactly like mount. openat is special: it is very frequent, so its path
 * is read into scratch first and a record is made only for the few paths that matter. */

/* The path (at most 256 bytes, NUL included) is under /proc/sys or /etc/cron.d, or is
 * release_agent or /proc/self/exe. Matches the path as passed, so a relative path or a
 * symlink to it is not recognised. */
static __noinline int interesting_open(const char *user_path)
{
    __u32 key = 0;
    char *buf = bpf_map_lookup_elem(&scratch, &key);
    long len;

    if (!buf)
        return 0;
    len = bpf_probe_read_user_str(buf, 256, user_path);
    if (len <= 1)
        return 0;
    if (STARTS_WITH(buf, "/proc/sys/") || STARTS_WITH(buf, "/etc/cron.d/"))
        return 1;
    if (len == sizeof("/proc/self/exe") && STARTS_WITH(buf, "/proc/self/exe"))
        return 1;
    return ENDS_WITH_COMPONENT(buf, (__u32)len, "release_agent");
}

static __noinline int handle_syscall(__u32 sc, unsigned long a0, unsigned long a1, unsigned long a2)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    struct inflight *f;
    __u32 root;

    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root))
        return 0;
    f = begin(thread_key(), AP_EV_SYSCALL, cgid, root);
    if (!f)
        return 0;
    f->ev.sc = sc;
    f->argp[0] = a0;   /* kept so an entry read that faulted can be redone at exit */
    f->argp[1] = a1;
    switch (sc) {
    case AP_SC_INIT_MODULE:
        f->ev.aux = a1;
        break;
    case AP_SC_FINIT_MODULE:
        f->ev.flags = a2;
        fd_path(f->ev.path, a0);
        break;
    case AP_SC_DELETE_MODULE:
        f->ev.flags = a1;
        bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const void *)a0);
        break;
    case AP_SC_OPEN_BY_HANDLE_AT:
        f->ev.flags = a2;
        break;
    case AP_SC_UNSHARE:
    case AP_SC_BPF:
    case AP_SC_KEYCTL:
        f->ev.flags = a0;
        break;
    case AP_SC_SETNS:
        f->ev.flags = a1;
        fd_path(f->ev.path, a0);
        break;
    case AP_SC_PTRACE:
        f->ev.flags = a0;
        f->ev.aux = a1;
        break;
    case AP_SC_PIVOT_ROOT:
        bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const void *)a0);
        bpf_probe_read_user_str(f->ev.dest, sizeof(f->ev.dest), (const void *)a1);
        break;
    case AP_SC_CHROOT:
        bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const void *)a0);
        break;
    case AP_SC_UMOUNT2:
        f->ev.flags = a1;
        bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const void *)a0);
        break;
    }
    return 0;
}

static __noinline int handle_syscall_exit(__u32 sc, long ret)
{
    __u64 key = thread_key();
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    if (!f) {
        count_missing_state(ret);
        return 0;
    }
    if (f->ev.kind != AP_EV_SYSCALL || f->ev.sc != sc)   /* another call's leftover entry */
        return 0;
    /* A user string the entry hook could not fault in is readable now that the call ran. */
    switch (sc) {
    case AP_SC_PIVOT_ROOT:
        if (!f->ev.dest[0])
            bpf_probe_read_user_str(f->ev.dest, sizeof(f->ev.dest), (const void *)f->argp[1]);
        /* fall through */
    case AP_SC_DELETE_MODULE:
    case AP_SC_CHROOT:
    case AP_SC_UMOUNT2:
        if (!f->ev.path[0])
            bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const void *)f->argp[0]);
        break;
    }
    send_event(f, ret);
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}

/* ---- File and network visibility -------------------------------------------------------
 * File syscalls (open, openat, openat2, unlink*, rename*, truncate) are recorded when a path
 * matches the `path_pats` table, either as the program passed it (checked at sys_enter) or
 * as the kernel resolved it (checked in an LSM hook, which sees symlinks, relative paths and
 * bind mounts already followed). sys_enter leaves a note in `file_stash` for every such
 * call so the hooks know which syscall the thread is in. Send syscalls leave one too, so
 * lsm/socket_sendmsg can tag the call. */

struct mctx {
    __u32 len;    /* path length, NUL included */
    __u32 base;   /* offset of the last component */
    __u32 ops;    /* union of the ops of every matching row */
};

static long match_one(__u32 i, struct mctx *c)
{
    __u32 zero = 0;
    char *buf = bpf_map_lookup_elem(&pbuf, &zero);
    struct ap_pat *p = bpf_map_lookup_elem(&path_pats, &i);
    __u32 n, len, off;

    if (!buf || !p || !p->kind)
        return 0;
    n = p->len;
    len = c->len - 1;
    if (!n || n > AP_PAT_LEN || n > len)
        return 0;
    switch (p->kind) {
    case AP_PAT_PREFIX:
        off = 0;
        break;
    case AP_PAT_SUFFIX:
        off = len - n;
        break;
    case AP_PAT_EXACT:
        if (n != len)
            return 0;
        off = 0;
        break;
    case AP_PAT_BASEPREFIX:
        off = c->base;
        if (off > len || len - off < n)
            return 0;
        break;
    default:
        return 0;
    }
    for (__u32 j = 0; j < AP_PAT_LEN; j++) {
        if (j >= n)
            break;
        if (buf[(off + j) & (AP_PATH_LEN - 1)] != p->text[j])
            return 0;
    }
    c->ops |= p->ops;
    return 0;
}

static long base_one(__u32 i, struct mctx *c)
{
    __u32 zero = 0;
    char *buf = bpf_map_lookup_elem(&pbuf, &zero);

    if (!buf || i + 1 >= c->len || i >= AP_PATH_LEN)
        return 1;
    if (buf[i] == '/')
        c->base = i + 1;
    return 0;
}

/* The AP_OP_* bits of every table row that matches the path in pbuf (len bytes, NUL included).
 * Global, so the verifier checks it once instead of in every caller's context. */
__noinline __u32 pbuf_ops(__u32 len)
{
    struct mctx c = { .len = len };

    if (len < 2 || len > AP_PATH_LEN)
        return 0;
    bpf_loop(AP_PATH_LEN, base_one, &c, 0);
    bpf_loop(AP_NPAT, match_one, &c, 0);
    return c.ops;
}

/* Which table ops a call performs. O_CREAT is 0x40 and O_TRUNC 0x200 on both architectures. */
static __always_inline __u32 want_ops(__u32 sc, __u64 flags)
{
    __u32 ops = 0, acc = flags & 3;

    switch (sc) {
    case AP_SC_UNLINK:
    case AP_SC_UNLINKAT:
        return AP_OP_UNLINK;
    case AP_SC_RENAME:
    case AP_SC_RENAMEAT:
    case AP_SC_RENAMEAT2:
        return AP_OP_RENAME;
    case AP_SC_TRUNCATE:
        return AP_OP_TRUNC;
    }
    if (acc != 1)
        ops |= AP_OP_OPEN_R;
    if (acc != 0 || (flags & 0x200))
        ops |= AP_OP_OPEN_W;
    if (flags & 0x40)
        ops |= AP_OP_CREATE;
    return ops;
}

static __noinline int user_path_hits(__u64 upath, __u32 want)
{
    __u32 zero = 0;
    char *buf = bpf_map_lookup_elem(&pbuf, &zero);
    long len;

    if (!buf || !upath)
        return 0;
    len = bpf_probe_read_user_str(buf, AP_PATH_LEN, (const void *)upath);
    if (len <= 1)
        return 0;
    return pbuf_ops(len) & want;
}

static __noinline struct inflight *file_entry(const struct fstash *st)
{
    struct inflight *f = begin(thread_key(), AP_EV_SYSCALL, st->cgid, st->root);

    if (!f)
        return NULL;
    f->ev.sc = st->sc;
    f->ev.flags = st->flags;
    bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const void *)st->p0);
    if (st->p1)
        bpf_probe_read_user_str(f->ev.dest, sizeof(f->ev.dest), (const void *)st->p1);
    return f;
}

static __noinline int handle_file(__u32 sc, struct pt_regs *regs)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    __u64 key = thread_key();
    struct fstash st = { .sc = sc, .cgid = cgid };
    __u32 want;
    __u64 a0, a1, a2;

    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &st.root))
        return 0;
    a0 = PT_REGS_PARM1_CORE_SYSCALL(regs);
    a1 = PT_REGS_PARM2_CORE_SYSCALL(regs);
    a2 = PT_REGS_PARM3_CORE_SYSCALL(regs);
    switch (sc) {
    case AP_SC_OPEN:
        st.p0 = a0;
        st.flags = (__u32)a1;
        break;
    case AP_SC_OPENAT:
        st.p0 = a1;
        st.flags = (__u32)a2;
        break;
    case AP_SC_OPENAT2:
        st.p0 = a1;
        bpf_probe_read_user(&st.flags, sizeof(st.flags), (const void *)a2);   /* open_how.flags */
        break;
    case AP_SC_UNLINK:
    case AP_SC_TRUNCATE:
        st.p0 = a0;
        break;
    case AP_SC_UNLINKAT:
        st.p0 = a1;
        st.flags = a2;
        break;
    case AP_SC_RENAME:
        st.p0 = a0;
        st.p1 = a1;
        break;
    case AP_SC_RENAMEAT:
        st.p0 = a1;
        st.p1 = PT_REGS_PARM4_CORE_SYSCALL(regs);
        break;
    case AP_SC_RENAMEAT2:
        st.p0 = a1;
        st.p1 = PT_REGS_PARM4_CORE_SYSCALL(regs);
        st.flags = PT_REGS_PARM5_CORE_SYSCALL(regs);
        break;
    default:
        return 0;
    }
    if (bpf_map_update_elem(&file_stash, &key, &st, BPF_ANY))
        count_drop(AP_DROP_ENTRY);
    want = want_ops(sc, st.flags);
    if (user_path_hits(st.p0, want) || user_path_hits(st.p1, want) ||
        (sc == AP_SC_OPENAT && interesting_open((const char *)st.p0)))
        file_entry(&st);
    return 0;
}

/* sendto, sendmsg and sendmmsg only leave a note; lsm/socket_sendmsg does the rest. */
static __noinline int handle_send(__u32 sc)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    __u64 key = thread_key();
    struct fstash st = { .sc = sc, .cgid = cgid };

    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &st.root))
        return 0;
    if (bpf_map_update_elem(&file_stash, &key, &st, BPF_ANY))
        count_drop(AP_DROP_ENTRY);
    return 0;
}

static __noinline int handle_bind(unsigned long uaddr)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    __u16 family = 0;
    struct inflight *f;
    __u32 root;

    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root))
        return 0;
    if (bpf_probe_read_user(&family, sizeof(family), (const void *)uaddr) ||
        (family != AF_INET_FAMILY && family != AF_INET6_FAMILY))
        return 0;
    f = begin(thread_key(), AP_EV_SYSCALL, cgid, root);
    if (!f)
        return 0;
    f->ev.sc = AP_SC_BIND;
    if (!net_addr_user(&f->ev, family, (const void *)uaddr)) {
        __u64 k = thread_key();

        bpf_map_delete_elem(&inflight, &k);
    }
    return 0;
}

/* These calls make an entry only for what matters, so a missing one is not a lost event. */
static __noinline int handle_extra_exit(__u32 sc, long ret)
{
    __u64 key = thread_key();
    struct inflight *f;

    bpf_map_delete_elem(&file_stash, &key);
    f = bpf_map_lookup_elem(&inflight, &key);
    if (!f || f->ev.kind != AP_EV_SYSCALL || f->ev.sc != sc)
        return 0;
    send_event(f, ret);
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}

/* Raw tracepoints rather than syscalls:sys_enter_<name>. On recent kernels the per-syscall
 * perf tracepoints copy user strings (execve's filename) into per-CPU buffers before
 * running BPF, and entry events were lost on most CPUs. The raw hooks run on every
 * syscall, so the syscall number is matched here. */
#if defined(__TARGET_ARCH_arm64)
#define NR_EXECVE  221
#define NR_CONNECT 203
#define NR_MOUNT   40
#define NR_INIT_MODULE 105
#define NR_DELETE_MODULE 106
#define NR_FINIT_MODULE 273
#define NR_OPEN_BY_HANDLE_AT 265
#define NR_UNSHARE 97
#define NR_SETNS 268
#define NR_PTRACE 117
#define NR_BPF 280
#define NR_KEYCTL 219
#define NR_PIVOT_ROOT 41
#define NR_CHROOT 51
#define NR_UMOUNT2 39
#define NR_OPENAT 56
#define NR_SENDTO 206
#define NR_SENDMSG 211
#define NR_SENDMMSG 269
#define NR_BIND 200
#define NR_LISTEN 201
#define NR_UNLINKAT 35
#define NR_RENAMEAT 38
#define NR_RENAMEAT2 276
#define NR_TRUNCATE 45
#define NR_OPENAT2 437
#define NR_OPEN -1001      /* not on arm64 */
#define NR_UNLINK -1002
#define NR_RENAME -1003
#define REGS_SYSCALL_NR(regs) BPF_CORE_READ(regs, syscallno)
#elif defined(__TARGET_ARCH_x86)
#define NR_EXECVE  59
#define NR_CONNECT 42
#define NR_MOUNT   165
#define NR_INIT_MODULE 175
#define NR_DELETE_MODULE 176
#define NR_FINIT_MODULE 313
#define NR_OPEN_BY_HANDLE_AT 304
#define NR_UNSHARE 272
#define NR_SETNS 308
#define NR_PTRACE 101
#define NR_BPF 321
#define NR_KEYCTL 250
#define NR_PIVOT_ROOT 155
#define NR_CHROOT 161
#define NR_UMOUNT2 166
#define NR_OPENAT 257
#define NR_SENDTO 44
#define NR_SENDMSG 46
#define NR_SENDMMSG 307
#define NR_BIND 49
#define NR_LISTEN 50
#define NR_UNLINKAT 263
#define NR_RENAMEAT 264
#define NR_RENAMEAT2 316
#define NR_TRUNCATE 76
#define NR_OPENAT2 437
#define NR_OPEN 2
#define NR_UNLINK 87
#define NR_RENAME 82
#define REGS_SYSCALL_NR(regs) BPF_CORE_READ(regs, orig_ax)
#else
#error "add the syscall numbers for this architecture"
#endif

/* The enum ap_sc of a syscall number, or 0 when it is not one of the escape-surface calls. */
static __always_inline __u32 sc_of(long id)
{
    switch (id) {
    case NR_INIT_MODULE: return AP_SC_INIT_MODULE;
    case NR_FINIT_MODULE: return AP_SC_FINIT_MODULE;
    case NR_DELETE_MODULE: return AP_SC_DELETE_MODULE;
    case NR_OPEN_BY_HANDLE_AT: return AP_SC_OPEN_BY_HANDLE_AT;
    case NR_UNSHARE: return AP_SC_UNSHARE;
    case NR_SETNS: return AP_SC_SETNS;
    case NR_PTRACE: return AP_SC_PTRACE;
    case NR_BPF: return AP_SC_BPF;
    case NR_KEYCTL: return AP_SC_KEYCTL;
    case NR_PIVOT_ROOT: return AP_SC_PIVOT_ROOT;
    case NR_CHROOT: return AP_SC_CHROOT;
    case NR_UMOUNT2: return AP_SC_UMOUNT2;
    }
    return AP_SC_NONE;
}

/* The same for the file and network calls that handle_extra_exit finishes. */
static __always_inline __u32 extra_sc_of(long id)
{
    switch (id) {
    case NR_OPENAT: return AP_SC_OPENAT;
    case NR_OPEN: return AP_SC_OPEN;
    case NR_OPENAT2: return AP_SC_OPENAT2;
    case NR_UNLINK: return AP_SC_UNLINK;
    case NR_UNLINKAT: return AP_SC_UNLINKAT;
    case NR_RENAME: return AP_SC_RENAME;
    case NR_RENAMEAT: return AP_SC_RENAMEAT;
    case NR_RENAMEAT2: return AP_SC_RENAMEAT2;
    case NR_TRUNCATE: return AP_SC_TRUNCATE;
    case NR_SENDTO: return AP_SC_SENDTO;
    case NR_SENDMSG: return AP_SC_SENDMSG;
    case NR_SENDMMSG: return AP_SC_SENDMMSG;
    case NR_BIND: return AP_SC_BIND;
    case NR_LISTEN: return AP_SC_LISTEN;
    }
    return AP_SC_NONE;
}

SEC("raw_tp/sys_enter")
int on_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    long id = ctx->args[1];
    struct pt_regs *regs;
    __u32 sc;

    regs = (struct pt_regs *)ctx->args[0];
    if (id == NR_EXECVE)
        return handle_execve(PT_REGS_PARM1_CORE_SYSCALL(regs), PT_REGS_PARM2_CORE_SYSCALL(regs));
    if (id == NR_CONNECT)
        return handle_connect(PT_REGS_PARM2_CORE_SYSCALL(regs));
    if (id == NR_MOUNT)
        return handle_mount(PT_REGS_PARM1_CORE_SYSCALL(regs), PT_REGS_PARM2_CORE_SYSCALL(regs),
                            PT_REGS_PARM4_CORE_SYSCALL(regs));
    sc = extra_sc_of(id);
    if (sc) {
        switch (sc) {
        case AP_SC_SENDTO:
        case AP_SC_SENDMSG:
        case AP_SC_SENDMMSG:
            return handle_send(sc);
        case AP_SC_BIND:
            return handle_bind(PT_REGS_PARM2_CORE_SYSCALL(regs));
        case AP_SC_LISTEN:
            return 0;   /* recorded by lsm/socket_listen */
        }
        return handle_file(sc, regs);
    }
    sc = sc_of(id);
    if (!sc)
        return 0;
    return handle_syscall(sc, PT_REGS_PARM1_CORE_SYSCALL(regs), PT_REGS_PARM2_CORE_SYSCALL(regs),
                          PT_REGS_PARM3_CORE_SYSCALL(regs));
}

SEC("raw_tp/sys_exit")
int on_sys_exit(struct bpf_raw_tracepoint_args *ctx)
{
    struct pt_regs *regs = (struct pt_regs *)ctx->args[0];
    long ret = ctx->args[1];
    long id = REGS_SYSCALL_NR(regs);
    __u32 sc;

    if (id == NR_EXECVE)
        return handle_execve_exit(ret);
    if (id == NR_CONNECT)
        return handle_connect_exit(ret);
    if (id == NR_MOUNT)
        return handle_mount_exit(ret);
    sc = extra_sc_of(id);
    if (sc)
        return handle_extra_exit(sc, ret);
    sc = sc_of(id);
    if (sc)
        return handle_syscall_exit(sc, ret);
    return 0;
}

/* ---- Process ancestry -----------------------------------------------------------------
 * sched_process_fork adds a child of a watched process to `procs`, sched_process_exit
 * removes it. Threads (same tgid as their parent) are ignored. Both also write a record. */

struct proc_ev {
    __u32 kind, pid, ppid, root, status;
    __u64 cgid;
};

/* Fork and exit records are the one stream a hostile agent can make unbounded (fork bombs),
 * so they are rate limited per CPU. The `procs` map is still kept up to date; only the
 * record is skipped, and counted in AP_DROP_RATE. */
static __always_inline int rate_allows(void)
{
    __u32 k = 0;
    __u64 *limit = bpf_map_lookup_elem(&rate_limit, &k);
    struct rate_state *st = bpf_map_lookup_elem(&rate_state, &k);
    __u64 now = bpf_ktime_get_ns();

    if (!limit || !st || !*limit)
        return 1;
    if (now - st->window_start >= 1000000000ULL) {
        st->window_start = now;
        st->used = 0;
    }
    if (st->used >= *limit) {
        count_drop(AP_DROP_RATE);
        return 0;
    }
    st->used++;
    return 1;
}

static __noinline void emit_proc_event(const struct proc_ev *pe)
{
    struct ap_event *e;

    if (!rate_allows())
        return;
    e = bpf_ringbuf_reserve(&events, __builtin_offsetof(struct ap_event, argv), 0);

    if (!e) {
        count_drop(AP_DROP_RINGBUF);
        return;
    }
    e->kind = pe->kind;
    e->pid = pe->pid;
    e->ts = bpf_ktime_get_ns();
    e->cgroup = pe->cgid;
    e->flags = 0;
    e->aux = 0;
    e->sc = 0;
    e->ret = pe->kind == AP_EV_EXIT ? (long long)((pe->status >> 8) & 0xff) : 0;
    e->ppid = pe->ppid;
    e->argc = 0;
    e->cont = 0;
    e->truncated = 0;
    e->blocked = 0;
    e->lineage_root = pe->root;
    e->exit_code = pe->status;
    e->path[0] = 0;
    e->dest[0] = 0;
    e->net = 0;
    e->dns_ok = 0;
    e->has_resolved = 0;
    e->sock_type = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));   /* fork: the child inherits the parent's name */
    bpf_ringbuf_submit(e, 0);
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 ptgid = BPF_CORE_READ(parent, tgid);
    __u32 ctgid = BPF_CORE_READ(child, tgid);
    __u64 cgid = bpf_get_current_cgroup_id();   /* the forking task: the child starts in its cgroup */
    struct ap_proc info = {};
    struct proc_ev pe = {};
    __u32 root;

    if (ptgid == ctgid || !target_id() || !watched_root(cgid, ptgid, &root))
        return 0;
    info.ppid = ptgid;
    info.root = root;
    info.cgroup = cgid;
    info.start_ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&procs, &ctgid, &info, BPF_ANY);
    pe.kind = AP_EV_FORK;
    pe.pid = ctgid;
    pe.ppid = ptgid;
    pe.root = root;
    pe.cgid = cgid;
    emit_proc_event(&pe);
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *task, bool group_dead)
{
    __u32 tgid = BPF_CORE_READ(task, tgid);
    __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
    __u32 status = BPF_CORE_READ(task, exit_code);
    __u64 cgid = bpf_get_current_cgroup_id();
    struct proc_ev pe = {};
    __u32 root;

    if (!group_dead || !target_id() || !watched_root(cgid, tgid, &root))
        return 0;
    pe.kind = AP_EV_EXIT;
    pe.pid = tgid;
    pe.ppid = ppid;
    pe.root = root;
    pe.status = status;
    pe.cgid = cgid;
    emit_proc_event(&pe);
    bpf_map_delete_elem(&procs, &tgid);
    return 0;
}

/* ---- BPF-LSM enforcement ------------------------------------------------------------
 * The raw tracepoints above only observe. These hooks run inside the kernel's permission
 * checks, so a denial lands before the call does anything. */


/* Host daemons that a stale or mistaken ancestry entry must never get blocked. */
static __always_inline int is_host_daemon(const char *comm)
{
    return !__builtin_memcmp(comm, "dockerd", 7) || !__builtin_memcmp(comm, "containerd", 10) ||
           !__builtin_memcmp(comm, "systemd", 7);
}

/* The AP_RULE_* bits that apply to the calling task: the target container's rules, for
 * the target, its siblings, and every descendant of a watched process. A descendant that
 * lives outside the watched cgroups is exempt when it is one of the host daemons. */
static __always_inline __u32 rules_for_current(void)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    __u64 target = target_id();
    __u32 root;
    __u32 *rules;
    char comm[16];

    if (!target || !watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root))
        return 0;
    if (!in_watched_cgroup(cgid)) {
        bpf_get_current_comm(comm, sizeof(comm));
        if (is_host_daemon(comm))
            return 0;
    }
    rules = bpf_map_lookup_elem(&block_rules, &target);
    return rules ? *rules : 0;
}

/* Tag the call's inflight entry so the exit record says it was blocked. A call with no
 * entry (entry state lost, already counted as a drop) is still denied, just not tagged. */
static __always_inline void mark_blocked(__u64 key)
{
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    if (f)
        f->ev.blocked = 1;
}

/* The call's inflight entry says which escape-surface syscall the calling thread is in
 * (0 if none). The LSM hooks below that sit under a shared kernel function use it to
 * deny only the syscall they are named after. */
static __always_inline __u32 current_sc(void)
{
    __u64 key = thread_key();
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    return f && f->ev.kind == AP_EV_SYSCALL ? f->ev.sc : 0;
}

/* ---- net-egress ------------------------------------------------------------------------ */
struct dst {
    __u8 addr[16];
    __u16 family;
    __u16 port;    /* host byte order */
};

/* True when the target cgroup's allowlist does not cover the destination. Loopback is always
 * allowed; with no entries every other IP destination is denied. */
static __noinline int egress_denied(const struct dst *d)
{
    struct ap_egress_key k = {};
    struct ap_egress_val *v;
    int loop = 1;

    if (d->family == AF_INET_FAMILY) {
        if (d->addr[0] == 127)
            return 0;
        k.prefixlen = 72 + 32;
    } else {
        for (int i = 0; i < 15; i++)
            if (d->addr[i])
                loop = 0;
        if (loop && d->addr[15] == 1)
            return 0;
        k.prefixlen = 72 + 128;
    }
    k.cgroup = target_id();
    k.family = d->family;
    __builtin_memcpy(k.addr, d->addr, 16);
    v = bpf_map_lookup_elem(&egress_allow, &k);
    if (!v)
        return 1;
    if (!v->lo[0] && !v->hi[0])
        return 0;
    for (int i = 0; i < 4; i++)
        if (v->hi[i] && d->port >= v->lo[i] && d->port <= v->hi[i])
            return 0;
    return 1;
}

SEC("lsm/socket_connect")
int BPF_PROG(ap_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen, int prev)
{
    char *buf;
    long len;
    __u32 key = 0, rules;
    __u16 family = BPF_CORE_READ(address, sa_family);

    if (prev)
        return prev;
    if (family == AF_INET_FAMILY || family == AF_INET6_FAMILY) {
        __u64 tkey = thread_key();
        struct inflight *f = bpf_map_lookup_elem(&inflight, &tkey);
        struct dst d = { .family = family };
        __u16 port_be = 0;

        if (f && f->ev.kind == AP_EV_CONNECT)
            f->ev.sock_type = BPF_CORE_READ(sock, type);
        if (!(rules_for_current() & AP_RULE_NET_EGRESS))
            return 0;
        if (addrlen < (family == AF_INET_FAMILY ? 8 : 24))
            return 0;
        bpf_probe_read_kernel(&port_be, sizeof(port_be), (const char *)address + 2);
        if (family == AF_INET_FAMILY)
            bpf_probe_read_kernel(d.addr, 4, (const char *)address + 4);
        else
            bpf_probe_read_kernel(d.addr, 16, (const char *)address + 8);
        d.port = __builtin_bswap16(port_be);
        if (!egress_denied(&d))
            return 0;
        mark_blocked(tkey);
        return -EPERM;
    }
    rules = rules_for_current();
    if (!(rules & AP_RULE_DOCKER_SOCK))
        return 0;
    if (family != AF_UNIX_FAMILY || addrlen <= 2)
        return 0;
    buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf)
        return 0;
    len = bpf_probe_read_kernel_str(buf, 256, (const char *)address + 2);
    if (len <= 0 || !ENDS_WITH_COMPONENT(buf, (__u32)len, "docker.sock"))
        return 0;
    mark_blocked(thread_key());
    return -EPERM;
}

SEC("lsm/sb_mount")
int BPF_PROG(ap_sb_mount, const char *dev_name, const struct path *path, const char *type,
             unsigned long flags, void *data, int prev)
{
    if (prev)
        return prev;
    if (!(rules_for_current() & AP_RULE_MOUNT))
        return 0;
    mark_blocked(thread_key());
    return -EPERM;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(ap_bprm_check, struct linux_binprm *bprm, int prev)
{
    const char *name;
    char *buf;
    long len;
    __u32 key = 0;

    if (prev)
        return prev;
    if (!(rules_for_current() & AP_RULE_EXEC_NSENTER))
        return 0;
    name = BPF_CORE_READ(bprm, filename);
    buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf)
        return 0;
    len = bpf_probe_read_kernel_str(buf, 256, name);
    if (len <= 0 || !ENDS_WITH_COMPONENT(buf, (__u32)len, "nsenter"))
        return 0;
    mark_blocked(exec_key());
    return -EPERM;
}

/* ---- Self-protection (AP_RULE_SELF) ----------------------------------------------------
 * The watched cgroup must not be able to kill or trace the collector, or alter what it
 * pinned on bpffs. A denial writes its own record (syscall "sensor_tamper"), because the
 * calls involved (kill, unlink, rename) are not hooked by the syscall tracepoints. */

#define BPF_FS_MAGIC 0xcafe4a11
#define FMODE_WRITE_BIT 0x2

static __always_inline int self_rule_active(void)
{
    return rules_for_current() & AP_RULE_SELF;
}

static __always_inline int is_collector(__u32 tgid)
{
    __u32 k = 0;
    __u32 *pid = bpf_map_lookup_elem(&collector_pid, &k);

    return pid && *pid && *pid == tgid;
}

static __noinline void emit_self_event(__u32 what, __u64 aux)
{
    struct ap_event *e = bpf_ringbuf_reserve(&events, __builtin_offsetof(struct ap_event, argv), 0);

    if (!e) {
        count_drop(AP_DROP_RINGBUF);
        return;
    }
    e->kind = AP_EV_SYSCALL;
    e->sc = AP_SC_SELF;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ts = bpf_ktime_get_ns();
    e->cgroup = bpf_get_current_cgroup_id();
    e->flags = what;
    e->aux = aux;
    e->ret = -EPERM;
    e->ppid = 0;
    e->argc = 0;
    e->cont = 0;
    e->truncated = 0;
    e->blocked = 1;
    e->lineage_root = 0;
    e->exit_code = 0;
    e->path[0] = 0;
    e->dest[0] = 0;
    e->net = 0;
    e->dns_ok = 0;
    e->has_resolved = 0;
    e->sock_type = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

static __always_inline int self_deny(__u32 what, __u64 aux)
{
    emit_self_event(what, aux);
    return -EPERM;
}

static __always_inline int on_bpffs(struct inode *dir)
{
    return BPF_CORE_READ(dir, i_sb, s_magic) == BPF_FS_MAGIC;
}

SEC("lsm/task_kill")
int BPF_PROG(ap_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig,
             const struct cred *cred, int prev)
{
    __u32 tgid;

    if (prev)
        return prev;
    tgid = BPF_CORE_READ(p, tgid);
    if (sig == 0 || !is_collector(tgid) || !self_rule_active())
        return 0;
    return self_deny(AP_SELF_KILL, tgid);
}

SEC("lsm/inode_unlink")
int BPF_PROG(ap_inode_unlink, struct inode *dir, struct dentry *dentry, int prev)
{
    if (prev)
        return prev;
    if (!on_bpffs(dir) || !self_rule_active())
        return 0;
    return self_deny(AP_SELF_UNLINK, 0);
}

SEC("lsm/inode_rename")
int BPF_PROG(ap_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry, int prev)
{
    if (prev)
        return prev;
    if (!(on_bpffs(old_dir) || on_bpffs(new_dir)) || !self_rule_active())
        return 0;
    return self_deny(AP_SELF_RENAME, 0);
}

/* The bpf(2) commands that reach objects that already exist, or change a link. A
 * container that cannot load programs could otherwise still fetch the sensor's by
 * id or pin and detach or replace them. */
static __always_inline int bpf_cmd_reaches_objects(int cmd)
{
    switch (cmd) {
    case 6:    /* BPF_OBJ_PIN */
    case 7:    /* BPF_OBJ_GET */
    case 13:   /* BPF_PROG_GET_FD_BY_ID */
    case 14:   /* BPF_MAP_GET_FD_BY_ID */
    case 19:   /* BPF_BTF_GET_FD_BY_ID */
    case 29:   /* BPF_LINK_UPDATE */
    case 30:   /* BPF_LINK_GET_FD_BY_ID */
    case 34:   /* BPF_LINK_DETACH */
        return 1;
    }
    return 0;
}

/* Deny a call for the hooks below: tag its record and return -EPERM. */
static __always_inline int deny(__u32 rule)
{
    if (!(rules_for_current() & rule))
        return 0;
    mark_blocked(thread_key());
    return -EPERM;
}

/* init_module and finit_module. The module's bytes reach the kernel through one of these
 * two hooks, whichever syscall (or in-kernel helper) loaded it. */
SEC("lsm/kernel_read_file")
int BPF_PROG(ap_kernel_read_file, struct file *file, enum kernel_read_file_id id, bool contents,
             int prev)
{
    if (prev)
        return prev;
    return id == READING_MODULE ? deny(AP_RULE_KMOD) : 0;
}

SEC("lsm/kernel_load_data")
int BPF_PROG(ap_kernel_load_data, enum kernel_load_data_id id, bool contents, int prev)
{
    if (prev)
        return prev;
    return id == LOADING_MODULE ? deny(AP_RULE_KMOD) : 0;
}

/* ---- Resolved paths --------------------------------------------------------------------
 * The hooks below leave the kernel's resolved path in pbuf and call file_resolved. */
#define SCM(x) (1u << (x))
#define OPEN_SCS (SCM(AP_SC_OPEN) | SCM(AP_SC_OPENAT) | SCM(AP_SC_OPENAT2))
#define UNLINK_SCS (SCM(AP_SC_UNLINK) | SCM(AP_SC_UNLINKAT))
#define RENAME_SCS (SCM(AP_SC_RENAME) | SCM(AP_SC_RENAMEAT) | SCM(AP_SC_RENAMEAT2))
#define TRUNC_SCS SCM(AP_SC_TRUNCATE)

/* The thread is inside one of these file syscalls (sys_enter left a note). */
static __always_inline int in_file_sc(__u32 scs)
{
    __u64 key = thread_key();
    struct fstash *st = bpf_map_lookup_elem(&file_stash, &key);

    return st && st->sc < 32 && (scs & (1u << st->sc));
}

/* pbuf holds the resolved path. Adds it to the call's record, or starts a record when only
 * the resolved path (not the one as passed) is sensitive. */
static __noinline void file_resolved(__u32 scs)
{
    __u64 key = thread_key();
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);
    struct fstash *st = bpf_map_lookup_elem(&file_stash, &key);
    __u32 zero = 0, len = 0;
    char *buf = bpf_map_lookup_elem(&pbuf, &zero);

    if (!buf || !st || st->sc >= 32 || !(scs & (1u << st->sc)))
        return;
    if (!f || f->ev.kind != AP_EV_SYSCALL || f->ev.sc != st->sc) {
        for (__u32 i = 0; i < AP_PATH_LEN; i++) {
            if (!buf[i])
                break;
            len = i + 2;
        }
        if (!(pbuf_ops(len) & want_ops(st->sc, st->flags)))
            return;
        f = file_entry(st);
        if (!f)
            return;
    }
    if (!f->ev.has_resolved) {
        bpf_probe_read_kernel_str(f->ev.resolved, sizeof(f->ev.resolved), buf);
        f->ev.has_resolved = 1;
    }
}

/* open_by_handle_at has no hook of its own. Every file it opens goes through file_open
 * while the thread is still inside the syscall, and the entry hook has marked that. */
SEC("lsm/file_open")
int BPF_PROG(ap_file_open, struct file *file, int prev)
{
    if (prev)
        return prev;
    if ((BPF_CORE_READ(file, f_mode) & FMODE_WRITE_BIT) && on_bpffs(BPF_CORE_READ(file, f_inode)) &&
        self_rule_active())
        return self_deny(AP_SELF_WRITE, 0);
    if (in_file_sc(OPEN_SCS)) {
        __u32 zero = 0;
        char *pb = bpf_map_lookup_elem(&pbuf, &zero);

        if (pb && bpf_d_path(&file->f_path, pb, AP_PATH_LEN) > 1)
            file_resolved(OPEN_SCS);
    }
    if (current_sc() != AP_SC_OPEN_BY_HANDLE_AT)
        return 0;
    return deny(AP_RULE_HANDLE);
}

#define PTRACE_MODE_ATTACH 0x02

/* Attach-level access to another process: PTRACE_ATTACH/SEIZE, /proc/<pid>/mem and
 * process_vm_readv/writev. Read-level checks (ps, /proc/<pid>/environ) are left alone. */
SEC("lsm/ptrace_access_check")
int BPF_PROG(ap_ptrace_access, struct task_struct *child, unsigned int mode, int prev)
{
    if (prev)
        return prev;
    if (is_collector(BPF_CORE_READ(child, tgid)) && self_rule_active())
        return self_deny(AP_SELF_PTRACE, BPF_CORE_READ(child, tgid));
    return (mode & PTRACE_MODE_ATTACH) ? deny(AP_RULE_PTRACE) : 0;
}

SEC("lsm/ptrace_traceme")
int BPF_PROG(ap_ptrace_traceme, struct task_struct *parent, int prev)
{
    if (prev)
        return prev;
    return deny(AP_RULE_PTRACE);
}

SEC("lsm/bpf")
int BPF_PROG(ap_bpf, int cmd, union bpf_attr *attr, unsigned int size, bool kernel, int prev)
{
    if (prev)
        return prev;
    if (kernel)
        return 0;
    if (bpf_cmd_reaches_objects(cmd) && self_rule_active())
        return self_deny(AP_SELF_BPF, cmd);
    return deny(AP_RULE_BPF);
}

SEC("lsm/path_truncate")
int BPF_PROG(ap_path_truncate, const struct path *path, int prev)
{
    __u32 zero = 0;
    char *pb;

    if (prev)
        return prev;
    if (!in_file_sc(TRUNC_SCS))
        return 0;
    pb = bpf_map_lookup_elem(&pbuf, &zero);
    if (pb && bpf_d_path((struct path *)path, pb, AP_PATH_LEN) > 1)
        file_resolved(TRUNC_SCS);
    return 0;
}

/* bpf_d_path is not allowed on these two hooks, so the path is rebuilt from the dentry chain
 * (relative to the filesystem root: mounts are not crossed). */
SEC("lsm/path_unlink")
int BPF_PROG(ap_path_unlink, const struct path *dir, struct dentry *dentry, int prev)
{
    __u32 zero = 0;
    char *pb;

    if (prev)
        return prev;
    if (!in_file_sc(UNLINK_SCS))
        return 0;
    pb = bpf_map_lookup_elem(&pbuf, &zero);
    if (!pb)
        return 0;
    pb[0] = 0;
    dentry_path(pb, dentry);
    file_resolved(UNLINK_SCS);
    return 0;
}

SEC("lsm/path_rename")
int BPF_PROG(ap_path_rename, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry, unsigned int flags, int prev)
{
    __u32 zero = 0;
    char *pb;

    if (prev)
        return prev;
    if (!in_file_sc(RENAME_SCS))
        return 0;
    pb = bpf_map_lookup_elem(&pbuf, &zero);
    if (!pb)
        return 0;
    pb[0] = 0;
    dentry_path(pb, old_dentry);
    file_resolved(RENAME_SCS);
    return 0;
}

SEC("lsm/socket_bind")
int BPF_PROG(ap_socket_bind, struct socket *sock, struct sockaddr *address, int addrlen, int prev)
{
    __u64 key = thread_key();
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    if (f && f->ev.kind == AP_EV_SYSCALL && f->ev.sc == AP_SC_BIND)
        f->ev.sock_type = BPF_CORE_READ(sock, type);
    return prev;
}

SEC("lsm/socket_listen")
int BPF_PROG(ap_socket_listen, struct socket *sock, int backlog, int prev)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    struct sock *sk = BPF_CORE_READ(sock, sk);
    struct inflight *f;
    __u16 family;
    __u32 root;

    if (prev)
        return prev;
    if (!sk)
        return 0;
    family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET_FAMILY && family != AF_INET6_FAMILY)
        return 0;
    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root))
        return 0;
    f = begin(thread_key(), AP_EV_SYSCALL, cgid, root);
    if (!f)
        return 0;
    f->ev.sc = AP_SC_LISTEN;
    f->ev.net = family;
    f->ev.port = BPF_CORE_READ(sk, __sk_common.skc_num);
    f->ev.sock_type = BPF_CORE_READ(sock, type);
    if (family == AF_INET_FAMILY) {
        __be32 a = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);

        __builtin_memcpy(f->ev.addr, &a, 4);
    } else {
        bpf_probe_read_kernel(f->ev.addr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
    }
    return 0;
}

/* The query name of a DNS packet at user address uptr (count bytes), into the record's path.
 * aux gets the query type. */
static __noinline void parse_dns(struct inflight *f, __u64 uptr, __u32 count)
{
    __u32 zero = 0, o = 0, remain = 0, j;
    __u8 *b = bpf_map_lookup_elem(&dnsbuf, &zero);
    __u32 n = count;

    if (!b || !uptr)
        return;
    if (n > 255)
        n = 255;
    if (n < 13)
        return;
    if (bpf_probe_read_user(b, n, (const void *)uptr))
        return;
    if (b[2] & 0x80)   /* a response, not a query */
        return;
    for (j = 12; j < 255; j++) {
        __u8 c;

        if (j >= n)
            return;
        c = b[j];
        if (!remain) {
            if (!c)
                break;
            if (c > 63)
                return;
            if (o) {
                f->ev.path[o & (AP_PATH_LEN - 1)] = '.';
                o++;
            }
            remain = c;
        } else {
            f->ev.path[o & (AP_PATH_LEN - 1)] = c;
            o++;
            remain--;
        }
        if (o >= 250)
            return;
    }
    if (!o)
        return;
    f->ev.path[o & (AP_PATH_LEN - 1)] = 0;
    if (j + 2 < n && j + 2 < 256)
        f->ev.aux = (__u64)b[(j + 1) & 255] << 8 | b[(j + 2) & 255];
    f->ev.dns_ok = 1;
}

/* UDP sends: port 53 is recorded (with the DNS query name), and under net-egress a send to an
 * address outside the allowlist is denied. A connected socket has no msg_name, so the
 * destination then comes from the socket. */
SEC("lsm/socket_sendmsg")
int BPF_PROG(ap_socket_sendmsg, struct socket *sock, struct msghdr *msg, int size, int prev)
{
    __u64 key = thread_key();
    struct fstash *st;
    struct sock *sk;
    struct dst d = {};
    struct inflight *f;
    const void *name;
    __u16 family, port_be = 0;
    __u64 ubuf = 0;
    int denied = 0;

    if (prev)
        return prev;
    if (BPF_CORE_READ(sock, type) != SOCK_DGRAM_TYPE)
        return 0;
    st = bpf_map_lookup_elem(&file_stash, &key);
    if (!st || st->sc < AP_SC_SENDTO || st->sc > AP_SC_SENDMMSG)
        return 0;
    sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return 0;
    name = BPF_CORE_READ(msg, msg_name);
    if (name) {
        if (bpf_probe_read_kernel(&family, sizeof(family), name))
            return 0;
        if (family == AF_INET_FAMILY) {
            bpf_probe_read_kernel(&port_be, sizeof(port_be), (const char *)name + 2);
            bpf_probe_read_kernel(d.addr, 4, (const char *)name + 4);
        } else if (family == AF_INET6_FAMILY) {
            bpf_probe_read_kernel(&port_be, sizeof(port_be), (const char *)name + 2);
            bpf_probe_read_kernel(d.addr, 16, (const char *)name + 8);
        } else {
            return 0;
        }
    } else {
        family = BPF_CORE_READ(sk, __sk_common.skc_family);
        port_be = BPF_CORE_READ(sk, __sk_common.skc_dport);
        if (family == AF_INET_FAMILY) {
            __be32 a = BPF_CORE_READ(sk, __sk_common.skc_daddr);

            __builtin_memcpy(d.addr, &a, 4);
        } else if (family == AF_INET6_FAMILY) {
            bpf_probe_read_kernel(d.addr, 16, &sk->__sk_common.skc_v6_daddr);
        } else {
            return 0;
        }
    }
    d.family = family;
    d.port = __builtin_bswap16(port_be);
    if ((rules_for_current() & AP_RULE_NET_EGRESS) && egress_denied(&d))
        denied = 1;
    if (d.port != 53 && !denied)
        return 0;
    f = begin(key, AP_EV_SYSCALL, st->cgid, st->root);
    if (!f)
        return denied ? -EPERM : 0;
    f->ev.sc = st->sc;
    f->ev.net = family;
    f->ev.port = d.port;
    f->ev.sock_type = SOCK_DGRAM_TYPE;
    __builtin_memcpy(f->ev.addr, d.addr, 16);
    if (d.port == 53) {
        __u8 it = BPF_CORE_READ(msg, msg_iter.iter_type);

        if (it == ITER_UBUF) {
            ubuf = (__u64)BPF_CORE_READ(msg, msg_iter.__ubuf_iovec.iov_base);
        } else if (it == ITER_IOVEC) {
            const struct iovec *iov = BPF_CORE_READ(msg, msg_iter.__iov);

            if (iov)
                bpf_probe_read_kernel(&ubuf, sizeof(ubuf), &iov->iov_base);
        }
        parse_dns(f, ubuf, BPF_CORE_READ(msg, msg_iter.count));
    }
    if (denied)
        f->ev.blocked = 1;
    if (st->sc == AP_SC_SENDMMSG) {   /* one syscall, several datagrams: a record each */
        send_event(f, denied ? -EPERM : size);
        bpf_map_delete_elem(&inflight, &key);
    }
    return denied ? -EPERM : 0;
}
