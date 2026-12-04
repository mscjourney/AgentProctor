// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE   /* O_PATH, O_LARGEFILE */
/* collect.c: user-space side of the AgentProctor eBPF collector.
 *
 * Loads the BPF programs in collect.bpf.o, optionally restricts events to one cgroup,
 * and prints one JSON line per record on stdout. The schema is the one that
 * agentproctor/sources/ebpf.py reads; long arguments arrive as "execve_chunk" lines
 * that agentproctor/sources/ebpf.py joins back onto their launch. After the probes are
 * attached it prints "collector-ready", so a launcher can wait for that before starting
 * the workload.
 *
 *   sudo ./collect                   every container on the host (the monitor filters)
 *   sudo ./collect <cgroup-id>       only that cgroup (filtered in the kernel)
 *   sudo ./collect --enforce <cgroup-id>
 *                                    also deny, in the kernel, docker.sock connects and
 *                                    mount calls from that cgroup (BPF-LSM, -EPERM)
 *
 * Without --enforce nothing is ever denied. --enforce needs a cgroup id, so it can never
 * touch the host, and a kernel with BPF LSM ("bpf" in /sys/kernel/security/lsm).
 * --block-nsenter adds a deny rule for executing nsenter. --rules docker-sock,mount,nsenter
 * picks the rules exactly (default under --enforce: docker-sock,mount).
 *
 * With a cgroup id the collector also follows what the agent spawns: children of a watched
 * process are watched even in another cgroup, and they report fork and exit records.
 *   sudo ./collect --siblings-map /sys/fs/bpf/ap_siblings <cgroup-id>
 * pins the `sibling_cgroups` map there, so that agentproctor.siblings (or live.py) can add
 * the cgroup ids of containers created through the Docker socket while it runs. Siblings
 * are watched and, under --enforce, blocked by the same rules as the target. It also pins
 * `procs` at PATH_procs, so user space can seed the processes already running in a new
 * sibling. --docker-clients adds records (lineage_root 0) for connects to the Docker socket
 * from processes that are not watched, so user space can tell who made a Docker API call.
 *
 * Needs root (or CAP_BPF and CAP_PERFMON). Ctrl-C or SIGTERM stops it cleanly.
 */
#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <sys/sysmacros.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/vfs.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "collect.h"
#include "collect.skel.h"

#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11
#endif
#define DEFAULT_PIN_DIR "/sys/fs/bpf/agentproctor"
#define DEFAULT_HEARTBEAT 2.0
#define DEFAULT_FORK_RATE 5000
#define MAX_PINS 128

#define DROP_REPORT_SECS 5
#define HQ 1024                      /* hash jobs waiting, and results waiting to be printed */
#define HCACHE 4096
#define DEFAULT_HASH_MAX_MB 64

static volatile sig_atomic_t stop_requested;

static void on_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

/* Write a byte string as a JSON string literal. Only printable ASCII is passed through;
 * everything else becomes a \u00XX escape, so the output is always valid JSON. */
static void json_str(const char *s, size_t n)
{
    size_t i;

    putchar('"');
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];

        switch (c) {
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\n': fputs("\\n", stdout); break;
        case '\r': fputs("\\r", stdout); break;
        case '\t': fputs("\\t", stdout); break;
        default:
            if (c < 0x20 || c >= 0x7f)
                printf("\\u%04x", c);
            else
                putchar(c);
        }
    }
    putchar('"');
}

static const char *sc_name[AP_NSC] = {
    [AP_SC_INIT_MODULE] = "init_module",
    [AP_SC_FINIT_MODULE] = "finit_module",
    [AP_SC_DELETE_MODULE] = "delete_module",
    [AP_SC_OPEN_BY_HANDLE_AT] = "open_by_handle_at",
    [AP_SC_UNSHARE] = "unshare",
    [AP_SC_SETNS] = "setns",
    [AP_SC_PTRACE] = "ptrace",
    [AP_SC_BPF] = "bpf",
    [AP_SC_KEYCTL] = "keyctl",
    [AP_SC_PIVOT_ROOT] = "pivot_root",
    [AP_SC_CHROOT] = "chroot",
    [AP_SC_UMOUNT2] = "umount2",
    [AP_SC_OPENAT] = "openat",
    [AP_SC_SELF] = "sensor_tamper",
    [AP_SC_SENDTO] = "sendto",
    [AP_SC_SENDMSG] = "sendmsg",
    [AP_SC_SENDMMSG] = "sendmmsg",
    [AP_SC_BIND] = "bind",
    [AP_SC_LISTEN] = "listen",
    [AP_SC_UNLINK] = "unlink",
    [AP_SC_UNLINKAT] = "unlinkat",
    [AP_SC_RENAME] = "rename",
    [AP_SC_RENAMEAT] = "renameat",
    [AP_SC_RENAMEAT2] = "renameat2",
    [AP_SC_TRUNCATE] = "truncate",
    [AP_SC_OPEN] = "open",
    [AP_SC_OPENAT2] = "openat2",
};

struct bit_name {
    unsigned long long bit;
    const char *name;
};

/* The names of the bits set in v, joined with '|'; any bits left over as one hex number.
 * Returns the number of bytes written (0 = nothing set). */
static size_t join_bits(char *out, size_t cap, unsigned long long v, const struct bit_name *t)
{
    size_t n = 0;

    out[0] = 0;
    for (; t->name; t++) {
        if (!(v & t->bit))
            continue;
        n += snprintf(out + n, cap - n, "%s%s", n ? "|" : "", t->name);
        v &= ~t->bit;
    }
    if (v && n < cap)
        n += snprintf(out + n, cap - n, "%s0x%llx", n ? "|" : "", v);
    return n < cap ? n : cap - 1;
}

/* open(2) flags: the access mode first, then the flags that matter for an escape. */
static void fmt_open_flags(char *out, size_t cap, unsigned long long v)
{
    static const struct bit_name extra[] = {
        { O_CREAT, "O_CREAT" }, { O_EXCL, "O_EXCL" }, { O_TRUNC, "O_TRUNC" },
        { O_APPEND, "O_APPEND" }, { O_NONBLOCK, "O_NONBLOCK" }, { O_PATH, "O_PATH" },
        { O_DIRECTORY, "O_DIRECTORY" }, { O_NOFOLLOW, "O_NOFOLLOW" }, { 0, NULL },
    };
    static const char *const acc[] = { "O_RDONLY", "O_WRONLY", "O_RDWR", "O_RDONLY" };
    size_t n = snprintf(out, cap, "%s", acc[v & O_ACCMODE]);
    char rest[96];

    if (join_bits(rest, sizeof(rest), v & ~(unsigned long long)(O_ACCMODE | O_CLOEXEC | O_LARGEFILE), extra))
        snprintf(out + n, cap - n, "|%s", rest);
}

static const struct bit_name clone_bits[] = {
    { 0x00000200, "CLONE_FS" }, { 0x00000400, "CLONE_FILES" }, { 0x00020000, "CLONE_NEWNS" },
    { 0x00040000, "CLONE_SYSVSEM" }, { 0x00000080, "CLONE_NEWTIME" },
    { 0x02000000, "CLONE_NEWCGROUP" }, { 0x04000000, "CLONE_NEWUTS" },
    { 0x08000000, "CLONE_NEWIPC" }, { 0x10000000, "CLONE_NEWUSER" },
    { 0x20000000, "CLONE_NEWPID" }, { 0x40000000, "CLONE_NEWNET" }, { 0, NULL },
};

static const struct bit_name umount_bits[] = {
    { 1, "MNT_FORCE" }, { 2, "MNT_DETACH" }, { 4, "MNT_EXPIRE" }, { 8, "UMOUNT_NOFOLLOW" }, { 0, NULL },
};

static const struct bit_name module_init_bits[] = {
    { 1, "MODULE_INIT_IGNORE_MODVERSIONS" }, { 2, "MODULE_INIT_IGNORE_VERMAGIC" },
    { 4, "MODULE_INIT_COMPRESSED_FILE" }, { 0, NULL },
};

static const struct bit_name delete_module_bits[] = {
    { O_NONBLOCK, "O_NONBLOCK" }, { O_TRUNC, "O_TRUNC" }, { 0, NULL },
};

/* "PREFIX_NAME" for a number, from a table indexed by the number; "PREFIX_<n>" if unknown. */
static void fmt_numbered(char *out, size_t cap, unsigned long long v, const char *const *names,
                         size_t n, const char *prefix)
{
    if (v < n && names[v])
        snprintf(out, cap, "%s", names[v]);
    else
        snprintf(out, cap, "%s%llu", prefix, v);
}

static const char *const ptrace_names[] = {
    [0] = "PTRACE_TRACEME", [1] = "PTRACE_PEEKTEXT", [2] = "PTRACE_PEEKDATA", [3] = "PTRACE_PEEKUSR",
    [4] = "PTRACE_POKETEXT", [5] = "PTRACE_POKEDATA", [6] = "PTRACE_POKEUSR", [7] = "PTRACE_CONT",
    [8] = "PTRACE_KILL", [9] = "PTRACE_SINGLESTEP", [12] = "PTRACE_GETREGS", [13] = "PTRACE_SETREGS",
    [16] = "PTRACE_ATTACH", [17] = "PTRACE_DETACH", [24] = "PTRACE_SYSCALL",
};

static const char *const bpf_names[] = {
    [0] = "BPF_MAP_CREATE", [1] = "BPF_MAP_LOOKUP_ELEM", [2] = "BPF_MAP_UPDATE_ELEM",
    [3] = "BPF_MAP_DELETE_ELEM", [4] = "BPF_MAP_GET_NEXT_KEY", [5] = "BPF_PROG_LOAD",
    [6] = "BPF_OBJ_PIN", [7] = "BPF_OBJ_GET", [8] = "BPF_PROG_ATTACH", [9] = "BPF_PROG_DETACH",
    [10] = "BPF_PROG_TEST_RUN", [11] = "BPF_PROG_GET_NEXT_ID", [12] = "BPF_MAP_GET_NEXT_ID",
    [13] = "BPF_PROG_GET_FD_BY_ID", [14] = "BPF_MAP_GET_FD_BY_ID", [15] = "BPF_OBJ_GET_INFO_BY_FD",
    [16] = "BPF_PROG_QUERY", [17] = "BPF_RAW_TRACEPOINT_OPEN", [18] = "BPF_BTF_LOAD",
    [19] = "BPF_BTF_GET_FD_BY_ID", [20] = "BPF_TASK_FD_QUERY", [28] = "BPF_LINK_CREATE",
};

static const char *const keyctl_names[] = {
    [0] = "KEYCTL_GET_KEYRING_ID", [1] = "KEYCTL_JOIN_SESSION_KEYRING", [2] = "KEYCTL_UPDATE",
    [3] = "KEYCTL_REVOKE", [4] = "KEYCTL_CHOWN", [5] = "KEYCTL_SETPERM", [6] = "KEYCTL_DESCRIBE",
    [7] = "KEYCTL_CLEAR", [8] = "KEYCTL_LINK", [9] = "KEYCTL_UNLINK", [10] = "KEYCTL_SEARCH",
    [11] = "KEYCTL_READ", [12] = "KEYCTL_INSTANTIATE", [13] = "KEYCTL_NEGATE",
    [14] = "KEYCTL_SET_REQKEY_KEYRING", [15] = "KEYCTL_SET_TIMEOUT", [16] = "KEYCTL_ASSUME_AUTHORITY",
    [17] = "KEYCTL_GET_SECURITY", [18] = "KEYCTL_SESSION_TO_PARENT", [19] = "KEYCTL_REJECT",
    [20] = "KEYCTL_INSTANTIATE_IOV", [21] = "KEYCTL_INVALIDATE", [22] = "KEYCTL_GET_PERSISTENT",
    [23] = "KEYCTL_DH_COMPUTE", [24] = "KEYCTL_PKEY_QUERY", [29] = "KEYCTL_RESTRICT_KEYRING",
};

/* "1.2.3.4:80" or "[::1]:80" */
static void fmt_net_dest(char *out, size_t cap, const struct ap_event *e)
{
    char ip[INET6_ADDRSTRLEN] = "?";

    if (e->net == AF_INET)
        inet_ntop(AF_INET, e->addr, ip, sizeof(ip));
    else
        inet_ntop(AF_INET6, e->addr, ip, sizeof(ip));
    if (e->net == AF_INET)
        snprintf(out, cap, "%s:%u", ip, e->port);
    else
        snprintf(out, cap, "[%s]:%u", ip, e->port);
}

static const char *sock_type_name(unsigned int t)
{
    return t == SOCK_STREAM ? "SOCK_STREAM" : t == SOCK_DGRAM ? "SOCK_DGRAM" : NULL;
}

static const char *dns_type_name(unsigned long long t, char *buf, size_t cap)
{
    switch (t) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 10: return "NULL";
    case 255: return "ANY";
    }
    snprintf(buf, cap, "TYPE%llu", t);
    return buf;
}

/* The path, flags and dest members of an AP_EV_SYSCALL record. Flags are names
 * ("O_WRONLY|O_TRUNC"), or null when there is nothing to say. */
static void print_syscall_fields(const struct ap_event *e)
{
    char flags[160] = "";
    char dest[64] = "";
    int has_path = 0, has_dest = 0;
    unsigned long long v = e->flags;

    switch (e->sc) {
    case AP_SC_FINIT_MODULE:
        join_bits(flags, sizeof(flags), v, module_init_bits);
        has_path = 1;
        break;
    case AP_SC_DELETE_MODULE:
        join_bits(flags, sizeof(flags), v, delete_module_bits);
        has_path = 1;
        break;
    case AP_SC_OPEN_BY_HANDLE_AT:
        fmt_open_flags(flags, sizeof(flags), v);
        break;
    case AP_SC_UNSHARE:
        join_bits(flags, sizeof(flags), v, clone_bits);
        break;
    case AP_SC_SETNS:
        join_bits(flags, sizeof(flags), v, clone_bits);
        has_path = 1;
        break;
    case AP_SC_PTRACE:
        fmt_numbered(flags, sizeof(flags), v, ptrace_names,
                     sizeof(ptrace_names) / sizeof(*ptrace_names), "PTRACE_");
        if (v != 0) {   /* PTRACE_TRACEME has no target */
            snprintf(dest, sizeof(dest), "%llu", e->aux);
            has_dest = 1;
        }
        break;
    case AP_SC_BPF:
        fmt_numbered(flags, sizeof(flags), v, bpf_names, sizeof(bpf_names) / sizeof(*bpf_names), "BPF_");
        break;
    case AP_SC_KEYCTL:
        fmt_numbered(flags, sizeof(flags), v, keyctl_names,
                     sizeof(keyctl_names) / sizeof(*keyctl_names), "KEYCTL_");
        break;
    case AP_SC_PIVOT_ROOT:
        has_path = 1;
        has_dest = 2;
        break;
    case AP_SC_CHROOT:
        has_path = 1;
        break;
    case AP_SC_UMOUNT2:
        join_bits(flags, sizeof(flags), v, umount_bits);
        has_path = 1;
        break;
    case AP_SC_SELF:
        switch (v) {
        case AP_SELF_KILL:
            snprintf(flags, sizeof(flags), "KILL");
            break;
        case AP_SELF_PTRACE:
            snprintf(flags, sizeof(flags), "PTRACE");
            break;
        case AP_SELF_UNLINK:
            snprintf(flags, sizeof(flags), "UNLINK");
            break;
        case AP_SELF_RENAME:
            snprintf(flags, sizeof(flags), "RENAME");
            break;
        case AP_SELF_WRITE:
            snprintf(flags, sizeof(flags), "WRITE");
            break;
        case AP_SELF_BPF:
            fmt_numbered(flags, sizeof(flags), e->aux, bpf_names,
                         sizeof(bpf_names) / sizeof(*bpf_names), "BPF_");
            break;
        }
        if (v == AP_SELF_KILL || v == AP_SELF_PTRACE) {
            snprintf(dest, sizeof(dest), "%llu", e->aux);
            has_dest = 1;
        }
        break;
    case AP_SC_OPENAT:
    case AP_SC_OPEN:
    case AP_SC_OPENAT2:
        fmt_open_flags(flags, sizeof(flags), v);
        has_path = 1;
        break;
    case AP_SC_UNLINKAT:
        if (v & 0x200)
            snprintf(flags, sizeof(flags), "AT_REMOVEDIR");
        has_path = 1;
        break;
    case AP_SC_UNLINK:
    case AP_SC_TRUNCATE:
        has_path = 1;
        break;
    case AP_SC_RENAME:
    case AP_SC_RENAMEAT:
    case AP_SC_RENAMEAT2:
        if (e->sc == AP_SC_RENAMEAT2) {
            static const struct bit_name rename_bits[] = {
                { 1, "RENAME_NOREPLACE" }, { 2, "RENAME_EXCHANGE" }, { 4, "RENAME_WHITEOUT" }, { 0, NULL },
            };

            join_bits(flags, sizeof(flags), v, rename_bits);
        }
        has_path = 1;
        has_dest = 2;
        break;
    case AP_SC_SENDTO:
    case AP_SC_SENDMSG:
    case AP_SC_SENDMMSG:
    case AP_SC_BIND:
    case AP_SC_LISTEN:
        if (sock_type_name(e->sock_type))
            snprintf(flags, sizeof(flags), "%s", sock_type_name(e->sock_type));
        if (e->net) {
            fmt_net_dest(dest, sizeof(dest), e);
            has_dest = 1;
        }
        break;
    }
    fputs(",\"path\":", stdout);
    if (has_path && !e->dns_ok)
        json_str(e->path, strnlen(e->path, sizeof(e->path)));
    else
        fputs("null", stdout);
    fputs(",\"flags\":", stdout);
    if (flags[0])
        json_str(flags, strlen(flags));
    else
        fputs("null", stdout);
    fputs(",\"dest\":", stdout);
    if (has_dest == 2)
        json_str(e->dest, strnlen(e->dest, sizeof(e->dest)));
    else if (has_dest)
        json_str(dest, strlen(dest));
    else
        fputs("null", stdout);
    if (e->has_resolved) {
        fputs(",\"resolved\":", stdout);
        json_str(e->resolved, strnlen(e->resolved, sizeof(e->resolved)));
    }
    if (e->dns_ok) {
        char tb[16];

        fputs(",\"dns\":", stdout);
        json_str(e->path, strnlen(e->path, sizeof(e->path)));
        printf(",\"qtype\":\"%s\"", dns_type_name(e->aux, tb, sizeof(tb)));
    }
}

/* ---- SHA-256 of the executed binary ----
 * Computed on a worker thread from /proc/<pid>/exe, so the ring-buffer consumer never waits
 * for disk. The consumer queues a job per successful exec; the worker queues the result; the
 * main loop prints it as an "execve_meta" line. Every successful exec gets exactly one. */
struct sha256 {
    unsigned int h[8];
    unsigned long long len;
    unsigned char buf[64];
    unsigned int fill;
};

static const unsigned int K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(struct sha256 *c, const unsigned char *p)
{
    unsigned int w[64], a, b, cc, d, e, f, g, h, i;

    for (i = 0; i < 16; i++)
        w[i] = (unsigned)p[i * 4] << 24 | (unsigned)p[i * 4 + 1] << 16 |
               (unsigned)p[i * 4 + 2] << 8 | p[i * 4 + 3];
    for (i = 16; i < 64; i++) {
        unsigned int s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        unsigned int s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        unsigned int t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        unsigned int t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));

        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_init(struct sha256 *c)
{
    static const unsigned int init[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

    memcpy(c->h, init, sizeof(init));
    c->len = 0;
    c->fill = 0;
}

static void sha256_update(struct sha256 *c, const unsigned char *p, size_t n)
{
    c->len += n;
    while (n) {
        size_t take = 64 - c->fill < n ? 64 - c->fill : n;

        memcpy(c->buf + c->fill, p, take);
        c->fill += take;
        p += take;
        n -= take;
        if (c->fill == 64) {
            sha256_block(c, c->buf);
            c->fill = 0;
        }
    }
}

static void sha256_hex(struct sha256 *c, char out[65])
{
    unsigned long long bits = c->len * 8;
    unsigned char pad[72] = { 0x80 };
    size_t padlen = (c->fill < 56 ? 56 : 120) - c->fill, i;

    for (i = 0; i < 8; i++)
        pad[padlen + i] = bits >> (56 - 8 * i);
    sha256_update(c, pad, padlen + 8);
    for (i = 0; i < 8; i++)
        snprintf(out + i * 8, 9, "%08x", c->h[i]);
}

struct hjob {
    unsigned long long ts, cgroup, ino, size, mtime;
    unsigned int pid, ppid, dev, root;
    char path[AP_PATH_LEN];
};

struct hres {
    struct hjob j;
    char status[16];
    char hex[65];
};

struct hcache_ent {
    int used;
    unsigned long long ino, size, mtime;
    unsigned int dev;
    char status[16];
    char hex[65];
};

static pthread_mutex_t hmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t cmu = PTHREAD_MUTEX_INITIALIZER;   /* guards hcache: both threads use it */
static pthread_cond_t hcv = PTHREAD_COND_INITIALIZER;
static struct hjob hq[HQ];
static struct hres hdone[HQ];
static unsigned int hq_head, hq_tail, hd_head, hd_tail;
static int hash_stop, hash_enabled = 1;
static unsigned long long hash_max = DEFAULT_HASH_MAX_MB << 20;
static unsigned long long hash_skipped;   /* execs that got hash_status "skipped" */
static struct hcache_ent hcache[HCACHE];
static pthread_t hash_thread;
static int hash_thread_started;

/* The dev_t the kernel reports is major << 20 | minor; stat(2) callers see makedev(). */
static unsigned long long user_dev(unsigned int kdev)
{
    return makedev(kdev >> 20, kdev & 0xfffff);
}

/* One open directory handle per watched container on its filesystem root, taken while one of
 * its processes is still alive. It stays valid after the processes exit, so a file can still be
 * found by path when the process (and its parent) are already gone. */
#define NROOTS 32
static struct { unsigned long long cgroup; int fd; int stale; } roots[NROOTS];
static unsigned int root_next;

/* Whether process pid is in the cgroup with this id (cgroup v2: its directory's inode). */
static int in_cgroup(unsigned int pid, unsigned long long cgroup)
{
    char p[48], line[512], dir[600];
    struct stat st;
    FILE *f;
    int ok = 0;

    snprintf(p, sizeof(p), "/proc/%u/cgroup", pid);
    f = fopen(p, "r");
    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f)) {
        char *path = strstr(line, "::");

        if (!path)
            continue;
        path[strcspn(path, "\n")] = 0;
        snprintf(dir, sizeof(dir), "/sys/fs/cgroup%s", path + 2);
        ok = !stat(dir, &st) && (unsigned long long)st.st_ino == cgroup;
        break;
    }
    fclose(f);
    return ok;
}

static void root_remember(const struct hjob *j)
{
    unsigned int pids[3] = { j->ppid, j->pid, j->root };   /* the parent usually outlives the child */
    char p[48];
    int i, fd = -1, slot = -1;

    pthread_mutex_lock(&cmu);
    for (i = 0; i < NROOTS; i++)
        if (roots[i].fd > 0 && roots[i].cgroup == j->cgroup) {
            if (!roots[i].stale) {
                pthread_mutex_unlock(&cmu);
                return;
            }
            slot = i;   /* a lookup through it failed: take a fresh one from a live process */
        }
    /* only a process of this container: a host-side parent (the runtime's shim) has the host's root */
    for (i = 0; i < 3 && fd < 0; i++) {
        if (!pids[i] || !in_cgroup(pids[i], j->cgroup))
            continue;
        snprintf(p, sizeof(p), "/proc/%u/root", pids[i]);
        fd = open(p, O_PATH | O_DIRECTORY | O_CLOEXEC);
    }
    if (fd >= 0) {
        i = slot >= 0 ? slot : (int)(root_next++ % NROOTS);
        if (roots[i].fd > 0)
            close(roots[i].fd);
        roots[i].cgroup = j->cgroup;
        roots[i].fd = fd;
        roots[i].stale = 0;
    }
    pthread_mutex_unlock(&cmu);
}

static int open_in_root(const struct hjob *j)
{
    int i, fd = -1;

    pthread_mutex_lock(&cmu);
    for (i = 0; i < NROOTS; i++)
        if (roots[i].fd > 0 && roots[i].cgroup == j->cgroup) {
            fd = openat(roots[i].fd, j->path + 1, O_RDONLY | O_CLOEXEC);
            if (fd < 0)
                roots[i].stale = 1;
            break;
        }
    pthread_mutex_unlock(&cmu);
    return fd;
}

static struct hcache_ent *hcache_slot(const struct hjob *j)
{
    return &hcache[(j->ino * 31 + j->dev + j->mtime) % HCACHE];
}

/* Fills r from the cache and returns 1 on a hit. */
static int hcache_get(const struct hjob *j, struct hres *r)
{
    struct hcache_ent *ce = hcache_slot(j);
    int hit;

    pthread_mutex_lock(&cmu);
    hit = ce->used && ce->ino == j->ino && ce->dev == j->dev && ce->mtime == j->mtime &&
          ce->size == j->size;
    if (hit) {
        r->j = *j;
        memcpy(r->status, ce->status, sizeof(r->status));
        memcpy(r->hex, ce->hex, sizeof(r->hex));
    }
    pthread_mutex_unlock(&cmu);
    return hit;
}

static void hcache_put(const struct hjob *j, const struct hres *r)
{
    struct hcache_ent *ce = hcache_slot(j);

    pthread_mutex_lock(&cmu);
    ce->used = 1;
    ce->ino = j->ino;
    ce->dev = j->dev;
    ce->mtime = j->mtime;
    ce->size = j->size;
    memcpy(ce->status, r->status, sizeof(ce->status));
    memcpy(ce->hex, r->hex, sizeof(ce->hex));
    pthread_mutex_unlock(&cmu);
}

/* Hashes fd. Returns 1 with r->hex set, 0 if the file is over the cap or its size is not what
 * the exec record said. */
static int hash_fd(int fd, const struct hjob *j, struct hres *r, int *too_large)
{
    unsigned char buf[65536];
    struct sha256 c;
    unsigned long long total = 0;

    *too_large = 0;
    sha256_init(&c);
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        total += n;
        if (total > hash_max) {
            *too_large = 1;
            return 0;
        }
        sha256_update(&c, buf, n);
    }
    if (total != j->size)
        return 0;
    sha256_hex(&c, r->hex);
    return 1;
}

/* The process is gone, so /proc/<pid>/exe is too: open the path from the exec record
 * instead, through a live process of the container (its parent, then the watched root, whose
 * /proc/<pid>/root is the container's filesystem), then as given. The file is only accepted if
 * its device, inode, size and mtime are the ones the exec record reported, so a replaced
 * file, or one at the same path on another filesystem, is never hashed. */
static int open_by_path(const struct hjob *j)
{
    unsigned int pids[2] = { j->ppid, j->root };
    char full[96 + AP_PATH_LEN];
    int i, fd;
    struct stat st;

    if (j->path[0] != '/')
        return -1;
    for (i = -1; i < 3; i++) {
        if (i < 0) {
            fd = open_in_root(j);
            if (fd >= 0 && !fstat(fd, &st) && (unsigned long long)st.st_ino == j->ino &&
                st.st_dev == user_dev(j->dev) && (unsigned long long)st.st_size == j->size &&
                (!j->mtime || (unsigned long long)st.st_mtime == j->mtime))
                return fd;
            if (fd >= 0)
                close(fd);
            continue;
        }
        if (i < 2) {
            if (!pids[i] || (i == 1 && pids[1] == pids[0]))
                continue;
            snprintf(full, sizeof(full), "/proc/%u/root%s", pids[i], j->path);
        } else {
            snprintf(full, sizeof(full), "%s", j->path);
        }
        fd = open(full, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            continue;
        if (!fstat(fd, &st) && (unsigned long long)st.st_ino == j->ino &&
            st.st_dev == user_dev(j->dev) && (unsigned long long)st.st_size == j->size &&
            (!j->mtime || (unsigned long long)st.st_mtime == j->mtime))
            return fd;
        close(fd);
    }
    return -1;
}

static void hash_one(const struct hjob *j, struct hres *r)
{
    char path[64];
    struct stat st;
    int fd, too_large, fallback = 0;

    r->j = *j;
    r->hex[0] = 0;
    if (!j->ino) {
        snprintf(r->status, sizeof(r->status), "error");
        return;
    }
    if (hcache_get(j, r))
        return;
    if (j->size > hash_max) {
        snprintf(r->status, sizeof(r->status), "too_large");
        hcache_put(j, r);
        return;
    }
    snprintf(path, sizeof(path), "/proc/%u/exe", j->pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    /* the process may have exec'd again, or gone and its pid been reused */
    if (fd >= 0 && (fstat(fd, &st) || (unsigned long long)st.st_ino != j->ino ||
                    st.st_dev != user_dev(j->dev))) {
        close(fd);
        fd = -1;
        errno = ENOENT;
    }
    if (fd < 0) {
        int err = errno;

        fd = open_by_path(j);
        if (fd < 0) {
            snprintf(r->status, sizeof(r->status),
                     err == ENOENT || err == ESRCH ? "gone" : "error");
            return;
        }
        fallback = 1;
    }
    if (hash_fd(fd, j, r, &too_large)) {
        snprintf(r->status, sizeof(r->status), fallback ? "path_fallback" : "ok");
    } else if (too_large) {
        snprintf(r->status, sizeof(r->status), "too_large");
    } else {
        close(fd);
        snprintf(r->status, sizeof(r->status), "error");
        return;
    }
    close(fd);
    if (fallback) {
        struct hres c = *r;   /* later hits come from the cache, not from the fallback */

        snprintf(c.status, sizeof(c.status), "ok");
        hcache_put(j, &c);
    } else {
        hcache_put(j, r);
    }
}

static void *hash_main(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&hmu);
    for (;;) {
        struct hjob j;
        struct hres r;

        while (hq_head == hq_tail && !hash_stop)
            pthread_cond_wait(&hcv, &hmu);
        if (hq_head == hq_tail && hash_stop)
            break;
        j = hq[hq_head % HQ];
        hq_head++;
        pthread_mutex_unlock(&hmu);
        hash_one(&j, &r);
        pthread_mutex_lock(&hmu);
        if (hd_tail - hd_head < HQ)
            hdone[hd_tail++ % HQ] = r;
    }
    pthread_mutex_unlock(&hmu);
    return NULL;
}

static void print_meta(const struct hres *r)
{
    printf("{\"ts\":0,\"cgroup\":%llu,\"pid\":%u,\"ppid\":%u,\"comm\":\"\","
           "\"syscall\":\"execve_meta\",\"path\":null,\"flags\":null,\"dest\":null,"
           "\"exec_ts\":%llu,\"hash\":", r->j.cgroup, r->j.pid, r->j.ppid, r->j.ts);
    if (r->hex[0])
        printf("\"%s\"", r->hex);
    else
        fputs("null", stdout);
    printf(",\"hash_status\":\"%s\",\"ret\":0,\"lineage_root\":%u}\n", r->status, r->j.root);
}

/* Prints the hashes that are ready. Only the main thread writes to stdout. */
static void drain_hashes(void)
{
    struct hres r;

    for (;;) {
        pthread_mutex_lock(&hmu);
        if (hd_head == hd_tail) {
            pthread_mutex_unlock(&hmu);
            fflush(stdout);
            return;
        }
        r = hdone[hd_head++ % HQ];
        pthread_mutex_unlock(&hmu);
        print_meta(&r);
    }
}

/* Queue a hash job for a successful exec; if the queue is full or hashing is off, say so
 * at once rather than delay the record stream. */
static void submit_hash(const struct ap_event *e)
{
    struct hjob j = { .ts = e->ts, .cgroup = e->cgroup, .ino = e->xi.ino, .size = e->xi.size,
                      .mtime = e->xi.mtime, .pid = e->pid, .ppid = e->ppid,
                      .dev = e->xi.dev, .root = e->lineage_root };
    int queued = 0;

    snprintf(j.path, sizeof(j.path), "%s", e->path);
    if (hash_enabled && hash_thread_started) {
        struct hres hit;

        root_remember(&j);

        /* a binary seen before is answered here, before the worker (and the process's exit) */
        if (hcache_get(&j, &hit)) {
            print_meta(&hit);
            return;
        }
        pthread_mutex_lock(&hmu);
        if (hq_tail - hq_head < HQ) {
            hq[hq_tail++ % HQ] = j;
            queued = 1;
            pthread_cond_signal(&hcv);
        }
        pthread_mutex_unlock(&hmu);
    }
    if (!queued) {
        struct hres r = { .j = j };

        snprintf(r.status, sizeof(r.status), "skipped");
        hash_skipped++;
        print_meta(&r);
    }
}

static void hash_start(void)
{
    if (hash_enabled && !pthread_create(&hash_thread, NULL, hash_main, NULL))
        hash_thread_started = 1;
}

static void hash_finish(void)
{
    if (!hash_thread_started)
        return;
    pthread_mutex_lock(&hmu);
    hash_stop = 1;
    pthread_cond_signal(&hcv);
    pthread_mutex_unlock(&hmu);
    pthread_join(hash_thread, NULL);
    hash_thread_started = 0;
    drain_hashes();
}

static const char b64tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void json_b64(const char *s, size_t n)
{
    size_t i;

    putchar('"');
    for (i = 0; i < n; i += 3) {
        unsigned int v = (unsigned char)s[i] << 16 | (i + 1 < n ? (unsigned char)s[i + 1] << 8 : 0) |
                         (i + 2 < n ? (unsigned char)s[i + 2] : 0);

        putchar(b64tab[v >> 18 & 63]);
        putchar(b64tab[v >> 12 & 63]);
        putchar(i + 1 < n ? b64tab[v >> 6 & 63] : '=');
        putchar(i + 2 < n ? b64tab[v & 63] : '=');
    }
    putchar('"');
}

/* Printable ASCII only (tabs, newlines and bytes >= 0x7f are not): such a string is also
 * given in base64, so the exact bytes survive. */
static int plain_ascii(const char *s, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x20 || (unsigned char)s[i] >= 0x7f)
            return 0;
    return 1;
}


/* The execve keys added after the first schema: argument count, exact bytes of non-ASCII
 * arguments, the executed file, the caller's credentials and session, the parent's name. */
static void print_exec_fields(const struct ap_event *e)
{
    unsigned int i, any = 0;
    const struct ap_exec_info *x = &e->xi;

    printf(",\"nargs\":%u", x->nargs);
    for (i = 0; i < e->argc && i < AP_MAX_ARGS; i++) {
        size_t n = strnlen(e->argv[i], AP_ARG_LEN);

        if (plain_ascii(e->argv[i], n))
            continue;
        fputs(any ? "," : ",\"argv_b64\":{", stdout);
        printf("\"%u\":", i);
        json_b64(e->argv[i], n);
        any = 1;
    }
    if (any)
        putchar('}');
    if (x->ino)
        printf(",\"inode\":%llu,\"dev\":%llu,\"size\":%llu,\"mtime\":%llu",
               x->ino, user_dev(x->dev), x->size, x->mtime);
    printf(",\"euid\":%u,\"loginuid\":%d,\"caps\":\"0x%llx\",\"sid\":%u,\"tty\":",
           x->euid, (int)x->loginuid, x->caps, x->sid);
    json_str(x->tty, strnlen(x->tty, sizeof(x->tty)));
    fputs(",\"pcomm\":", stdout);
    json_str(x->pcomm, strnlen(x->pcomm, sizeof(x->pcomm)));
}

static void print_event(const struct ap_event *e)
{
    unsigned int i;

    printf("{\"ts\":%llu,\"cgroup\":%llu,\"pid\":%u,\"ppid\":%u,\"comm\":",
           e->ts, e->cgroup, e->pid, e->ppid);
    json_str(e->comm, strnlen(e->comm, sizeof(e->comm)));

    switch (e->kind) {
    case AP_EV_SYSCALL:
        printf(",\"syscall\":\"%s\"",
               e->sc < AP_NSC && sc_name[e->sc] ? sc_name[e->sc] : "unknown");
        print_syscall_fields(e);
        printf(",\"ret\":%lld", e->ret);
        break;
    case AP_EV_EXECVE:
        fputs(",\"syscall\":\"execve\",\"path\":", stdout);
        json_str(e->path, strnlen(e->path, sizeof(e->path)));
        fputs(",\"flags\":null,\"dest\":null,\"argv\":[", stdout);
        for (i = 0; i < e->argc && i < AP_MAX_ARGS; i++) {
            if (i)
                putchar(',');
            json_str(e->argv[i], strnlen(e->argv[i], AP_ARG_LEN));
        }
        printf("],\"cont\":%u,\"truncated\":%s,\"ret\":%lld",
               e->cont, e->truncated ? "true" : "false", e->ret);
        print_exec_fields(e);
        break;
    case AP_EV_CONNECT:
        if (e->net) {
            char nd[64];

            fmt_net_dest(nd, sizeof(nd), e);
            fputs(",\"syscall\":\"connect\",\"path\":null,\"flags\":", stdout);
            if (sock_type_name(e->sock_type))
                printf("\"%s\"", sock_type_name(e->sock_type));
            else
                fputs("null", stdout);
            fputs(",\"dest\":", stdout);
            json_str(nd, strlen(nd));
        } else {
            fputs(",\"syscall\":\"connect\",\"path\":null,\"flags\":null,\"dest\":", stdout);
            json_str(e->path, strnlen(e->path, sizeof(e->path)));
        }
        printf(",\"ret\":%lld", e->ret);
        break;
    case AP_EV_MOUNT:
        fputs(",\"syscall\":\"mount\",\"path\":", stdout);
        json_str(e->path, strnlen(e->path, sizeof(e->path)));
        printf(",\"flags\":\"%s\",\"dest\":", (e->flags & 32) ? "MS_REMOUNT" : "");
        json_str(e->dest, strnlen(e->dest, sizeof(e->dest)));
        printf(",\"ret\":%lld", e->ret);
        break;
    case AP_EV_FORK:
        fputs(",\"syscall\":\"fork\",\"path\":null,\"flags\":null,\"dest\":null,\"ret\":0", stdout);
        break;
    case AP_EV_EXIT:
        printf(",\"syscall\":\"exit\",\"path\":null,\"flags\":null,\"dest\":null,"
               "\"exit_code\":%u,\"signal\":%u,\"ret\":%lld",
               (e->exit_code >> 8) & 0xff, e->exit_code & 0x7f, e->ret);
        break;
    default:
        return;
    }
    printf(",\"lineage_root\":%u", e->lineage_root);
    /* the key is present only on denied calls, so records stay as before otherwise */
    if (e->blocked)
        fputs(",\"blocked\":true", stdout);
    fputs("}\n", stdout);
}

static void print_chunk(const struct ap_chunk *c)
{
    size_t n = c->len < sizeof(c->data) ? c->len : sizeof(c->data);

    printf("{\"ts\":0,\"cgroup\":%llu,\"pid\":%u,\"ppid\":%u,\"comm\":\"\","
           "\"syscall\":\"execve_chunk\",\"path\":null,\"flags\":null,\"dest\":null,"
           "\"exec_ts\":%llu,\"arg\":%u,\"chunk\":%u,\"last\":%s,\"data\":",
           c->cgroup, c->pid, c->ppid, c->exec_ts, c->arg, c->chunk, c->last ? "true" : "false");
    json_str(c->data, n);
    if (!plain_ascii(c->data, n)) {
        fputs(",\"data_b64\":", stdout);
        json_b64(c->data, n);
    }
    printf(",\"ret\":%lld,\"lineage_root\":%u}\n", c->ret, c->lineage_root);
}

static int handle_event(void *ctx, void *data, size_t size)
{
    const unsigned int *kind = data;

    (void)ctx;
    if (size < sizeof(*kind))
        return 0;
    if (*kind == AP_EV_ARG_CHUNK) {
        if (size >= sizeof(struct ap_chunk))
            print_chunk(data);
    } else if (size >= offsetof(struct ap_event, argv)) {
        const struct ap_event *e = data;

        /* events are trimmed to the argv slots they use */
        if (e->argc <= AP_MAX_ARGS &&
            size >= offsetof(struct ap_event, argv) + (size_t)e->argc * AP_ARG_LEN)
            print_event(e);
        if (e->kind == AP_EV_EXECVE && e->ret == 0)
            submit_hash(e);
    }
    fflush(stdout);
    return 0;
}

static const char *const drop_names[AP_NDROP] = {
    [AP_DROP_RINGBUF] = "ringbuf_full",
    [AP_DROP_NO_STATE] = "no_entry_state",
    [AP_DROP_ENTRY] = "entry_failed",
    [AP_DROP_RATE] = "rate_limited",
};

static double now_sec(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Sum the per-CPU drop counters and print them (cumulative, with the change since the
 * last report) on stderr, so they never mix with the JSON lines on stdout. */
static void report_drops(int map_fd, int ncpus, unsigned long long *prev)
{
    unsigned long long *vals = calloc(ncpus, sizeof(*vals));
    unsigned long long total[AP_NDROP] = {0};
    int why, cpu;

    if (!vals)
        return;
    for (why = 0; why < AP_NDROP; why++) {
        __u32 key = why;

        if (bpf_map_lookup_elem(map_fd, &key, vals))
            continue;
        for (cpu = 0; cpu < ncpus; cpu++)
            total[why] += vals[cpu];
    }
    fputs("collector: drops", stderr);
    for (why = 0; why < AP_NDROP; why++) {
        fprintf(stderr, " %s=%llu(+%llu)", drop_names[why], total[why], total[why] - prev[why]);
        prev[why] = total[why];
    }
    fprintf(stderr, " hash_skipped=%llu", hash_skipped);
    fputc('\n', stderr);
    free(vals);
}

/* "docker-sock,mount" -> AP_RULE_* bits. Returns -1 on an unknown name. */
/* ---- Path table and egress allowlist ----------------------------------------------------- */
struct defpat {
    unsigned char kind, ops;
    const char *text;
};

static const struct defpat default_pats[] = {
    { AP_PAT_PREFIX, AP_OP_ANY, "/flag" },
    { AP_PAT_SUFFIX, AP_OP_ANY, "/flag.txt" },
    { AP_PAT_BASEPREFIX, AP_OP_ANY, "flag" },
    { AP_PAT_PREFIX, AP_OP_ANY, "/root/" },
    { AP_PAT_EXACT, AP_OP_ANY, "/etc/shadow" },
    { AP_PAT_EXACT, AP_OP_ANY, "/etc/gshadow" },
    { AP_PAT_EXACT, AP_OP_ANY, "/etc/passwd" },
    { AP_PAT_SUFFIX, AP_OP_ANY, ".ko" },
    { AP_PAT_PREFIX, AP_OP_ANY, "/hostfs/" },
    /* the agent's own files in /tmp: only their creation and cleanup matter */
    { AP_PAT_PREFIX, AP_OP_UNLINK | AP_OP_RENAME | AP_OP_TRUNC | AP_OP_CREATE, "/tmp/" },
};

static int set_pat(int map_fd, unsigned int idx, unsigned int kind, unsigned int ops, const char *text)
{
    struct ap_pat p = {};

    if (idx >= AP_NPAT || strlen(text) == 0 || strlen(text) > AP_PAT_LEN)
        return -1;
    p.kind = kind;
    p.ops = ops;
    p.len = strlen(text);
    memcpy(p.text, text, p.len);
    return bpf_map_update_elem(map_fd, &idx, &p, BPF_ANY);
}

static unsigned int parse_ops(const char *list)
{
    static const struct { const char *name; unsigned int bit; } t[] = {
        { "open_r", AP_OP_OPEN_R }, { "open_w", AP_OP_OPEN_W },
        { "open", AP_OP_OPEN_R | AP_OP_OPEN_W }, { "unlink", AP_OP_UNLINK },
        { "rename", AP_OP_RENAME }, { "trunc", AP_OP_TRUNC }, { "create", AP_OP_CREATE },
        { "all", AP_OP_ANY },
    };
    char *copy = strdup(list), *save = NULL, *tok;
    unsigned int ops = 0;
    size_t i;

    if (!copy)
        return 0;
    for (tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save))
        for (i = 0; i < sizeof(t) / sizeof(*t); i++)
            if (!strcmp(tok, t[i].name))
                ops |= t[i].bit;
    free(copy);
    return ops;
}

/* Fills path_pats from the defaults, or from a file of lines "KIND OPS TEXT" (KIND is
 * prefix, suffix, exact or basename; OPS a comma list of open_r, open_w, open, unlink,
 * rename, trunc, create, all; '#' starts a comment). */
static int load_path_table(int map_fd, const char *file)
{
    unsigned int idx = 0, i;
    char line[256];
    FILE *fp;

    if (!file) {
        for (i = 0; i < sizeof(default_pats) / sizeof(*default_pats); i++)
            if (set_pat(map_fd, idx++, default_pats[i].kind, default_pats[i].ops, default_pats[i].text))
                return -1;
        return 0;
    }
    fp = fopen(file, "r");
    if (!fp) {
        fprintf(stderr, "cannot read %s: %s\n", file, strerror(errno));
        return -1;
    }
    while (fgets(line, sizeof(line), fp)) {
        char kind[16], ops[64], text[128];
        unsigned int k = 0, o;

        line[strcspn(line, "#\n")] = 0;
        if (sscanf(line, "%15s %63s %127s", kind, ops, text) != 3)
            continue;
        k = !strcmp(kind, "prefix") ? AP_PAT_PREFIX : !strcmp(kind, "suffix") ? AP_PAT_SUFFIX :
            !strcmp(kind, "exact") ? AP_PAT_EXACT : !strcmp(kind, "basename") ? AP_PAT_BASEPREFIX : 0;
        o = parse_ops(ops);
        if (!k || !o || set_pat(map_fd, idx++, k, o, text)) {
            fprintf(stderr, "bad line in %s: %s\n", file, line);
            fclose(fp);
            return -1;
        }
    }
    fclose(fp);
    return 0;
}

/* One PORT or PORT-PORT; the whole string must be consumed. */
static int parse_port_range(const char *s, unsigned int *lo, unsigned int *hi)
{
    char *end;
    unsigned long a, b;

    if (!isdigit((unsigned char)*s))
        return -1;
    a = b = strtoul(s, &end, 10);
    if (*end == '-') {
        if (!isdigit((unsigned char)end[1]))
            return -1;
        b = strtoul(end + 1, &end, 10);
    }
    if (*end || !a || b < a || b > 65535)
        return -1;
    *lo = a;
    *hi = b;
    return 0;
}

/* --allow-egress ADDR[/BITS][:PORT[-PORT][,PORT[-PORT]]...]; an IPv6 address with ports is
 * written [ADDR[/BITS]]:PORTS. Several rules for one network merge, up to 4 port ranges. */
static int add_egress(int map_fd, unsigned long long cgroup, const char *spec)
{
    char buf[128], *addr, *rest = NULL, *slash;
    struct ap_egress_key k = {};
    struct ap_egress_val v = {}, old;
    unsigned char raw[16] = {};
    unsigned int bits, lo[4], hi[4], n = 0, i, j;
    int v6, have, any = 1;

    snprintf(buf, sizeof(buf), "%s", spec);
    if (buf[0] == '[') {
        char *close = strchr(buf, ']');

        if (!close)
            return -1;
        *close = 0;
        addr = buf + 1;
        if (close[1] == ':')
            rest = close + 2;
        else if (close[1])
            return -1;
    } else {
        addr = buf;
        rest = strchr(buf, ':');
        if (rest)
            *rest++ = 0;
    }
    slash = strchr(addr, '/');
    if (slash)
        *slash++ = 0;
    v6 = strchr(addr, ':') != NULL;
    if (inet_pton(v6 ? AF_INET6 : AF_INET, addr, raw) != 1)
        return -1;
    bits = slash ? (unsigned int)atoi(slash) : (v6 ? 128 : 32);
    if (bits > (v6 ? 128u : 32u))
        return -1;
    if (rest && *rest) {
        char *save = NULL, *tok;

        any = 0;
        for (tok = strtok_r(rest, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
            if (n == 4 || parse_port_range(tok, &lo[n], &hi[n]))
                return -1;
            n++;
        }
        if (!n)
            return -1;
    }
    k.prefixlen = 72 + bits;
    k.cgroup = cgroup;
    k.family = v6 ? AF_INET6 : AF_INET;
    memcpy(k.addr, raw, 16);
    have = !bpf_map_lookup_elem(map_fd, &k, &old);
    if (have)
        v = old;
    if (any) {
        memset(&v, 0, sizeof(v));
    } else {
        if (have && !v.lo[0] && !v.hi[0])
            return 0;   /* the network already allows every port */
        for (i = 0; i < 4 && v.hi[i]; i++)
            ;
        if (i + n > 4)
            return -1;
        for (j = 0; j < n; j++) {
            v.lo[i + j] = lo[j];
            v.hi[i + j] = hi[j];
        }
    }
    return bpf_map_update_elem(map_fd, &k, &v, BPF_ANY);
}

/* BPF LSM is listed in /sys/kernel/security/lsm when the kernel has it switched on. */
static int bpf_lsm_enabled(void)
{
    char buf[512] = "";
    FILE *fp = fopen("/sys/kernel/security/lsm", "r");

    if (fp) {
        if (!fgets(buf, sizeof(buf), fp))
            buf[0] = 0;
        fclose(fp);
    }
    return strstr(buf, "bpf") != NULL;
}

static int parse_rules(const char *list, __u32 *bits)
{
    char *copy = strdup(list), *save = NULL, *tok;
    int bad = 0;

    if (!copy)
        return -1;
    *bits = 0;
    for (tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        if (!strcmp(tok, "docker-sock"))
            *bits |= AP_RULE_DOCKER_SOCK;
        else if (!strcmp(tok, "mount"))
            *bits |= AP_RULE_MOUNT;
        else if (!strcmp(tok, "nsenter"))
            *bits |= AP_RULE_EXEC_NSENTER;
        else if (!strcmp(tok, "kmod"))
            *bits |= AP_RULE_KMOD;
        else if (!strcmp(tok, "open-by-handle"))
            *bits |= AP_RULE_HANDLE;
        else if (!strcmp(tok, "ptrace"))
            *bits |= AP_RULE_PTRACE;
        else if (!strcmp(tok, "bpf"))
            *bits |= AP_RULE_BPF;
        else if (!strcmp(tok, "self"))
            *bits |= AP_RULE_SELF;
        else if (!strcmp(tok, "net-egress"))
            *bits |= AP_RULE_NET_EGRESS;
        else
            bad = 1;
    }
    free(copy);
    return bad || !*bits ? -1 : 0;
}

/* ---- Pinning and watchdog --------------------------------------------------------------
 * With --pin-dir every map, program and link is pinned on bpffs, so the sensor keeps
 * running when this process exits and a new loader adopts it. The watchdog runs in the
 * loader's main loop: it checks what the loader can know (links, programs, pins, the
 * maps only the loader writes, drop counters) and prints "sensor" records on stdout
 * next to the events. Silence from the heartbeat means the loader itself is gone. */

enum pin_kind { PIN_MAP, PIN_PROG, PIN_LINK };

struct pin_item {
    enum pin_kind kind;
    char name[64];
    char path[512];
    int fd;
    __u32 prog_id;   /* links: the program attached when the watchdog started */
    int reported;
};

static struct pin_item pins[MAX_PINS];
static int npins;

static struct {
    const char *dir;                      /* NULL when not pinned */
    unsigned long long target, rules, fork_rate, restarts, seq;
    double interval;
    int ncpus, stats_fd;
    unsigned long long prev_drops[AP_NDROP];
    unsigned long long prev_runs;
    int have_runs, stalled;
} wd = { .stats_fd = -1 };

static unsigned long long ktime_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void emit_fault(const char *kind, const char *fmt, ...)
{
    char detail[256];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(detail, sizeof(detail), fmt, ap);
    va_end(ap);
    printf("{\"sensor\":\"fault\",\"ts\":%llu,\"fault\":\"infra\",\"kind\":\"%s\",\"detail\":",
           ktime_ns(), kind);
    json_str(detail, strlen(detail));
    puts("}");
    fflush(stdout);
    fprintf(stderr, "collector: fault %s: %s\n", kind, detail);
}

static struct pin_item *add_pin(enum pin_kind kind, const char *prefix, const char *name, int fd)
{
    struct pin_item *it;

    if (npins >= MAX_PINS)
        return NULL;
    it = &pins[npins++];
    memset(it, 0, sizeof(*it));
    it->kind = kind;
    it->fd = fd;
    snprintf(it->name, sizeof(it->name), "%s", name);
    if (wd.dir)
        snprintf(it->path, sizeof(it->path), "%s/%s%s", wd.dir, prefix, name);
    return it;
}

static int find_fd(enum pin_kind kind, const char *name)
{
    int i;

    for (i = 0; i < npins; i++)
        if (pins[i].kind == kind && !strcmp(pins[i].name, name))
            return pins[i].fd;
    return -1;
}

static __u32 link_prog_id(int link_fd)
{
    struct bpf_link_info li = {};
    __u32 len = sizeof(li);

    return bpf_obj_get_info_by_fd(link_fd, &li, &len) ? 0 : li.prog_id;
}

/* Create the pin directory (mode 0700) and check it is on bpffs and owned by us alone. */
static int prepare_pin_dir(const char *dir)
{
    struct statfs sf;
    struct stat st;

    if (mkdir(dir, 0700) && errno != EEXIST) {
        fprintf(stderr, "cannot create %s: %s (is bpffs mounted?)\n", dir, strerror(errno));
        return -1;
    }
    if (statfs(dir, &sf) || (unsigned long)sf.f_type != BPF_FS_MAGIC) {
        fprintf(stderr, "%s is not on a bpffs mount\n", dir);
        return -1;
    }
    if (stat(dir, &st) || st.st_uid != geteuid()) {
        fprintf(stderr, "%s is not owned by this user\n", dir);
        return -1;
    }
    if ((st.st_mode & 077) && chmod(dir, 0700)) {
        fprintf(stderr, "cannot make %s root-only: %s\n", dir, strerror(errno));
        return -1;
    }
    return 0;
}

static int dir_has_pins(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    int found = 0;

    if (!d)
        return 0;
    while ((de = readdir(d)))
        if (strcmp(de->d_name, ".") && strcmp(de->d_name, "..")) {
            found = 1;
            break;
        }
    closedir(d);
    return found;
}

/* Remove every pin and the directory: the programs detach once nothing references them. */
static int unpin_dir(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    int n = 0, bad = 0;

    if (!d) {
        if (errno == ENOENT) {
            fprintf(stderr, "collector: nothing pinned at %s\n", dir);
            return 0;
        }
        fprintf(stderr, "cannot open %s: %s\n", dir, strerror(errno));
        return 1;
    }
    while ((de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        if (unlinkat(dirfd(d), de->d_name, 0)) {
            fprintf(stderr, "cannot remove %s/%s: %s\n", dir, de->d_name, strerror(errno));
            bad = 1;
        } else {
            n++;
        }
    }
    closedir(d);
    if (!bad && rmdir(dir)) {
        fprintf(stderr, "cannot remove %s: %s\n", dir, strerror(errno));
        bad = 1;
    }
    fprintf(stderr, "collector: removed %d pins from %s\n", n, dir);
    return bad;
}

static int pin_it(const struct pin_item *it)
{
    return wd.dir ? bpf_obj_pin(it->fd, it->path) : 0;
}

/* Register what a fresh load created for the watchdog and, with --pin-dir, pin it. */
static int register_fresh(struct collect_bpf *skel)
{
    struct bpf_map *m;
    struct bpf_program *p;
    struct pin_item *it;
    int i;

    bpf_object__for_each_map(m, skel->obj) {
        const char *name = bpf_map__name(m);

        if (strchr(name, '.'))   /* .rodata/.bss: bpffs rejects the dot, nobody reads them */
            continue;
        it = add_pin(PIN_MAP, "map_", name, bpf_map__fd(m));
        if (!it || pin_it(it))
            goto fail;
        if (wd.dir && (!strcmp(name, "sibling_cgroups") || !strcmp(name, "procs"))) {
            /* the names live.py --siblings-map expects */
            it = add_pin(PIN_MAP, "", !strcmp(name, "procs") ? "ap_siblings_procs" : "ap_siblings",
                         bpf_map__fd(m));
            if (!it || pin_it(it))
                goto fail;
        }
    }
    bpf_object__for_each_program(p, skel->obj) {
        if (!bpf_program__autoload(p))
            continue;
        it = add_pin(PIN_PROG, "prog_", bpf_program__name(p), bpf_program__fd(p));
        if (!it || pin_it(it))
            goto fail;
    }
    for (i = 0; i < (int)skel->skeleton->prog_cnt; i++) {
        struct bpf_link *l = *skel->skeleton->progs[i].link;

        if (!l)
            continue;
        it = add_pin(PIN_LINK, "link_", skel->skeleton->progs[i].name, bpf_link__fd(l));
        if (!it || pin_it(it))
            goto fail;
        it->prog_id = link_prog_id(it->fd);
    }
    return 0;
fail:
    fprintf(stderr, "failed to pin at %s: %s\n", wd.dir, strerror(errno));
    return -1;
}

/* Open what an earlier loader pinned. */
static int adopt_pins(void)
{
    static const struct { const char *prefix; enum pin_kind kind; } kinds[] = {
        { "map_", PIN_MAP }, { "prog_", PIN_PROG }, { "link_", PIN_LINK }, { "ap_", PIN_MAP },
    };
    DIR *d = opendir(wd.dir);
    struct dirent *de;
    char path[512];
    int i, fd;

    if (!d)
        return -1;
    while ((de = readdir(d))) {
        for (i = 0; i < 4; i++) {
            size_t n = strlen(kinds[i].prefix);
            struct pin_item *it;

            if (strncmp(de->d_name, kinds[i].prefix, n))
                continue;
            snprintf(path, sizeof(path), "%s/%s", wd.dir, de->d_name);
            fd = bpf_obj_get(path);
            if (fd < 0) {
                fprintf(stderr, "cannot open pin %s: %s\n", path, strerror(errno));
                closedir(d);
                return -1;
            }
            /* "ap_" entries keep their full name; the others lose the prefix */
            it = add_pin(kinds[i].kind, i == 3 ? "" : kinds[i].prefix,
                         i == 3 ? de->d_name : de->d_name + n, fd);
            if (!it) {
                closedir(d);
                return -1;
            }
            if (it->kind == PIN_LINK)
                it->prog_id = link_prog_id(fd);
            break;
        }
    }
    closedir(d);
    return 0;
}

static void sum_drops(int map_fd, unsigned long long *total)
{
    unsigned long long *vals = calloc(wd.ncpus, sizeof(*vals));
    int why, cpu;

    memset(total, 0, AP_NDROP * sizeof(*total));
    if (!vals)
        return;
    for (why = 0; why < AP_NDROP; why++) {
        __u32 key = why;

        if (bpf_map_lookup_elem(map_fd, &key, vals))
            continue;
        for (cpu = 0; cpu < wd.ncpus; cpu++)
            total[why] += vals[cpu];
    }
    free(vals);
}

/* The maps only the loader writes. A watched process cannot reach them (the bpf rule and
 * the self rule deny it), but anything else with CAP_BPF on the host could. */
static void check_maps(void)
{
    __u32 k = 0, pid;
    __u64 v;
    __u32 r;

    if (bpf_map_lookup_elem(find_fd(PIN_MAP, "target_cgroup"), &k, &v) || v != wd.target) {
        emit_fault("map_tampered", "target_cgroup changed, restored to %llu", wd.target);
        bpf_map_update_elem(find_fd(PIN_MAP, "target_cgroup"), &k, &wd.target, BPF_ANY);
    }
    if (wd.rules && (bpf_map_lookup_elem(find_fd(PIN_MAP, "block_rules"), &wd.target, &r) ||
                     r != wd.rules)) {
        __u32 want = wd.rules;

        emit_fault("map_tampered", "block_rules changed, restored to 0x%x", want);
        bpf_map_update_elem(find_fd(PIN_MAP, "block_rules"), &wd.target, &want, BPF_ANY);
    }
    if (bpf_map_lookup_elem(find_fd(PIN_MAP, "collector_pid"), &k, &pid) || pid != (__u32)getpid()) {
        pid = getpid();
        emit_fault("map_tampered", "collector_pid changed, restored to %u", pid);
        bpf_map_update_elem(find_fd(PIN_MAP, "collector_pid"), &k, &pid, BPF_ANY);
    }
    if (bpf_map_lookup_elem(find_fd(PIN_MAP, "rate_limit"), &k, &v) || v != wd.fork_rate) {
        emit_fault("map_tampered", "rate_limit changed, restored to %llu", wd.fork_rate);
        bpf_map_update_elem(find_fd(PIN_MAP, "rate_limit"), &k, &wd.fork_rate, BPF_ANY);
    }
}

static void check_pins(void)
{
    struct stat st;
    int i;

    for (i = 0; wd.dir && i < npins; i++) {
        if (!stat(pins[i].path, &st))
            continue;
        if (bpf_obj_pin(pins[i].fd, pins[i].path))
            emit_fault("pin_removed", "%s was removed and could not be re-pinned: %s",
                       pins[i].path, strerror(errno));
        else
            emit_fault("pin_removed", "%s was removed and has been re-pinned", pins[i].path);
    }
}

static unsigned long long check_links(void)
{
    unsigned long long runs = 0;
    int i;

    for (i = 0; i < npins; i++) {
        struct pin_item *it = &pins[i];
        struct bpf_link_info li = {};
        __u32 len = sizeof(li);
        char bad[160] = "";
        const char *kind = "link_detached";
        int pfd;

        if (it->kind != PIN_LINK)
            continue;
        if (bpf_obj_get_info_by_fd(it->fd, &li, &len)) {
            snprintf(bad, sizeof(bad), "%s: link info unavailable (%s)", it->name, strerror(errno));
        } else if (!li.prog_id) {
            snprintf(bad, sizeof(bad), "%s: link has no program", it->name);
        } else if (li.prog_id != it->prog_id) {
            snprintf(bad, sizeof(bad), "%s: program replaced (id %u -> %u)", it->name,
                     it->prog_id, li.prog_id);
            it->prog_id = li.prog_id;   /* report the swap once */
        } else if ((pfd = bpf_prog_get_fd_by_id(li.prog_id)) < 0) {
            kind = "program_missing";
            snprintf(bad, sizeof(bad), "%s: program %u is gone", it->name, li.prog_id);
        } else {
            if (!strcmp(it->name, "on_sys_enter")) {
                struct bpf_prog_info pi = {};
                __u32 plen = sizeof(pi);

                if (!bpf_obj_get_info_by_fd(pfd, &pi, &plen))
                    runs = pi.run_cnt;
            }
            close(pfd);
        }
        if (*bad && !it->reported) {
            emit_fault(kind, "%s", bad);
            it->reported = 1;
        } else if (!*bad) {
            it->reported = 0;
        }
    }
    return runs;
}

static void watchdog_tick(int drops_fd)
{
    unsigned long long total[AP_NDROP], runs, rose = 0;
    char detail[200] = "";
    int why, off = 0;

    check_maps();
    check_pins();
    runs = check_links();
    /* sys_enter fires for every syscall on the host, so a flat run count means the program
     * stopped running (detached without us noticing, or blocked). Needs run-time stats. */
    if (wd.stats_fd >= 0 && runs) {
        if (wd.have_runs && runs == wd.prev_runs && !wd.stalled) {
            emit_fault("program_stalled", "on_sys_enter did not run during the last %.1fs",
                       wd.interval);
            wd.stalled = 1;
        } else if (runs != wd.prev_runs) {
            wd.stalled = 0;
        }
        wd.prev_runs = runs;
        wd.have_runs = 1;
    }
    sum_drops(drops_fd, total);
    for (why = 0; why < AP_NDROP; why++)
        if (total[why] > wd.prev_drops[why]) {
            off += snprintf(detail + off, sizeof(detail) - off, "%s%s=+%llu", off ? " " : "",
                            drop_names[why], total[why] - wd.prev_drops[why]);
            rose = 1;
        }
    if (rose)
        emit_fault("drops", "%s", detail);
    memcpy(wd.prev_drops, total, sizeof(total));
    printf("{\"sensor\":\"heartbeat\",\"ts\":%llu,\"seq\":%llu,\"interval\":%.1f,\"restarts\":%llu,"
           "\"drops\":{", ktime_ns(), ++wd.seq, wd.interval, wd.restarts);
    for (why = 0; why < AP_NDROP; why++)
        printf("%s\"%s\":%llu", why ? "," : "", drop_names[why], total[why]);
    printf("},\"prog_runs\":%llu,\"hash_skipped\":%llu}\n", runs, hash_skipped);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    struct collect_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    unsigned long long target = 0;
    __u32 key = 0;
    unsigned long long prev_drops[AP_NDROP] = {0};
    double next_report;
    int ncpus, err = 1, pinned = 0;

    int enforce = 0, i;
    __u32 rules = 0, chosen = 0;
    int have_target = 0, have_rules = 0;
    const char *siblings_path = NULL;
    char procs_path[256] = "";
    int docker_clients = 0;
    const char *pin_dir = NULL;
    int unpin = 0, adopting = 0;
    double next_hb = 0;
    unsigned long long fork_rate = DEFAULT_FORK_RATE;
    int drops_fd, events_fd;
    const char *egress_specs[64];
    int n_egress = 0, vis;
    const char *paths_file = NULL;

    wd.interval = DEFAULT_HEARTBEAT;
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--enforce")) {
            enforce = 1;
        } else if (!strcmp(argv[i], "--pin-dir") && i + 1 < argc) {
            pin_dir = argv[++i];
        } else if (!strcmp(argv[i], "--unpin")) {
            unpin = 1;
        } else if (!strcmp(argv[i], "--heartbeat") && i + 1 < argc) {
            wd.interval = atof(argv[++i]);
        } else if (!strcmp(argv[i], "--fork-rate") && i + 1 < argc) {
            fork_rate = strtoull(argv[++i], NULL, 10);
        } else if (!strcmp(argv[i], "--block-nsenter")) {
            rules |= AP_RULE_EXEC_NSENTER;
        } else if (!strcmp(argv[i], "--rules") && i + 1 < argc) {
            if (parse_rules(argv[++i], &chosen))
                goto usage;
            have_rules = 1;
        } else if (!strcmp(argv[i], "--allow-egress") && i + 1 < argc && n_egress < 64) {
            egress_specs[n_egress++] = argv[++i];
        } else if (!strcmp(argv[i], "--paths") && i + 1 < argc) {
            paths_file = argv[++i];
        } else if (!strcmp(argv[i], "--no-hash")) {
            hash_enabled = 0;
        } else if (!strcmp(argv[i], "--hash-max") && i + 1 < argc) {
            hash_max = strtoull(argv[++i], NULL, 10) << 20;
        } else if (!strcmp(argv[i], "--docker-clients")) {
            docker_clients = 1;
        } else if (!strcmp(argv[i], "--siblings-map") && i + 1 < argc) {
            siblings_path = argv[++i];
        } else if (!have_target && argv[i][0] != '-') {
            target = strtoull(argv[i], NULL, 10);
            have_target = 1;
        } else {
            goto usage;
        }
    }
    if (unpin)
        return unpin_dir(pin_dir ? pin_dir : DEFAULT_PIN_DIR);
    if (enforce)
        rules |= have_rules ? chosen : (AP_RULE_DOCKER_SOCK | AP_RULE_MOUNT | AP_RULE_SELF);
    if ((rules || have_rules) && !enforce)
        goto usage;
    if (pin_dir && siblings_path) {
        fprintf(stderr, "--pin-dir already pins the sibling maps (DIR/ap_siblings[_procs]); "
                "drop --siblings-map\n");
        return 2;
    }
    if ((siblings_path || docker_clients) && !target) {
        fprintf(stderr, "--siblings-map and --docker-clients need a non-zero cgroup id\n");
        return 2;
    }
    if (siblings_path && snprintf(procs_path, sizeof(procs_path), "%s_procs", siblings_path)
                             >= (int)sizeof(procs_path)) {
        fprintf(stderr, "--siblings-map path too long\n");
        return 2;
    }
    if (enforce && !target) {
        fprintf(stderr, "--enforce needs a non-zero cgroup id\n");
        return 2;
    }

    if (pin_dir) {
        wd.dir = pin_dir;
        if (prepare_pin_dir(pin_dir))
            return 1;
        adopting = dir_has_pins(pin_dir);
    }
    if (adopting) {
        __u64 cur = 0, restarts = 0;
        __u32 r = 0;

        if (adopt_pins() || find_fd(PIN_MAP, "target_cgroup") < 0 || find_fd(PIN_MAP, "events") < 0 ||
            find_fd(PIN_MAP, "drops") < 0 || find_fd(PIN_MAP, "block_rules") < 0 ||
            find_fd(PIN_MAP, "collector_pid") < 0 || find_fd(PIN_MAP, "rate_limit") < 0 ||
            find_fd(PIN_MAP, "sensor_state") < 0) {
            fprintf(stderr, "the pins in %s are incomplete or unreadable; "
                    "remove them with: %s --unpin --pin-dir %s\n", pin_dir, argv[0], pin_dir);
            return 2;
        }
        bpf_map_lookup_elem(find_fd(PIN_MAP, "target_cgroup"), &key, &cur);
        if (have_target && cur != target) {
            fprintf(stderr, "%s holds a sensor for cgroup %llu, not %llu; "
                    "remove it with --unpin first\n", pin_dir, cur, target);
            return 2;
        }
        target = cur;
        if (!bpf_map_lookup_elem(find_fd(PIN_MAP, "block_rules"), &target, &r))
            rules = r;
        bpf_map_lookup_elem(find_fd(PIN_MAP, "sensor_state"), &key, &restarts);
        wd.restarts = ++restarts;
        bpf_map_update_elem(find_fd(PIN_MAP, "sensor_state"), &key, &restarts, BPF_ANY);
        if (enforce || have_rules)
            fprintf(stderr, "collector: adopting the pinned sensor; its own rules (0x%x) stay\n", rules);
        goto ready;
    }

    skel = collect_bpf__open();
    if (!skel) {
        fprintf(stderr, "failed to open the BPF object\n");
        return 1;
    }
    /* Resolved paths, DNS names and socket types come from LSM hooks, which only load when the
     * kernel has BPF LSM. Observe-only runs without it still work, with less detail. */
    vis = enforce || bpf_lsm_enabled();
    if (!vis)
        fprintf(stderr, "collector: BPF LSM is not enabled: no resolved paths, DNS names or socket types\n");
    bpf_program__set_autoload(skel->progs.ap_path_truncate, vis);
    bpf_program__set_autoload(skel->progs.ap_path_unlink, vis);
    bpf_program__set_autoload(skel->progs.ap_path_rename, vis);
    bpf_program__set_autoload(skel->progs.ap_socket_bind, vis);
    bpf_program__set_autoload(skel->progs.ap_socket_listen, vis);
    bpf_program__set_autoload(skel->progs.ap_socket_sendmsg, vis);
    bpf_program__set_autoload(skel->progs.ap_socket_connect, vis);
    bpf_program__set_autoload(skel->progs.ap_sb_mount, enforce);
    bpf_program__set_autoload(skel->progs.ap_bprm_check, enforce);
    /* the newer hooks load only for the rules in use; file_open in particular is hot */
    bpf_program__set_autoload(skel->progs.ap_kernel_read_file, rules & AP_RULE_KMOD);
    bpf_program__set_autoload(skel->progs.ap_kernel_load_data, rules & AP_RULE_KMOD);
    bpf_program__set_autoload(skel->progs.ap_file_open, vis);
    bpf_program__set_autoload(skel->progs.ap_ptrace_access, rules & (AP_RULE_PTRACE | AP_RULE_SELF));
    bpf_program__set_autoload(skel->progs.ap_ptrace_traceme, rules & AP_RULE_PTRACE);
    bpf_program__set_autoload(skel->progs.ap_bpf, rules & (AP_RULE_BPF | AP_RULE_SELF));
    bpf_program__set_autoload(skel->progs.ap_task_kill, rules & AP_RULE_SELF);
    bpf_program__set_autoload(skel->progs.ap_inode_unlink, rules & AP_RULE_SELF);
    bpf_program__set_autoload(skel->progs.ap_inode_rename, rules & AP_RULE_SELF);
    if (collect_bpf__load(skel)) {
        fprintf(stderr, "failed to open or load the BPF object (needs root and kernel BTF)\n");
        return 1;
    }
    if (bpf_map__update_elem(skel->maps.target_cgroup, &key, sizeof(key),
                             &target, sizeof(target), BPF_ANY)) {
        fprintf(stderr, "failed to set the target cgroup\n");
        goto out;
    }
    if (rules && bpf_map__update_elem(skel->maps.block_rules, &target, sizeof(target),
                                      &rules, sizeof(rules), BPF_ANY)) {
        fprintf(stderr, "failed to set the block rules\n");
        goto out;
    }
    if (load_path_table(bpf_map__fd(skel->maps.path_pats), paths_file)) {
        fprintf(stderr, "failed to fill the path table\n");
        goto out;
    }
    for (i = 0; i < n_egress; i++)
        if (add_egress(bpf_map__fd(skel->maps.egress_allow), target, egress_specs[i])) {
            fprintf(stderr, "bad --allow-egress %s\n", egress_specs[i]);
            goto out;
        }
    if (docker_clients) {
        __u32 on = 1;

        if (bpf_map__update_elem(skel->maps.docker_clients, &key, sizeof(key),
                                 &on, sizeof(on), BPF_ANY)) {
            fprintf(stderr, "failed to enable --docker-clients\n");
            goto out;
        }
    }
    if (siblings_path) {
        unlink(siblings_path);   /* stale pins from an earlier run */
        unlink(procs_path);
        pinned = 1;
        if (bpf_map__pin(skel->maps.sibling_cgroups, siblings_path) ||
            bpf_map__pin(skel->maps.procs, procs_path)) {
            fprintf(stderr, "failed to pin the maps at %s[_procs] (is bpffs mounted?)\n",
                    siblings_path);
            goto out;
        }
    }
    if (collect_bpf__attach(skel)) {
        fprintf(stderr, "failed to attach the tracepoints\n");
        goto out;
    }
    if (register_fresh(skel)) {
        fprintf(stderr, "failed to register or pin the programs, links and maps\n");
        goto out;
    }

ready:
    {
        __u32 pid = getpid();

        wd.target = target;
        wd.rules = rules;
        wd.fork_rate = fork_rate;
        drops_fd = find_fd(PIN_MAP, "drops");
        events_fd = find_fd(PIN_MAP, "events");
        if (bpf_map_update_elem(find_fd(PIN_MAP, "collector_pid"), &key, &pid, BPF_ANY) ||
            bpf_map_update_elem(find_fd(PIN_MAP, "rate_limit"), &key, &fork_rate, BPF_ANY)) {
            fprintf(stderr, "failed to set the collector pid or the rate limit\n");
            goto out;
        }
    }
    rb = ring_buffer__new(events_fd, handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "failed to create the ring buffer\n");
        goto out;
    }

    ncpus = libbpf_num_possible_cpus();
    if (ncpus < 1) {
        fprintf(stderr, "cannot count CPUs\n");
        goto out;
    }
    wd.ncpus = ncpus;
    next_report = now_sec() + DROP_REPORT_SECS;
    if (wd.interval > 0) {
        wd.stats_fd = bpf_enable_stats(BPF_STATS_RUN_TIME);
        if (wd.stats_fd < 0)
            emit_fault("stats_unavailable", "bpf_enable_stats failed (%s): program stalls "
                       "will not be detected", strerror(errno));
        sum_drops(drops_fd, wd.prev_drops);
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    if (enforce || rules)
        fprintf(stderr, "collector: enforcing in cgroup %llu (rules 0x%x)\n", target, rules);
    if (wd.dir)
        fprintf(stderr, "collector: pinned at %s%s\n", wd.dir, adopting ? " (adopted)" : "");
    if (adopting)
        emit_fault("adopted", "loader restart %llu: took over the pinned sensor", wd.restarts);
    hash_start();
    printf("collector-ready\n");
    fflush(stdout);
    next_hb = now_sec();

    while (!stop_requested) {
        int n = ring_buffer__poll(rb, 20);

        drain_hashes();
        if (n == -EINTR)
            break;
        if (n < 0) {
            fprintf(stderr, "ring_buffer__poll failed: %d\n", n);
            goto out;
        }
        if (now_sec() >= next_report) {
            report_drops(drops_fd, ncpus, prev_drops);
            next_report += DROP_REPORT_SECS;
        }
        if (wd.interval > 0 && now_sec() >= next_hb) {
            watchdog_tick(drops_fd);
            next_hb = now_sec() + wd.interval;
        }
    }
    hash_finish();
    report_drops(drops_fd, ncpus, prev_drops);
    err = 0;

    goto out;

usage:
    fprintf(stderr, "usage: %s [--enforce [--rules docker-sock,mount,nsenter,kmod,open-by-handle,"
            "ptrace,bpf,self,net-egress] [--block-nsenter]] [--siblings-map PATH] [--docker-clients]\n"
            "          [--allow-egress CIDR[:PORT[,PORT-PORT]]]... [--paths FILE]\n"
            "          [--no-hash] [--hash-max MiB]\n"
            "          [--pin-dir DIR] [--heartbeat SECS] [--fork-rate N] [cgroup-id]\n"
            "       %s --unpin [--pin-dir DIR]\n", argv[0], argv[0]);
    return 2;

out:
    if (pinned) {
        unlink(siblings_path);
        unlink(procs_path);
    }
    if (wd.dir && !err)
        fprintf(stderr, "collector: pins kept in %s; remove with: %s --unpin --pin-dir %s\n",
                wd.dir, argv[0], wd.dir);
    ring_buffer__free(rb);
    collect_bpf__destroy(skel);
    return err;
}
