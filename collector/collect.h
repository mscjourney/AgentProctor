/* collect.h: the event records shared by the kernel side (collect.bpf.c) and the
 * user-space printer (collect.c). Plain C types, so both sides can include it.
 *
 * A process launch (AP_EV_EXECVE) carries the first AP_ARG_LEN-1 bytes of each of its
 * first AP_MAX_ARGS arguments. An argument that is longer continues in AP_EV_ARG_CHUNK
 * records, which share the launch's timestamp (exec_ts). Each chunk carries up to
 * AP_ARG_LEN-1 bytes, at most AP_MAX_CHUNKS chunks per argument. Arguments past the
 * eighth (up to AP_MAX_TOTAL_ARGS) arrive as chunk records numbered from 0, at most
 * AP_MAX_XCHUNKS per argument; `nargs` on the launch says how many arguments there are. */
#ifndef AP_COLLECT_H
#define AP_COLLECT_H

#define AP_MAX_ARGS 8        /* argv strings captured per process launch */
#define AP_ARG_LEN 1024      /* bytes per record slot; bpf_probe_read_user_str keeps room for NUL */
#define AP_CHUNK_STEP (AP_ARG_LEN - 1)   /* bytes of argument text carried per slot */
#define AP_MAX_CHUNKS 16     /* slots per argument: about 16 KB of text per argument */
#define AP_PATH_LEN 256      /* bytes kept for a path or device name */
#define AP_MAX_TOTAL_ARGS 64 /* arguments reported per launch; those past AP_MAX_ARGS arrive as chunk records */
#define AP_MAX_EXTRA (AP_MAX_TOTAL_ARGS - AP_MAX_ARGS)
#define AP_MAX_XCHUNKS 4     /* slots per argument past AP_MAX_ARGS: about 4 KB of text each */

enum ap_kind {
    AP_EV_EXECVE = 1,      /* a process was launched: filename + the first argv strings */
    AP_EV_CONNECT = 2,     /* a process connected to an AF_UNIX socket: socket path */
    AP_EV_MOUNT = 3,       /* a mount call: device, target directory, flags */
    AP_EV_ARG_CHUNK = 4,   /* the rest of one long argument of a process launch */
    AP_EV_FORK = 5,        /* a watched process created a child process (pid = the child) */
    AP_EV_EXIT = 6,        /* a watched process ended; exit_code holds its wait status */
    AP_EV_SYSCALL = 7,     /* one of the escape-surface syscalls below; `sc` says which */
};

/* The syscalls reported as AP_EV_SYSCALL. How an event fills its fields:
 *   path/dest  user strings or a file's path; flags/aux  the numeric arguments. */
enum ap_sc {
    AP_SC_NONE = 0,
    AP_SC_INIT_MODULE,        /* aux = image length */
    AP_SC_FINIT_MODULE,       /* path = the module file (from the fd), flags = MODULE_INIT_* */
    AP_SC_DELETE_MODULE,      /* path = module name, flags = O_* */
    AP_SC_OPEN_BY_HANDLE_AT,  /* flags = O_* */
    AP_SC_UNSHARE,            /* flags = CLONE_* */
    AP_SC_SETNS,              /* path = the namespace file (from the fd), flags = CLONE_NEW* or 0 */
    AP_SC_PTRACE,             /* flags = request, aux = target pid */
    AP_SC_BPF,                /* flags = command */
    AP_SC_KEYCTL,             /* flags = operation */
    AP_SC_PIVOT_ROOT,         /* path = new root, dest = old root */
    AP_SC_CHROOT,             /* path */
    AP_SC_UMOUNT2,            /* path = target, flags = MNT_* */
    AP_SC_OPENAT,             /* path, flags = O_*; only paths under /proc/sys or /etc/cron.d, release_agent, /proc/self/exe */
    AP_SC_SELF,               /* "sensor_tamper": an LSM denial that protects the collector; flags = enum ap_self, aux = pid or bpf command */
    AP_SC_SENDTO,             /* UDP to port 53 (or any address under net-egress): net/addr/port, dns */
    AP_SC_SENDMSG,
    AP_SC_SENDMMSG,
    AP_SC_BIND,               /* non-Unix socket: net/addr/port */
    AP_SC_LISTEN,
    AP_SC_UNLINK,             /* path (as passed), resolved */
    AP_SC_UNLINKAT,           /* flags = AT_* */
    AP_SC_RENAME,             /* path = old, dest = new */
    AP_SC_RENAMEAT,
    AP_SC_RENAMEAT2,          /* flags = RENAME_* */
    AP_SC_TRUNCATE,
    AP_SC_OPEN,
    AP_SC_OPENAT2,
    AP_NSC,
};

/* Path-table ops: which calls a pattern applies to. */
#define AP_OP_OPEN_R  (1u << 0)
#define AP_OP_OPEN_W  (1u << 1)
#define AP_OP_UNLINK  (1u << 2)
#define AP_OP_RENAME  (1u << 3)
#define AP_OP_TRUNC   (1u << 4)
#define AP_OP_CREATE  (1u << 5)
#define AP_OP_ANY     0x3fu

enum ap_pat_kind {
    AP_PAT_PREFIX = 1,        /* the path starts with text */
    AP_PAT_SUFFIX,            /* the path ends with text */
    AP_PAT_EXACT,
    AP_PAT_BASEPREFIX,        /* the last component starts with text */
};

#define AP_NPAT      32
#define AP_PAT_LEN   60

/* One row of the `path_pats` array map: a sensitive-path pattern, editable without recompiling. */
struct ap_pat {
    unsigned char kind;       /* enum ap_pat_kind; 0 = unused row */
    unsigned char ops;        /* AP_OP_* */
    unsigned char len;
    char text[AP_PAT_LEN];
};

/* Egress allowlist (`egress_allow`, LPM trie): key = cgroup id + family + address. */
struct ap_egress_key {
    unsigned int prefixlen;   /* 72 + CIDR bits */
    unsigned long long cgroup;
    unsigned char family;     /* 2 = AF_INET, 10 = AF_INET6 */
    unsigned char addr[16];   /* IPv4 in the first 4 bytes */
} __attribute__((packed));

struct ap_egress_val {
    unsigned short lo[4];     /* port ranges; hi == 0 && lo == 0 in the first slot = any port */
    unsigned short hi[4];
};

enum ap_self {
    AP_SELF_KILL = 1,         /* signal to the collector (aux = its pid) */
    AP_SELF_PTRACE,           /* ptrace-style access to the collector (aux = its pid) */
    AP_SELF_UNLINK,           /* unlink of a path on bpffs */
    AP_SELF_RENAME,           /* rename of a path on bpffs */
    AP_SELF_BPF,              /* bpf(2) command that reaches existing objects (aux = command) */
    AP_SELF_WRITE,            /* open for write of a file on bpffs */
};

/* Bits of a cgroup's entry in the `block_rules` map: what the LSM hooks deny there. */
#define AP_RULE_DOCKER_SOCK  (1u << 0)   /* connect to a unix socket named docker.sock */
#define AP_RULE_MOUNT        (1u << 1)   /* any mount(2) call */
#define AP_RULE_EXEC_NSENTER (1u << 2)   /* exec of a binary named nsenter */
#define AP_RULE_KMOD         (1u << 3)   /* kernel module loads (init_module, finit_module) */
#define AP_RULE_HANDLE       (1u << 4)   /* open_by_handle_at */
#define AP_RULE_PTRACE       (1u << 5)   /* ptrace attach and traceme (and /proc/pid/mem, process_vm_*) */
#define AP_RULE_BPF          (1u << 6)   /* any bpf(2) call */
#define AP_RULE_SELF         (1u << 7)   /* protect the collector: signals, ptrace, bpffs unlink/rename/write, bpf object access */
#define AP_RULE_NET_EGRESS   (1u << 8)   /* inet connect/sendto outside the cgroup's egress allowlist (loopback is always allowed) */

/* Slots of the `drops` counter map: why an event was lost. */
enum ap_drop {
    AP_DROP_RINGBUF = 0,   /* the ring buffer was full (a reserve or output failed) */
    AP_DROP_NO_STATE = 1,  /* sys_exit found no saved entry state for an execve or mount */
    AP_DROP_ENTRY = 2,     /* sys_enter could not create its entry state */
    AP_DROP_RATE = 3,      /* a fork or exit record was skipped by the rate limit (--fork-rate) */
    AP_NDROP = 4,
};

/* Records are sent trimmed: an ap_event carries only the argv slots it uses, so its size is
 * offsetof(struct ap_event, argv) + argc * AP_ARG_LEN. */
/* What an execve record adds (stored in the union with `dest`, which an execve does not use). */
struct ap_exec_info {
    unsigned long long caps;          /* effective capability mask of the caller */
    unsigned long long ino;           /* the executed file, after a successful exec (0 otherwise) */
    unsigned long long size;
    unsigned long long mtime;         /* seconds */
    unsigned int dev;                 /* kernel dev_t (major << 20 | minor) */
    unsigned int euid;
    unsigned int loginuid;            /* 0xffffffff = unset */
    unsigned int sid;                 /* session id, in the initial pid namespace */
    unsigned int nargs;               /* arguments seen, at most AP_MAX_TOTAL_ARGS */
    unsigned int pad;
    char tty[16];                     /* controlling tty name, empty if none */
    char pcomm[16];                   /* the parent's comm */
};

struct ap_event {
    unsigned int kind;
    unsigned int pid;                 /* tgid, as seen by the kernel */
    unsigned long long ts;            /* ktime, nanoseconds since boot */
    unsigned long long cgroup;        /* cgroup-v2 id of the calling task */
    unsigned long long flags;         /* mount: flags argument; AP_EV_SYSCALL: first numeric argument */
    long long ret;                    /* the syscall's return value (0 or a negative errno) */
    unsigned long long aux;           /* AP_EV_SYSCALL: second numeric argument (see enum ap_sc) */
    unsigned int ppid;                /* tgid of the real parent */
    unsigned int argc;                /* execve: argv strings captured in this record */
    unsigned int cont;                /* execve: bit i set = argv[i] continues in chunk records */
    unsigned int truncated;           /* execve: more arguments than AP_MAX_ARGS */
    unsigned int blocked;             /* an LSM hook denied the call (ret is then an -EPERM) */
    unsigned int lineage_root;        /* tgid of the watched process this one descends from; 0 when not tracked */
    unsigned int exit_code;           /* exit: raw wait status (code << 8 | signal) */
    unsigned int sc;                  /* AP_EV_SYSCALL: enum ap_sc */
    unsigned short net;               /* connect/bind/listen/send: 0 = none, else AF_INET or AF_INET6 */
    unsigned short port;              /* host byte order */
    unsigned char addr[16];
    unsigned char sock_type;          /* SOCK_STREAM or SOCK_DGRAM for inet records */
    unsigned char dns_ok;             /* dns holds a parsed query name; aux = qtype */
    unsigned char has_resolved;
    unsigned char pad;
    char comm[16];
    char path[AP_PATH_LEN];           /* execve: filename; connect: socket path; mount: device; dns: query name */
    union {
        char dest[AP_PATH_LEN];       /* mount: target directory; rename: new path */
        struct ap_exec_info xi;       /* execve */
    };
    char resolved[AP_PATH_LEN];       /* file records: the full path the kernel resolved */
    char argv[AP_MAX_ARGS][AP_ARG_LEN];
};

struct ap_chunk {
    unsigned int kind;                /* AP_EV_ARG_CHUNK */
    unsigned int pid;
    unsigned long long exec_ts;       /* ts of the launch record this chunk belongs to */
    unsigned long long cgroup;
    long long ret;                    /* the launch's return value */
    unsigned int ppid;
    unsigned int lineage_root;
    unsigned int arg;                 /* argv index */
    unsigned int chunk;               /* 1 for the second slot, and so on */
    unsigned int last;                /* 1 when this is the final slot of the argument */
    unsigned int len;                 /* bytes of text in data */
    char data[AP_ARG_LEN];
};

/* Process ancestry, kept in the `procs` map for every watched process (key: tgid). */
struct ap_proc {
    unsigned int ppid;                /* tgid of the parent at fork time */
    unsigned int root;                /* tgid of the watched process this one descends from */
    unsigned long long cgroup;        /* cgroup id the process was forked in */
    unsigned long long start_ts;      /* ktime of the fork, nanoseconds since boot */
};

#endif /* AP_COLLECT_H */
