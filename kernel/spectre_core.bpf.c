#include <linux/sched.h>
#include <linux/net.h>
#include <linux/in.h>

#define TASK_COMM_LEN 16

/* Unified Event Type Enum (Matches daemon/constants.py) */
enum event_type_e {
    EVENT_EXECVE       = 1,
    EVENT_CONNECT      = 2,
    EVENT_OPENAT       = 3,
    EVENT_MODULE_LOAD  = 4,
    EVENT_DUP2         = 6
};

/* Unified Telemetry Event Buffer Structure */
struct kernel_event_t {
    u32 type;          /* enum event_type_e */
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 daddr;         /* IPv4 Destination Address */
    u16 dport;         /* Destination Port */
    u16 __pad;         /* Explicit 2-byte alignment padding to 32-bit boundary */
    u32 oldfd;         /* Source descriptor for dup2/dup3 */
    u32 newfd;         /* Target stdio descriptor for dup2/dup3 (0=stdin, 1=stdout, 2=stderr) */
    u64 ktime_ns;      /* Kernel timestamp in nanoseconds for measurable latency */
    char comm[TASK_COMM_LEN];
    char filename[128];
};

BPF_PERF_OUTPUT(kernel_events);

/* Tracepoint Probe 1: Intercept Process Executions (sys_enter_execve) */
TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct kernel_event_t event = {};
    event.type = EVENT_EXECVE;
    event.ktime_ns = bpf_ktime_get_ns();
    
    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.uid = bpf_get_current_uid_gid();
    
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event.ppid = task->real_parent->tgid;
    
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    
    kernel_events.perf_submit(args, &event, sizeof(event));
    return 0;
}

/* Tracepoint Probe 2: Intercept Outbound Network Connections (sys_enter_connect) */
TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    struct sockaddr_in uservaddr;
    if (args->addrlen < sizeof(struct sockaddr_in)) {
        return 0;
    }

    if (bpf_probe_read_user(&uservaddr, sizeof(uservaddr), args->uservaddr) != 0) {
        return 0;
    }

    if (uservaddr.sin_family != AF_INET) {
        return 0;
    }

    struct kernel_event_t event = {};
    event.type = EVENT_CONNECT;
    event.ktime_ns = bpf_ktime_get_ns();

    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.uid = bpf_get_current_uid_gid();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event.ppid = task->real_parent->tgid;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    event.daddr = uservaddr.sin_addr.s_addr;
    event.dport = __builtin_bswap16(uservaddr.sin_port);

    // Ignore benign background NTP time sync traffic (port 123)
    if (event.dport == 123) {
        return 0;
    }

    kernel_events.perf_submit(args, &event, sizeof(event));
    return 0;
}

/* Tracepoint Probe 3: Intercept File Access & Modification (sys_enter_openat) */
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    // Only intercept file write/creation modifications (O_WRONLY=1, O_RDWR=2, O_CREAT=64, O_TRUNC=512)
    int flags = args->flags;
    if ((flags & (1 | 2 | 64 | 512)) == 0) {
        return 0; // Ignore passive read-only operations
    }

    struct kernel_event_t event = {};
    event.type = EVENT_OPENAT;
    event.ktime_ns = bpf_ktime_get_ns();
    
    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.uid = bpf_get_current_uid_gid();
    
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event.ppid = task->real_parent->tgid;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    bpf_probe_read_user_str(&event.filename, sizeof(event.filename), args->filename);
    
    // Ignore benign virtual and library paths (/proc, /sys, /dev, /usr, /lib)
    if (event.filename[0] == '/' && (event.filename[1] == 'p' || event.filename[1] == 's' || event.filename[1] == 'd' || event.filename[1] == 'u' || event.filename[1] == 'l')) {
        return 0;
    }

    kernel_events.perf_submit(args, &event, sizeof(event));
    return 0;
}

/* Tracepoint Probe 4: Anti-Rootkit Interception — Kernel Module Loading (init_module) */
TRACEPOINT_PROBE(syscalls, sys_enter_init_module) {
    struct kernel_event_t event = {};
    event.type = EVENT_MODULE_LOAD;
    event.ktime_ns = bpf_ktime_get_ns();

    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.uid = bpf_get_current_uid_gid();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event.ppid = task->real_parent->tgid;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    __builtin_memcpy(event.filename, "sys_enter_init_module", 22);

    kernel_events.perf_submit(args, &event, sizeof(event));
    return 0;
}

/* Tracepoint Probe 5: Anti-Rootkit Interception — Kernel Module Loading from FD (finit_module) */
TRACEPOINT_PROBE(syscalls, sys_enter_finit_module) {
    struct kernel_event_t event = {};
    event.type = EVENT_MODULE_LOAD;
    event.ktime_ns = bpf_ktime_get_ns();

    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.uid = bpf_get_current_uid_gid();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event.ppid = task->real_parent->tgid;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    __builtin_memcpy(event.filename, "sys_enter_finit_module", 23);

    kernel_events.perf_submit(args, &event, sizeof(event));
    return 0;
}

/* Tracepoint Probe 6: True Behavioral Reverse Shell Detection — Stdio Redirection (dup2) */
/* Detects the fundamental kernel primitive of reverse shells: cloning a network socket onto stdin (0) */
TRACEPOINT_PROBE(syscalls, sys_enter_dup2) {
    if (args->newfd != 0) {
        return 0; // Focus on stdin hijacking (the true reverse shell attack vector)
    }

    struct kernel_event_t event = {};
    event.type = EVENT_DUP2;
    event.ktime_ns = bpf_ktime_get_ns();

    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.uid = bpf_get_current_uid_gid();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event.ppid = task->real_parent->tgid;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    event.oldfd = (u32)args->oldfd;   /* Source descriptor being duplicated */
    event.newfd = (u32)args->newfd;   /* Target stdio fd 0 */
    __builtin_memcpy(event.filename, "sys_enter_dup2", 15);

    kernel_events.perf_submit(args, &event, sizeof(event));
    return 0;
}

/* Tracepoint Probe 7: True Behavioral Reverse Shell Detection — Stdio Redirection (dup3) */
TRACEPOINT_PROBE(syscalls, sys_enter_dup3) {
    if (args->newfd != 0) {
        return 0;
    }

    struct kernel_event_t event = {};
    event.type = EVENT_DUP2;
    event.ktime_ns = bpf_ktime_get_ns();

    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.uid = bpf_get_current_uid_gid();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event.ppid = task->real_parent->tgid;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    event.oldfd = (u32)args->oldfd;
    event.newfd = (u32)args->newfd;
    __builtin_memcpy(event.filename, "sys_enter_dup3", 15);

    kernel_events.perf_submit(args, &event, sizeof(event));
    return 0;
}


