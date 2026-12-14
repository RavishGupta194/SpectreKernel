#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct rootkit_event_t {
    u32 pid;
    u32 uid;
    u32 event_type; /* 1 = Kernel Module Load Attempt, 2 = Process Memory Injection */
    char comm[16];
};

BPF_PERF_OUTPUT(rootkit_events);

/* Intercept Kernel Module Loading (sys_enter_init_module / finit_module) */
int trace_module_load(struct pt_regs *ctx) {
    struct rootkit_event_t event = {};
    event.event_type = 1;
    
    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.uid = bpf_get_current_uid_gid();
    
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    rootkit_events.perf_submit(ctx, &event, sizeof(event));
    return 0;
}
