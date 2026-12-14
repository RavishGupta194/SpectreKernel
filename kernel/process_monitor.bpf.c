#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

/* Structure to stream process telemetry from Kernel space to User space */
struct process_event_t {
    u32 pid;
    u32 ppid;
    char comm[TASK_COMM_LEN];
};

/* BPF Perf Buffer Map for high-speed event streaming */
BPF_PERF_OUTPUT(process_events);

/* eBPF Probe: Intercepts sys_enter_execve kernel system call */
int trace_process_exec(struct pt_regs *ctx) {
    struct process_event_t event = {};
    
    /* 1. Extract Process ID (PID) */
    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    
    /* 2. Extract Parent Process ID (PPID) */
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event.ppid = task->real_parent->tgid;
    
    /* 3. Extract Process Command Name (e.g. bash, nginx, python) */
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    
    /* 4. Submit event buffer to user-space daemon */
    process_events.perf_submit(ctx, &event, sizeof(event));
    
    return 0;
}
