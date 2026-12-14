#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <bcc/proto.h>

/* Structure to stream outbound network socket telemetry from Kernel space */
struct network_event_t {
    u32 pid;
    u32 daddr;
    u16 dport;
    char comm[TASK_COMM_LEN];
};

/* BPF Perf Buffer Map for network events */
BPF_PERF_OUTPUT(network_events);

/* eBPF Probe: Intercepts sys_enter_connect kernel system call for TCP sockets */
int trace_connect(struct pt_regs *ctx, int sockfd, struct sockaddr *addr, int addrlen) {
    struct network_event_t event = {};
    
    /* 1. Extract Process ID & Command Name */
    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    
    /* 2. Extract Destination IP & Port if AF_INET (IPv4) */
    if (addr != NULL && addr->sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)addr;
        event.daddr = sin->sin_addr.s_addr;
        event.dport = ntohs(sin->sin_port);
        
        /* 3. Submit network event to user-space threat engine */
        network_events.perf_submit(ctx, &event, sizeof(event));
    }
    
    return 0;
}
