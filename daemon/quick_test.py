from bcc import BPF
import ctypes
import os

bpf_text = """
#include <linux/sched.h>

struct exec_event_t {
    u32 pid;
    char comm[16];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct exec_event_t event = {};
    u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    events.perf_submit(args, &event, sizeof(event));
    return 0;
}
"""

class ExecEvent(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16)
    ]

b = BPF(text=bpf_text)

print("""
 ===============================================================
 ☣️ SPECTREKERNEL TRACEPOINT VERIFIER
 ===============================================================
 [*] Attached Tracepoint Hook: syscalls:sys_enter_execve
 [*] Waiting for process execution events...
""")

def print_event(cpu, data, size):
    event = ctypes.cast(data, ctypes.POINTER(ExecEvent)).contents
    cmd_name = event.comm.decode("utf-8", "replace").strip("\x00")
    print(f" 🎯 [REAL KERNEL INTERCEPT] PID: {event.pid:<6} | Command: {cmd_name}")

b["events"].open_perf_buffer(print_event)

while True:
    b.perf_buffer_poll()
