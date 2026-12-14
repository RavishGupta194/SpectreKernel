from bcc import BPF
import ctypes
import time
import os
import sys

print("""
 ☣️ SpectreKernel Threat Engine | Kernel Space Interceptor Active
 ---------------------------------------------------------------
 [*] Injecting C eBPF probes into Linux Kernel...
 [*] Attached to Syscall: sys_enter_execve
 [*] Listening for real-time process executions... Press Ctrl+C to stop.
""")

# Define C-compatible data structure matching process_event_t
class ProcessEvent(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16)
    ]

# Load C eBPF source code
C_PROBE_PATH = os.path.join(os.path.dirname(__file__), "../kernel/process_monitor.bpf.c")

with open(C_PROBE_PATH, "r") as f:
    bpf_text = f.read()

# Load C program into Kernel BPF JIT Compiler
b = BPF(text=bpf_text)
b.attach_kprobe(event=b.get_syscall_fnname("execve"), fn_name="trace_process_exec")

# Callback function executed when kernel emits a perf event
def print_event(cpu, data, size):
    event = ctypes.cast(data, ctypes.POINTER(ProcessEvent)).contents
    process_name = event.comm.decode("utf-8", "replace")
    
    # Anomaly Detector: Highlight suspicious shell or exfiltration tools
    suspicious_flag = ""
    if process_name in ["bash", "sh", "zsh", "nc", "ncat", "curl", "wget"]:
        suspicious_flag = " 🚨 [ALERT: SUSPICIOUS PROCESS EXECUTION]"

    print(f"[KERNEL INTERCEPT] PID: {event.pid:<6} | Parent PID: {event.ppid:<6} | Command: {process_name}{suspicious_flag}")

# Attach perf event buffer
b["process_events"].open_perf_buffer(print_event)

# Kernel Event Polling Loop
try:
    while True:
        b.perf_buffer_poll()
except KeyboardInterrupt:
    print("\n[!] Detaching eBPF Probes from Linux Kernel. Exit cleanly.")
    sys.exit(0)
