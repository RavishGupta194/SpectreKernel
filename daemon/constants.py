# ==============================================================================
# ☣️ SPECTREKERNEL UNIFIED EVENT TYPES & SCHEMA CONSTANTS
# ==============================================================================
# Centralized single source of truth for all eBPF kernel events and user-space daemons.
# Eliminates magic number collisions across probes and engines.

# Event Type Codes
EVENT_TYPE_EXECVE       = 1  # Process execution (sys_enter_execve)
EVENT_TYPE_CONNECT      = 2  # Outbound TCP network socket (sys_enter_connect)
EVENT_TYPE_OPENAT       = 3  # File open / write / modification (sys_enter_openat)
EVENT_TYPE_MODULE_LOAD  = 4  # Anti-rootkit kernel module injection (sys_enter_init_module / finit_module)
EVENT_TYPE_FIM_TAMPER   = 5  # File integrity baseline violation (SHA-256 mismatch)
EVENT_TYPE_DUP2         = 6  # Behavioral Reverse Shell stdio duplication (sys_enter_dup2 / dup3)

# Human-Readable Type Tags
EVENT_NAMES = {
    EVENT_TYPE_EXECVE: "SYS_EXECVE",
    EVENT_TYPE_CONNECT: "NET_CONNECT",
    EVENT_TYPE_OPENAT: "SYS_OPENAT",
    EVENT_TYPE_MODULE_LOAD: "ROOTKIT_LKM",
    EVENT_TYPE_FIM_TAMPER: "FIM_TAMPER",
    EVENT_TYPE_DUP2: "SYS_DUP2_STDIO"
}

# Detection Thresholds
DEFAULT_ENTROPY_THRESHOLD = 7.0
SLIDING_WINDOW_SECONDS    = 3.0
BURST_FILE_COUNT          = 2
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS   = 120  # Safe threshold for multiple dashboard clients

# Suspicious Egress Ports (Common Reverse Shell C2 Targets)
SUSPICIOUS_REVERSE_SHELL_PORTS = {4444, 1337, 8888, 9001, 9999, 4445, 5555, 31337, 6667}
