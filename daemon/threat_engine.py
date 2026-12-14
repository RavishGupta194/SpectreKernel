"""
SpectreKernel Unified Entrypoint Forwarder:
threat_engine.py has been unified into daemon/spectre_engine.py.
daemon/spectre_engine.py combines all 5 eBPF tracepoints (execve, connect, openat, init_module, finit_module),
behavioral socket analysis, sliding-window Shannon entropy burst detection, File Integrity Monitoring,
and the hardened localhost HTTP telemetry control plane.
"""
import os
import sys

if __name__ == "__main__":
    print("==============================================================================")
    print(" 🛡️ SPECTREKERNEL UNIFIED DAEMON INITIALIZER")
    print(" [*] Directing execution to core production daemon: daemon/spectre_engine.py")
    print("==============================================================================")
    engine_path = os.path.join(os.path.dirname(__file__), "spectre_engine.py")
    os.execv(sys.executable, [sys.executable, engine_path] + sys.argv[1:])

