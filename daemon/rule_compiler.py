import json
import os
import re

class ThreatRuleCompiler:
    def __init__(self, rule_file_path):
        self.rule_file_path = rule_file_path
        self.compiled_rules = []
        self.load_rules()

    def load_rules(self):
        if not os.path.exists(self.rule_file_path):
            self.create_default_rules()
            
        with open(self.rule_file_path, 'r') as f:
            data = json.load(f)
            self.compiled_rules = data.get("rules", [])
        print(f"[YARA RULE COMPILER] Successfully compiled {len(self.compiled_rules)} behavioral threat rules.")

    def create_default_rules(self):
        os.makedirs(os.path.dirname(self.rule_file_path), exist_ok=True)
        default_rules = {
            "version": "4.0",
            "rules": [
                {
                    "rule_id": "RULE_001_C2_PORT_TRAP",
                    "name": "C2 Reverse Shell Port Trap",
                    "severity": "CRITICAL",
                    "description": "Traps connections to dedicated C2 ports; binary name ignored to prevent renaming evasion",
                    "condition": {
                        "ports": [4444, 1337, 8888, 9001, 31337, 5555, 9999, 4445, 6667],
                        "ignore_process_name": True,
                        "action": "SIGKILL"
                    }
                },
                {
                    "rule_id": "RULE_002_STDIO_HIJACK",
                    "name": "Behavioral Stdio Redirection Hijack",
                    "severity": "CRITICAL",
                    "description": "Intercepts dup2/dup3 cloning sockets to stdin(0), stdout(1), or stderr(2)",
                    "condition": {
                        "event_types": [6],
                        "target_fds": [0, 1, 2],
                        "action": "SIGKILL"
                    }
                },
                {
                    "rule_id": "RULE_003_OFFENSIVE_TOOL",
                    "name": "Dual Offensive Tool & High Port Trapping",
                    "severity": "HIGH",
                    "description": "Intercepts netcat/socat connecting outbound to high ports >= 1024",
                    "condition": {
                        "process_names": ["nc", "ncat", "netcat", "socat"],
                        "min_port": 1024,
                        "exclude_ports": [80, 443, 53],
                        "action": "SIGKILL"
                    }
                },
                {
                    "rule_id": "RULE_004_RANSOMWARE_ENTROPY",
                    "name": "High Shannon Entropy Encryption Burst",
                    "severity": "CRITICAL",
                    "description": "Detects high-entropy (>7.0) rapid file modification burst",
                    "condition": {
                        "max_entropy": 7.0,
                        "action": "SIGKILL"
                    }
                },
                {
                    "rule_id": "RULE_005_UNAUTHORIZED_ROOTKIT",
                    "name": "Kernel Module Rootkit Injection",
                    "severity": "CRITICAL",
                    "description": "Blocks unauthorized LKM loading via init_module/finit_module",
                    "condition": {
                        "syscalls": ["init_module", "finit_module", "sys_enter_init_module", "sys_enter_finit_module"],
                        "action": "SIGKILL"
                    }
                }
            ]
        }
        with open(self.rule_file_path, 'w') as f:
            json.dump(default_rules, f, indent=4)

    def evaluate_event(self, event_data):
        for rule in self.compiled_rules:
            cond = rule.get("condition", {})
            
            # Tier 1: Dedicated C2 Port Trap (Process Name Ignored)
            if "ports" in cond and cond.get("ignore_process_name"):
                if event_data.get("port") in cond["ports"]:
                    return True, rule["rule_id"], rule["name"], cond.get("action", "SIGKILL")

            # Tier 2: Stdio Redirection Hijack (dup2/dup3 onto fd 0, 1, 2)
            if "event_types" in cond and "target_fds" in cond:
                if event_data.get("type") in cond["event_types"] and event_data.get("newfd") in cond["target_fds"]:
                    return True, rule["rule_id"], rule["name"], cond.get("action", "SIGKILL")

            # Tier 3: Offensive Tool + High Port
            if "process_names" in cond and ("min_port" in cond or "ports" in cond):
                proc_match = any(p in event_data.get("name", "").lower() for p in cond["process_names"])
                port = event_data.get("port", 0)
                if proc_match:
                    if "ports" in cond and port in cond["ports"]:
                        return True, rule["rule_id"], rule["name"], cond.get("action", "SIGKILL")
                    if "min_port" in cond and port >= cond["min_port"]:
                        if port not in cond.get("exclude_ports", []):
                            return True, rule["rule_id"], rule["name"], cond.get("action", "SIGKILL")

            # Ransomware: High Shannon Entropy Threshold
            if "max_entropy" in cond and event_data.get("entropy", 0.0) >= cond["max_entropy"]:
                return True, rule["rule_id"], rule["name"], cond.get("action", "SIGKILL")

            # Rootkits: Syscall Interception
            if "syscalls" in cond and (event_data.get("syscall") in cond["syscalls"] or event_data.get("filename") in cond["syscalls"]):
                return True, rule["rule_id"], rule["name"], cond.get("action", "SIGKILL")

        return False, None, None, None

if __name__ == "__main__":
    compiler = ThreatRuleCompiler("rules/threat_rules.json")
