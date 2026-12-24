"""
SpectreKernel v2.0 - Safe Payload Studio Simulator (GUI + CLI, Zero Execution)
================================================================================
Safely test any copied Payload Studio / Hak5 DuckyScript / PowerShell / Python /
Batch / VBS / Bash script against SpectreKernel Steps 1-3 WITHOUT running a single
instruction on your computer.

Usage:
  python windows_agent\\test_payload.py                 # Opens Safe Paste & Test GUI
  python windows_agent\\test_payload.py payload.txt     # Tests a local payload file
  python windows_agent\\test_payload.py --clipboard     # Tests copied clipboard text
  python windows_agent\\test_payload.py payload.txt --json
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import tempfile
from typing import Any, Dict, List, Optional

WIN_AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
if WIN_AGENT_DIR not in sys.path:
    sys.path.insert(0, WIN_AGENT_DIR)

from command_guard import PreEnterCommandGuard
from corpus_trainer import parse_ducky_script
from file_capability_guard import SavedFileCapabilityGuard, analyze_python_ast
from process_guard import WindowsProcessGuard

try:
    import tkinter as tk
    from tkinter import filedialog, scrolledtext
except ImportError:
    tk = None
    filedialog = None
    scrolledtext = None

_DUCKY_HINT_RE = re.compile(
    r"^\s*(?:REM\b|REM_BLOCK\b|GUI\s+[a-z0-9]|WINDOWS\s+[a-z0-9]|DELAY\s+\d+|DEFAULT_DELAY\s+\d+|DEFAULTDELAY\s+\d+|STRING(?:LN)?\s+|DEFINE\s+\S+|REPEAT\s+\d+|ATTACKMODE\b|QUACK\b)",
    re.I | re.M,
)


def _infer_script_ext(raw_text: str, filename: str = "", ext_hint: str = "") -> str:
    if ext_hint:
        return ext_hint if ext_hint.startswith(".") else "." + ext_hint
    ext = os.path.splitext(filename or "")[1].lower()
    if ext in (".py", ".pyw", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sh"):
        return ext

    low = (raw_text or "").lstrip().lower()
    if low.startswith("#!") and ("bash" in low.splitlines()[0] or "/sh" in low.splitlines()[0]):
        return ".sh"
    if any(tok in low for tok in ("list_picker", "confirmation_dialog", "ringtone ", "wait_for_input", "attackmode ")):
        return ".sh"
    if low.startswith("@echo off") or "\nvssadmin " in low or "del /f" in low:
        return ".bat"
    if "wscript.shell" in low or "createobject(" in low:
        return ".vbs"
    if any(tok in low for tok in ("powershell", "new-object", "invoke-", "add-type", "get-childitem", "$env:", "set-mppreference", "disable-netadapter", "::position")):
        return ".ps1"
    try:
        ast.parse(raw_text or "")
        if "import " in low or "def " in low or "from " in low:
            return ".py"
    except SyntaxError:
        pass
    return ".ps1"


def evaluate_pasted_payload(
    raw_text: str,
    ext_hint: str = "",
    filename: str = "<clipboard>",
) -> Dict[str, Any]:
    """
    Replays copied payload text statically through Step 1 (hardware rule note),
    Step 2 (DuckyScript parser + Pre-ENTER Guard), and Step 3 (Saved-Script AST /
    Capability + Process WatchGuard) with ZERO execution.
    """
    text = (raw_text or "").strip("\ufeff")
    if not text.strip():
        return {"error": "Empty payload text provided."}

    guard = PreEnterCommandGuard(enable_file_guard=False)
    fguard = SavedFileCapabilityGuard(command_evaluator=guard._evaluate_inline_line)
    pguard = WindowsProcessGuard(command_guard=PreEnterCommandGuard(enable_file_guard=True), dry_run=True)

    is_ducky = bool(_DUCKY_HINT_RE.search(text))
    step2_findings: List[Dict[str, Any]] = []
    step2_blocked = False
    ducky_summary: Dict[str, Any] = {}
    candidate_commands: List[str] = []

    if is_ducky:
        parsed = parse_ducky_script(text, name=filename)
        cmds = parsed.target_commands or [c for c in parsed.commands if len(c.strip()) >= 8]
        win_r = ("WIN_R" in parsed.triggers) or ("WIN_X" in parsed.triggers)
        robotic = parsed.default_delay_ms <= 35
        ducky_summary = {
            "triggers": parsed.triggers,
            "default_delay_ms": parsed.default_delay_ms,
            "windows_targeted": parsed.is_windows_targeted,
            "extracted_commands": len(cmds),
        }
        candidate_commands = cmds
        for cmd in cmds[:80]:
            verdict = guard.evaluate_command(cmd, win_r_macro=win_r, robotic_timing=robotic, check_files=False)
            step2_findings.append({
                "command": cmd[:180],
                "action": verdict.action,
                "decision": verdict.decision,
                "probability": round(verdict.probability, 3),
                "heuristic_risk": round(verdict.heuristic_risk, 3),
                "ml_score": round(verdict.ml_score, 3) if verdict.ml_score is not None else None,
                "rule_hits": verdict.rule_hits,
                "analysis_coverage": verdict.analysis_coverage,
                "reasons": verdict.reasons,
                "decoded_payloads": [d[:140] for d in verdict.decoded_payloads],
            })
            if verdict.action == "BLOCK":
                step2_blocked = True
    else:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith(("#", "REM ", "::"))]
        candidate_commands = lines[:80]
        # Evaluate joined multi-line body first (only critical/cradle patterns) + individual lines
        for cmd in lines[:60]:
            verdict = guard.evaluate_command(cmd, check_files=False)
            if verdict.action == "BLOCK":
                step2_blocked = True
                step2_findings.append({
                    "command": cmd[:180],
                    "action": verdict.action,
                    "decision": verdict.decision,
                    "probability": round(verdict.probability, 3),
                    "heuristic_risk": round(verdict.heuristic_risk, 3),
                    "ml_score": round(verdict.ml_score, 3) if verdict.ml_score is not None else None,
                    "rule_hits": verdict.rule_hits,
                    "analysis_coverage": verdict.analysis_coverage,
                    "reasons": verdict.reasons,
                    "decoded_payloads": [d[:140] for d in verdict.decoded_payloads],
                })

    # Step 3: Saved-script AST / capability inspection on simulated script file
    inferred_ext = _infer_script_ext(text, filename=filename, ext_hint=ext_hint)
    step3_file_res: Dict[str, Any] = {"action": "ALLOW", "reasons": [], "capabilities": {}, "inferred_ext": inferred_ext}
    step3_proc_hits: List[Dict[str, Any]] = []

    script_body = "\n".join(candidate_commands) if (is_ducky and candidate_commands) else text
    eval_ext = ".ps1" if (is_ducky and _infer_script_ext(script_body) == ".ps1") else (".py" if inferred_ext == ".py" else inferred_ext)
    if inferred_ext == ".py" and not is_ducky:
        ast_res = analyze_python_ast(text, file_path=filename)
        step3_file_res = {
            "inferred_ext": ".py",
            "action": ast_res.action,
            "probability": round(ast_res.probability, 3),
            "heuristic_risk": round(ast_res.heuristic_risk, 3),
            "ml_score": ast_res.ml_score,
            "rule_hits": ast_res.rule_hits,
            "analysis_coverage": ast_res.analysis_coverage,
            "analysis_completeness": getattr(ast_res, "analysis_completeness", "COMPLETE"),
            "verified_safe": getattr(ast_res, "verified_safe", False),
            "pre_execution_prevented": False,
            "reasons": ast_res.reasons,
            "capabilities": ast_res.capabilities,
        }
    else:
        with tempfile.NamedTemporaryFile("w", suffix=eval_ext, delete=False, encoding="utf-8") as tf:
            tf.write(script_body)
            tmp_path = tf.name
        try:
            f_res = fguard.inspect_file(tmp_path)
            step3_file_res = {
                "inferred_ext": eval_ext,
                "action": f_res.action,
                "probability": round(f_res.probability, 3),
                "heuristic_risk": round(f_res.heuristic_risk, 3),
                "ml_score": f_res.ml_score,
                "rule_hits": f_res.rule_hits,
                "analysis_coverage": f_res.analysis_coverage,
                "analysis_completeness": getattr(f_res, "analysis_completeness", "COMPLETE"),
                "verified_safe": getattr(f_res, "verified_safe", False),
                "pre_execution_prevented": False,
                "reasons": f_res.reasons,
                "capabilities": f_res.capabilities,
            }
        finally:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    # Simulate spawned LOLBin / shell child inspection via WindowsProcessGuard (dry-run)
    for cmd in candidate_commands[:40]:
        head = (cmd.split()[0].lower() if cmd.split() else "")
        proc_name = os.path.basename(head) if head else "powershell.exe"
        if not proc_name.endswith(".exe"):
            proc_name = proc_name + ".exe" if proc_name in ("cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "certutil", "python") else "powershell.exe"
        threat = pguard.evaluate_spawn(
            pid=99001,
            name=proc_name,
            cmdline_list=cmd.split(),
            parent_name="explorer.exe",
            recent_trigger=bool(ducky_summary.get("triggers")),
        )
        if threat is not None:
            step3_proc_hits.append({
                "process": threat.name,
                "probability": round(threat.probability, 3),
                "reasons": threat.reasons,
            })

    step3_blocked = (step3_file_res.get("action") == "BLOCK") or bool(step3_proc_hits)
    caught_by_text = step2_blocked or step3_blocked

    return {
        "filename": filename,
        "is_duckyscript": is_ducky,
        "ducky_summary": ducky_summary,
        "overall_text_verdict": "BLOCKED" if caught_by_text else "NOT_BLOCKED_BY_TEXT",
        "step1_hardware_note": (
            "If injected from an untrusted USB Rubber Ducky / BadUSB / O.MG device, "
            "Step 1 hardware quarantine blocks keystrokes on plug-in before any text runs."
        ),
        "step2_pre_enter": {
            "verdict": "BLOCK" if step2_blocked else "ALLOW",
            "findings": step2_findings[:10],
        },
        "step3_saved_file_and_process": {
            "verdict": "BLOCK" if step3_blocked else "ALLOW",
            "file_analysis": step3_file_res,
            "process_hits": step3_proc_hits[:5],
        },
    }


def _format_report(rep: Dict[str, Any]) -> str:
    if "error" in rep:
        return f"ERROR: {rep['error']}"

    lines = [
        "========================================================================",
        "SPECTREKERNEL v2.0 | SAFE PAYLOAD STUDIO SIMULATOR (ZERO EXECUTION)",
        "========================================================================",
        f"Source / File      : {rep['filename']}",
        f"Detected Format    : {'DuckyScript Keystroke Payload' if rep['is_duckyscript'] else 'Direct Script / Command'}",
        f"Overall Text Check : {rep['overall_text_verdict']}",
        "------------------------------------------------------------------------",
        f"[Step 1 USB Hardware] {rep['step1_hardware_note']}",
        "",
    ]
    if rep["ducky_summary"]:
        ds = rep["ducky_summary"]
        lines.append(
            f"[DuckyScript Info]   Triggers={ds['triggers']} | DefaultDelay={ds['default_delay_ms']}ms "
            f"| ExtractedCmds={ds['extracted_commands']}"
        )

    s2 = rep["step2_pre_enter"]
    lines.append(f"[Step 2 Pre-ENTER]   Verdict = {s2['verdict']}")
    for item in s2["findings"]:
        tag = "BLOCK" if item["action"] == "BLOCK" else "ALLOW"
        lines.append(f"  - [{tag} | {item['probability']*100:.0f}%] {item['command']}")
        if item["reasons"]:
            lines.append(f"      Reasons: {'; '.join(item['reasons'])}")
        if item["decoded_payloads"]:
            lines.append(f"      Decoded: {item['decoded_payloads'][0]}")

    s3 = rep["step3_saved_file_and_process"]
    fa = s3["file_analysis"]
    lines.extend([
        "",
        f"[Step 3 File/Proc]   Verdict = {s3['verdict']} (Simulated as *{fa.get('inferred_ext', '.ps1')})",
        f"  - Static Scan    : {fa.get('action')} | Coverage={fa.get('analysis_coverage', 'N/A')} | Reasons={'; '.join(fa.get('reasons') or ['None'])}",
    ])
    for ph in s3["process_hits"]:
        lines.append(f"  - Process Guard  : WOULD KILL {ph['process']} ({ph['probability']*100:.0f}%) -> {'; '.join(ph['reasons'])}")
    lines.append("========================================================================")
    return "\n".join(lines)


def _launch_gui() -> int:
    if tk is None or scrolledtext is None:
        print("Tkinter is unavailable; pass a file path or --clipboard instead.", file=sys.stderr)
        return 1

    root = tk.Tk()
    root.title("SpectreKernel v2.0 - Safe Payload Studio Tester (Zero Execution)")
    root.geometry("860x680")
    root.configure(bg="#0f172a")

    tk.Label(
        root,
        text="PASTE PAYLOAD STUDIO / DUCKYSCRIPT / SCRIPT CODE BELOW TO TEST SAFELY (NOTHING RUNS)",
        font=("Segoe UI", 10, "bold"),
        fg="#38bdf8",
        bg="#0f172a",
        pady=8,
    ).pack(anchor="w", padx=14)

    input_box = scrolledtext.ScrolledText(root, height=15, font=("Consolas", 10), bg="#1e293b", fg="#f8fafc", insertbackground="white")
    input_box.pack(fill="both", expand=True, padx=14, pady=4)

    status_var = tk.StringVar(value="Ready: Paste code from Payload Studio and click 'Test Safely'.")
    status_lbl = tk.Label(root, textvariable=status_var, font=("Segoe UI", 10, "bold"), fg="#eab308", bg="#0f172a")
    status_lbl.pack(anchor="w", padx=14, pady=4)

    out_box = scrolledtext.ScrolledText(root, height=14, font=("Consolas", 9), bg="#020617", fg="#e2e8f0")
    out_box.pack(fill="both", expand=True, padx=14, pady=(0, 10))

    def _run_analysis(source_name="<gui_paste>"):
        txt = input_box.get("1.0", tk.END)
        rep = evaluate_pasted_payload(txt, filename=source_name)
        out_box.delete("1.0", tk.END)
        out_box.insert("1.0", _format_report(rep))
        if rep.get("overall_text_verdict") == "BLOCKED":
            status_var.set("RESULT: BLOCKED by SpectreKernel (Command/Script Neutralized Safely!)")
            status_lbl.configure(fg="#4ade80")
        elif "error" in rep:
            status_var.set(rep["error"])
            status_lbl.configure(fg="#f87171")
        else:
            status_var.set("RESULT: Static text allowed (only Step 1 untrusted USB hardware block applies).")
            status_lbl.configure(fg="#fb923c")

    def _paste_clip():
        try:
            clip = root.clipboard_get()
        except Exception:
            clip = PreEnterCommandGuard._read_clipboard_text()
        if clip:
            input_box.delete("1.0", tk.END)
            input_box.insert("1.0", clip)
            _run_analysis("<clipboard>")

    def _load_file():
        if filedialog is None:
            return
        fp = filedialog.askopenfilename(title="Select Payload / Script File")
        if fp:
            with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                input_box.delete("1.0", tk.END)
                input_box.insert("1.0", f.read())
            _run_analysis(fp)

    btns = tk.Frame(root, bg="#0f172a")
    btns.pack(fill="x", padx=14, pady=(2, 10))
    tk.Button(btns, text="Test Safely (Zero Execution)", command=_run_analysis, bg="#16a34a", fg="white", font=("Segoe UI", 9, "bold"), padx=12, pady=6).pack(side="left", padx=4)
    tk.Button(btns, text="Paste Clipboard & Test", command=_paste_clip, bg="#0284c7", fg="white", font=("Segoe UI", 9, "bold"), padx=12, pady=6).pack(side="left", padx=4)
    tk.Button(btns, text="Open Payload File...", command=_load_file, bg="#334155", fg="white", font=("Segoe UI", 9, "bold"), padx=12, pady=6).pack(side="left", padx=4)
    tk.Button(btns, text="Clear", command=lambda: (input_box.delete("1.0", tk.END), out_box.delete("1.0", tk.END)), bg="#475569", fg="white", font=("Segoe UI", 9), padx=10, pady=6).pack(side="right", padx=4)

    root.mainloop()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SpectreKernel Safe Payload Studio Simulator (Zero Execution)")
    parser.add_argument("path", nargs="?", help="Optional payload file path to test safely")
    parser.add_argument("--clipboard", action="store_true", help="Read payload text directly from clipboard")
    parser.add_argument("--stdin", action="store_true", help="Read payload text from standard input")
    parser.add_argument("--ext", default="", help="Optional extension hint (.txt, .ps1, .py, .sh, .bat)")
    parser.add_argument("--json", action="store_true", help="Print structured JSON output")
    args = parser.parse_args()

    if not args.path and not args.clipboard and not args.stdin:
        return _launch_gui()

    source_name = "<stdin>"
    if args.path:
        source_name = args.path
        with open(args.path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read()
    elif args.clipboard:
        source_name = "<clipboard>"
        raw = PreEnterCommandGuard._read_clipboard_text()
        if not raw and tk is not None:
            r = tk.Tk()
            r.withdraw()
            try:
                raw = r.clipboard_get()
            except Exception:
                raw = ""
            r.destroy()
    else:
        raw = sys.stdin.read()

    rep = evaluate_pasted_payload(raw, ext_hint=args.ext, filename=source_name)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(_format_report(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
