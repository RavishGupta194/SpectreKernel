#!/usr/bin/env python3
"""
SpectreKernel Shared Allow-Once Authorization Broker
====================================================
Coordinates single-use Pre-ENTER approvals between `PreEnterCommandGuard`,
`WindowsProcessGuard`, and `daemon/spectre_engine.py` without broad exclusions.

Security guarantees:
- Pre-ENTER gating: spawn grace is NEVER active before `consume_pre_enter()`.
- Single-use consumption across both Pre-ENTER and spawned processes.
- Script integrity binding via SHA-256 (invalidated on disk tamper before or after Enter).
- Execution-context scoping: optional HWND, CWD, and parent PID constraints reject
  unrelated callers without consuming legitimate pending tokens.
- Critical-flag isolation: file-backed grace fallback rejects injected bypass flags.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from typing import Callable, Dict, Iterable, List, Optional, Tuple


class AllowOnceBroker:
    """Thread-safe, context-scoped, SHA-256-bound single-use authorization broker."""

    def __init__(
        self,
        ttl_sec: float = 120.0,
        process_grace_sec: float = 15.0,
        on_spawn_grace_armed: Optional[Callable[[Dict[str, object]], None]] = None,
    ):
        self.ttl_sec = float(ttl_sec)
        self.process_grace_sec = min(15.0, max(1.0, float(process_grace_sec)))
        self.on_spawn_grace_armed = on_spawn_grace_armed
        self._lock = threading.Lock()
        # hash -> (expiry_ts, abs_target_file, file_sha256, expected_hwnd, expected_cwds, expected_ppids)
        self._pre_enter_tokens: Dict[str, Tuple[float, str, str, int, frozenset, frozenset]] = {}
        # hash -> (expiry_ts, abs_target_file, file_sha256, expected_cwds, expected_ppids)
        self._process_grace_tokens: Dict[str, Tuple[float, str, str, frozenset, frozenset]] = {}
        # abs_target_file -> (expiry_ts, file_sha256, expected_cwds, expected_ppids)
        self._file_grace_tokens: Dict[str, Tuple[float, str, frozenset, frozenset]] = {}

    @staticmethod
    def _hash_file_sha256(path: str) -> str:
        if not path:
            return ""
        try:
            ap = os.path.abspath(path)
            if not os.path.isfile(ap):
                return ""
            h = hashlib.sha256()
            with open(ap, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return ""

    @staticmethod
    def hash_cmd(cmd: str) -> str:
        norm = re.sub(r"\s+", " ", (cmd or "").strip().lower())
        return hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()

    @staticmethod
    def _norm_cwds(cwds: Optional[Iterable[str]]) -> frozenset:
        if not cwds:
            return frozenset()
        out = []
        for d in cwds:
            if d:
                try:
                    out.append(os.path.abspath(str(d)).lower())
                except (OSError, ValueError):
                    continue
        return frozenset(out)

    @staticmethod
    def _norm_ppids(ppids: Optional[Iterable[int]]) -> frozenset:
        if not ppids:
            return frozenset()
        out = []
        for p in ppids:
            try:
                ip = int(p)
                if ip > 0:
                    out.append(ip)
            except (TypeError, ValueError):
                continue
        return frozenset(out)

    @staticmethod
    def _context_matches(
        expected_cwds: frozenset,
        expected_ppids: frozenset,
        actual_cwd: str,
        actual_ppid: int,
    ) -> bool:
        if expected_ppids:
            if not actual_ppid or int(actual_ppid) not in expected_ppids:
                return False
        if expected_cwds:
            if not actual_cwd:
                return False
            try:
                norm_actual = os.path.abspath(actual_cwd).lower()
            except (OSError, ValueError):
                return False
            if norm_actual not in expected_cwds:
                return False
        return True

    @classmethod
    def _candidate_hashes(cls, cmd: str) -> List[str]:
        norm = re.sub(r"\s+", " ", (cmd or "").strip().lower())
        if not norm:
            return []
        variants = [norm]
        # Quote-normalized form matches `"C:\path\a.ps1"` with `C:\path\a.ps1` without changing args
        dequoted = " ".join(tok.strip('"').strip("'") for tok in norm.split(" "))
        for seed in (norm, dequoted):
            if seed and seed not in variants:
                variants.append(seed)
            parts = seed.split(" ", 1)
            head = parts[0].strip('"\'')
            base = os.path.basename(head)
            stem = base[:-4] if base.endswith(".exe") else base
            rest = (" " + parts[1]) if len(parts) > 1 else ""
            for alt in (base + rest, stem + rest, f"{stem}.exe{rest}"):
                if alt not in variants:
                    variants.append(alt)
        return [hashlib.sha256(v.encode("utf-8", errors="ignore")).hexdigest() for v in variants]

    @staticmethod
    def _prune(store: Dict, now: float) -> None:
        expired = [k for k, v in store.items() if float(v[0]) <= now]
        for k in expired:
            store.pop(k, None)

    def grant(
        self,
        cmd: str,
        now: Optional[float] = None,
        target_file: str = "",
        file_sha256: str = "",
        expected_hwnd: int = 0,
        expected_cwds: Optional[Iterable[str]] = None,
        expected_ppids: Optional[Iterable[int]] = None,
    ) -> None:
        hashes = self._candidate_hashes(cmd)
        if not hashes:
            return
        ts = now if now is not None else time.monotonic()
        abs_tf = os.path.abspath(target_file).lower() if target_file else ""
        bound_sha = file_sha256 or (self._hash_file_sha256(target_file) if abs_tf else "")
        norm_hwnd = int(expected_hwnd or 0)
        norm_cwds = self._norm_cwds(expected_cwds)
        norm_ppids = self._norm_ppids(expected_ppids)
        exp = ts + self.ttl_sec
        with self._lock:
            self._prune(self._pre_enter_tokens, ts)
            self._prune(self._process_grace_tokens, ts)
            self._prune(self._file_grace_tokens, ts)
            for h in hashes:
                self._pre_enter_tokens[h] = (exp, abs_tf, bound_sha, norm_hwnd, norm_cwds, norm_ppids)

    def arm_process_grace(
        self,
        cmd: str,
        now: Optional[float] = None,
        target_file: str = "",
        file_sha256: str = "",
        ttl_sec: Optional[float] = None,
        expected_cwds: Optional[Iterable[str]] = None,
        expected_ppids: Optional[Iterable[int]] = None,
    ) -> Dict[str, object]:
        """Arms short-lived spawn grace explicitly (used by Pre-ENTER promotion and daemon sync)."""
        hashes = self._candidate_hashes(cmd)
        ts = now if now is not None else time.monotonic()
        grace_sec = self.process_grace_sec if ttl_sec is None else min(15.0, max(1.0, float(ttl_sec)))
        abs_tf = os.path.abspath(target_file).lower() if target_file else ""
        bound_sha = file_sha256 or (self._hash_file_sha256(target_file) if abs_tf else "")
        norm_cwds = expected_cwds if isinstance(expected_cwds, frozenset) else self._norm_cwds(expected_cwds)
        norm_ppids = expected_ppids if isinstance(expected_ppids, frozenset) else self._norm_ppids(expected_ppids)
        proc_exp = ts + grace_sec
        with self._lock:
            self._prune(self._process_grace_tokens, ts)
            self._prune(self._file_grace_tokens, ts)
            for h in hashes:
                self._process_grace_tokens[h] = (proc_exp, abs_tf, bound_sha, norm_cwds, norm_ppids)
            if abs_tf:
                self._file_grace_tokens[abs_tf] = (proc_exp, bound_sha, norm_cwds, norm_ppids)
        return {
            "cmd": cmd,
            "target_file": abs_tf,
            "file_sha256": bound_sha,
            "ttl_sec": grace_sec,
            "expected_cwds": sorted(norm_cwds),
            "expected_ppids": sorted(norm_ppids),
        }

    def consume_pre_enter(
        self,
        cmd: str,
        now: Optional[float] = None,
        target_file: str = "",
        hwnd: int = 0,
    ) -> bool:
        hashes = self._candidate_hashes(cmd)
        ts = now if now is not None else time.monotonic()
        actual_tf = os.path.abspath(target_file).lower() if target_file else ""
        armed_payload: Optional[Dict[str, object]] = None
        with self._lock:
            self._prune(self._pre_enter_tokens, ts)
            matched_entry = None
            for h in hashes:
                entry = self._pre_enter_tokens.get(h)
                if entry is not None and entry[0] > ts:
                    matched_entry = entry
                    break
            if matched_entry is None:
                return False

            _, expected_tf, expected_sha, expected_hwnd, norm_cwds, norm_ppids = matched_entry
            if expected_hwnd and int(hwnd or 0) != expected_hwnd:
                return False
            if expected_tf and actual_tf != expected_tf:
                return False

            for h in hashes:
                self._pre_enter_tokens.pop(h, None)

            if expected_tf and expected_sha and self._hash_file_sha256(target_file) != expected_sha:
                return False

            proc_exp = ts + self.process_grace_sec
            for h in hashes:
                self._process_grace_tokens[h] = (proc_exp, expected_tf, expected_sha, norm_cwds, norm_ppids)
            if expected_tf:
                self._file_grace_tokens[expected_tf] = (proc_exp, expected_sha, norm_cwds, norm_ppids)

            armed_payload = {
                "cmd": cmd,
                "target_file": expected_tf,
                "file_sha256": expected_sha,
                "ttl_sec": self.process_grace_sec,
                "expected_cwds": sorted(norm_cwds),
                "expected_ppids": sorted(norm_ppids),
            }

        if self.on_spawn_grace_armed and armed_payload is not None:
            try:
                self.on_spawn_grace_armed(armed_payload)
            except Exception:
                pass
        return True

    def consume_process(
        self,
        cmd: str,
        now: Optional[float] = None,
        target_file: str = "",
        has_critical_flags: bool = False,
        ppid: int = 0,
        cwd: str = "",
    ) -> bool:
        hashes = self._candidate_hashes(cmd)
        ts = now if now is not None else time.monotonic()
        actual_tf = os.path.abspath(target_file).lower() if target_file else ""
        with self._lock:
            self._prune(self._process_grace_tokens, ts)
            self._prune(self._file_grace_tokens, ts)

            matched_entry = None
            for h in hashes:
                entry = self._process_grace_tokens.get(h)
                if entry is not None and entry[0] > ts:
                    matched_entry = entry
                    break
            if matched_entry is not None:
                _, expected_tf, expected_sha, norm_cwds, norm_ppids = matched_entry
                if not self._context_matches(norm_cwds, norm_ppids, cwd, ppid):
                    return False
                if expected_tf:
                    if actual_tf != expected_tf:
                        return False
                    for h in hashes:
                        self._process_grace_tokens.pop(h, None)
                    self._file_grace_tokens.pop(expected_tf, None)
                    if expected_sha and self._hash_file_sha256(target_file) != expected_sha:
                        return False
                    return True
                for h in hashes:
                    self._process_grace_tokens.pop(h, None)
                return True

            if actual_tf and not has_critical_flags:
                f_entry = self._file_grace_tokens.get(actual_tf)
                if f_entry is not None and f_entry[0] > ts:
                    _, expected_sha, norm_cwds, norm_ppids = f_entry
                    if not self._context_matches(norm_cwds, norm_ppids, cwd, ppid):
                        return False
                    self._file_grace_tokens.pop(actual_tf, None)
                    if not expected_sha or self._hash_file_sha256(target_file) == expected_sha:
                        return True
            return False

    def has_any_pre_enter(self, now: Optional[float] = None) -> bool:
        if not self._pre_enter_tokens:
            return False
        ts = now if now is not None else time.monotonic()
        with self._lock:
            self._prune(self._pre_enter_tokens, ts)
            return bool(self._pre_enter_tokens)

    def has_pre_enter(self, cmd: str, now: Optional[float] = None) -> bool:
        if not self._pre_enter_tokens:
            return False
        hashes = self._candidate_hashes(cmd)
        ts = now if now is not None else time.monotonic()
        with self._lock:
            self._prune(self._pre_enter_tokens, ts)
            return any(h in self._pre_enter_tokens for h in hashes)
