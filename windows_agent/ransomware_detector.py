"""
SpectreKernel Phase 4 - Contextual Multi-Signal Ransomware Behaviour Detector
=============================================================================
STRICTLY OBSERVATION-ONLY (`WARN` / `OBSERVED_ONLY`, `pre_execution_prevented=False`).
Zero automatic process kills, zero file locks/quarantines, zero real ransomware execution.

Core Security Design Rule:
  A single signal (such as a `.locked` extension, bulk file writes, or high entropy
  alone) NEVER classifies activity as ransomware. High-confidence indicators require
  multiple independent signals converging within a bounded sliding window:
    1. FILE_VELOCITY         - Distinct non-noise file operations/sec
    2. EXTENSION_MUTATION    - Non-browser/non-temp extension-changing renames
    3. ENTROPY_ANOMALY       - Whole-file ΔH AND 1 KB block-level entropy (catches
                               zero-padded header & intermittent block-skip evasion)
    4. DIRECTORY_SPREAD      - Distinct affected directories (single-folder churn != sweep)
    5. PROCESS_CONTEXT       - Direct PID attribution (when supplied) or clearly labeled
                               temporal correlation with recent shell/LOLBin spawns
    6. TEMPORAL_CORRELATION  - Multi-dir identical note drop, create+delete pairing,
                               untrusted HID arrival, or shadow-copy tamper indicators

Privacy & Honesty Guarantees:
  - `METADATA_ONLY`: caches SHA-256 path hashes and numeric entropy stats only (never
    raw file contents or raw user document text).
  - Heuristic risk scores are documented rule weights on [0.0, 1.0], NOT statistically
    calibrated probabilities.
  - Explicitly labels `pid_attribution` as `DIRECT`, `TEMPORAL_CORRELATION`, or
    `UNATTRIBUTED` (never fabricates file-operation ownership on Win32
    `ReadDirectoryChangesW`).
"""

from __future__ import annotations

import collections
from dataclasses import dataclass, field
import hashlib
import math
import os
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

try:
    from .runtime_telemetry import (
        DeviceArrivalEvent,
        ProcessSpawnEvent,
        TARGET_SHELL_IMAGES,
        normalize_image_name,
    )
except ImportError:
    from runtime_telemetry import (
        DeviceArrivalEvent,
        ProcessSpawnEvent,
        TARGET_SHELL_IMAGES,
        normalize_image_name,
    )


# ---------------------------------------------------------------------------
# Constants & Documented Thresholds
# ---------------------------------------------------------------------------

ENTROPY_SAMPLE_MAX_BYTES = 65536
ENTROPY_BLOCK_SIZE = 1024
HIGH_ENTROPY_BLOCK_THRESHOLD = 7.2
HIGH_ENTROPY_WHOLE_THRESHOLD = 7.2
ENTROPY_DELTA_THRESHOLD = 1.5
BLOCK_HIGH_RATIO_THRESHOLD = 0.35

DEFAULT_WINDOW_SEC = 15.0
DEFAULT_DEDUPE_SEC = 15.0
DEFAULT_BASELINE_CACHE_MAX = 4096
DEFAULT_NOTE_MAX_BYTES = 16384

# Extensions whose contents are legitimately compressed, media, or binary containers
NATURALLY_COMPRESSED_EXTS = frozenset(
    {
        ".zip", ".gz", ".gzip", ".7z", ".rar", ".bz2", ".xz", ".zst", ".tar", ".tgz", ".cab",
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".avif", ".heic", ".tiff",
        ".mp4", ".mkv", ".avi", ".mov", ".webm", ".wmv", ".mp3", ".aac", ".flac", ".ogg", ".wav", ".m4a",
        ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub",
        ".whl", ".jar", ".war", ".apk", ".nupkg", ".crx", ".xpi",
        ".pyc", ".pyo", ".woff", ".woff2", ".ttf", ".otf",
        ".exe", ".dll", ".sys", ".msi", ".so", ".dylib", ".iso", ".img", ".vhd", ".vhdx", ".sqlite", ".db",
    }
)

# Transient build/editor/browser artifacts excluded from bulk velocity & extension mutation noise
BENIGN_CHURN_EXTS = frozenset(
    {
        ".tmp", ".temp", ".swp", ".swo", ".bak", ".part", ".partial", ".crdownload",
        ".opdownload", ".download", ".lock", ".lck", ".pid", ".log", ".pyc", ".pyo",
        ".obj", ".o", ".pdb", ".ilk", ".idb", ".class", ".cache", ".etag",
    }
)

# Download/atomic-save temp extensions whose rename TO a real extension is normal UX
ATOMIC_TEMP_BEFORE_EXTS = frozenset(
    {
        ".tmp", ".temp", ".part", ".partial", ".crdownload", ".opdownload", ".download", ".~tmp", ".swp",
    }
)

# Common text/markup extensions considered for structural multi-dir identical note-drop detection
NOTE_CANDIDATE_EXTS = frozenset({".txt", ".html", ".htm", ".hta", ".rtf", ".md", ".readme"})

# Suspicious interpreters/LOLBins for process-context weighting (NOT blanket kill/allow)
ELEVATED_RISK_IMAGES = TARGET_SHELL_IMAGES | frozenset(
    {"python", "python3", "pythonw", "py", "node", "bash", "sh", "zsh"}
)

# Signal weights (sum = 1.10, clamped to [0.0, 1.0] after multi-signal gating)
SIGNAL_WEIGHTS = {
    "FILE_VELOCITY": 0.20,
    "EXTENSION_MUTATION": 0.20,
    "ENTROPY_ANOMALY": 0.25,
    "DIRECTORY_SPREAD": 0.15,
    "PROCESS_CONTEXT": 0.15,
    "TEMPORAL_CORRELATION": 0.15,
}

# Classification tiers (gap-free partition of [0.0, 1.0])
TIER_BENIGN = "BENIGN"
TIER_SUSPICIOUS_LOW = "SUSPICIOUS_LOW"
TIER_SUSPICIOUS_ELEVATED = "SUSPICIOUS_ELEVATED"
TIER_HIGH_CONFIDENCE = "RANSOMWARE_INDICATOR_HIGH"

THRESHOLD_LOW = 0.30
THRESHOLD_ELEVATED = 0.55
THRESHOLD_HIGH = 0.75


def classify_ransomware_tier(score: float, active_signal_count: int) -> str:
    """
    Deterministic, gap-free tier mapping enforcing multi-signal gates:
      - `active_signal_count <= 1`: ALWAYS `BENIGN` (single signal never classifies as ransomware).
      - `active_signal_count == 2`: capped below `RANSOMWARE_INDICATOR_HIGH`.
      - `>= 3` independent signals required for `RANSOMWARE_INDICATOR_HIGH`.
    """
    try:
        val = float(score)
    except (TypeError, ValueError):
        return TIER_BENIGN
    if not math.isfinite(val):
        return TIER_BENIGN
    val = max(0.0, min(1.0, val))
    if active_signal_count <= 1:
        return TIER_BENIGN
    if val < THRESHOLD_LOW:
        return TIER_BENIGN
    if val < THRESHOLD_ELEVATED:
        return TIER_SUSPICIOUS_LOW
    if val < THRESHOLD_HIGH or active_signal_count < 3:
        return TIER_SUSPICIOUS_ELEVATED
    return TIER_HIGH_CONFIDENCE


# ---------------------------------------------------------------------------
# Shannon Entropy & Evasion-Resistant Block Profiling
# ---------------------------------------------------------------------------


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte over `data` (range [0.0, 8.0])."""
    length = len(data)
    if length == 0:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    inv_len = 1.0 / float(length)
    for c in counts:
        if c:
            p = c * inv_len
            ent -= p * math.log2(p)
    return round(min(8.0, max(0.0, ent)), 4)


@dataclass
class EntropyProfile:
    """Bounded numeric entropy summary (never stores raw file contents)."""
    size_bytes: int
    sample_bytes: int
    whole_entropy: float
    chunk_max_entropy: float
    high_entropy_chunk_ratio: float
    block_count: int
    evasion_mixed_blocks: bool = False
    small_content_sha256: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "size_bytes": self.size_bytes,
            "sample_bytes": self.sample_bytes,
            "whole_entropy": self.whole_entropy,
            "chunk_max_entropy": self.chunk_max_entropy,
            "high_entropy_chunk_ratio": self.high_entropy_chunk_ratio,
            "block_count": self.block_count,
            "evasion_mixed_blocks": self.evasion_mixed_blocks,
            "small_content_sha256": self.small_content_sha256,
        }


def measure_bytes_entropy_profile(
    data: bytes,
    total_size_bytes: Optional[int] = None,
    block_size: int = ENTROPY_BLOCK_SIZE,
    compute_note_hash: bool = False,
) -> EntropyProfile:
    """
    Compute whole-sample and 1 KB block-level Shannon entropy metrics.
    Block profiling detects zero-padded headers and intermittent block-skip
    encryption (e.g., alternating plaintext/ciphertext blocks).
    """
    sample = data[:ENTROPY_SAMPLE_MAX_BYTES] if len(data) > ENTROPY_SAMPLE_MAX_BYTES else data
    n = len(sample)
    total_sz = int(total_size_bytes if total_size_bytes is not None else n)
    if n == 0:
        return EntropyProfile(total_sz, 0, 0.0, 0.0, 0.0, 0, False, "")

    whole_h = shannon_entropy(sample)
    bs = max(64, int(block_size))
    block_hs: List[float] = []
    if n <= bs:
        block_hs.append(whole_h)
    else:
        for offset in range(0, n, bs):
            chunk = sample[offset : offset + bs]
            if len(chunk) >= min(128, bs):
                block_hs.append(shannon_entropy(chunk))
    if not block_hs:
        block_hs.append(whole_h)

    high_blocks = sum(1 for h in block_hs if h >= HIGH_ENTROPY_BLOCK_THRESHOLD)
    max_h = max(block_hs)
    min_h = min(block_hs)
    high_ratio = round(high_blocks / float(len(block_hs)), 4)

    # Mixed low-entropy padding + high-entropy blocks indicates header-padding or intermittent block-skip
    mixed = bool(
        len(block_hs) >= 2
        and high_blocks >= 1
        and high_ratio >= 0.25
        and (max_h - min_h) >= 2.5
        and whole_h < 7.4
    )

    note_hash = ""
    if compute_note_hash and 16 <= total_sz <= DEFAULT_NOTE_MAX_BYTES and n == total_sz:
        note_hash = hashlib.sha256(sample).hexdigest()

    return EntropyProfile(
        size_bytes=total_sz,
        sample_bytes=n,
        whole_entropy=whole_h,
        chunk_max_entropy=round(max_h, 4),
        high_entropy_chunk_ratio=high_ratio,
        block_count=len(block_hs),
        evasion_mixed_blocks=mixed,
        small_content_sha256=note_hash,
    )


def measure_file_entropy_profile(
    file_path: str,
    max_bytes: int = ENTROPY_SAMPLE_MAX_BYTES,
) -> Optional[EntropyProfile]:
    """
    Safely sample up to `max_bytes` from a local regular file for entropy profiling.
    For files larger than `max_bytes`, reads head (50%), middle (25%), and tail (25%)
    windows so >64 KB zero/plaintext header padding cannot hide encrypted payloads.
    Returns `None` if file disappeared, is a directory, or is unreadable.
    """
    if not file_path:
        return None
    try:
        st = os.stat(file_path)
        if not os.path.isfile(file_path) or st.st_size <= 0:
            return None
        file_sz = int(st.st_size)
        cap = max(1024, int(max_bytes))
        ext = os.path.splitext(file_path)[1].strip().rstrip(". ").lower()
        want_note_hash = (ext in NOTE_CANDIDATE_EXTS and file_sz <= DEFAULT_NOTE_MAX_BYTES)
        with open(file_path, "rb") as fh:
            if file_sz <= cap:
                data = fh.read(cap)
            else:
                head_sz = cap // 2
                mid_sz = cap // 4
                tail_sz = cap - head_sz - mid_sz
                head = fh.read(head_sz)
                mid_off = max(head_sz, (file_sz // 2) - (mid_sz // 2))
                fh.seek(mid_off)
                mid = fh.read(mid_sz)
                tail_off = max(mid_off + len(mid), file_sz - tail_sz)
                fh.seek(tail_off)
                tail = fh.read(tail_sz)
                data = head + mid + tail
        return measure_bytes_entropy_profile(
            data,
            total_size_bytes=file_sz,
            compute_note_hash=want_note_hash,
        )
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Alert & Evidence Models
# ---------------------------------------------------------------------------


@dataclass
class RansomwareAssessment:
    """Observation-only Phase 4 multi-signal ransomware risk assessment."""
    rule_id: str
    event_type: str
    tier: str
    decision: str  # "ALLOW" | "WARN" (observation-only in Phase 4)
    heuristic_score: float  # Documented multi-signal weight score [0.0, 1.0], NOT calibrated probability
    active_signals: Tuple[str, ...]
    signal_scores: Dict[str, float]
    pid: int = 0
    image: str = ""
    pid_attribution: str = "UNATTRIBUTED"  # "DIRECT" | "TEMPORAL_CORRELATION" | "UNATTRIBUTED"
    zone: str = ""
    summary: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    pre_execution_prevented: bool = False
    prevention_stage: str = "OBSERVATION_ONLY"
    enforcement_status: str = "OBSERVED_ONLY"
    logging_mode: str = "METADATA_ONLY"
    source: str = "RansomwareBehaviorDetector"
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "event_type": self.event_type,
            "tier": self.tier,
            "decision": self.decision,
            "heuristic_score": round(self.heuristic_score, 4),
            "active_signals": list(self.active_signals),
            "signal_scores": {k: round(v, 4) for k, v in self.signal_scores.items()},
            "pid": int(self.pid),
            "image": self.image,
            "pid_attribution": self.pid_attribution,
            "zone": self.zone,
            "summary": self.summary,
            "metadata": dict(self.metadata),
            "pre_execution_prevented": False,
            "prevention_stage": "OBSERVATION_ONLY",
            "enforcement_status": "OBSERVED_ONLY",
            "logging_mode": self.logging_mode,
            "source": self.source,
            "timestamp": self.timestamp,
        }


@dataclass
class _FsOpRecord:
    ts: float
    path_hash: str
    dir_hash: str
    zone: str
    action: str
    ext_before: str
    ext_after: str
    is_noise_ext: bool
    is_ext_mutation: bool
    is_entropy_anomaly: bool
    is_evasion_mixed: bool
    is_delete: bool
    entropy_val: float
    entropy_delta: float
    note_sha256: str
    owner_pid: int
    owner_image: str
    owner_exe_path: str
    pid_attribution: str


def _sha256_short(value: str) -> str:
    return hashlib.sha256((value or "").encode("utf-8", errors="replace")).hexdigest()[:24]


def _clamp01(x: float) -> float:
    if not math.isfinite(x):
        return 0.0
    return max(0.0, min(1.0, x))


# ---------------------------------------------------------------------------
# Multi-Signal Contextual Ransomware Detector
# ---------------------------------------------------------------------------


class RansomwareDetector:
    """
    Sliding-window multi-signal ransomware behaviour detector (observation-only).
    Uses bounded deques + O(1) ref-counted path/dir maps + bounded LRU entropy baselines
    so memory remains flat under sustained host activity.
    """

    def __init__(
        self,
        on_alert: Optional[Callable[[RansomwareAssessment], None]] = None,
        window_sec: float = DEFAULT_WINDOW_SEC,
        dedupe_sec: float = DEFAULT_DEDUPE_SEC,
        baseline_cache_max: int = DEFAULT_BASELINE_CACHE_MAX,
        max_events_retained: int = 8192,
    ):
        self.on_alert = on_alert
        self.window_sec = max(1.0, float(window_sec))
        self.dedupe_sec = max(0.0, float(dedupe_sec))
        self.baseline_cache_max = max(64, int(baseline_cache_max))
        self.max_events_retained = max(256, int(max_events_retained))

        self._lock = threading.Lock()
        self._ops: Deque[_FsOpRecord] = collections.deque()
        self._path_counts: Dict[str, int] = {}
        self._mutation_path_counts: Dict[str, int] = {}
        self._entropy_path_counts: Dict[str, int] = {}
        self._mixed_evasion_counts: Dict[str, int] = {}
        self._dir_counts: Dict[str, int] = {}
        self._delete_count: int = 0
        self._high_create_count: int = 0
        # note_sha256 -> dict[dir_hash, count]
        self._note_dirs: Dict[str, Dict[str, int]] = {}

        # path_hash -> (whole_entropy, chunk_max, high_ratio, size_bytes, ts)
        self._baseline_cache: "collections.OrderedDict[str, Tuple[float, float, float, int, float]]" = (
            collections.OrderedDict()
        )

        # Temporal corroboration contexts
        self._recent_spawns: Deque[ProcessSpawnEvent] = collections.deque(maxlen=512)
        self._recent_arrivals: Deque[DeviceArrivalEvent] = collections.deque(maxlen=128)
        self._recent_shadow_tamper_ts: Deque[float] = collections.deque(maxlen=64)

        self._dedupe_history: Dict[str, float] = {}
        self._alerts: Deque[RansomwareAssessment] = collections.deque(maxlen=256)

        self.events_processed: int = 0
        self.alerts_emitted: int = 0
        self.deduped_count: int = 0
        self.invalid_timestamp_dropped: int = 0

    def _is_valid_timestamp(self, ts: float) -> bool:
        try:
            val = float(ts)
        except (TypeError, ValueError):
            return False
        if not math.isfinite(val) or val < 0.0:
            return False
        # Reject absurd future-skewed timestamps so one bad event cannot poison the sliding window
        return val <= (time.time() + 300.0)

    def record_device_arrival(self, arrival: DeviceArrivalEvent) -> None:
        if not self._is_valid_timestamp(arrival.ts):
            return
        with self._lock:
            self._recent_arrivals.append(arrival)

    def record_process_spawn(self, spawn: ProcessSpawnEvent) -> None:
        if not self._is_valid_timestamp(spawn.ts):
            return
        with self._lock:
            self._recent_spawns.append(spawn)

    def record_tamper_indicator(self, ts: Optional[float] = None, indicator: str = "shadow_copy_tamper") -> None:
        """Record an independent recovery/shadow-copy tamper event (e.g., vssadmin/wbadmin/bcdedit)."""
        ev_ts = float(ts if ts is not None else time.time())
        if not self._is_valid_timestamp(ev_ts):
            return
        _ = indicator
        with self._lock:
            self._recent_shadow_tamper_ts.append(ev_ts)

    @staticmethod
    def _inc(table: Dict[str, int], key: str) -> None:
        if key:
            table[key] = table.get(key, 0) + 1

    @staticmethod
    def _dec(table: Dict[str, int], key: str) -> None:
        if not key:
            return
        cnt = table.get(key, 0)
        if cnt <= 1:
            table.pop(key, None)
        else:
            table[key] = cnt - 1

    def _evict_expired_locked(self, now_ts: float) -> None:
        cutoff = now_ts - self.window_sec
        while self._ops and (self._ops[0].ts < cutoff or len(self._ops) >= self.max_events_retained):
            old = self._ops.popleft()
            if not old.is_noise_ext and not old.is_delete:
                self._dec(self._path_counts, old.path_hash)
                self._dec(self._dir_counts, old.dir_hash)
            if old.is_ext_mutation:
                self._dec(self._mutation_path_counts, old.path_hash)
            if old.is_entropy_anomaly:
                self._dec(self._entropy_path_counts, old.path_hash)
                if old.action == "CREATED":
                    self._high_create_count = max(0, self._high_create_count - 1)
            if old.is_evasion_mixed:
                self._dec(self._mixed_evasion_counts, old.path_hash)
            if old.is_delete:
                self._delete_count = max(0, self._delete_count - 1)
            if old.note_sha256:
                dmap = self._note_dirs.get(old.note_sha256)
                if dmap is not None:
                    self._dec(dmap, old.dir_hash)
                    if not dmap:
                        self._note_dirs.pop(old.note_sha256, None)

        while self._recent_shadow_tamper_ts and self._recent_shadow_tamper_ts[0] < (now_ts - 60.0):
            self._recent_shadow_tamper_ts.popleft()

    def _update_baseline_locked(
        self,
        path_hash: str,
        prev_path_hash: str,
        ext_after: str,
        profile: Optional[EntropyProfile],
    ) -> Tuple[bool, bool, float, float]:
        """
        Compare observed entropy against prior baseline for the same file (or original path on rename).
        Returns `(is_entropy_anomaly, is_evasion_mixed, whole_entropy, entropy_delta)`.
        """
        if profile is None or profile.sample_bytes <= 0:
            return False, False, 0.0, 0.0

        prev = self._baseline_cache.get(path_hash)
        if prev is None and prev_path_hash:
            prev = self._baseline_cache.get(prev_path_hash)

        whole_h = profile.whole_entropy
        chunk_max = profile.chunk_max_entropy
        high_ratio = profile.high_entropy_chunk_ratio
        is_compressed_type = ext_after in NATURALLY_COMPRESSED_EXTS

        is_anomaly = False
        delta_h = 0.0

        if prev is not None:
            prev_whole, prev_chunk, prev_ratio, _, _ = prev
            delta_whole = max(0.0, whole_h - prev_whole)
            delta_ratio = max(0.0, high_ratio - prev_ratio)
            delta_h = round(max(delta_whole, (chunk_max - prev_chunk) if delta_ratio >= 0.25 else 0.0), 4)
            # Confirmed baseline jump catches plaintext -> full/padded/intermittent encrypted overwrite
            if delta_whole >= ENTROPY_DELTA_THRESHOLD and whole_h >= 6.0:
                is_anomaly = True
            elif profile.evasion_mixed_blocks and delta_ratio >= 0.20 and prev_ratio < 0.20:
                is_anomaly = True
            elif delta_ratio >= 0.30 and chunk_max >= HIGH_ENTROPY_BLOCK_THRESHOLD and prev_whole < 6.5:
                is_anomaly = True
        else:
            # First-seen write/create: ignore naturally compressed containers to avoid zip/png FPs
            if not is_compressed_type:
                if whole_h >= HIGH_ENTROPY_WHOLE_THRESHOLD:
                    is_anomaly = True
                    delta_h = round(max(0.0, whole_h - 4.5), 4)
                elif profile.evasion_mixed_blocks and chunk_max >= HIGH_ENTROPY_BLOCK_THRESHOLD:
                    is_anomaly = True
                    delta_h = round(max(0.0, chunk_max - 4.5), 4)
                elif high_ratio >= BLOCK_HIGH_RATIO_THRESHOLD and chunk_max >= 7.3:
                    is_anomaly = True
                    delta_h = round(max(0.0, chunk_max - 4.5), 4)

        # Preserve earliest low-entropy baseline when overwritten rapidly so consecutive writes keep delta visible
        if prev is None or whole_h < prev[0] or path_hash not in self._baseline_cache:
            base_whole = min(whole_h, prev[0]) if prev is not None else whole_h
            base_chunk = min(chunk_max, prev[1]) if prev is not None else chunk_max
            base_ratio = min(high_ratio, prev[2]) if prev is not None else high_ratio
            self._baseline_cache[path_hash] = (base_whole, base_chunk, base_ratio, profile.size_bytes, time.time())
            self._baseline_cache.move_to_end(path_hash)
            while len(self._baseline_cache) > self.baseline_cache_max:
                self._baseline_cache.popitem(last=False)
        else:
            self._baseline_cache.move_to_end(path_hash)

        return is_anomaly, bool(profile.evasion_mixed_blocks and is_anomaly), whole_h, delta_h

    def _resolve_process_context_locked(
        self,
        now_ts: float,
        direct_pid: int,
        direct_image: str,
        direct_exe_path: str,
    ) -> Tuple[float, int, str, str]:
        """
        Return `(process_score, pid, image, attribution_mode)`.
        Never fabricates direct PID ownership on unattributed Win32 directory watches.
        """
        if direct_pid > 0 or direct_image:
            img = normalize_image_name(direct_image)
            exe_low = (direct_exe_path or "").replace("\\", "/").lower()
            is_temp_bin = any(tok in exe_low for tok in ("/appdata/local/temp/", "/users/public/", "/downloads/", "/tmp/"))
            if is_temp_bin:
                return 1.0, int(direct_pid), img, "DIRECT"
            if img in ELEVATED_RISK_IMAGES:
                return 0.80, int(direct_pid), img, "DIRECT"
            return 0.25, int(direct_pid), img, "DIRECT"

        # Temporal correlation against recent Phase 3A shell/LOLBin spawns (within 30s)
        for sp in reversed(self._recent_spawns):
            dt = now_ts - float(sp.ts)
            if not math.isfinite(dt) or dt < -0.5:
                continue
            if dt > 30.0:
                break
            img = normalize_image_name(sp.image)
            if img in ELEVATED_RISK_IMAGES:
                return 0.65, int(sp.pid), img, "TEMPORAL_CORRELATION"
        return 0.0, 0, "", "UNATTRIBUTED"

    def _compute_scores_locked(
        self,
        now_ts: float,
        direct_pid: int,
        direct_image: str,
        direct_exe_path: str,
    ) -> Tuple[float, str, Tuple[str, ...], Dict[str, float], int, str, str, Dict[str, Any]]:
        distinct_files = len(self._path_counts)
        distinct_mut = len(self._mutation_path_counts)
        distinct_ent = len(self._entropy_path_counts)
        distinct_mixed = len(self._mixed_evasion_counts)
        distinct_dirs = len(self._dir_counts)

        # 1. File velocity signal (12 -> 0.35, 30+ -> 1.0)
        if distinct_files >= 12:
            s_vel = _clamp01((distinct_files - 8.0) / 22.0)
        else:
            s_vel = 0.0

        # 2. Extension mutation signal (3 -> 0.35, 10+ -> 1.0; single .locked rename = 0.0)
        if distinct_mut >= 3:
            s_ext = _clamp01((distinct_mut - 1.0) / 9.0)
        else:
            s_ext = 0.0

        # 3. Entropy anomaly signal (requires >= 3 distinct affected files; bonus for block evasion pattern)
        if distinct_ent >= 3:
            s_ent = _clamp01((distinct_ent - 1.0) / 9.0)
            if distinct_mixed >= 2:
                s_ent = _clamp01(s_ent + 0.15)
        else:
            s_ent = 0.0

        # 4. Directory spread signal (multi-dir sweep >= 2 dirs; single folder = 0.0)
        if distinct_dirs >= 4:
            s_dir = 1.0
        elif distinct_dirs == 3:
            s_dir = 0.70
        elif distinct_dirs == 2:
            s_dir = 0.40
        else:
            s_dir = 0.0

        # 5. Process context signal
        s_proc, attr_pid, attr_img, attr_mode = self._resolve_process_context_locked(
            now_ts, direct_pid, direct_image, direct_exe_path
        )

        # 6. Temporal correlation signal (identical multi-dir note, create+delete pair, untrusted HID, shadow tamper)
        note_dirs_max = max((len(dm) for dm in self._note_dirs.values()), default=0)
        has_multi_dir_note = note_dirs_max >= 2
        has_create_delete_pair = (self._high_create_count >= 3 and self._delete_count >= 3)
        has_shadow_tamper = any(0.0 <= (now_ts - t) <= 60.0 for t in self._recent_shadow_tamper_ts)
        has_untrusted_hid = any(
            0.0 <= (now_ts - float(a.ts)) <= 60.0
            and a.device_kind.upper() == "KEYBOARD"
            and a.trust_state.upper() not in ("TRUSTED", "INTERNAL", "ALLOW_INTERNAL", "ALLOW_ENROLLED", "ALLOW_SESSION")
            for a in self._recent_arrivals
        )

        t_corr = 0.0
        corr_tags: List[str] = []
        # Identical small text files copied across folders are benign templates unless corroborated
        # by encryption, extension mutation, or shadow-copy tampering.
        if has_multi_dir_note and (distinct_ent >= 1 or distinct_mut >= 1 or has_shadow_tamper or has_create_delete_pair):
            t_corr += 0.55
            corr_tags.append("multi_dir_identical_note")
        if has_create_delete_pair:
            t_corr += 0.45
            corr_tags.append("high_entropy_create_delete_pair")
        if has_shadow_tamper:
            t_corr += 0.60
            corr_tags.append("shadow_copy_tamper")
        if has_untrusted_hid:
            t_corr += 0.35
            corr_tags.append("untrusted_hid_arrival")
        s_corr = _clamp01(t_corr)

        signal_scores = {
            "FILE_VELOCITY": round(s_vel, 4),
            "EXTENSION_MUTATION": round(s_ext, 4),
            "ENTROPY_ANOMALY": round(s_ent, 4),
            "DIRECTORY_SPREAD": round(s_dir, 4),
            "PROCESS_CONTEXT": round(s_proc, 4),
            "TEMPORAL_CORRELATION": round(s_corr, 4),
        }

        active = [k for k, v in signal_scores.items() if v >= 0.30]
        raw_weighted = sum(signal_scores[k] * SIGNAL_WEIGHTS[k] for k in SIGNAL_WEIGHTS)
        score = _clamp01(raw_weighted)

        # Anti-FP gates:
        # 1. Single signal never classifies as ransomware or even suspicious low.
        if len(active) <= 1:
            score = min(score, 0.28)
        # 2. Pure velocity + directory spread (e.g., copying photos/zip across folders) OR
        #    single-directory low-entropy batch rename (no entropy jump, no spread, no corr)
        #    remains BENIGN so routine user file management causes zero noise.
        elif set(active).issubset({"FILE_VELOCITY", "DIRECTORY_SPREAD", "PROCESS_CONTEXT"}):
            if not (s_ent >= 0.30 or s_ext >= 0.30 or s_corr >= 0.30):
                score = min(score, 0.28)
        elif set(active) == {"FILE_VELOCITY", "EXTENSION_MUTATION"}:
            score = min(score, 0.28)
        # 3. Fewer than 3 independent signals can never reach RANSOMWARE_INDICATOR_HIGH.
        elif len(active) == 2:
            score = min(score, 0.69)

        tier = classify_ransomware_tier(score, len(active))
        meta = {
            "distinct_files": distinct_files,
            "distinct_ext_mutations": distinct_mut,
            "distinct_entropy_anomalies": distinct_ent,
            "distinct_evasion_mixed_blocks": distinct_mixed,
            "distinct_dirs": distinct_dirs,
            "delete_count": self._delete_count,
            "high_entropy_create_count": self._high_create_count,
            "max_identical_note_dirs": note_dirs_max,
            "correlation_tags": corr_tags,
            "window_sec": self.window_sec,
            "active_signal_count": len(active),
        }
        return score, tier, tuple(active), signal_scores, attr_pid, attr_img, attr_mode, meta

    def evaluate_event(
        self,
        *,
        ts: float,
        path: str,
        action: str,
        zone: str = "USER_SCOPED",
        ext_before: str = "",
        ext_after: str = "",
        prev_path: str = "",
        entropy_profile: Optional[EntropyProfile] = None,
        owner_pid: int = 0,
        owner_image: str = "",
        owner_exe_path: str = "",
    ) -> Optional[RansomwareAssessment]:
        """
        Ingest one filesystem operation (real or synthetic), update sliding-window
        signals, and emit an observation-only `RansomwareAssessment` when multi-signal
        thresholds are met.
        """
        if not self._is_valid_timestamp(ts):
            with self._lock:
                self.invalid_timestamp_dropped += 1
            return None
        ev_ts = float(ts)

        act_up = (action or "").strip().upper()
        path_clean = (path or "").replace("\x00", "").strip()
        prev_clean = (prev_path or "").replace("\x00", "").strip()
        ext_b = (ext_before or "").strip().rstrip(". ").lower()
        ext_a = (ext_after or os.path.splitext(path_clean)[1] or "").strip().rstrip(". ").lower()
        path_norm = path_clean.replace("\\", "/").lower()
        dir_norm = path_norm.rsplit("/", 1)[0] if "/" in path_norm else ""
        path_hash = _sha256_short(path_norm)
        prev_path_hash = _sha256_short(prev_clean.replace("\\", "/").lower()) if prev_clean else ""
        dir_hash = _sha256_short(dir_norm)

        is_delete = (act_up == "DELETED")
        is_noise_ext = (ext_a in BENIGN_CHURN_EXTS) and not (act_up == "RENAMED" and ext_b and ext_b != ext_a and ext_a not in ATOMIC_TEMP_BEFORE_EXTS)

        # Genuine extension mutation: exclude normal atomic temp-to-final saves (.crdownload -> .pdf, .tmp -> .json)
        is_ext_mutation = bool(
            act_up == "RENAMED"
            and ext_b
            and ext_a
            and ext_b != ext_a
            and ext_b not in ATOMIC_TEMP_BEFORE_EXTS
            and ext_a not in ATOMIC_TEMP_BEFORE_EXTS
        )

        # Also recognize double-extension append pattern on newly created files (e.g., report.docx.enc / a.txt.locked)
        if not is_ext_mutation and act_up == "CREATED":
            base_name = os.path.basename(path_norm)
            parts = base_name.split(".")
            if len(parts) >= 3 and ("." + parts[-2]) not in (".tar",) and ext_a not in BENIGN_CHURN_EXTS and ext_a not in NATURALLY_COMPRESSED_EXTS:
                # Only treat appended double extension if paired with high entropy or non-standard tail
                if entropy_profile is not None and (
                    entropy_profile.whole_entropy >= HIGH_ENTROPY_WHOLE_THRESHOLD
                    or entropy_profile.evasion_mixed_blocks
                ):
                    is_ext_mutation = True

        emitted: Optional[RansomwareAssessment] = None
        with self._lock:
            self.events_processed += 1
            if self._ops and ev_ts < (self._ops[-1].ts - self.window_sec):
                # Very old out-of-order event outside current active window
                return None

            now_ts = max(ev_ts, self._ops[-1].ts) if self._ops else ev_ts
            self._evict_expired_locked(now_ts)

            is_ent_anom = False
            is_mixed = False
            whole_h = 0.0
            delta_h = 0.0
            note_hash = ""
            if not is_delete:
                is_ent_anom, is_mixed, whole_h, delta_h = self._update_baseline_locked(
                    path_hash, prev_path_hash, ext_a, entropy_profile
                )
                if entropy_profile is not None and ext_a in NOTE_CANDIDATE_EXTS and entropy_profile.small_content_sha256:
                    note_hash = entropy_profile.small_content_sha256

            rec = _FsOpRecord(
                ts=ev_ts,
                path_hash=path_hash,
                dir_hash=dir_hash,
                zone=zone,
                action=act_up,
                ext_before=ext_b,
                ext_after=ext_a,
                is_noise_ext=is_noise_ext,
                is_ext_mutation=is_ext_mutation,
                is_entropy_anomaly=is_ent_anom,
                is_evasion_mixed=is_mixed,
                is_delete=is_delete,
                entropy_val=whole_h,
                entropy_delta=delta_h,
                note_sha256=note_hash,
                owner_pid=int(owner_pid or 0),
                owner_image=owner_image or "",
                owner_exe_path=owner_exe_path or "",
                pid_attribution="DIRECT" if (owner_pid or owner_image) else "UNATTRIBUTED",
            )
            self._ops.append(rec)

            if not is_noise_ext and not is_delete:
                self._inc(self._path_counts, path_hash)
                self._inc(self._dir_counts, dir_hash)
            if is_ext_mutation:
                self._inc(self._mutation_path_counts, path_hash)
            if is_ent_anom:
                self._inc(self._entropy_path_counts, path_hash)
                if act_up == "CREATED":
                    self._high_create_count += 1
            if is_mixed:
                self._inc(self._mixed_evasion_counts, path_hash)
            if is_delete:
                self._delete_count += 1
            if note_hash:
                dmap = self._note_dirs.setdefault(note_hash, {})
                self._inc(dmap, dir_hash)

            score, tier, active, sig_scores, attr_pid, attr_img, attr_mode, meta = (
                self._compute_scores_locked(now_ts, int(owner_pid or 0), owner_image, owner_exe_path)
            )
            if tier == TIER_BENIGN:
                return None

            dedupe_key = f"{tier}:{zone}:{attr_img}"
            last_ts = self._dedupe_history.get(dedupe_key)
            if last_ts is not None and 0.0 <= (now_ts - last_ts) < self.dedupe_sec:
                self.deduped_count += 1
                return None

            if len(self._dedupe_history) > 256:
                prune_cut = now_ts - max(self.dedupe_sec, self.window_sec)
                self._dedupe_history = {k: v for k, v in self._dedupe_history.items() if v >= prune_cut}
            self._dedupe_history[dedupe_key] = now_ts

            summary = (
                f"{tier} ({score*100:.0f}% heuristic): {len(active)} signals "
                f"[{', '.join(active)}] — files={meta['distinct_files']}, "
                f"renames={meta['distinct_ext_mutations']}, entropy={meta['distinct_entropy_anomalies']}, "
                f"dirs={meta['distinct_dirs']} (attr={attr_mode})"
            )
            emitted = RansomwareAssessment(
                rule_id=tier,
                event_type="BEHAVIOR_RANSOMWARE_MULTI_SIGNAL",
                tier=tier,
                decision="WARN",
                heuristic_score=score,
                active_signals=active,
                signal_scores=sig_scores,
                pid=attr_pid,
                image=attr_img,
                pid_attribution=attr_mode,
                zone=zone,
                summary=summary,
                metadata=meta,
                timestamp=now_ts,
            )
            self._alerts.append(emitted)
            self.alerts_emitted += 1

        if emitted is not None and self.on_alert is not None:
            try:
                self.on_alert(emitted)
            except Exception:
                pass
        return emitted

    def get_recent_alerts(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [a.to_dict() for a in self._alerts]

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "events_processed": self.events_processed,
                "alerts_emitted": self.alerts_emitted,
                "deduped_count": self.deduped_count,
                "invalid_timestamp_dropped": self.invalid_timestamp_dropped,
                "active_window_ops": len(self._ops),
                "baseline_cache_size": len(self._baseline_cache),
            }
