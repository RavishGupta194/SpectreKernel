"""SpectreKernel Phase 3A | additional correlation tests, Python 3.9+.

From the repository root:
  python tests/test_phase3_extreme.py
  python tests/test_phase3_extreme.py --max --json extreme.json
  python tests/test_phase3_extreme.py --policy --only exact_dedupe
  python tests/test_phase3_extreme.py --live --only windows_capture
  python tests/test_phase3_extreme.py --list

The default workload uses fabricated metadata only. --max increases synthetic
volume. --policy opts into additional design assumptions. --live permits a
Windows-only capture test with short-lived idle Python children (no HID input).
Benchmark gates are opt-in. See --help. No production module is replaced.
"""
from __future__ import annotations

import argparse
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import importlib
import json
import math
import multiprocessing as mp
import ntpath
import os
from pathlib import Path
import platform
import random
import struct
import subprocess
import sys
import threading
import time
import traceback

TARGETS = ("powershell", "pwsh", "cmd", "wscript", "cscript",
           "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin")
BENIGN = ("notepad", "mspaint", "calc", "explorer", "python", "wordpad")
ALLOWED = ("TRUSTED", "INTERNAL", "ALLOW_INTERNAL", "ALLOW_ENROLLED", "ALLOW_SESSION")
BASE = 1_800_000_000.0
MARKER = "SYNTHETIC_ONLY_43C19"
CASES = {}
rt = None  # Loaded only inside a worker from the selected repository.


def case(group):
    def register(fn):
        CASES[fn.__name__] = (group, fn)
        return fn
    return register


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def equal(got, expected, label):
    if got != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {got!r}")


def arrival(c, ts=BASE, name="A", trust="UNTRUSTED", kind="KEYBOARD", parent=""):
    c.record_device_arrival(rt.DeviceArrivalEvent(
        device_id=name, vid_pid="ABCD:1234", device_kind=kind, trust_state=trust,
        ts=ts, transport="USB", composite_key=parent,
    ))


def spawn(pid, ts=BASE + 1, image="cmd.exe", etw=False, metadata=None):
    if metadata is None:
        metadata = rt.hash_cmdline_metadata(MARKER)
    digest, length = metadata
    return rt.ProcessSpawnEvent(
        pid=pid, ppid=4444, image=image, parent_image="explorer.exe",
        cmdline_sha256=digest, cmdline_len=length, ts=ts,
        source=rt.PROCESS_SOURCE_ETW if etw else rt.PROCESS_SOURCE_POLLING,
    )


def engine(window=30.0, dedupe=5.0, callback=None):
    kw = {} if callback is None else {"on_alert": callback}
    return rt.HidProcessCorrelator(window_sec=window, dedupe_sec=dedupe, **kw)


def counters(c, emitted, suppressed):
    s = c.get_stats()
    equal(s["alerts_emitted"], emitted, "alerts_emitted")
    equal(s["deduped_count"], suppressed, "deduped_count")


def validate(a, ev, image, device="A", start=BASE):
    check(a is not None, f"missing alert for pid={ev.pid} image={image}")
    d = a.to_dict()
    expected = dict(pid=ev.pid, image=image, source=ev.source,
                    event_type="HID_ARRIVAL_SHELL_SPAWN", decision="WARN",
                    prevention_stage="OBSERVATION_ONLY", logging_mode="METADATA_ONLY",
                    cmdline_sha256=ev.cmdline_sha256, cmdline_length=ev.cmdline_len)
    for key, v in expected.items():
        equal(d[key], v, f"pid={ev.pid} {key}")
    check(d["pre_execution_prevented"] is False, "observation marked as prevention")
    if device is not None:
        equal(a.device["device_id"], device, "wrong device attribution")
    delta = (ev.ts - start) * 1000
    check(math.isclose(a.delta_ms, delta, abs_tol=0.01, rel_tol=0),
          f"delta_ms for {ev.pid}: {a.delta_ms} vs {delta}")
    return d


def quantiles(ns):
    """Nearest-rank percentiles, input in ns, output in ms."""
    values = sorted(ns)
    check(values, "zero timing samples")
    return {k: round(values[math.ceil(len(values) * q) - 1] / 1e6, 6)
            for k, q in (("p50_ms", .50), ("p95_ms", .95), ("p99_ms", .99),
                         ("p99_9_ms", .999), ("max_ms", 1.0))}


@case("SYNTHETIC")
def trust_matrix(o, m):
    """All trust states x device kinds x sources x target and benign images."""
    n = hits = 0
    for state in ALLOWED + ("UNTRUSTED",):
        for kind in ("KEYBOARD", "MOUSE", "USB_NET"):
            c = engine(dedupe=0)
            arrival(c, trust=state, kind=kind)
            count = 0
            for etw in (False, True):
                for image in TARGETS + BENIGN:
                    n += 1
                    path = "C:\\Windows\\System32\\" + image.upper() + ".EXE"
                    ev = spawn(10000 + n, image=path, etw=etw)
                    a = c.record_process_spawn(ev)
                    if state == "UNTRUSTED" and kind == "KEYBOARD" and image in TARGETS:
                        validate(a, ev, image)
                        count += 1
                    else:
                        check(a is None, f"false alert {state}/{kind}/{image}/{ev.source}")
            counters(c, count, 0)
            hits += count
    m.update(combinations=n, positives=hits, negatives=n-hits)


@case("SYNTHETIC")
def window_edges(o, m):
    """Independent checks around inclusive boundaries at two clock scales."""
    n = 0
    for t in (1000.0, BASE):
        for window in (10.0, 30.0):
            for eps in (1/1024, 1/16, 1.0):
                for delta, want in ((-eps, False), (0, True), (eps, True),
                                    (window-eps, True), (window, True), (window+eps, False)):
                    c = engine(window)
                    arrival(c, t)
                    ev = spawn(20100+n, t+delta, etw=bool(n % 2))
                    a = c.record_process_spawn(ev)
                    equal(a is not None, want, f"t={t} window={window} delta={delta}")
                    if want:
                        validate(a, ev, "cmd", start=t)
                    counters(c, int(want), 0)
                    n += 1
    m["isolated_boundaries"] = n


@case("SYNTHETIC")
def identity_and_reuse(o, m):
    """Same VID/PID, independent physical parents, sibling interfaces and PID reuse."""
    c = engine()
    # A suppressed event must not change the last-emitted timestamp.
    trace = [
        ("P1", "K1", 0.0, 0.5, "cmd", True),
        ("P1", "K2", 1.0, 1.5, "cmd", False),
        ("P2", "K3", 2.0, 2.5, "cmd", True),
        ("P2", "K4", 3.0, 3.5, "pwsh", True),
        ("P1", "K1", 4.0, 4.5, "cmd", False),
        ("P1", "K2", 5.0, 5.75, "cmd", True),
    ]
    for i, (parent, child, at, ts, name, want) in enumerate(trace):
        arrival(c, BASE+at, name=child, parent=parent)
        ev = spawn(23333, BASE+ts, name + ".exe", etw=bool(i % 2))
        a = c.record_process_spawn(ev)
        equal(a is not None, want, f"row {i}, {parent}/{child} {name}")
        if want:
            validate(a, ev, name, child, BASE+at)
    counters(c, 4, 2)
    m.update(physical_parents=2, distinct_pids=1, alerts=4, deduped=2)


@case("SYNTHETIC")
def mixed_replay(o, m):
    """Compare each decision with an independent, seeded, integer-tick reference."""
    rng = random.Random(o.seed)
    last = {}
    # Each epoch is isolated by >30s, with at most one eligible keyboard.
    # Spawn ticks are even. A 5.015625s horizon (321 ticks) cannot tie.
    c = engine(dedupe=321/64)
    epochs = 2000 if o.max else 100
    counts = Counter()
    bad = []
    metadata = rt.hash_cmdline_metadata(MARKER)
    for epoch in range(epochs):
        t = BASE + epoch * 64
        key = f"unit-{epoch % 23}"
        mode = epoch % 6
        if mode in (0, 1, 2):
            arrival(c, t, key)
            if mode == 1:
                arrival(c, t, "trusted", "ALLOW_INTERNAL")
            elif mode == 2:
                arrival(c, t, "mouse", kind="MOUSE")
        elif mode == 3:
            arrival(c, t, key, rng.choice(ALLOWED))
        elif mode == 4:
            arrival(c, t, key, kind="USB_NET")
        # mode 5 has no arrival. PID, image, source and timestamp may repeat.
        ticks = sorted([0, 2, 1920, 1922] + [2*rng.randrange(1100) for _ in range(96)])
        for i, tick in enumerate(ticks):
            target = rng.random() < .67
            name = rng.choice(TARGETS if target else BENIGN)
            ev = spawn(30000+rng.randrange(19), t+tick/64, name+".exe",
                       bool(rng.getrandbits(1)), metadata)
            eligible = mode < 3 and target and tick <= 1920
            now = epoch * 4096 + tick
            want = eligible and now - last.get((key, name), -10000) >= 321
            if want:
                last[key, name] = now
            elif eligible:
                counts["deduped"] += 1
            a = c.record_process_spawn(ev)
            actual = a is not None
            counts[("TP" if want else "FP") if actual else ("FN" if want else "TN")] += 1
            if actual != want and len(bad) < 4:
                bad.append(dict(epoch=epoch, row=i, tick=tick, image=name, expected=want))
            if want and actual:
                validate(a, ev, name, key, t)
    m.update({k: counts[k] for k in ("TP", "TN", "FP", "FN", "deduped")})
    m.update(events=epochs*100, seed=o.seed)
    check(counts["TP"] and counts["TN"] and counts["deduped"], "empty reference class")
    check(not bad, f"decision divergence, first mismatches {bad}")
    counters(c, counts["TP"], counts["deduped"])


@case("SYNTHETIC")
def metadata_roundtrip(o, m):
    """Synthetic Unicode, control characters, long metadata and callback serialization."""
    logged = []
    c = engine(dedupe=0, callback=lambda a: logged.append(a.to_dict()))
    arrival(c)
    texts = [MARKER, MARKER + "\t \r\n", "नमस्ते 🚲 " + MARKER,
             "e\u0301" + MARKER + "\x00tail", MARKER + "x"*32700]
    for i, value in enumerate(texts):
        digest, length = rt.hash_cmdline_metadata(value)
        equal(digest, sha256(value.encode("utf-8")).hexdigest(), "UTF-8 hash")
        equal(length, len(value), "Unicode code point count")
        ev = spawn(40000+i, metadata=(digest, length))
        d = validate(c.record_process_spawn(ev), ev, "cmd")
        equal(len(logged), i+1, "callback count")
        for obj in (d, logged[-1], c.get_stats()):
            raw = json.dumps(obj, allow_nan=False)
            check(MARKER not in raw, "metadata marker present in serialized output")
            def walk(item):
                if isinstance(item, dict):
                    for k, v in item.items():
                        check(str(k).lower() not in ("cmdline", "raw_cmdline", "command_line"),
                              "raw command field present")
                        walk(v)
                elif isinstance(item, (list, tuple)):
                    for v in item:
                        walk(v)
            walk(obj)
        equal(logged[-1]["cmdline_sha256"], digest, "callback metadata")
    counters(c, len(texts), 0)
    m.update(samples=len(texts), longest_chars=max(map(len, texts)))


@case("SYNTHETIC")
def etw_valid_replay(o, m):
    """Replay valid v0..v4 fixtures from the provided layout, checking every field."""
    parse = rt.KernelProcessEtwConsumer.parse_process_start_payload
    n = 10000 if o.max else 500
    first = {}
    for i in range(n):
        v = i % 5
        pid, ppid = 21000+i, 4100+i % 101
        ct = 134100000000000000 + i*10_000_000
        buf = bytearray((20, 24, 24, 60, 60)[v])
        struct.pack_into("<I", buf, 0, pid)
        struct.pack_into("<QI", buf, 4 if v < 3 else 12, ct, ppid)
        if v >= 3:
            buf[48:50] = bytes((1, 1))
        name = TARGETS[(i//5) % len(TARGETS)] + ".exe"
        buf.extend(("\\Device\\HarddiskVolume3\\Windows\\System32\\" + name + "\0").encode("utf-16-le"))
        p, pp, img, timestamp = parse(bytes(buf), version=v)
        equal((p, pp, img), (pid, ppid, name), f"fixture={i}, version={v}")
        check(timestamp is not None and math.isfinite(timestamp), f"invalid time v{v}")
        if v in first:
            step = timestamp - first[v]
            check(math.isclose(step, 5.0, abs_tol=1e-5) or step == 50_000_000,
                  f"unexpected time step v{v}: {step}")
        first[v] = timestamp
    m.update(fixtures=n, versions=len(first))


@case("SYNTHETIC")
def ring_reference(o, m):
    """Compare wraparound, partial drains, overflow and every counter with a deque."""
    rng = random.Random(o.seed)
    total = losses = 0
    meta = rt.hash_cmdline_metadata(MARKER)
    for cap in (1, 2, 7, 31, 257, 4096):
        r = rt.BoundedProcessRingBuffer(capacity=cap)
        expected = deque(maxlen=cap)
        pushed = dropped = drained = 0

        def verify():
            s = r.stats()
            equal((s["capacity"], s["size"], s["total_pushed"], s["dropped"]),
                  (cap, len(expected), pushed, dropped), f"cap={cap} pushed={pushed}")
            equal(pushed, dropped + drained + len(expected), "event conservation")

        def take(limit):
            nonlocal drained
            batch = r.drain() if limit is None else r.drain(max_items=limit)
            n = len(expected) if limit is None else min(limit, len(expected))
            equal(len(batch), n, "drain length")
            for item in batch:
                equal(item.pid, expected.popleft(), "FIFO pid")
            drained += n
            verify()

        for step in range(2000 if o.max else 150):
            if step and rng.random() < .4:
                take(rng.choice((1, 7, 63, cap+1, None)))
            else:
                burst = cap+3 if step == 0 else rng.randint(1, 64)
                for _ in range(burst):
                    pid = 50000 + pushed
                    if len(expected) == cap:
                        dropped += 1
                    expected.append(pid)
                    r.push(spawn(pid, metadata=meta))
                    pushed += 1
                verify()
        take(None)
        take(1)
        check(dropped >= 3, "overflow branch untested")
        total += pushed
        losses += dropped
    m.update(pushes=total, intentional_drops=losses, capacities=6)


@case("SYNTHETIC")
def concurrent_delivery(o, m):
    """Multiple producers and consumers, unique IDs, exact loss accounting and recovery."""
    writers, readers = (12, 4) if o.max else (4, 2)
    each = 10000 if o.max else 1500
    n = writers*each
    meta = rt.hash_cmdline_metadata(MARKER)
    for overflow in (False, True):
        cap = 127 if overflow else n
        r = rt.BoundedProcessRingBuffer(capacity=cap)
        ready = threading.Barrier(writers+readers, timeout=20)
        stop = threading.Event()
        # Hold back readers until a deterministic overflow has happened.
        prefix = 2*cap if overflow else 0
        for i in range(prefix):
            r.push(spawn(10000+i, metadata=meta))

        def produce(j):
            ready.wait()
            for i in range(each):
                pid = 10000 + prefix + j*each+i
                r.push(spawn(pid, metadata=meta))
                if i % 173 == 0:
                    time.sleep(0)

        def consume():
            seen = []
            ready.wait()
            while True:
                done = stop.is_set()
                batch = r.drain(max_items=37)
                if batch:
                    seen.extend(ev.pid for ev in batch)
                elif done:
                    return seen
                else:
                    time.sleep(.0002)

        observed = []
        with ThreadPoolExecutor(max_workers=writers+readers) as pool:
            pulls = [pool.submit(consume) for _ in range(readers)]
            pushes = [pool.submit(produce, j) for j in range(writers)]
            try:
                for task in pushes:
                    task.result()
            finally:
                stop.set()
            for task in pulls:
                observed.extend(task.result())
        s = r.stats()
        equal(s["total_pushed"], n+prefix, "concurrent pushes")
        equal(s["size"], 0, "unconsumed items")
        equal(len(set(observed)), len(observed), "duplicate delivery")
        check(all(10000 + max(0, prefix-cap) <= p < 10000+prefix+n for p in observed),
              "phantom or already-evicted ID")
        equal(len(observed)+s["dropped"], n+prefix, "lost or duplicated ID")
        if overflow:
            check(s["dropped"] >= cap and len(observed) >= cap, "wrong overflow accounting")
        else:
            equal(s["dropped"], 0, "unexpected loss without pressure")
            equal(len(observed), n, "missing ID")
        # No stale items may reappear after load subsides.
        r.push(spawn(999999, metadata=meta))
        equal([x.pid for x in r.drain()], [999999], "recovery")
        m["overflow" if overflow else "normal"] = dict(
            pushed=n+prefix, delivered=len(observed), dropped=s["dropped"])
    m.update(writers=writers, readers=readers)


@case("SYNTHETIC")
def atomic_dedupe(o, m):
    """Synchronized same-key calls must produce one winner and one callback per round."""
    workers, rounds = (16, 200) if o.max else (8, 16)
    calls = []
    lock = threading.Lock()

    def collect(a):
        with lock:
            calls.append(a.to_dict()["pid"])

    c = engine(callback=collect)
    rendezvous = threading.Barrier(workers, timeout=20)
    meta = rt.hash_cmdline_metadata(MARKER)

    def race(j):
        wins = []
        for i in range(rounds):
            t = BASE + 6*i
            if j == 0:
                arrival(c, t)
            ev = spawn(20000+i*workers+j, t+1, etw=bool(j % 2), metadata=meta)
            rendezvous.wait()
            a = c.record_process_spawn(ev)
            if a is not None:
                validate(a, ev, "cmd", start=t)
                wins.append((i, ev.pid))
            rendezvous.wait()
        return wins

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = [pool.submit(race, j) for j in range(workers)]
        winners = [item for future in results for item in future.result()]
    per_round = Counter(i for i, _ in winners)
    for i in range(rounds):
        equal(per_round[i], 1, f"round {i} winners")
    check(Counter(calls) == Counter(p for _, p in winners), "callbacks differ from returned alerts")
    counters(c, rounds, rounds*(workers-1))
    m.update(threads=workers, rounds=rounds, winners=len(winners), suppressed=rounds*(workers-1))


@case("SYNTHETIC")
def pipeline_recovery(o, m):
    """Feed the actual monitor ring offline, drain overflow, then verify a clean second batch."""
    callbacks = []
    c = engine(dedupe=0, callback=lambda a: callbacks.append(a.to_dict()["pid"]))
    mon = rt.RuntimeTelemetryMonitor(correlator=c, allow_etw=False)
    r = mon.ring
    cap = r.stats()["capacity"]
    check(1 <= cap <= 500000, "unexpected capacity for bounded test")
    extra = cap//2 + 13
    arrival(c)
    meta = rt.hash_cmdline_metadata(MARKER)
    expected = []

    def drain_all():
        while r.stats()["size"]:
            before = r.stats()["size"]
            mon.drain_pending_events()
            check(r.stats()["size"] < before, "drain made no progress")
        mon.drain_pending_events()

    for i in range(cap+extra):
        positive = i % 3 == 0
        r.push(spawn(10000+i, BASE+1, "cmd.exe" if positive else "notepad.exe",
                     metadata=meta))
        if i >= extra and positive:
            expected.append(10000+i)
    if not expected:  # Tiny custom capacity with only benign survivors.
        check(cap < 3, "did not exercise positives")
    drain_all()
    equal(r.stats()["dropped"], extra, "overrun loss")
    check(callbacks == expected, f"wrong surviving PID sequence: {len(callbacks)}/{len(expected)}")
    for j in range(min(16, cap)):
        expected.append(900000+j)
        r.push(spawn(900000+j, BASE+2, metadata=meta))
    drain_all()
    check(callbacks == expected, "monitor failed to recover after overload")
    equal(r.stats()["dropped"], extra, "loss counter after recovery")
    counters(c, len(expected), 0)
    m.update(capacity=cap, intentional_drops=extra, alerts=len(expected))


@case("SYNTHETIC")
def state_churn(o, m):
    """Long simulated uptime, high device churn, periodic stale-history checks."""
    n = 30000 if o.max else 1500
    c = engine()
    meta = rt.hash_cmdline_metadata(MARKER)
    peak = 0
    for i in range(n):
        t = BASE + 10*i
        key = f"churn-{i}"
        arrival(c, t, key)
        ev = spawn(10000+i%61, t+1, metadata=meta)
        validate(c.record_process_spawn(ev), ev, "cmd", key, t)
        check(c.record_process_spawn(ev) is None, f"replay emitted twice at index {i}")
        if (i+1) % 100 == 0:
            size = len(c._dedupe_history)  # Same white-box contract as Phase 3A.
            peak = max(peak, size)
            check(size <= 256, f"history size={size} at {i+1} arrivals")
    counters(c, n, n)
    m.update(devices=n, simulated_hours=round(n*10/3600, 2), sampled_peak_keys=peak)


@case("SYNTHETIC")
def memory_waves(o, m):
    """Check correctness and measure retained Python allocations after repeated load."""
    import gc
    import tracemalloc
    try:
        import psutil
        process = psutil.Process(os.getpid())
    except ImportError:
        process = None

    c = engine()
    meta = rt.hash_cmdline_metadata(MARKER)
    waves, batches = (10, 500) if o.max else (4, 50)
    mib = 1024*1024

    def wave(w):
        # Use small, repeated live sets, unique identities and a fixed workload.
        for b in range(batches):
            j = w*batches+b
            t = BASE + 32*j
            arrival(c, t, f"wave-{j}")
            for k in range(20):
                event = spawn(10000+k, t+1+k/64, "cmd.exe" if k<5 else "notepad.exe",
                              metadata=meta)
                a = c.record_process_spawn(event)
                if (a is not None) != (k == 0):
                    raise AssertionError(f"unexpected decision in wave={w} batch={b} event={k}")

    tracemalloc.start(1)
    try:
        wave(0)
        gc.collect()
        initial = tracemalloc.get_traced_memory()[0]
        rss0 = process.memory_info().rss if process else None
        rss = []
        retained = []
        tracemalloc.reset_peak()
        for w in range(1, waves+1):
            wave(w)
            gc.collect()
            retained.append(tracemalloc.get_traced_memory()[0]-initial)
            if process:
                rss.append(process.memory_info().rss-rss0)
        peak = tracemalloc.get_traced_memory()[1]-initial
    finally:
        tracemalloc.stop()
    total = (waves+1)*batches
    counters(c, total, 4*total)
    m.update(measured_events=waves*batches*20, warmup_events=batches*20,
             retained_python_mib=[round(x/mib, 4) for x in retained],
             peak_extra_python_mib=round(peak/mib, 4),
             rss_change_mib=[round(x/mib, 4) for x in rss] if rss else None)
    if o.max_growth_mib is not None:
        check(retained[-1]/mib <= o.max_growth_mib,
              f"final retained Python memory growth above {o.max_growth_mib} MiB")


@case("POLICY")
def exact_dedupe(o, m):
    """Proposed contract: elapsed == dedupe_sec permits a fresh warning."""
    c = engine()
    arrival(c)
    for i, (dt, want) in enumerate(((1, True), (6-1/1024, False), (6, True),
                                     (6+1/1024, False), (11, True))):
        a = c.record_process_spawn(spawn(21000+i, BASE+dt))
        equal(a is not None, want, f"dedupe at {dt}s")
    counters(c, 3, 2)
    m.update(alerts=3, deduped=2)


@case("POLICY")
def zero_window(o, m):
    """Proposed contract: zero window accepts only a simultaneous arrival and spawn."""
    for i, dt in enumerate((-1/1024, 0, 1/1024)):
        c = engine(window=0)
        arrival(c)
        a = c.record_process_spawn(spawn(23000+i, BASE+dt))
        equal(a is not None, dt == 0, f"zero window at {dt}s")
    m["checked"] = 3


@case("POLICY")
def late_attribution(o, m):
    """Proposed contract: use the most recent eligible arrival by event time."""
    c = engine(dedupe=0)
    arrival(c, BASE, "first")
    arrival(c, BASE+8, "last")
    arrival(c, BASE+4, "middle")
    for i, (dt, key, at) in enumerate(((1, "first", 0), (6, "middle", 4), (9, "last", 8))):
        ev = spawn(25000+i, BASE+dt)
        validate(c.record_process_spawn(ev), ev, "cmd", key, BASE+at)
    m["verified_attributions"] = 3


@case("POLICY")
def callback_stats(o, m):
    """Proposed contract: a synchronous callback may read statistics without deadlock."""
    calls = []

    def on_alert(a):
        calls.append((a.to_dict()["pid"], c.get_stats()["alerts_emitted"]))

    c = engine(callback=on_alert)
    arrival(c)
    ev = spawn(26000)
    validate(c.record_process_spawn(ev), ev, "cmd")
    equal(len(calls), 1, "callback count")
    equal(calls[0][0], ev.pid, "callback PID")
    counters(c, 1, 0)
    m["visible_count_in_callback"] = calls[0][1]


def benchmark(o, m, workload):
    # Pre-build event objects outside the timer. Two independent passes avoid
    # charging per-event timing instrumentation to throughput.
    n = (1000000 if o.max else 20000) if workload == "mixed" else (100000 if o.max else 5000)
    samples = 20000 if o.max else 5000
    batch_size = 500
    meta = rt.hash_cmdline_metadata(MARKER)
    suppress = workload == "repeat"

    def block(start):
        rows = []
        for i in range(start, start+batch_size):
            image = "cmd.exe" if workload != "mixed" or i % 20 == 0 else "notepad.exe"
            rows.append(spawn(10000+i%50000, BASE+1+i/1048576, image, bool(i % 2), meta))
        return rows

    def trial(size, instrument):
        c = engine(dedupe=5 if suppress else 0)
        arrival(c)
        record = c.record_process_spawn
        clock = time.perf_counter_ns
        elapsed = 0
        ns = []
        emitted = 0
        for pos in range(0, size, batch_size):
            events = block(pos)
            if instrument:
                outputs = []
                for ev in events:
                    start = clock()
                    result = record(ev)
                    ns.append(clock()-start)
                    outputs.append(result)
            else:
                outputs = None  # release the previous batch outside the timed section
                start = clock()
                outputs = [record(ev) for ev in events]
                elapsed += clock()-start
            for j, a in enumerate(outputs):
                i = pos+j
                want = (i == 0 if suppress else (workload == "all" or i % 20 == 0))
                if (a is not None) != want:
                    raise AssertionError(f"{workload} decision mismatch at event {i}")
                if want:
                    equal(a.to_dict()["pid"], events[j].pid, "benchmark attribution")
                    emitted += 1
        counters(c, emitted, size-emitted if suppress else 0)
        return elapsed, ns, emitted

    trial(1000, False)
    elapsed, _, hits = trial(n, False)
    _, ns, _ = trial(samples, True)
    check(elapsed > 0, "missing timing data")
    eps = n*1e9/elapsed
    m.update(events=n, alerts=hits, suppressed=n-hits if suppress else 0,
             events_per_sec=round(eps, 2), latency_samples=len(ns), **quantiles(ns))
    if o.min_eps is not None:
        check(eps >= o.min_eps, f"below minimum {o.min_eps} events/s")
    if o.p99_ms is not None:
        check(m["p99_ms"] <= o.p99_ms, f"p99 above {o.p99_ms} ms")


@case("BENCH")
def mixed_cost(o, m):
    """Correlator cost on 5% positive and 95% benign events, suppression off."""
    benchmark(o, m, "mixed")


@case("BENCH")
def alert_cost(o, m):
    """Correlator cost on 100% positive events, suppression off."""
    benchmark(o, m, "all")


@case("BENCH")
def repeat_cost(o, m):
    """Correlator cost on a repeat stream, one warning and all remaining suppressed."""
    benchmark(o, m, "repeat")


@case("REAL")
def windows_capture(o, m):
    """Opt-in Windows capture of 24 idle Python children, four at a time."""
    if os.name != "nt" or not rt.IS_WINDOWS:
        raise Skip("Windows required")
    try:
        import psutil  # noqa: F401
    except ImportError:
        raise Skip("project psutil dependency required")
    # Keep only timing, image, source and PID for child matching.
    records = []
    lock = threading.Lock()
    executable = ntpath.basename(sys.executable).lower()
    clock = time.perf_counter_ns

    class Recorder(rt.HidProcessCorrelator):
        def record_process_spawn(self, proc):
            stamp = clock()
            with lock:
                records.append((proc.pid, ntpath.basename(proc.image or "").lower(),
                                proc.source, stamp))
            return super().record_process_spawn(proc)

    mon = rt.RuntimeTelemetryMonitor(correlator=Recorder(window_sec=30.0, dedupe_sec=5.0),
                                     poll_interval_sec=.10, allow_etw=True)
    launched = {}
    try:
        src = mon.start()
        check(src in (rt.PROCESS_SOURCE_ETW, rt.PROCESS_SOURCE_POLLING), "unknown source")
        m.update(source=src)
        if o.require_etw:
            equal(src, rt.PROCESS_SOURCE_ETW, "required ETW source")
        time.sleep(.3)
        for _ in range(6):
            batch = []
            try:
                for _ in range(4):
                    before = clock()
                    p = subprocess.Popen(
                        [sys.executable, "-I", "-S", "-c", "import time; time.sleep(0.8)"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                        shell=False)
                    batch.append(p)
                    check(p.pid not in launched, "PID reused, cannot score unambiguously")
                    launched[p.pid] = before
                for p in batch:
                    equal(p.wait(timeout=8), 0, "probe exit")
            finally:
                for p in batch:
                    if p.poll() is None:
                        p.terminate()
                        p.wait(timeout=5)
        time.sleep(1.5 if src == rt.PROCESS_SOURCE_ETW else .5)
        mon.flush()
        stats = mon.get_stats()
    finally:
        mon.stop()

    matches = Counter()
    times = []
    seen = set()
    for pid, image, source, at in records:
        if pid in launched and at >= launched[pid] and source == src:
            seen.add(pid)
            if ntpath.splitext(image)[0] == ntpath.splitext(executable)[0]:
                matches[pid] += 1
                if matches[pid] == 1:
                    times.append(at-launched[pid])
    losses = int(stats["etw_events_lost"]) if src == rt.PROCESS_SOURCE_ETW else None
    m.update(launched=len(launched), pid_seen=len(seen), resolved=len(matches),
             duplicates=sum(matches.values())-len(matches),
             ring_dropped=int(stats["ring_dropped"]), etw_lost=losses,
             launch_to_callback=quantiles(times) if times else None)
    equal(len(launched), 24, "children launched")
    equal(len(matches), 24, "resolved probe PIDs")
    equal(m["duplicates"], 0, "duplicate probe records")
    equal(m["ring_dropped"], 0, "ring drops")
    if src == rt.PROCESS_SOURCE_ETW:
        equal(losses, 0, "ETW event loss")


class Skip(Exception):
    pass


def load_engine(root):
    global rt
    folder = root / "windows_agent"
    sys.path[:0] = [str(folder), str(root)]
    rt = importlib.import_module("runtime_telemetry")
    equal(Path(rt.__file__).resolve(), (folder / "runtime_telemetry.py").resolve(),
          "runtime_telemetry module path")


def worker(name, o, pipe):
    metrics = {}
    try:
        if name == "windows_capture" and os.name != "nt":
            raise Skip("Windows required")
        load_engine(o.root)
        CASES[name][1](o, metrics)
        result = ("PASS", "", metrics)
    except Skip as exc:
        result = ("SKIP", str(exc), metrics)
    except BaseException as exc:
        frames = traceback.extract_tb(exc.__traceback__)
        frame = frames[-1]
        if len(frames) > 1 and frame.filename == __file__ and frame.name in ("equal", "check"):
            frame = frames[-2]
        # Never include live event payloads or captured child streams in reports.
        msg = str(exc)[:450] if CASES[name][0] != "REAL" or isinstance(exc, AssertionError) else ""
        result = ("FAIL", f"{type(exc).__name__} at {Path(frame.filename).name}:{frame.lineno} {msg}", metrics)
    try:
        pipe.send(result)
    finally:
        pipe.close()


def isolate(name, o):
    """A stuck lock or leaked non-daemon thread must not hang the whole run."""
    ctx = mp.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=worker, args=(name, o, child))
    budget = o.timeout or (12 if name == "callback_stats" else (180 if o.max else 60))
    start = time.perf_counter()
    proc.start()
    child.close()
    try:
        if parent.poll(budget):
            try:
                status, detail, metrics = parent.recv()
            except EOFError:
                status, detail, metrics = "FAIL", "worker exited without result", {}
            proc.join(3)
            if proc.is_alive():
                status, detail = "FAIL", "worker did not exit after returning"
            elif proc.exitcode != 0:
                status, detail = "FAIL", f"worker exit {proc.exitcode}: {detail}"
        else:
            status, detail, metrics = "FAIL", f"timeout after {budget}s", {}
    finally:
        parent.close()
        if proc.is_alive():
            proc.terminate()
            proc.join(2)
        if proc.is_alive():
            proc.kill()
            proc.join()
        proc.close()
    return dict(name=name, group=CASES[name][0], status=status,
                wall_sec=round(time.perf_counter()-start, 3), metrics=metrics, detail=detail)


def positive_number(value):
    x = float(value)
    if not math.isfinite(x) or x <= 0:
        raise argparse.ArgumentTypeError("expected a finite positive number")
    return x


def options(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    guess = Path(__file__).resolve().parents[1]
    default_root = guess if (guess/"windows_agent"/"runtime_telemetry.py").is_file() else Path.cwd()
    p.add_argument("--root", type=Path, default=default_root, help="project root containing windows_agent")
    p.add_argument("--list", action="store_true", help="print cases without importing the engine")
    p.add_argument("--max", action="store_true", help="raise bounded synthetic workload sizes")
    p.add_argument("--policy", action="store_true", help="enable four additional design contracts")
    p.add_argument("--live", action="store_true", help="enable the local Windows capture probe")
    p.add_argument("--require-etw", action="store_true", help="with --live, fail on polling fallback")
    p.add_argument("--only", nargs="+", metavar="CASE", choices=sorted(CASES), help="select cases shown by --list")
    p.add_argument("--seed", type=int, default=314159, help="random replay and ring model seed")
    p.add_argument("--timeout", type=positive_number, help="per-case timeout in seconds, overrides defaults")
    p.add_argument("--min-eps", type=positive_number, help="minimum events/sec for each selected BENCH")
    p.add_argument("--p99-ms", type=positive_number, help="maximum p99 ms for each selected BENCH")
    p.add_argument("--max-growth-mib", type=positive_number,
                   help="limit final retained Python growth after warm-up in memory_waves")
    p.add_argument("--json", type=Path, help="write a JSON report, replacing an existing .json report")
    o = p.parse_args(argv)
    o.root = o.root.expanduser().resolve()
    if o.list:
        return o
    if o.json and o.json.suffix.lower() != ".json":
        p.error("--json requires a .json path")
    if o.require_etw and not o.live:
        p.error("--require-etw needs --live")
    enabled = {"SYNTHETIC", "BENCH"}
    if o.live:
        enabled.add("REAL")
    if o.policy:
        enabled.add("POLICY")
    requested = set(o.only or ())
    o.names = [k for k, (g, _) in CASES.items() if g in enabled and (not requested or k in requested)]
    if requested.difference(o.names):
        p.error("selected groups need explicit --live for REAL or --policy for POLICY")
    if o.require_etw and "windows_capture" not in o.names:
        p.error("--require-etw requires windows_capture to be selected")
    if (o.min_eps or o.p99_ms) and not any(CASES[k][0] == "BENCH" for k in o.names):
        p.error("select a BENCH case when specifying performance gates")
    if o.max_growth_mib and "memory_waves" not in o.names:
        p.error("--max-growth-mib requires memory_waves to be selected")
    return o


def main(argv=None):
    o = options(argv)
    if o.list:
        for name, (group, fn) in CASES.items():
            print(f"{name:22} [{group}] {fn.__doc__}")
        return 0
    source = o.root / "windows_agent" / "runtime_telemetry.py"
    if not source.is_file():
        print(f"SETUP ERROR: missing {source}. Use --root PATH_TO_REPO.", file=sys.stderr)
        return 2
    fingerprint = sha256(source.read_bytes()).hexdigest()
    config = dict(profile="max" if o.max else "quick", seed=o.seed, min_eps=o.min_eps,
                  p99_ms=o.p99_ms, max_growth_mib=o.max_growth_mib,
                  require_etw=o.require_etw, timeout_override_sec=o.timeout,
                  selected=o.names, python=platform.python_version(), os=platform.system(),
                  logical_cpus=os.cpu_count(), engine_sha256=fingerprint,
                  suite_sha256=sha256(Path(__file__).read_bytes()).hexdigest())
    print(f"Phase 3A extreme | {config['profile']} | seed={o.seed} | engine={fingerprint[:12]}", flush=True)
    if not (o.min_eps or o.p99_ms):
        print("BENCH timing is descriptive. Correctness is always enforced.", flush=True)
    rows = []
    for name in o.names:
        row = isolate(name, o)
        rows.append(row)
        info = json.dumps(row["metrics"], ensure_ascii=True, allow_nan=False)
        detail = row["detail"].encode("ascii", "backslashreplace").decode()
        print(f"[{row['status']}] {name} ({row['wall_sec']}s) {info} {detail}", flush=True)
    counts = Counter(row["status"] for row in rows)
    summary = {s: counts[s] for s in ("PASS", "FAIL", "SKIP")}
    summary["selected"] = len(rows)
    if sha256(source.read_bytes()).hexdigest() != fingerprint:
        summary["engine_changed"] = True
        print("SETUP ERROR: engine source changed during the run.", file=sys.stderr)
    code = 1 if counts["FAIL"] else (2 if counts["SKIP"] or summary.get("engine_changed") else 0)
    print(f"{len(rows)} selected | {counts['PASS']} pass / {counts['SKIP']} skip / {counts['FAIL']} fail")
    if o.json:
        report = dict(config=config, summary=summary, exit_code=code, cases=rows)
        o.json.parent.mkdir(parents=True, exist_ok=True)
        o.json.write_text(json.dumps(report, indent=2, allow_nan=False)+"\n", encoding="utf-8")
    return code


def test_phase3_extreme():
    """Optional pytest entry point, default offline quick profile only."""
    equal(main([]), 0, "extreme suite exit code")


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())
