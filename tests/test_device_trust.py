#!/usr/bin/env python3
"""
SpectreKernel v2.0 - Hardware Device Trust Verification Tests
=============================================================
Verifies transport classification (INTERNAL vs USB vs BLUETOOTH), VID/PID
parsing for USB and BLE GATT devices, strict non-auto-trust allowlist behavior,
Bluetooth sleep/reconnect matching, VID/PID clone detection, session allow vs
persistent block decisions, and live Windows Raw Input monitor startup.
"""

import os
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "windows_agent"))

from device_trust import (
    DeviceDescriptor,
    HardwareTrustMonitor,
    TrustedDeviceStore,
    classify_transport,
    enumerate_raw_devices,
    enumerate_raw_keyboards,
    is_admin,
    is_device_pnp_disabled,
    extract_bt_identity,
    extract_usb_parent_id,
    extract_vid_pid,
    raw_path_to_instance_id,
)

IS_WINDOWS = sys.platform.startswith("win")


def log_test(name, result, detail=""):
    state = result if isinstance(result, str) else ("PASS" if result else "FAIL")
    badge = {"PASS": "✅ PASS", "SKIP": "⏭️ SKIP", "FAIL": "❌ FAIL"}.get(state, state)
    print(f"[{badge}] {name:<48} | {detail}")
    return state


def test_raw_path_and_vid_pid_parsing():
    usb_raw = r"\\?\HID#VID_046D&PID_C52B&MI_00#7&1A2B3C&0&0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}"
    inst = raw_path_to_instance_id(usb_raw)
    vid, pid = extract_vid_pid(inst)

    ble_id = r"BTHLEDEVICE\{00001812-0000-1000-8000-00805F9B34FB}_DEV_VID&02046D_PID&B369_REV&0012_E45F01ABCDEF\8&1234&0&0011"
    bt_vid, bt_pid = extract_vid_pid(ble_id)

    ok = (
        inst == r"HID\VID_046D&PID_C52B&MI_00\7&1A2B3C&0&0000"
        and (vid, pid) == ("046D", "C52B")
        and (bt_vid, bt_pid) == ("046D", "B369")
    )
    return log_test(
        "Raw Path & USB/BLE VID:PID Parsing",
        ok,
        f"USB=({vid},{pid}) BLE=({bt_vid},{bt_pid})",
    )


def test_transport_classification_chains():
    internal_ps2 = (
        r"ACPI\MSFT0001\4&36A3667A&0",
        r"PCI\VEN_8086&DEV_7E02\3&11583659&0&F8",
        r"ACPI\PNP0A08\0",
    )
    internal_i2c_touchpad = (
        r"HID\PIXA3835&COL04\5&18DBB55E&0&0003",
        r"ACPI\PIXA3835\4&47908CE&0",
        r"PCI\VEN_8086&DEV_7E78\3&11583659&0&A8",
    )
    internal_buttons = (
        r"HID\CONVERTEDDEVICE&COL01\5&2F33E419&0&0000",
        r"BUTTONCONVERTER\CONVERTEDDEVICE\4&1525187F&0",
        r"ACPI\INTC1077\2&DABA3FF&0",
    )
    usb_dongle = (
        r"HID\VID_046D&PID_C52B&MI_00\7&1A2B3C&0&0000",
        r"USB\VID_046D&PID_C52B\5&23278CE3&0&6",
        r"USB\ROOT_HUB30\4&5BBEE81&0&0",
    )
    bt_classic = (
        r"HID\{00001124-0000-1000-8000-00805F9B34FB}&VID_05AC&PID_026C\8&112233",
        r"BTHENUM\DEV_AABBCCDDEEFF\7&998877",
    )
    bt_le = (
        r"HID\{00001812-0000-1000-8000-00805F9B34FB}_DEV_VID&02046D_PID&B369\9&11",
        r"BTHLEDEVICE\{00001812-0000-1000-8000-00805F9B34FB}_DEV_VID&02046D_PID&B369_E45F01ABCDEF\8&1",
    )

    ok = (
        classify_transport(internal_ps2) == "INTERNAL"
        and classify_transport(internal_i2c_touchpad) == "INTERNAL"
        and classify_transport(internal_buttons) == "INTERNAL"
        and classify_transport(usb_dongle) == "USB"
        and classify_transport(bt_classic) == "BLUETOOTH"
        and classify_transport(bt_le) == "BLUETOOTH"
        and classify_transport(()) == "EXTERNAL_UNKNOWN"
        and extract_usb_parent_id(usb_dongle) == r"USB\VID_046D&PID_C52B\5&23278CE3&0&6"
        and extract_bt_identity(bt_classic) == r"BTHENUM\DEV_AABBCCDDEEFF\7&998877"
    )
    return log_test(
        "Internal vs USB/Dongle/BT Bus Classification",
        ok,
        "Built-in PS2/I2C/Buttons=INTERNAL | Dongle=USB | Classic/BLE=BLUETOOTH",
    )


def test_allowlist_never_autoadmits_and_handles_bt_reconnect():
    with tempfile.TemporaryDirectory() as tmpdir:
        store_path = os.path.join(tmpdir, "trusted_devices.json")
        store = TrustedDeviceStore(store_path)

        internal_kbd = DeviceDescriptor(
            instance_id=r"ACPI\MSFT0001\4&36A3667A&0",
            device_kind="KEYBOARD",
            transport="INTERNAL",
            friendly_name="Standard PS/2 Keyboard",
        )
        rogue_ducky = DeviceDescriptor(
            instance_id=r"HID\VID_05AC&PID_021E\6&9999&0&0000",
            device_kind="KEYBOARD",
            transport="USB",
            vid="05AC",
            pid="021E",
            friendly_name="Unknown USB Keyboard",
            usb_parent_id=r"USB\VID_05AC&PID_021E\5&9999&0&2",
        )
        legit_dongle = DeviceDescriptor(
            instance_id=r"HID\VID_046D&PID_C52B&MI_00\7&1111&0&0000",
            device_kind="KEYBOARD",
            transport="USB",
            vid="046D",
            pid="C52B",
            friendly_name="Logitech Unifying Receiver",
            usb_parent_id=r"USB\VID_046D&PID_C52B\5&1111&0&1",
        )
        cloned_dongle_port2 = DeviceDescriptor(
            instance_id=r"HID\VID_046D&PID_C52B&MI_00\7&2222&0&0000",
            device_kind="KEYBOARD",
            transport="USB",
            vid="046D",
            pid="C52B",
            friendly_name="Spoofed USB Receiver",
            usb_parent_id=r"USB\VID_046D&PID_C52B\5&2222&0&4",
        )
        bt_kbd = DeviceDescriptor(
            instance_id=r"HID\{00001124-0000-1000-8000-00805F9B34FB}\8&AAA&0&0000",
            device_kind="KEYBOARD",
            transport="BLUETOOTH",
            vid="046D",
            pid="B369",
            friendly_name="Logitech MX Keys",
            bt_identity=r"BTHENUM\DEV_E45F01ABCDEF\7&11",
        )
        bt_kbd_after_sleep = DeviceDescriptor(
            instance_id=r"HID\{00001124-0000-1000-8000-00805F9B34FB}\8&BBB&0&0000",
            device_kind="KEYBOARD",
            transport="BLUETOOTH",
            vid="046D",
            pid="B369",
            friendly_name="Logitech MX Keys",
            bt_identity=r"BTHENUM\DEV_E45F01ABCDEF\7&11",
        )

        # Before enrollment, only INTERNAL is trusted; external devices are UNTRUSTED
        pre_ok = (
            store.evaluate_device(internal_kbd) == "ALLOW_INTERNAL"
            and store.evaluate_device(rogue_ducky) == "UNTRUSTED"
            and store.evaluate_device(legit_dongle) == "UNTRUSTED"
            and store.evaluate_device(bt_kbd) == "UNTRUSTED"
        )

        # Enroll legit dongle and BT keyboard, block rogue ducky, reload from disk
        store.set_decision(legit_dongle, "ALLOW")
        store.set_decision(bt_kbd, "ALLOW")
        store.set_decision(rogue_ducky, "BLOCK")

        reloaded = TrustedDeviceStore(store_path)
        post_ok = (
            reloaded.evaluate_device(legit_dongle) == "ALLOW_ENROLLED"
            and reloaded.evaluate_device(bt_kbd_after_sleep) == "ALLOW_ENROLLED"
            and reloaded.evaluate_device(rogue_ducky) == "BLOCKED"
            and reloaded.evaluate_device(cloned_dongle_port2) == "UNTRUSTED"
            and reloaded.has_vid_pid_clone_risk(cloned_dongle_port2) is True
        )

        return log_test(
            "Explicit Allowlist, BT Wake & Clone Detection",
            pre_ok and post_ok,
            "No external auto-trust; BT wake matched; cloned VID:PID flagged",
        )


def test_session_allow_and_quarantine_state():
    with tempfile.TemporaryDirectory() as tmpdir:
        store = TrustedDeviceStore(os.path.join(tmpdir, "trusted_devices.json"))
        mon = HardwareTrustMonitor(store=store, auto_pnp_disable=False)

        unknown_usb = DeviceDescriptor(
            instance_id=r"HID\VID_1234&PID_5678\6&100&0&0000",
            device_kind="KEYBOARD",
            transport="USB",
            vid="1234",
            pid="5678",
            h_device=999001,
        )

        mon.untrusted_handles.add(999001)
        mon.handle_map[999001] = unknown_usb
        locked_initially = mon.is_lockdown_active() and (not mon.is_handle_trusted(999001))

        # Allow for session only -> should unlock handle & persist nothing to disk
        mon.apply_user_decision(unknown_usb, allow=True, persist=False)
        session_ok = (
            (not mon.is_lockdown_active())
            and mon.is_handle_trusted(999001)
            and mon._effective_status(unknown_usb) == "ALLOW_SESSION"
            and store.evaluate_device(unknown_usb) == "UNTRUSTED"
        )

        # Block permanently -> should re-lock handle & persist BLOCK
        mon.apply_user_decision(unknown_usb, allow=False, persist=True)
        blocked_ok = (
            mon.is_lockdown_active()
            and (not mon.is_handle_trusted(999001))
            and store.evaluate_device(unknown_usb) == "BLOCKED"
        )

        # Verify self-triggered PnP disable removal does NOT fire on_device_removed
        removed_cb_calls = []
        mon_pnp = HardwareTrustMonitor(
            store=store,
            on_device_removed=lambda hd, inst: removed_cb_calls.append(inst),
            auto_pnp_disable=False,
        )
        mon_pnp.handle_map[777001] = unknown_usb
        mon_pnp._prompted_instances.add(unknown_usb.instance_id)
        mon_pnp._pnp_quarantined.add(unknown_usb.instance_id)
        mon_pnp._process_raw_removal(777001)
        pnp_keep_prompt_ok = (
            len(removed_cb_calls) == 0
            and unknown_usb.instance_id in mon_pnp._prompted_instances
        )

        # Physical unplug (not in _pnp_quarantined) SHOULD fire on_device_removed
        mon_pnp.handle_map[777002] = unknown_usb
        mon_pnp._pnp_quarantined.discard(unknown_usb.instance_id)
        mon_pnp._process_raw_removal(777002)
        physical_unplug_ok = (
            removed_cb_calls == [unknown_usb.instance_id]
            and unknown_usb.instance_id not in mon_pnp._prompted_instances
        )

        # Verify _process_raw_arrival fails closed immediately before PnP lookup returns
        seen_during_lookup = []
        import device_trust as dt_mod
        orig_desc_fn = dt_mod.describe_raw_keyboard
        def _spy_describe(hd):
            seen_during_lookup.append(mon_pnp.is_lockdown_active())
            return orig_desc_fn(hd)
        dt_mod.describe_raw_keyboard = _spy_describe
        try:
            mon_pnp._process_raw_arrival(666001)
        finally:
            dt_mod.describe_raw_keyboard = orig_desc_fn
        fail_closed_ok = (seen_during_lookup == [True])

        # Verify 2 simultaneous untrusted dongles stay locked even if 1st is allowed
        mon_multi = HardwareTrustMonitor(store=store, auto_pnp_disable=False)
        d1 = DeviceDescriptor(instance_id=r"HID\VID_AAAA&PID_0001\001", device_kind="KEYBOARD", transport="USB", h_device=111)
        d2 = DeviceDescriptor(instance_id=r"HID\VID_BBBB&PID_0002\002", device_kind="KEYBOARD", transport="USB", h_device=222)
        mon_multi.handle_map[111] = d1
        mon_multi.handle_map[222] = d2
        mon_multi.untrusted_handles.update({111, 222})
        mon_multi.apply_user_decision(d1, allow=True, persist=False)
        still_locked_on_second = mon_multi.is_lockdown_active() and (not mon_multi.is_handle_trusted(222))
        mon_multi.apply_user_decision(d2, allow=True, persist=False)
        unlocked_after_both = not mon_multi.is_lockdown_active()

        # Verify queued prompt presence check skips unplugged device
        mon_multi.handle_map.pop(222, None)
        absent_skipped = not mon_multi.is_instance_present_or_quarantined(d2)
        present_kept = mon_multi.is_instance_present_or_quarantined(d1)

        return log_test(
            "Session-Allow vs Persistent Quarantine State",
            locked_initially and session_ok and blocked_ok and pnp_keep_prompt_ok and physical_unplug_ok and fail_closed_ok and still_locked_on_second and unlocked_after_both and absent_skipped and present_kept,
            "Multi-dongle lock, stale prompt skip, PnP prompt & fail-closed verified",
        )


def test_live_windows_raw_input_monitor():
    if not IS_WINDOWS:
        return log_test(
            "Live Win32 Raw Input Monitor (Non-Windows Skip)",
            "SKIP",
            "Skipped Win32 window test on non-Windows host",
        )

    import spectre_badusb_shield as shield

    with tempfile.TemporaryDirectory() as td:
        store = TrustedDeviceStore(os.path.join(td, "trusted_devices.json"))
        alerts = []
        wake_events = []
        mon = HardwareTrustMonitor(
            store=store,
            on_untrusted_device=lambda d, s, p: alerts.append((d.instance_id, s, p)),
            on_wake_or_unlock=lambda r: wake_events.append(r),
            auto_pnp_disable=False,
        )
        started = mon.start()
        findings = mon.scan_initial_devices()
        raw_kbds = enumerate_raw_keyboards()
        mon.stop()

        xml = shield._build_task_xml(
            r"C:\Python\pythonw.exe",
            r"C:\Proj\spectre_badusb_shield.py",
            r"C:\Proj",
            r"DOMAIN\User",
        )
        xml_ok = (
            "<RunLevel>HighestAvailable</RunLevel>" in xml
            and "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>" in xml
            and "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" in xml
        )

        all_internal = all(d.transport == "INTERNAL" for d in raw_kbds if not store.devices)
        if os.environ.get("CI") == "true" and len(raw_kbds) == 0:
            core_ok = bool(started and xml_ok)
            return log_test(
                "Live Win32 Raw Input & Service XML",
                "SKIP" if core_ok else "FAIL",
                f"headless runner (CI=true, keyboards=0 -> kbd check skipped), started={started}, xml={xml_ok}",
            )
        ok = started and len(raw_kbds) >= 1 and len(findings) >= 1 and xml_ok
        return log_test(
            "Live Win32 Raw Input & Service XML",
            ok,
            f"started={started}, keyboards={len(raw_kbds)}, alerts={len(alerts)}, all_internal={all_internal}, xml={xml_ok}",
        )


def test_whitebox_edge_cases_and_concurrency():
    # 1. Edge-case / malformed inputs
    edge_ok = (
        raw_path_to_instance_id("") == ""
        and raw_path_to_instance_id(r"ACPI\MSFT0001\0") == r"ACPI\MSFT0001\0"
        and extract_vid_pid("") == (None, None)
        and extract_vid_pid("VID_ZZZZ&PID_1234") == (None, None)
        and classify_transport([r"ROOT\RDP_KBD\0000"]) == "VIRTUAL"
        and classify_transport([r"ROOT\UNKNOWN_VIRTUAL\0000"]) == "EXTERNAL_UNKNOWN"
        and classify_transport([r"BTHENUM\DEV_112233445566\7&1", r"USB\VID_8087&PID_0029\5&1", r"PCI\VEN_8086"]) == "BLUETOOTH"
        and classify_transport([r"USB\VID_1234&PID_5678\5&1", r"PCI\VEN_8086"]) == "USB"
    )

    with tempfile.TemporaryDirectory() as td:
        corrupt_path = os.path.join(td, "corrupt.json")
        with open(corrupt_path, "w", encoding="utf-8") as f:
            f.write("{NOT VALID JSON")
        corrupt_store = TrustedDeviceStore(corrupt_path)
        corrupt_ok = (corrupt_store.devices == {})

        invalid_raised = False
        try:
            corrupt_store.set_decision(
                DeviceDescriptor(instance_id="HID\\TEST\\1", device_kind="KEYBOARD", transport="USB"),
                "INVALID_MODE",
            )
        except ValueError:
            invalid_raised = True

        # 2. Multi-threaded concurrency hammer test
        mon = HardwareTrustMonitor(store=corrupt_store, auto_pnp_disable=False)
        errors = []

        def worker(i):
            try:
                d = DeviceDescriptor(
                    instance_id=f"HID\\VID_1000&PID_{i % 5:04X}\\{i}",
                    device_kind="KEYBOARD",
                    transport="USB",
                    vid="1000",
                    pid=f"{i % 5:04X}",
                    h_device=10000 + i,
                )
                with mon._lock:
                    mon.handle_map[10000 + i] = d
                    mon.untrusted_handles.add(10000 + i)
                _ = mon.is_lockdown_active()
                _ = mon.is_handle_trusted(10000 + i)
                _ = mon.is_instance_present_or_quarantined(d)
                mon.apply_user_decision(d, allow=(i % 2 == 0), persist=(i % 3 == 0))
                mon._process_raw_removal(10000 + i)
            except Exception as exc:
                errors.append(repr(exc))

        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(worker, range(80)))

        return log_test(
            "White-Box Edge Cases, Corrupt JSON & Concurrency",
            edge_ok and corrupt_ok and invalid_raised and (len(errors) == 0),
            f"edges={edge_ok}, corrupt_fail_closed={corrupt_ok}, invalid_reject={invalid_raised}, thread_errors={len(errors)}",
        )


def test_mouse_monitor_rule():
    with tempfile.TemporaryDirectory() as tmpdir:
        store_path = os.path.join(tmpdir, "mouse_trust.json")
        store = TrustedDeviceStore(store_path)

        events = []
        notified = threading.Event()

        def on_untrusted(desc, status, pnp_disabled):
            events.append((desc, status, pnp_disabled))
            notified.set()

        mon = HardwareTrustMonitor(
            store=store,
            on_untrusted_device=on_untrusted,
            auto_pnp_disable=False,
            monitor_mice=True,
        )

        internal_pad = DeviceDescriptor(
            instance_id=r"HID\PIXA3835&COL01\5&18DBB55E&0&0000",
            device_kind="MOUSE",
            transport="INTERNAL",
            friendly_name="HID-compliant touchpad",
            h_device=701,
        )
        usb_mouse = DeviceDescriptor(
            instance_id=r"HID\VID_9999&PID_0001&COL01\6&TESTMOUSE&0&0000",
            device_kind="MOUSE",
            transport="USB",
            vid="9999",
            pid="0001",
            friendly_name="Synthetic 2.4G Wireless Mouse",
            h_device=702,
        )

        internal_status = store.evaluate_device(internal_pad)
        usb_status = store.evaluate_device(usb_mouse)
        mon._handle_untrusted_found(usb_mouse, usb_status)
        notified.wait(timeout=2.0)

        # Mouse alerts must NEVER lock the user's keyboard or touchpad handles
        mon.apply_user_decision(usb_mouse, allow=False, persist=False)
        dismissed_lockdown = mon.is_lockdown_active()

        # Without Admin/UAC, persisting BLOCK on a fake/non-PnP mouse must report False honestly (not pretend blocked)
        block_ok, block_msg = mon.apply_user_decision(usb_mouse, allow=False, persist=True, prompt_uac=False)
        honest_block_report = (not block_ok) if not is_admin() else True
        pad_disabled = is_device_pnp_disabled(internal_pad.instance_id)

        allow_ok, _ = mon.apply_user_decision(usb_mouse, allow=True, persist=True, prompt_uac=False)
        enrolled_status = store.evaluate_device(usb_mouse)

        raw_mouse_ok = True
        if IS_WINDOWS:
            mice = [d for d in enumerate_raw_devices(include_mice=True) if d.device_kind == "MOUSE"]
            raw_mouse_ok = len(mice) >= 1

        ok = (
            internal_status == "ALLOW_INTERNAL"
            and usb_status == "UNTRUSTED"
            and len(events) == 1
            and events[0][0].device_kind == "MOUSE"
            and not dismissed_lockdown
            and honest_block_report
            and not pad_disabled
            and allow_ok
            and enrolled_status == "ALLOW_ENROLLED"
            and raw_mouse_ok
        )
        return log_test(
            "Mouse Monitor Rule (--monitor-mice) Non-Locking Alert",
            ok,
            f"internal={internal_status}, usb={usb_status}, honest_block={honest_block_report}, lockdown={dismissed_lockdown}, enrolled={enrolled_status}",
        )


def test_pnp_replug_popups_and_admin_mouse_lock():
    import device_trust as dt_mod

    with tempfile.TemporaryDirectory() as tmpdir:
        store_path = os.path.join(tmpdir, "replug_trust.json")
        store = TrustedDeviceStore(store_path)
        events = []
        removed = []

        mon = HardwareTrustMonitor(
            store=store,
            on_untrusted_device=lambda d, st, dis: events.append((d.instance_id, st, dis)),
            on_device_removed=lambda hd, inst: removed.append(inst),
            auto_pnp_disable=True,
            monitor_mice=True,
        )

        pad = DeviceDescriptor(
            instance_id=r"HID\PIXA3835&COL01\5&18DBB55E&0&0000",
            device_kind="MOUSE",
            transport="INTERNAL",
            h_device=10,
        )
        mon.handle_map[10] = pad

        dongle = DeviceDescriptor(
            instance_id=r"HID\VID_17EF&PID_60FF&COL01\6&29D65F21&4&0000",
            device_kind="MOUSE",
            transport="USB",
            vid="17EF",
            pid="60FF",
            friendly_name="2.4G Wireless Mouse",
            h_device=20,
        )

        # Simulate Admin mode: arrival of external mouse disables it IMMEDIATELY before user clicks popup
        state = {"present": True, "disabled": False, "disable_calls": []}
        orig_admin = dt_mod.is_admin
        orig_set = dt_mod.set_device_enabled
        orig_pres = dt_mod.is_device_present_in_pnp
        orig_dis = dt_mod.is_device_pnp_disabled

        dt_mod.is_admin = lambda: True

        def fake_set(inst_id, enabled, prompt_uac=False):
            state["disable_calls"].append((inst_id, enabled))
            state["disabled"] = not enabled
            return True, "mocked"

        dt_mod.set_device_enabled = fake_set
        dt_mod.is_device_present_in_pnp = lambda inst: state["present"]
        dt_mod.is_device_pnp_disabled = lambda inst: state["disabled"]

        try:
            # 1. Insert while Admin -> immediately PnP disabled + 1st popup
            mon._handle_untrusted_found(dongle, "UNTRUSTED")
            deadline = __import__("time").time() + 2.0
            while len(events) < 1 and __import__("time").time() < deadline:
                __import__("time").sleep(0.02)

            arrival_locked = (
                len(events) == 1
                and events[0][2] is True
                and (dongle.instance_id, False) in state["disable_calls"]
            )

            # 2. User clicks Block -> persists BLOCK
            mon.apply_user_decision(dongle, allow=False, persist=True, prompt_uac=False)

            replug_ok = True
            if IS_WINDOWS:
                # 3. Unplug physically -> _check_pnp_disabled_replugs fires removed & clears prompted
                state["present"] = False
                mon._check_pnp_disabled_replugs()

                # 4. Re-insert into same port while STILL disabled -> must trigger popup again!
                state["present"] = True
                mon._check_pnp_disabled_replugs()
                deadline = __import__("time").time() + 2.0
                while len(events) < 2 and __import__("time").time() < deadline:
                    __import__("time").sleep(0.02)

                replug_ok = (
                    dongle.instance_id in removed
                    and len(events) == 2
                    and events[1] == (dongle.instance_id, "BLOCKED", True)
                )

            # 5. Allow Until Unplug even when BLOCK was saved -> active only until physical unplug
            mon.apply_user_decision(dongle, allow=True, persist=False, prompt_uac=False)
            mon.handle_map[20] = dongle
            allowed_during_plug = mon._effective_status(dongle) == "ALLOW_SESSION"
            mon._process_raw_removal(20)
            expired_after_unplug = mon._effective_status(dongle) == "BLOCKED"
            session_expire_ok = allowed_during_plug and expired_after_unplug

            # 6. Service XML forwards --monitor-mice & --store cleanly (Windows module uses winsound/windll)
            xml_ok = True
            if IS_WINDOWS:
                sys.path.insert(0, os.path.join(PROJECT_ROOT, "windows_agent"))
                from spectre_badusb_shield import _build_task_xml

                xml_mouse = _build_task_xml(
                    r"C:\Python313\pythonw.exe",
                    r"C:\Spectre\windows_agent\spectre_badusb_shield.py",
                    r"C:\Spectre",
                    r"DOMAIN\User",
                    monitor_mice=True,
                    store_path=store_path,
                )
                xml_ok = "--background --monitor-mice" in xml_mouse and "--store" in xml_mouse
        finally:
            dt_mod.is_admin = orig_admin
            dt_mod.set_device_enabled = orig_set
            dt_mod.is_device_present_in_pnp = orig_pres
            dt_mod.is_device_pnp_disabled = orig_dis

        ok = arrival_locked and replug_ok and session_expire_ok and xml_ok
        return log_test(
            "Admin Arrival Mouse Lock, Blocked Replug Popups & Task XML",
            ok,
            f"arrival_locked={arrival_locked}, replug_ok={replug_ok}, session_expire={session_expire_ok}, events={len(events)}, xml_ok={xml_ok}",
        )


def test_blackbox_cli_and_background_modes():
    # CLI --list works cross-platform
    cli_res = subprocess.run(
        [sys.executable, os.path.join(PROJECT_ROOT, "windows_agent", "device_trust.py"), "--list", "--monitor-mice"],
        capture_output=True,
        text=True,
        timeout=8,
    )
    cli_ok = (cli_res.returncode == 0) and ("SpectreKernel Device Trust Store" in cli_res.stdout)

    if not IS_WINDOWS:
        return log_test(
            "Black-Box CLI & Background Mode",
            "SKIP" if cli_ok else "FAIL",
            f"CLI --list RC={cli_res.returncode} (Win32 pythonw checks skipped on non-Windows)",
        )

    help_res = subprocess.run(
        [sys.executable, os.path.join(PROJECT_ROOT, "windows_agent", "spectre_badusb_shield.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=8,
    )
    status_res = subprocess.run(
        [sys.executable, os.path.join(PROJECT_ROOT, "windows_agent", "spectre_badusb_shield.py"), "--status"],
        capture_output=True,
        text=True,
        timeout=8,
    )
    ok = cli_ok and (help_res.returncode == 0) and ("--monitor-mice" in help_res.stdout) and (status_res.returncode == 0)
    return log_test(
        "Black-Box CLI, Help & Service Status",
        ok,
        f"list_rc={cli_res.returncode}, help_rc={help_res.returncode}, status_rc={status_res.returncode}",
    )


def main():
    print("========================================================================")
    print(" 🛡️ SPECTREKERNEL v2.0 HARDWARE DEVICE TRUST TEST SUITE")
    print("========================================================================")
    results = [
        test_raw_path_and_vid_pid_parsing(),
        test_transport_classification_chains(),
        test_allowlist_never_autoadmits_and_handles_bt_reconnect(),
        test_session_allow_and_quarantine_state(),
        test_live_windows_raw_input_monitor(),
        test_whitebox_edge_cases_and_concurrency(),
        test_blackbox_cli_and_background_modes(),
        test_mouse_monitor_rule(),
        test_pnp_replug_popups_and_admin_mouse_lock(),
    ]
    print("========================================================================")
    passed = sum(1 for r in results if r == "PASS")
    skipped = sum(1 for r in results if r == "SKIP")
    failed = sum(1 for r in results if r == "FAIL")
    print(f" SUMMARY: {len(results)} run: {passed} pass / {skipped} skip / {failed} fail")
    print(" ❌ HARDWARE TRUST TESTS FAILED" if failed else " ✅ ALL HARDWARE TRUST TESTS PASSED")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
