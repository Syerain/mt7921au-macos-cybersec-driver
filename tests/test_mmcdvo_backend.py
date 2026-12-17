"""Backend tests for mmcdvo: argv builders, classification, runner, CLI.

These tests do not import Textual, so they run in a base installation. The
real subprocess integration tests only run offline, read-only commands
(selftest, doctor --json, pcap replay, A0 self-test).
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from mmcdvo import __version__
from mmcdvo import cli as mmcdvo_cli
from mmcdvo import commands
from mmcdvo.commands import (
    A0_SUBCOMMANDS,
    A0_TRANSMIT_SUBCOMMANDS,
    TRANSMIT_FLAG,
    CommandError,
    CommandPlan,
    build_a0_plan,
    build_doctor_plan,
    build_hop_plan,
    build_scan_plan,
    build_selftest_plan,
    split_path_list,
)
from mmcdvo.results import (
    a0_field_rows,
    build_error_output,
    build_failure_summary,
    classify_result,
    clip_display,
    doctor_rows,
    hop_log_lines,
    hop_rows,
    parse_stdout_json,
    scan_rows,
    selftest_rows,
    summarize_a0,
    summarize_doctor,
    summarize_hop,
    summarize_scan,
    summarize_selftest,
    tail_text,
    truncate_for_display,
)
from mmcdvo.runner import (
    JobResult,
    STATUS_CANCELLED,
    STATUS_EXITED,
    STATUS_LAUNCH_ERROR,
    STATUS_TIMEOUT,
    SubprocessRunner,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
ARTIFACTS = ROOT / "artifacts" / "selftest"


def _child_env(*, with_src: bool = True) -> dict:
    """Environment for a real python -m mmcd child (keeps parent env)."""
    env = dict(os.environ)
    if with_src:
        current = env.get("PYTHONPATH", "")
        parts = [str(SRC)] + [part for part in current.split(os.pathsep) if part and part != str(SRC)]
        env["PYTHONPATH"] = os.pathsep.join(parts)
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _make_result(
    *,
    exit_code: int | None = 0,
    stdout: str = "",
    stderr: str = "",
    status: str = STATUS_EXITED,
    error: str | None = None,
    timeout_s: float | None = None,
    argv: tuple[str, ...] = (),
) -> JobResult:
    return JobResult(
        argv=argv,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_s=0.12,
        status=status,
        error=error,
        timeout_s=timeout_s,
    )


def _doctor_payload(*, ok: bool = False) -> dict:
    return {
        "tool": "mmcd-doctor",
        "version": "0.4.0",
        "generated_at": "2026-12-16T19:20:00+08:00",
        "hardware_verified": False,
        "target": {
            "device": "MacBook Air M1",
            "device_model": "MacBookAir10,1",
            "usb_id": "0e8d:7961",
            "macos_min": "14.5",
            "python_min": "3.15",
            "arch": "arm64",
            "host": {
                "system": "Darwin",
                "machine": "arm64",
                "macos_version": "14.5",
                "python_version": "3.15.0",
            },
        },
        "checks": [
            {
                "id": "host.macos",
                "title": "macOS 版本",
                "status": "pass" if ok else "fail",
                "ok": ok,
                "required": True,
                "expected": "macOS >= 14.5",
                "actual": "14.5" if ok else "Windows",
                "detail": "ok" if ok else "当前主机不是目标 macOS 基线。",
            },
            {
                "id": "dep.libusb",
                "title": "libusb 动态库",
                "status": "pass" if ok else "fail",
                "ok": ok,
                "required": True,
                "expected": "可加载",
                "actual": "found" if ok else None,
                "detail": "ok" if ok else "未找到 libusb-1.0.dylib。",
            },
            {
                "id": "usb.device",
                "title": "MT7921AU USB 设备",
                "status": "skip" if ok else "warn",
                "ok": None,
                "required": False,
                "expected": "0e8d:7961",
                "actual": None,
                "detail": "未枚举 USB。",
            },
        ],
        "ok": ok,
        "summary": {
            "total": 3,
            "passed": 2 if ok else 0,
            "warnings": 0 if ok else 1,
            "failed": 0 if ok else 2,
            "skipped": 1 if ok else 0,
            "failed_ids": [] if ok else ["host.macos", "dep.libusb"],
            "ready": ok,
        },
        "notes": [
            "本命令只读：不发送帧、不打开 USB 句柄、不写 ref/。",
            "hardware_verified=false 表示尚未在 MacBook Air M1 上完成真机验收。",
        ],
    }


def _scan_payload() -> dict:
    return {
        "meta": {
            "channel": 157,
            "band": "5GHz",
            "width_mhz": 20,
            "started_at": "2026-11-18T11:06:40+00:00",
            "duration_s": 4.2,
            "total_frames": 422,
            "fcs_err_frames": 0,
            "capture_caveat": "uplink capture rate 26-76%",
        },
        "aps": [
            {"bssid": "08:68:8d:91:8e:c4", "beacons": 10, "rssi": -43, "ssid": "", "channel": 149},
        ],
        "clients": [
            {
                "mac": "1a:5a:ed:c5:a9:20",
                "associated_to": "08:68:8d:91:8e:c4",
                "downlink_frames": 30,
                "uplink_frames": 5,
                "rssi_mean": -44.0,
                "rssi_max": -44,
                "is_windows": True,
            }
        ],
        "relay_only": [
            {"mac": "50:2b:73:a9:6c:d7", "addr3_frames": 17, "note": "never seen as TA/RA"},
        ],
    }


def _hop_payload() -> dict:
    return {
        "meta": {
            "target": "ac:3d:cb:5d:d7:25",
            "rounds": 1,
            "dwell_s": 0.0,
            "channels": [153, 157],
            "generated_at": "2026-11-18T15:50:34+00:00",
        },
        "per_channel": [
            {
                "channel": 153,
                "hits": 40,
                "rssi_mean": -58.0,
                "rssi_max": -58,
                "roles": {"ra": 40, "ta": 0, "addr3": 0},
                "first_seen_s": 0.0,
                "last_seen_s": 0.39,
                "verdict": "present",
            },
            {
                "channel": 157,
                "hits": 0,
                "rssi_mean": None,
                "rssi_max": None,
                "roles": {"ra": 0, "ta": 0, "addr3": 0},
                "first_seen_s": None,
                "last_seen_s": None,
                "verdict": "absent",
            },
        ],
        "conclusion": {"most_likely_channel": 153, "confidence": "high", "note": "命中集中于 ch153"},
        "hop_log": [
            {"t_s": 0.0, "round": 1, "ch": 153, "event": "replay", "src": "artifacts/selftest/cap153.pcap"},
            {"t_s": 0.001, "round": 1, "ch": 157, "event": "replay", "src": "artifacts/selftest/cap157.pcap"},
        ],
    }


def _hop_all_payload() -> dict:
    return {
        "meta": {
            "target": "all",
            "mode": "all",
            "bands": ["2.4GHz", "5GHz"],
            "channels": [6, 36, 52],
            "channels_by_band": {"2.4GHz": [6], "5GHz": [36, 52]},
            "rounds": 1,
            "dwell_s": 1.0,
            "generated_at": "2026-12-17T21:45:00+00:00",
        },
        "per_channel": [
            {
                "band": "2.4GHz",
                "channel": 6,
                "verdict": "present",
                "frames": 80,
                "fcs_err_frames": 0,
                "duration_s": 1.1,
                "error": None,
                "aps": [
                    {"bssid": "02:00:5e:10:00:08", "ssid": "ExampleAP", "rssi": -41, "beacons": 30, "channel": 6},
                    {"bssid": "02:00:5e:10:00:06", "ssid": "ExampleAP2", "rssi": -24, "beacons": 28, "channel": 6},
                ],
                "clients": [{"mac": "02:00:5e:10:00:07", "associated_to": "02:00:5e:10:00:08", "downlink_frames": 4, "uplink_frames": 8}],
                "relay_only": [{"mac": "02:00:5e:10:00:09", "addr3_frames": 12, "note": "relay"}],
            },
            {
                "band": "5GHz",
                "channel": 36,
                "verdict": "absent",
                "frames": 0,
                "fcs_err_frames": 0,
                "duration_s": 1.0,
                "error": None,
                "aps": [],
                "clients": [],
                "relay_only": [],
            },
            {
                "band": "5GHz",
                "channel": 52,
                "verdict": "error",
                "frames": 0,
                "fcs_err_frames": 0,
                "duration_s": 0.0,
                "error": "tune rejected: DFS blocked",
                "aps": [],
                "clients": [],
                "relay_only": [],
            },
        ],
        "devices": {
            "aps": [
                {"band": "2.4GHz", "channel": 6, "observed_channel": 6, "reported_channel": 6, "bssid": "02:00:5e:10:00:08", "ssid": "ExampleAP", "rssi": -41, "beacons": 30},
                {"band": "2.4GHz", "channel": 6, "observed_channel": 6, "reported_channel": 6, "bssid": "02:00:5e:10:00:06", "ssid": "ExampleAP2", "rssi": -24, "beacons": 28},
            ],
            "clients": [{"band": "2.4GHz", "channel": 6, "mac": "02:00:5e:10:00:07"}],
            "relay_only": [{"band": "2.4GHz", "channel": 6, "mac": "02:00:5e:10:00:09"}],
        },
        "present_channels": [{"band": "2.4GHz", "channel": 6, "aps": 2, "clients": 1, "relay_only": 1}],
        "summary": {
            "bands": ["2.4GHz", "5GHz"],
            "channels_scanned": 3,
            "channels_present": 1,
            "channels_absent": 1,
            "channels_error": 1,
            "frames": 80,
            "aps": 2,
            "clients": 1,
            "relay_only": 1,
        },
        "conclusion": {"most_likely_channel": None, "confidence": "none", "note": "全频带设备扫描"},
        "hop_log": [
            {"t_s": 0.0, "round": 1, "band": "2.4GHz", "ch": 6, "event": "tuned", "frames": 80, "total_frames": 80},
            {"t_s": 1.2, "round": 1, "band": "5GHz", "ch": 36, "event": "tuned", "frames": 0, "total_frames": 0},
            {"t_s": 2.2, "round": 1, "band": "5GHz", "ch": 52, "event": "tune_rejected", "err": "DFS blocked"},
        ],
    }


def _selftest_payload(*, ok: bool = True) -> dict:
    tests = [
        {"test": "radiotap 固定样本 (-61 dBm, ch153, 28B)", "ok": True},
        {"test": "beacon 构造与 SSID/DS 解析往返", "ok": True},
    ]
    if not ok:
        tests.append({"test": "目标策略判定", "ok": False, "error": "AssertionError: 目标基线不匹配"})
    return {
        "tool": "mmcd-selftest",
        "version": "0.4.0",
        "kind": "self-test",
        "generated_at": "2026-12-16T19:20:00+08:00",
        "hardware_verified": False,
        "ok": ok,
        "passed": sum(1 for item in tests if item["ok"]),
        "total": len(tests),
        "tests": tests,
    }


def _a0_payload(*, verdict: str = "unsupported", transmits_by_design: bool = True, subcommand: str = "bpf-write-probe") -> dict:
    return {
        "tool": "a0_platform",
        "version": "1.0.0",
        "check": "A0-3",
        "check_name": subcommand,
        "title": "BPF 写物理网卡能否送达",
        "criterion": "独立接收方观察到 token",
        "transmitted": False,
        "transmits_by_design": transmits_by_design,
        "needs_root": transmits_by_design,
        "verdict": verdict,
        "confidence": "none",
        "fields": {"delivered": None, "write_ok": None, "planned_frames": 8},
        "evidence": {"note": "dry-run"},
        "notes": ["默认不发帧；确认计划需在末尾加 --i-know-this-transmits。"],
        "next_steps": ["在 macOS 目标机以 root 运行。"],
    }


def _a0_matrix_payload() -> dict:
    return {
        "tool": "a0_platform",
        "version": "1.0.0",
        "check": "MATRIX",
        "check_name": "matrix",
        "title": "A0 决策矩阵（7 项 -> A1/A2/A3/VM）",
        "transmitted": False,
        "transmits_by_design": False,
        "needs_root": False,
        "verdict": "inconclusive",
        "confidence": "low",
        "fields": {
            "checks": {
                "A0-1": {"title": "tuntaposx kext 可用性", "verdict": "unsupported", "source": "live", "fields": {}},
                "A0-3": {"title": "BPF 写物理网卡能否送达", "verdict": "not_run", "source": None, "fields": {}},
            },
            "paths": {"A1": {"state": "unknown", "reasons": ["关键项未完成"]}},
            "summary_lines": ["A0-1  tuntaposx kext 可用性   unsupported  live", "A1  -> unknown   关键项未完成"],
            "primary_recommendation": "待完成 A0-3/A0-4 实测后再定",
            "missing_checks": ["A0-3", "A0-4"],
            "load_errors": [],
        },
        "notes": [],
        "next_steps": [],
    }


# ---------------------------------------------------------------------------
# argv builders
# ---------------------------------------------------------------------------


class TestDoctorAndSelftestBuilders(unittest.TestCase):
    def test_doctor_default_argv(self):
        plan = build_doctor_plan()
        self.assertEqual(plan.argv, (sys.executable, "-m", "mmcd", "doctor", "--json"))
        self.assertEqual(plan.action, "doctor")
        self.assertNotIn("--out", plan.argv)
        self.assertIsNone(plan.out_path)
        self.assertFalse(plan.transmits)

    def test_doctor_out_passed_verbatim(self):
        plan = build_doctor_plan(out="out dir/doctor report.json")
        self.assertEqual(
            plan.argv,
            (sys.executable, "-m", "mmcd", "doctor", "--json", "--out", "out dir/doctor report.json"),
        )
        self.assertEqual(plan.out_path, "out dir/doctor report.json")

    def test_selftest_default_and_out(self):
        self.assertEqual(build_selftest_plan().argv, (sys.executable, "-m", "mmcd", "selftest"))
        plan = build_selftest_plan(out="r.json")
        self.assertEqual(plan.argv, (sys.executable, "-m", "mmcd", "selftest", "--out", "r.json"))
        self.assertEqual(plan.action, "selftest")

    def test_display_is_preview_only(self):
        plan = build_doctor_plan()
        self.assertEqual(plan.display(), "python -m mmcd doctor --json")


class TestScanBuilder(unittest.TestCase):
    def test_scan_pcap_defaults(self):
        plan = build_scan_plan(source="pcap", pcap="artifacts/selftest/cap157.pcap")
        self.assertEqual(
            plan.mmcd_args,
            (
                "scan",
                "--pcap",
                "artifacts/selftest/cap157.pcap",
                "--channel",
                "157",
                "--band",
                "5GHz",
                "--width",
                "20",
                "--min-downlink",
                "1",
            ),
        )
        self.assertEqual(plan.argv[:3], (sys.executable, "-m", "mmcd"))
        self.assertEqual(plan.mode, "pcap")
        self.assertNotIn("--duration", plan.argv)
        self.assertNotIn("--center", plan.argv)
        self.assertNotIn("--fcs-err", plan.argv)
        self.assertNotIn("--out", plan.argv)

    def test_scan_pcap_all_fields(self):
        plan = build_scan_plan(
            source="pcap",
            pcap="cap with space.pcap",
            channel=36,
            band="2.4GHz",
            width=40,
            center="999",
            duration=99,
            min_downlink=3,
            fcs_err=True,
            out="reports/scan.json",
        )
        self.assertEqual(
            plan.mmcd_args,
            (
                "scan",
                "--pcap",
                "cap with space.pcap",
                "--channel",
                "36",
                "--band",
                "2.4GHz",
                "--width",
                "40",
                "--min-downlink",
                "3",
                "--out",
                "reports/scan.json",
            ),
        )
        self.assertNotIn("--fcs-err", plan.mmcd_args)
        self.assertNotIn("--duration", plan.mmcd_args)
        self.assertNotIn("--center", plan.mmcd_args)
        self.assertEqual(plan.out_path, "reports/scan.json")

    def test_scan_live_fields(self):
        plan = build_scan_plan(
            source="live",
            pcap="ignored.pcap",
            channel=161,
            band="5GHz",
            width=80,
            center="155",
            duration=12.5,
            min_downlink=2,
            fcs_err=True,
        )
        self.assertEqual(
            plan.mmcd_args,
            (
                "scan",
                "--duration",
                "12.5",
                "--center",
                "155",
                "--fcs-err",
                "--channel",
                "161",
                "--band",
                "5GHz",
                "--width",
                "80",
                "--min-downlink",
                "2",
            ),
        )
        self.assertNotIn("--pcap", plan.mmcd_args)
        self.assertEqual(plan.mode, "live")

    def test_scan_live_without_optional_center(self):
        plan = build_scan_plan(source="live", channel=36, duration="30", min_downlink="1")
        self.assertNotIn("--center", plan.mmcd_args)
        self.assertNotIn("--fcs-err", plan.mmcd_args)
        self.assertIn("--duration", plan.mmcd_args)
        self.assertEqual(plan.mmcd_args[plan.mmcd_args.index("--duration") + 1], "30")

    def test_scan_pcap_requires_path(self):
        with self.assertRaises(CommandError) as ctx:
            build_scan_plan(source="pcap", pcap="")
        self.assertIn("pcap", str(ctx.exception))

    def test_scan_rejects_bad_values(self):
        with self.assertRaises(CommandError):
            build_scan_plan(source="bogus", pcap="x.pcap")
        with self.assertRaises(CommandError):
            build_scan_plan(source="pcap", pcap="x.pcap", band="6GHz")
        with self.assertRaises(CommandError):
            build_scan_plan(source="pcap", pcap="x.pcap", width=30)
        with self.assertRaises(CommandError):
            build_scan_plan(source="pcap", pcap="x.pcap", channel="abc")
        with self.assertRaises(CommandError):
            build_scan_plan(source="live", duration="0")
        with self.assertRaises(CommandError):
            build_scan_plan(source="live", duration="not-a-number")
        with self.assertRaises(CommandError):
            build_scan_plan(source="live", min_downlink="-1")
        with self.assertRaises(CommandError):
            build_scan_plan(source="live", center="abc")


class TestHopBuilder(unittest.TestCase):
    def test_hop_pcap_mac(self):
        plan = build_hop_plan(
            target_mode="mac",
            mac="AC:3D:CB:5D:D7:25",
            source="pcap",
            pcap="153:artifacts/selftest/cap153.pcap,157:artifacts/selftest/cap157.pcap",
            channels="36,149",
            band="2.4GHz",
            dwell=9.9,
            rounds=9,
        )
        self.assertEqual(
            plan.mmcd_args,
            (
                "hop",
                "--mac",
                "AC:3D:CB:5D:D7:25",
                "--pcap",
                "153:artifacts/selftest/cap153.pcap,157:artifacts/selftest/cap157.pcap",
            ),
        )
        self.assertEqual(plan.mode, "pcap")
        self.assertNotIn("--channels", plan.mmcd_args)
        self.assertNotIn("--band", plan.mmcd_args)
        self.assertNotIn("--dwell", plan.mmcd_args)
        self.assertNotIn("--rounds", plan.mmcd_args)

    def test_hop_pcap_fingerprint_and_windows_paths(self):
        plan = build_hop_plan(
            target_mode="fingerprint",
            mac="ignored",
            source="pcap",
            pcap=r"153:Z:\tmp\cap153.pcap,157:Z:\tmp\cap157.pcap",
        )
        self.assertEqual(
            plan.mmcd_args,
            (
                "hop",
                "--fingerprint",
                "windows",
                "--pcap",
                r"153:Z:\tmp\cap153.pcap,157:Z:\tmp\cap157.pcap",
            ),
        )
        self.assertNotIn("--mac", plan.mmcd_args)

    def test_hop_live_fields(self):
        plan = build_hop_plan(
            target_mode="mac",
            mac="ac:3d:cb:5d:d7:25",
            source="live",
            channels="36, 149,153",
            band="5GHz",
            dwell=2.5,
            rounds=4,
            out="hop.json",
        )
        self.assertEqual(
            plan.mmcd_args,
            (
                "hop",
                "--mac",
                "ac:3d:cb:5d:d7:25",
                "--channels",
                "36,149,153",
                "--band",
                "5GHz",
                "--dwell",
                "2.5",
                "--rounds",
                "4",
                "--out",
                "hop.json",
            ),
        )
        self.assertNotIn("--pcap", plan.mmcd_args)
        self.assertEqual(plan.mode, "live")

    def test_hop_fingerprint_live(self):
        plan = build_hop_plan(target_mode="fingerprint", source="live")
        self.assertEqual(plan.mmcd_args[:3], ("hop", "--fingerprint", "windows"))
        self.assertIn("--channels", plan.mmcd_args)
        self.assertNotIn("--mac", plan.mmcd_args)

    def test_hop_all_live_defaults(self):
        plan = build_hop_plan(target_mode="all", source="live")
        self.assertEqual(
            plan.mmcd_args,
            ("hop", "--all", "--band", "all", "--dwell", "2", "--rounds", "1"),
        )
        self.assertNotIn("--mac", plan.mmcd_args)
        self.assertNotIn("--fingerprint", plan.mmcd_args)
        self.assertNotIn("--channels", plan.mmcd_args)
        self.assertNotIn("--pcap", plan.mmcd_args)
        self.assertEqual(plan.mode, "live")
        self.assertIn("全频带设备扫描", plan.label)

    def test_hop_all_live_band_channels_out(self):
        plan = build_hop_plan(
            target_mode="all",
            mac="ignored",
            source="live",
            channels="6, 11",
            band="2.4GHz",
            dwell=1.5,
            rounds=2,
            out="all.json",
        )
        self.assertEqual(
            plan.mmcd_args,
            (
                "hop",
                "--all",
                "--channels",
                "6,11",
                "--band",
                "2.4GHz",
                "--dwell",
                "1.5",
                "--rounds",
                "2",
                "--out",
                "all.json",
            ),
        )
        self.assertNotIn("--mac", plan.mmcd_args)
        self.assertEqual(plan.out_path, "all.json")

    def test_hop_all_pcap_and_band_filter(self):
        plan = build_hop_plan(
            target_mode="all",
            source="pcap",
            pcap="6:a.pcap,149:b.pcap",
            channels="ignored",
            band="all",
            dwell=9.9,
            rounds=9,
        )
        self.assertEqual(
            plan.mmcd_args,
            ("hop", "--all", "--pcap", "6:a.pcap,149:b.pcap"),
        )
        self.assertNotIn("--channels", plan.mmcd_args)
        self.assertNotIn("--band", plan.mmcd_args)
        self.assertNotIn("--dwell", plan.mmcd_args)
        plan5 = build_hop_plan(
            target_mode="all", source="pcap", pcap="149:b.pcap", band="5GHz"
        )
        self.assertEqual(
            plan5.mmcd_args,
            ("hop", "--all", "--band", "5GHz", "--pcap", "149:b.pcap"),
        )

    def test_hop_all_validation(self):
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="all", source="live", band="6GHz")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="all", source="live", channels="6,abc")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="all", source="live", dwell="0")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="all", source="live", rounds="0")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="all", source="pcap", pcap="bad")
        # MAC/fingerprint modes still reject band=all.
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="mac", mac="ac:3d:cb:5d:d7:25", source="live", band="all")

    def test_hop_validation(self):
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="mac", mac="", source="live")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="mac", mac="zz:zz:zz:zz:zz:zz", source="live")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="bogus", mac="ac:3d:cb:5d:d7:25", source="live")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="mac", mac="ac:3d:cb:5d:d7:25", source="live", channels="36,abc")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="mac", mac="ac:3d:cb:5d:d7:25", source="live", dwell="0")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="mac", mac="ac:3d:cb:5d:d7:25", source="live", rounds="0")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="mac", mac="ac:3d:cb:5d:d7:25", source="pcap", pcap="")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="mac", mac="ac:3d:cb:5d:d7:25", source="pcap", pcap="bad")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="mac", mac="ac:3d:cb:5d:d7:25", source="pcap", pcap="36:")
        with self.assertRaises(CommandError):
            build_hop_plan(target_mode="mac", mac="ac:3d:cb:5d:d7:25", source="pcap", pcap="x:path.pcap")


class TestA0BuilderSafety(unittest.TestCase):
    def test_catalog_lists_all_subcommands(self):
        self.assertEqual(
            A0_SUBCOMMANDS,
            (
                "tuntaposx-check",
                "utun-check",
                "uplink-check",
                "bpf-write-probe",
                "bpf-srcmac-check",
                "bpf-loopback-check",
                "hoststack-check",
                "matrix",
                "self-test",
            ),
        )
        self.assertEqual(
            A0_TRANSMIT_SUBCOMMANDS,
            ("bpf-write-probe", "bpf-srcmac-check", "bpf-loopback-check", "hoststack-check"),
        )

    def test_default_never_transmits(self):
        for sub in A0_TRANSMIT_SUBCOMMANDS:
            with self.subTest(sub=sub):
                plan = build_a0_plan(subcommand=sub, iface="en5")
                self.assertNotIn(TRANSMIT_FLAG, plan.argv)
                self.assertFalse(plan.transmits)
                self.assertTrue(plan.transmit_capable)
                self.assertIn("A0", plan.label)
                # Explicit False behaves like the default.
                plan_false = build_a0_plan(subcommand=sub, iface="en5", confirm_transmit=False)
                self.assertNotIn(TRANSMIT_FLAG, plan_false.argv)

    def test_confirmed_transmit_adds_flag_exactly_once(self):
        for sub in A0_TRANSMIT_SUBCOMMANDS:
            with self.subTest(sub=sub):
                plan = build_a0_plan(subcommand=sub, iface="en5", confirm_transmit=True)
                self.assertEqual(plan.argv.count(TRANSMIT_FLAG), 1)
                self.assertTrue(plan.transmits)
                self.assertTrue(plan.transmit_capable)

    def test_non_transmit_commands_never_get_flag_even_if_confirmed(self):
        for sub in A0_SUBCOMMANDS:
            if sub in A0_TRANSMIT_SUBCOMMANDS:
                continue
            with self.subTest(sub=sub):
                plan = build_a0_plan(subcommand=sub, iface="en5", confirm_transmit=True)
                self.assertNotIn(TRANSMIT_FLAG, plan.argv)
                self.assertFalse(plan.transmits)
                self.assertFalse(plan.transmit_capable)

    def test_flag_matrix(self):
        for sub in A0_SUBCOMMANDS:
            for confirm in (False, True):
                with self.subTest(sub=sub, confirm=confirm):
                    plan = build_a0_plan(subcommand=sub, iface="en5", confirm_transmit=confirm)
                    expected = sub in A0_TRANSMIT_SUBCOMMANDS and confirm
                    self.assertEqual(TRANSMIT_FLAG in plan.argv, expected)
                    self.assertEqual(plan.transmits, expected)

    def test_extra_args_cannot_smuggle_transmit_flag(self):
        smuggle_variants = [TRANSMIT_FLAG, "--i-know", "--i", "--i-k", "--i-know-this-transmits=1"]
        for token in smuggle_variants:
            with self.subTest(token=token):
                with self.assertRaises(CommandError) as ctx:
                    build_a0_plan(subcommand="bpf-write-probe", iface="en5", extra=token)
                self.assertIn(TRANSMIT_FLAG, str(ctx.exception))
                with self.assertRaises(CommandError):
                    build_a0_plan(subcommand="matrix", extra=token)
                with self.assertRaises(CommandError):
                    build_a0_plan(subcommand="uplink-check", extra=token, confirm_transmit=True)

    def test_confirmed_transmit_with_extra_duplicate_is_deduplicated(self):
        plan = build_a0_plan(
            subcommand="bpf-loopback-check",
            iface="en5",
            confirm_transmit=True,
            extra=f"{TRANSMIT_FLAG} --count 3",
        )
        self.assertEqual(plan.argv.count(TRANSMIT_FLAG), 1)
        self.assertTrue(plan.transmits)
        self.assertIn("--count", plan.argv)
        self.assertEqual(plan.argv[plan.argv.index("--count") + 1], "3")

    def test_other_extra_args_allowed_without_confirmation(self):
        plan = build_a0_plan(subcommand="bpf-write-probe", iface="en5", extra='--witness-iface "en 7"')
        self.assertNotIn(TRANSMIT_FLAG, plan.argv)
        self.assertEqual(
            plan.mmcd_args,
            ("a0", "bpf-write-probe", "en5", "--witness-iface", "en 7"),
        )

    def test_bpf_write_probe_fields(self):
        plan = build_a0_plan(
            subcommand="bpf-write-probe",
            iface="en5",
            witness_iface="en6",
            count="8",
            witness_count="2",
            out="r.json",
        )
        self.assertEqual(
            plan.mmcd_args,
            (
                "a0",
                "bpf-write-probe",
                "en5",
                "--witness-iface",
                "en6",
                "--count",
                "8",
                "--witness-count",
                "2",
                "--out",
                "r.json",
            ),
        )

    def test_bpf_srcmac_fields(self):
        plan = build_a0_plan(
            subcommand="bpf-srcmac-check",
            iface="en5",
            witness_iface="en6",
            count="4",
            spoof_mac="02:11:22:33:44:55",
            witness_src_mac="02:aa:bb:cc:dd:ee",
            skip_control=True,
            confirm_transmit=True,
        )
        self.assertEqual(
            plan.mmcd_args,
            (
                "a0",
                "bpf-srcmac-check",
                "en5",
                TRANSMIT_FLAG,
                "--witness-iface",
                "en6",
                "--count",
                "4",
                "--spoof-mac",
                "02:11:22:33:44:55",
                "--witness-src-mac",
                "02:aa:bb:cc:dd:ee",
                "--skip-control",
            ),
        )

    def test_hoststack_fields_and_optional_iface(self):
        plan = build_a0_plan(
            subcommand="hoststack-check",
            iface="en5",
            test_ip="192.168.1.250",
            skip_arp_cache_probe=True,
            direct_link=True,
            count="2",
        )
        self.assertEqual(
            plan.mmcd_args,
            (
                "a0",
                "hoststack-check",
                "en5",
                "--count",
                "2",
                "--test-ip",
                "192.168.1.250",
                "--skip-arp-cache-probe",
                "--direct-link",
            ),
        )
        no_iface = build_a0_plan(subcommand="hoststack-check")
        self.assertEqual(no_iface.mmcd_args, ("a0", "hoststack-check"))

    def test_readonly_flags(self):
        self.assertEqual(
            build_a0_plan(subcommand="uplink-check", usb=True).mmcd_args,
            ("a0", "uplink-check", "--usb"),
        )
        self.assertEqual(
            build_a0_plan(subcommand="utun-check", create_probe=True).mmcd_args,
            ("a0", "utun-check", "--create-probe"),
        )
        self.assertEqual(
            build_a0_plan(subcommand="tuntaposx-check").mmcd_args,
            ("a0", "tuntaposx-check"),
        )
        self.assertEqual(
            build_a0_plan(subcommand="self-test").mmcd_args,
            ("a0", "self-test"),
        )

    def test_irrelevant_fields_are_ignored(self):
        plan = build_a0_plan(
            subcommand="tuntaposx-check",
            usb=True,
            create_probe=True,
            iface="en5",
            witness_iface="en6",
            count="9",
            spoof_mac="02:11:22:33:44:55",
            witness_src_mac="02:aa:bb:cc:dd:ee",
            witness_count="5",
            skip_control=True,
            test_ip="10.0.0.9",
            skip_arp_cache_probe=True,
            direct_link=True,
            results="a.json,b.json",
            confirm_transmit=True,
        )
        self.assertEqual(plan.mmcd_args, ("a0", "tuntaposx-check"))
        self.assertFalse(plan.transmits)

        matrix = build_a0_plan(
            subcommand="matrix",
            iface="en5",
            count="9",
            usb=True,
            results="a.json,b.json",
        )
        self.assertEqual(
            matrix.mmcd_args,
            ("a0", "matrix", "--usb", "--results", "a.json", "b.json"),
        )

    def test_matrix_results_splitting(self):
        cases = [
            ("a.json,b.json", ["a.json", "b.json"]),
            ("a.json b.json", ["a.json", "b.json"]),
            ("a.json, b.json", ["a.json", "b.json"]),
            ('"dir with space/a.json", b.json', ["dir with space/a.json", "b.json"]),
            ("'single quoted.json' c.json", ["single quoted.json", "c.json"]),
            (r"Z:\tmp\a.json,Z:\tmp\b.json", [r"Z:\tmp\a.json", r"Z:\tmp\b.json"]),
            ("", []),
            (" , ", []),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(split_path_list(raw), expected)
        with self.assertRaises(CommandError):
            split_path_list('"unclosed')

    def test_matrix_results_empty_is_omitted(self):
        plan = build_a0_plan(subcommand="matrix", results=" , ")
        self.assertNotIn("--results", plan.mmcd_args)

    def test_matrix_results_are_separate_argv_items(self):
        plan = build_a0_plan(subcommand="matrix", results='"one dir/a.json", b.json', out="m.json")
        self.assertEqual(
            plan.mmcd_args,
            ("a0", "matrix", "--results", "one dir/a.json", "b.json", "--out", "m.json"),
        )

    def test_a0_validation(self):
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="bogus")
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="bpf-write-probe")
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="bpf-srcmac-check", iface="en5", spoof_mac="not-a-mac")
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="bpf-srcmac-check", iface="en5", witness_src_mac="02:11:22:33:44")
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="bpf-write-probe", iface="en5", witness_iface="en 6")
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="bpf-write-probe", iface="-en5")
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="bpf-write-probe", iface="en5", count="0")
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="bpf-write-probe", iface="en5", count="abc")
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="bpf-write-probe", iface="en5", witness_count="-1")
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="hoststack-check", test_ip="999.1.1.1")
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="bpf-write-probe", iface="en5", extra='--witness-iface "en6')
        with self.assertRaises(CommandError):
            build_a0_plan(subcommand="utun-check", extra="--i-know")

    def test_out_verbatim_and_default_absent(self):
        self.assertNotIn("--out", build_a0_plan(subcommand="uplink-check").mmcd_args)
        plan = build_a0_plan(subcommand="uplink-check", out="dir with space/a0 out.json")
        self.assertEqual(
            plan.mmcd_args,
            ("a0", "uplink-check", "--out", "dir with space/a0 out.json"),
        )
        # A0 self-test has no --out option; the generic output field must be
        # ignored instead of producing an unrecognized-argument failure.
        self.assertEqual(
            build_a0_plan(subcommand="self-test", out="ignored.json").mmcd_args,
            ("a0", "self-test"),
        )


# ---------------------------------------------------------------------------
# parsing, classification, summaries
# ---------------------------------------------------------------------------


class TestParsing(unittest.TestCase):
    def test_valid_json_object(self):
        parsed = parse_stdout_json('  {"ok": true, "n": 1}\n')
        self.assertIsNone(parsed.error)
        self.assertEqual(parsed.payload, {"ok": True, "n": 1})

    def test_bom_and_crlf(self):
        parsed = parse_stdout_json('\ufeff{"a": 1}\r\n')
        self.assertIsNone(parsed.error)
        self.assertEqual(parsed.payload, {"a": 1})

    def test_empty_stdout(self):
        parsed = parse_stdout_json("   \n")
        self.assertIsNone(parsed.payload)
        self.assertIn("为空", parsed.error)

    def test_non_json_stdout(self):
        parsed = parse_stdout_json("usage: mmcd scan [-h] ...\n")
        self.assertIsNone(parsed.payload)
        self.assertIn("JSON 解析失败", parsed.error)

    def test_json_array_is_not_a_report(self):
        parsed = parse_stdout_json("[1, 2, 3]")
        self.assertIsNone(parsed.payload)
        self.assertIn("不是预期的报告对象", parsed.error)

    def test_tail_text(self):
        self.assertEqual(tail_text(""), "（空）")
        long_text = "\n".join(f"line-{index}" for index in range(50))
        tail = tail_text(long_text)
        self.assertIn("line-49", tail)
        self.assertNotIn("line-0\n", tail)
        self.assertIn("仅显示尾部", tail)

    def test_truncate_for_display(self):
        self.assertEqual(truncate_for_display("short", limit=10), "short")
        long_text = "x" * 100
        clipped = truncate_for_display(long_text, limit=10)
        self.assertTrue(clipped.startswith("x" * 10))
        self.assertIn("显示已截断", clipped)
        self.assertIn("100", clipped)

    def test_clip_display(self):
        self.assertEqual(clip_display("abc", 5), "abc")
        self.assertEqual(clip_display("abcdef", 5), "ab...")
        wide = clip_display("中文中文中文", 8)
        self.assertLessEqual(len(wide), 8)
        self.assertTrue(wide.endswith("..."))


class TestClassification(unittest.TestCase):
    def _classify(self, plan, result):
        parsed = parse_stdout_json(result.stdout)
        return classify_result(plan, result, parsed), parsed

    def test_doctor_not_ready_is_not_execution_failure(self):
        plan = build_doctor_plan()
        verdict, parsed = self._classify(
            plan,
            _make_result(exit_code=1, stdout=json.dumps(_doctor_payload(ok=False))),
        )
        self.assertIsNone(parsed.error)
        self.assertEqual(verdict.kind, "not_ready")
        self.assertEqual(verdict.level, "warning")
        self.assertIn("未就绪", verdict.title)
        self.assertIn("非执行失败", verdict.title)

    def test_doctor_ready(self):
        verdict, _ = self._classify(
            build_doctor_plan(),
            _make_result(exit_code=0, stdout=json.dumps(_doctor_payload(ok=True))),
        )
        self.assertEqual(verdict.kind, "success")
        self.assertEqual(verdict.level, "success")
        self.assertIn("就绪", verdict.title)

    def test_doctor_bad_json_is_invalid_json(self):
        verdict, _ = self._classify(
            build_doctor_plan(),
            _make_result(exit_code=2, stdout="", stderr="mmcd doctor: boom"),
        )
        self.assertEqual(verdict.kind, "invalid_json")
        self.assertEqual(verdict.level, "error")
        self.assertIn("2", verdict.title)
        self.assertIn("不是合法 JSON", verdict.title)

    def test_selftest_failed_checks_are_not_execution_failure(self):
        verdict, _ = self._classify(
            build_selftest_plan(),
            _make_result(exit_code=1, stdout=json.dumps(_selftest_payload(ok=False))),
        )
        self.assertEqual(verdict.kind, "checks_failed")
        self.assertEqual(verdict.level, "warning")
        self.assertIn("自检存在失败项", verdict.title)
        self.assertIn("非执行失败", verdict.title)

    def test_selftest_success(self):
        verdict, _ = self._classify(
            build_selftest_plan(),
            _make_result(exit_code=0, stdout=json.dumps(_selftest_payload(ok=True))),
        )
        self.assertEqual(verdict.kind, "success")
        self.assertIn("全部通过", verdict.title)

    def test_a0_self_test_classified_as_selftest(self):
        plan = build_a0_plan(subcommand="self-test")
        payload = {
            "tool": "a0_platform",
            "kind": "self-test",
            "ok": False,
            "passed": 20,
            "total": 22,
            "tests": [{"test": "x", "ok": False, "error": "boom"}],
        }
        verdict, _ = self._classify(plan, _make_result(exit_code=1, stdout=json.dumps(payload)))
        self.assertEqual(verdict.kind, "checks_failed")
        self.assertEqual(verdict.level, "warning")

    def test_a0_error_verdict_is_failure(self):
        plan = build_a0_plan(subcommand="uplink-check")
        payload = {
            "tool": "a0_platform",
            "check_name": "uplink-check",
            "verdict": "error",
            "error": "RuntimeError: boom",
            "traceback": "Traceback ...",
        }
        verdict, _ = self._classify(plan, _make_result(exit_code=1, stdout=json.dumps(payload)))
        self.assertEqual(verdict.kind, "failed")
        self.assertEqual(verdict.level, "error")
        self.assertIn("A0 执行异常", verdict.title)
        self.assertIn("RuntimeError: boom", verdict.detail)

    def test_a0_dry_run_success(self):
        plan = build_a0_plan(subcommand="bpf-write-probe", iface="en5")
        payload = _a0_payload()
        verdict, _ = self._classify(plan, _make_result(exit_code=0, stdout=json.dumps(payload)))
        self.assertEqual(verdict.kind, "success")
        self.assertEqual(verdict.level, "success")

    def test_scan_success_and_failure(self):
        plan = build_scan_plan(source="pcap", pcap="x.pcap")
        verdict, _ = self._classify(plan, _make_result(exit_code=0, stdout=json.dumps(_scan_payload())))
        self.assertEqual(verdict.kind, "success")
        verdict, _ = self._classify(plan, _make_result(exit_code=2, stdout="", stderr="mmcd scan: missing"))
        self.assertEqual(verdict.kind, "invalid_json")
        self.assertEqual(verdict.level, "error")

    def test_hop_success(self):
        plan = build_hop_plan(target_mode="mac", mac="ac:3d:cb:5d:d7:25", source="pcap", pcap="36:x.pcap")
        verdict, _ = self._classify(plan, _make_result(exit_code=0, stdout=json.dumps(_hop_payload())))
        self.assertEqual(verdict.kind, "success")

    def test_cancelled_and_timeout_and_launch_error(self):
        plan = build_selftest_plan()
        verdict, _ = self._classify(
            plan,
            _make_result(exit_code=None, status=STATUS_CANCELLED, error="作业被取消，子进程已终止"),
        )
        self.assertEqual(verdict.kind, "cancelled")
        self.assertEqual(verdict.level, "warning")
        self.assertIn("取消", verdict.title)

        verdict, _ = self._classify(
            plan,
            _make_result(exit_code=-15, status=STATUS_TIMEOUT, error="超过 0.5 秒未完成，已终止子进程", timeout_s=0.5),
        )
        self.assertEqual(verdict.kind, "timeout")
        self.assertEqual(verdict.level, "error")
        self.assertIn("超时", verdict.title)

        verdict, _ = self._classify(
            plan,
            _make_result(exit_code=None, status=STATUS_LAUNCH_ERROR, error="FileNotFoundError: nope"),
        )
        self.assertEqual(verdict.kind, "launch_error")
        self.assertEqual(verdict.level, "error")
        self.assertIn("启动失败", verdict.title)

    def test_invalid_json_with_exit_zero(self):
        verdict, _ = self._classify(
            build_selftest_plan(),
            _make_result(exit_code=0, stdout="not json at all"),
        )
        self.assertEqual(verdict.kind, "invalid_json")
        self.assertIn("退出码 0", verdict.title)
        self.assertIn("不是合法 JSON", verdict.title)


class TestFailureRendering(unittest.TestCase):
    def test_failure_summary_shows_exit_code_and_tails(self):
        plan = build_scan_plan(source="pcap", pcap="missing.pcap")
        result = _make_result(
            exit_code=2,
            stdout="",
            stderr="mmcd scan: [Errno 2] No such file or directory: 'missing.pcap'",
        )
        parsed = parse_stdout_json(result.stdout)
        verdict = classify_result(plan, result, parsed)
        summary = build_failure_summary(plan, verdict, result, parsed)
        self.assertIn("退出码: 2", summary)
        self.assertIn("stdout 尾部", summary)
        self.assertIn("stderr 尾部", summary)
        self.assertIn("No such file or directory", summary)
        self.assertIn("解析错误", summary)
        self.assertIn("scan", summary)

    def test_failure_summary_tails_long_stdout(self):
        plan = build_scan_plan(source="pcap", pcap="x.pcap")
        stdout = "\n".join(f"row-{index}" for index in range(100))
        result = _make_result(exit_code=3, stdout=stdout, stderr="stderr-tail-marker")
        parsed = parse_stdout_json(stdout)
        verdict = classify_result(plan, result, parsed)
        summary = build_failure_summary(plan, verdict, result, parsed)
        self.assertIn("row-99", summary)
        self.assertIn("stderr-tail-marker", summary)
        self.assertIn("退出码: 3", summary)

    def test_error_output_for_success(self):
        plan = build_selftest_plan()
        result = _make_result(exit_code=0, stdout=json.dumps(_selftest_payload()))
        parsed = parse_stdout_json(result.stdout)
        verdict = classify_result(plan, result, parsed)
        self.assertEqual(build_error_output(verdict, result, parsed, parsed.payload), "（无错误输出）")

    def test_error_output_for_success_with_stderr(self):
        plan = build_scan_plan(source="pcap", pcap="x.pcap")
        result = _make_result(
            exit_code=0,
            stdout=json.dumps(_scan_payload()),
            stderr="written out/scan.json",
        )
        parsed = parse_stdout_json(result.stdout)
        verdict = classify_result(plan, result, parsed)
        text = build_error_output(verdict, result, parsed, parsed.payload)
        self.assertIn("written out/scan.json", text)

    def test_error_output_for_invalid_json(self):
        plan = build_scan_plan(source="pcap", pcap="missing.pcap")
        result = _make_result(exit_code=2, stdout="partial stdout-tail", stderr="stderr-tail-marker")
        parsed = parse_stdout_json(result.stdout)
        verdict = classify_result(plan, result, parsed)
        text = build_error_output(verdict, result, parsed, parsed.payload)
        self.assertIn("退出码: 2", text)
        self.assertIn("解析错误", text)
        self.assertIn("partial stdout-tail", text)
        self.assertIn("stderr-tail-marker", text)

    def test_error_output_for_a0_error_includes_traceback_tail(self):
        plan = build_a0_plan(subcommand="uplink-check")
        payload = {
            "tool": "a0_platform",
            "check_name": "uplink-check",
            "verdict": "error",
            "error": "RuntimeError: boom",
            "traceback": "Traceback (most recent call last):\n  File x\nRuntimeError: boom",
        }
        result = _make_result(exit_code=1, stdout=json.dumps(payload), stderr="")
        parsed = parse_stdout_json(result.stdout)
        verdict = classify_result(plan, result, parsed)
        text = build_error_output(verdict, result, parsed, parsed.payload)
        self.assertIn("RuntimeError: boom", text)
        self.assertIn("回溯", text)

    def test_not_ready_error_output_is_not_error(self):
        plan = build_doctor_plan()
        result = _make_result(exit_code=1, stdout=json.dumps(_doctor_payload(ok=False)))
        parsed = parse_stdout_json(result.stdout)
        verdict = classify_result(plan, result, parsed)
        text = build_error_output(verdict, result, parsed, parsed.payload)
        self.assertEqual(text, "（无错误输出）")


class TestSummaries(unittest.TestCase):
    def test_doctor_summary(self):
        payload = _doctor_payload(ok=False)
        verdict = classify_result(
            build_doctor_plan(),
            _make_result(exit_code=1, stdout=json.dumps(payload)),
            parse_stdout_json(json.dumps(payload)),
        )
        summary = summarize_doctor(payload, verdict)
        self.assertIn("未就绪", summary)
        self.assertIn("hardware_verified: false", summary)
        self.assertIn("目标基线", summary)
        self.assertIn("MacBook Air M1", summary)
        self.assertIn("macOS >= 14.5", summary)
        self.assertIn("失败项 ID", summary)
        self.assertIn("host.macos", summary)
        self.assertIn("dep.libusb", summary)
        self.assertIn("失败项明细", summary)
        self.assertIn("[host.macos] macOS 版本", summary)
        self.assertIn("期望 macOS >= 14.5，实际 Windows", summary)
        self.assertIn("检查统计: 共 3 项 · 通过 0 · 警告 1 · 失败 2 · 跳过 0", summary)

    def test_doctor_rows(self):
        rows = doctor_rows(_doctor_payload(ok=False))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0][0], "失败")
        self.assertEqual(rows[0][1], "macOS 版本")
        self.assertEqual(rows[0][2], "macOS >= 14.5")
        self.assertEqual(rows[0][3], "Windows")
        self.assertEqual(rows[2][0], "警告")
        ready_rows = doctor_rows(_doctor_payload(ok=True))
        self.assertEqual(ready_rows[0][0], "通过")
        self.assertEqual(ready_rows[2][0], "跳过")

    def test_scan_summary_and_rows(self):
        summary = summarize_scan(_scan_payload())
        self.assertIn("meta 摘要", summary)
        self.assertIn("信道 157", summary)
        self.assertIn("总帧数 422", summary)
        self.assertIn("AP 1 个 · 客户端 1 个 · 仅中继 1 个", summary)
        self.assertIn("采集说明", summary)
        rows = scan_rows(_scan_payload())
        self.assertEqual([row[0] for row in rows], ["AP", "客户端", "仅中继"])
        self.assertIn("SSID （隐藏）", rows[0][2])
        self.assertIn("下行/上行 30/5", rows[1][2])
        self.assertIn("Windows 是", rows[1][2])
        self.assertIn("addr3 帧 17", rows[2][2])

    def test_scan_summary_empty_and_clipping(self):
        summary = summarize_scan({"meta": {}, "aps": [], "clients": [], "relay_only": []})
        self.assertIn("AP: （无）", summary)
        self.assertIn("clients: （无）", summary)
        self.assertIn("relay_only: （无）", summary)
        payload = {
            "meta": {"channel": 1},
            "aps": [{"bssid": "aa:bb:cc:dd:ee:ff", "ssid": "S" * 80, "beacons": 1, "rssi": -30, "channel": 1}],
            "clients": [],
            "relay_only": [],
        }
        rows = scan_rows(payload)
        self.assertTrue(rows[0][2].endswith("..."))
        self.assertLessEqual(len(rows[0][2]), 47)

    def test_hop_summary_rows_and_log(self):
        payload = _hop_payload()
        summary = summarize_hop(payload)
        self.assertIn("目标 ac:3d:cb:5d:d7:25", summary)
        self.assertIn("最可能信道 153", summary)
        self.assertIn("置信度 high", summary)
        self.assertIn("命中集中于 ch153", summary)
        self.assertIn("present 信道: ch153", summary)
        rows = hop_rows(payload)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][:3], ("153", "present", "40"))
        self.assertEqual(rows[0][4], "40/0/0")
        self.assertEqual(rows[1][1], "absent")
        self.assertEqual(rows[1][3], "- / -")
        log = hop_log_lines(payload)
        self.assertEqual(len(log), 2)
        self.assertIn("第 1 轮", log[0])
        self.assertIn("信道 153", log[0])
        self.assertIn("cap153.pcap", log[0])
        self.assertEqual(hop_log_lines({"hop_log": []}), ["（无 hop_log 记录）"])

    def test_hop_all_summary_rows_and_log(self):
        payload = _hop_all_payload()
        summary = summarize_hop(payload)
        self.assertIn("全频带设备扫描", summary)
        self.assertIn("频段 2.4GHz、5GHz", summary)
        self.assertIn("信道 3", summary)
        self.assertIn("present 1", summary)
        self.assertIn("error 1", summary)
        self.assertIn("AP 2", summary)
        self.assertIn("present 信道: 2.4GHz ch6", summary)
        self.assertIn("error 信道: 5GHz ch52", summary)
        self.assertIn("AP: ExampleAP@2.4GHz:ch6", summary)
        self.assertNotIn("最可能信道", summary)

        rows = hop_rows(payload)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0], ("2.4GHz", "6", "present", "80", "2", "1", "1"))
        self.assertEqual(rows[1], ("5GHz", "36", "absent", "0", "0", "0", "0"))
        self.assertEqual(rows[2][:3], ("5GHz", "52", "error"))

        log = hop_log_lines(payload)
        self.assertEqual(len(log), 3)
        self.assertIn("2.4GHz", log[0])
        self.assertIn("信道 6", log[0])
        self.assertIn("帧 80/80", log[0])
        self.assertIn("5GHz", log[2])
        self.assertIn("tune_rejected", log[2])
        self.assertIn("错误 DFS blocked", log[2])

    def test_hop_fingerprint_relay_only(self):
        payload = {
            "meta": {"target": "fingerprint:windows", "rounds": 1, "dwell_s": 0.0, "channels": [153]},
            "per_channel": [
                {
                    "channel": 153,
                    "hits": 644,
                    "rssi_mean": -58.1,
                    "rssi_max": -53,
                    "roles": {"ra": 0, "ta": 0, "addr3": 0},
                    "first_seen_s": 0.076,
                    "last_seen_s": 28.255,
                    "fingerprint_max_score": 6,
                    "verdict": "relay_only",
                }
            ],
            "conclusion": {"most_likely_channel": None, "confidence": "none", "note": "仅中继"},
            "hop_log": [],
        }
        summary = summarize_hop(payload)
        self.assertIn("最可能信道 无", summary)
        self.assertIn("relay_only 信道: ch153", summary)
        rows = hop_rows(payload)
        self.assertEqual(rows[0][6], "6")
        self.assertEqual(rows[0][1], "relay_only")

    def test_hop_fingerprint_candidate_score_fallback(self):
        # Real fingerprint per_channel entries carry candidates[] and no
        # fingerprint_max_score; the table must derive the best score.
        payload = {
            "meta": {"target": "fingerprint:windows", "channels": [36]},
            "per_channel": [
                {
                    "channel": 36,
                    "hits": 12,
                    "verdict": "present",
                    "candidates": [
                        {
                            "mac": "ac:3d:cb:5d:d7:25",
                            "score": 6,
                            "evidence": ["ttl128", "ms_dns"],
                            "ta": 3,
                            "ra": 4,
                            "rssi_mean": -51.2,
                        }
                    ],
                }
            ],
            "conclusion": {
                "most_likely_channel": 36,
                "confidence": "high",
                "note": "ch36 候选",
            },
            "hop_log": [],
        }
        rows = hop_rows(payload)
        self.assertEqual(rows[0][0], "36")
        self.assertEqual(rows[0][1], "present")
        self.assertEqual(rows[0][6], "6")

    def test_selftest_summary_rows(self):
        payload = _selftest_payload(ok=False)
        verdict = classify_result(
            build_selftest_plan(),
            _make_result(exit_code=1, stdout=json.dumps(payload)),
            parse_stdout_json(json.dumps(payload)),
        )
        summary = summarize_selftest(payload, verdict)
        self.assertIn("自检存在失败项", summary)
        self.assertIn("通过 2 / 共 3 项", summary)
        self.assertIn("hardware_verified: false", summary)
        self.assertIn("目标策略判定", summary)
        self.assertIn("AssertionError", summary)
        rows = selftest_rows(payload)
        self.assertEqual([row[0] for row in rows], ["通过", "通过", "失败"])
        self.assertIn("AssertionError", rows[2][2])
        ok_rows = selftest_rows(_selftest_payload(ok=True))
        self.assertEqual(ok_rows[0][2], "（无）")

    def test_a0_summary_dry_run_and_confirmed(self):
        payload = _a0_payload()
        plan = build_a0_plan(subcommand="bpf-write-probe", iface="en5")
        result = _make_result(exit_code=0, stdout=json.dumps(payload))
        verdict = classify_result(plan, result, parse_stdout_json(result.stdout))
        dry = summarize_a0(payload, verdict, confirmed=False)
        self.assertIn("bpf-write-probe", dry)
        self.assertIn("verdict=unsupported", dry)
        self.assertIn("confidence=none", dry)
        self.assertIn("transmitted=false", dry)
        self.assertIn("transmits_by_design=true", dry)
        self.assertIn("needs_root=true", dry)
        self.assertIn("演练 dry-run", dry)
        self.assertIn("未追加 --i-know-this-transmits", dry)
        self.assertIn("默认不发帧", dry)
        self.assertIn("下一步", dry)
        self.assertNotIn("真发帧已确认", dry)

        confirmed = summarize_a0(payload, verdict, confirmed=True)
        self.assertIn("真发帧已确认", confirmed)
        self.assertIn("--i-know-this-transmits", confirmed)
        self.assertNotIn("演练 dry-run", confirmed)

    def test_a0_field_rows(self):
        rows = a0_field_rows(_a0_payload())
        mapping = dict(rows)
        self.assertEqual(mapping["delivered"], "null")
        self.assertEqual(mapping["planned_frames"], "8")
        self.assertEqual(mapping["write_ok"], "null")

    def test_a0_readonly_summary_mode(self):
        payload = _a0_payload(transmits_by_design=False, verdict="unsupported", subcommand="uplink-check")
        verdict = classify_result(
            build_a0_plan(subcommand="uplink-check"),
            _make_result(exit_code=0, stdout=json.dumps(payload)),
            parse_stdout_json(json.dumps(payload)),
        )
        summary = summarize_a0(payload, verdict, confirmed=False)
        self.assertIn("只读或离线命令，不发帧", summary)
        confirmed = summarize_a0(payload, verdict, confirmed=True)
        self.assertIn("只读或离线命令，不发帧", confirmed)
        self.assertNotIn("真发帧已确认", confirmed)

    def test_a0_matrix_summary_and_rows(self):
        payload = _a0_matrix_payload()
        verdict = classify_result(
            build_a0_plan(subcommand="matrix"),
            _make_result(exit_code=0, stdout=json.dumps(payload)),
            parse_stdout_json(json.dumps(payload)),
        )
        summary = summarize_a0(payload, verdict, confirmed=False)
        self.assertIn("matrix", summary)
        self.assertIn("verdict=inconclusive", summary)
        self.assertIn("confidence=low", summary)
        self.assertIn("决策摘要", summary)
        self.assertIn("A0-1  tuntaposx kext 可用性", summary)
        self.assertIn("主推荐: 待完成 A0-3/A0-4 实测后再定", summary)
        self.assertIn("待补测: A0-3, A0-4", summary)
        rows = a0_field_rows(payload)
        keys = [row[0] for row in rows]
        self.assertIn("checks.A0-1", keys)
        self.assertIn("checks.A0-3", keys)
        mapping = dict(rows)
        self.assertIn("unsupported / live", mapping["checks.A0-1"])
        self.assertIn("tuntaposx kext 可用性", mapping["checks.A0-1"])
        self.assertNotIn("summary_lines", keys)
        self.assertIn("primary_recommendation", keys)

    def test_a0_error_summary(self):
        payload = {
            "tool": "a0_platform",
            "check": "A0-7",
            "check_name": "uplink-check",
            "verdict": "error",
            "confidence": "none",
            "error": "RuntimeError: boom",
            "fields": {},
        }
        verdict = classify_result(
            build_a0_plan(subcommand="uplink-check"),
            _make_result(exit_code=1, stdout=json.dumps(payload)),
            parse_stdout_json(json.dumps(payload)),
        )
        summary = summarize_a0(payload, verdict, confirmed=False)
        self.assertIn("A0 执行异常", summary)
        self.assertIn("RuntimeError: boom", summary)
        rows = a0_field_rows(payload)
        self.assertEqual(rows, [("（无字段）", "-")])


# ---------------------------------------------------------------------------
# runner
# ---------------------------------------------------------------------------


class TestSubprocessRunner(unittest.IsolatedAsyncioTestCase):
    async def test_captures_stdout_stderr_and_exit_code(self):
        runner = SubprocessRunner()
        argv = [
            sys.executable,
            "-c",
            "import sys; print('out 中文'); print('err 中文', file=sys.stderr); sys.exit(3)",
        ]
        # The child must emit UTF-8 explicitly; Windows console code pages
        # otherwise encode these characters as cp936 and the UTF-8 runner
        # contract would be tested against the host locale instead.
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        result = await runner.run(argv, env=env)
        self.assertEqual(result.status, STATUS_EXITED)
        self.assertEqual(result.exit_code, 3)
        self.assertIn("out 中文", result.stdout)
        self.assertIn("err 中文", result.stderr)
        self.assertGreaterEqual(result.duration_s, 0.0)
        self.assertIsNone(result.error)
        self.assertIsNone(runner.active_process)
        self.assertEqual(result.argv, tuple(argv))

    async def test_inherits_environment_and_cwd(self):
        runner = SubprocessRunner()
        with mock.patch.dict(os.environ, {"MMCDVO_TEST_ENV": "keep-me"}):
            result = await runner.run(
                [sys.executable, "-c", "import os; print(os.environ.get('MMCDVO_TEST_ENV', '')); print(os.getcwd())"]
            )
        self.assertEqual(result.exit_code, 0)
        lines = result.stdout.splitlines()
        self.assertEqual(lines[0], "keep-me")
        self.assertEqual(Path(lines[1]).resolve(), Path.cwd().resolve())

    async def test_explicit_env_and_cwd(self):
        runner = SubprocessRunner()
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["MMCDVO_TEST_ENV"] = "override"
            result = await runner.run(
                [sys.executable, "-c", "import os; print(os.environ.get('MMCDVO_TEST_ENV', '')); print(os.getcwd())"],
                env=env,
                cwd=tmp,
            )
            self.assertEqual(result.exit_code, 0)
            lines = result.stdout.splitlines()
            self.assertEqual(lines[0], "override")
            self.assertEqual(Path(lines[1]).resolve(), Path(tmp).resolve())

    async def test_no_shell_metacharacters_are_passed_literally(self):
        runner = SubprocessRunner()
        payload = "a; echo pwned & $(echo x) `echo y` | more"
        result = await runner.run(
            [sys.executable, "-c", "import sys; print(sys.argv[1])", payload]
        )
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout.strip(), payload)

    async def test_large_output_is_captured_completely(self):
        runner = SubprocessRunner()
        script = (
            "import sys; "
            "sys.stdout.buffer.write(b'x' * 200000 + b'\\nSTDOUT-END\\n'); "
            "sys.stdout.buffer.flush(); "
            "sys.stderr.buffer.write(b'y' * 60000 + b'\\nSTDERR-END\\n'); "
            "sys.stderr.buffer.flush()"
        )
        result = await runner.run([sys.executable, "-c", script])
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(len(result.stdout), 200000 + len("\nSTDOUT-END\n"))
        self.assertTrue(result.stdout.endswith("STDOUT-END\n"))
        self.assertEqual(len(result.stderr), 60000 + len("\nSTDERR-END\n"))
        self.assertTrue(result.stderr.endswith("STDERR-END\n"))

    async def test_launch_error_is_returned_not_raised(self):
        runner = SubprocessRunner()
        result = await runner.run(["mmcdvo-definitely-missing-binary-xyz"])
        self.assertEqual(result.status, STATUS_LAUNCH_ERROR)
        self.assertIsNone(result.exit_code)
        self.assertIsNotNone(result.error)
        self.assertIn("FileNotFoundError", result.error)
        self.assertIsNone(runner.active_process)

    async def test_empty_argv_raises_value_error(self):
        runner = SubprocessRunner()
        with self.assertRaises(ValueError):
            await runner.run([])

    async def test_timeout_terminates_child(self):
        runner = SubprocessRunner(terminate_grace=0.5)
        started = time.monotonic()
        result = await runner.run(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout=0.6,
        )
        elapsed = time.monotonic() - started
        self.assertEqual(result.status, STATUS_TIMEOUT)
        self.assertIsNotNone(result.exit_code)
        self.assertEqual(result.timeout_s, 0.6)
        self.assertIn("超时", result.error)
        self.assertIn("终止", result.error)
        self.assertLess(elapsed, 10.0)
        self.assertIsNone(runner.active_process)

    async def test_cancel_terminates_child_and_returns_partial_output(self):
        runner = SubprocessRunner(terminate_grace=0.5)
        argv = [
            sys.executable,
            "-c",
            "import sys, time; print('started', flush=True); time.sleep(30)",
        ]
        task = asyncio.create_task(runner.run(argv))
        deadline = time.monotonic() + 10.0
        proc = None
        while time.monotonic() < deadline:
            proc = runner.active_process
            if proc is not None:
                break
            await asyncio.sleep(0.01)
        self.assertIsNotNone(proc, "child process never started")
        assert proc is not None
        await asyncio.sleep(0.2)
        started = time.monotonic()
        task.cancel()
        result = await task
        elapsed = time.monotonic() - started
        self.assertEqual(result.status, STATUS_CANCELLED)
        self.assertIsNotNone(result.exit_code)
        self.assertIn("取消", result.error)
        self.assertIn("终止", result.error)
        self.assertIn("started", result.stdout)
        self.assertLess(elapsed, 10.0)
        self.assertIsNotNone(proc.returncode)
        self.assertIsNone(runner.active_process)

    async def test_cancel_without_child_is_safe(self):
        runner = SubprocessRunner(terminate_grace=0.2)
        result = await runner.run(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout=0.3,
        )
        self.assertEqual(result.status, STATUS_TIMEOUT)
        self.assertIsNone(runner.active_process)


# ---------------------------------------------------------------------------
# CLI (help/version work without Textual)
# ---------------------------------------------------------------------------


class TestCli(unittest.TestCase):
    def test_module_help_without_textual_on_path(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC)
        env["PYTHONUTF8"] = "1"
        completed = subprocess.run(
            [sys.executable, "-m", "mmcdvo", "--help"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("usage: mmcdvo", completed.stdout)
        self.assertIn("--version", completed.stdout)
        self.assertIn("Textual", completed.stdout)
        self.assertIn("A0", completed.stdout)
        self.assertIn("1-5", completed.stdout)
        self.assertIn("Ctrl+X", completed.stdout)
        self.assertIn("--timeout", completed.stdout)

    def test_module_version_without_textual_on_path(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC)
        env["PYTHONUTF8"] = "1"
        completed = subprocess.run(
            [sys.executable, "-m", "mmcdvo", "--version"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), f"mmcdvo {__version__}")
        self.assertEqual(__version__, "0.1.0")

    def test_timeout_option(self):
        parser = mmcdvo_cli.build_parser()
        self.assertIsNone(parser.parse_args([]).timeout)
        self.assertEqual(parser.parse_args(["--timeout", "1.5"]).timeout, 1.5)
        self.assertEqual(parser.parse_args(["--timeout=60"]).timeout, 60.0)
        for bad in ("0", "-1", "abc"):
            with self.subTest(bad=bad):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    with self.assertRaises(SystemExit) as ctx:
                        parser.parse_args(["--timeout", bad])
                self.assertEqual(ctx.exception.code, 2)
                self.assertTrue(err.getvalue())

    def test_direct_main_help_and_version_exit_zero(self):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                mmcdvo_cli.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("usage: mmcdvo", out.getvalue())

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                mmcdvo_cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(f"mmcdvo {__version__}", out.getvalue())

    def test_missing_textual_reports_install_hint(self):
        stderr = io.StringIO()
        with mock.patch.dict(sys.modules, {"mmcdvo.app": None}):
            with contextlib.redirect_stderr(stderr):
                code = mmcdvo_cli.main([])
        self.assertEqual(code, 2)
        message = stderr.getvalue()
        self.assertIn("Textual", message)
        self.assertIn("mmcd[tui]", message)
        self.assertIn("mmcdvo.app", message)

    def test_unknown_argument_exits_two(self):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                mmcdvo_cli.main(["--definitely-not-a-flag"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertTrue(err.getvalue())


# ---------------------------------------------------------------------------
# real offline subprocess integration
# ---------------------------------------------------------------------------


class TestRealOfflineIntegration(unittest.IsolatedAsyncioTestCase):
    async def test_real_selftest_subprocess(self):
        runner = SubprocessRunner()
        plan = build_selftest_plan()
        result = await runner.run(plan.argv, env=_child_env())
        self.assertEqual(result.exit_code, 0, result.stderr)
        parsed = parse_stdout_json(result.stdout)
        self.assertIsNone(parsed.error)
        payload = parsed.payload
        assert payload is not None
        self.assertEqual(payload["tool"], "mmcd-selftest")
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["passed"], payload["total"])
        self.assertGreaterEqual(payload["total"], 28)
        verdict = classify_result(plan, result, parsed)
        self.assertEqual(verdict.kind, "success")
        summary = summarize_selftest(payload, verdict)
        self.assertIn("自检全部通过", summary)
        self.assertIn("hardware_verified: false", summary)
        rows = selftest_rows(payload)
        self.assertTrue(rows)
        self.assertTrue(all(row[0] == "通过" for row in rows))
        self.assertEqual(len(rows), payload["total"])

    async def test_real_doctor_json_is_read_only_and_classified(self):
        runner = SubprocessRunner()
        plan = build_doctor_plan()
        result = await runner.run(plan.argv, env=_child_env())
        self.assertIn(result.exit_code, (0, 1), result.stderr)
        parsed = parse_stdout_json(result.stdout)
        self.assertIsNone(parsed.error, result.stdout[:500])
        payload = parsed.payload
        assert payload is not None
        self.assertEqual(payload["tool"], "mmcd-doctor")
        self.assertIs(payload["hardware_verified"], False)
        self.assertEqual(payload["ok"], result.exit_code == 0)
        verdict = classify_result(plan, result, parsed)
        if result.exit_code == 1:
            self.assertEqual(verdict.kind, "not_ready")
            self.assertIn("非执行失败", verdict.title)
        else:
            self.assertEqual(verdict.kind, "success")
        summary = summarize_doctor(payload, verdict)
        self.assertIn("hardware_verified: false", summary)
        self.assertIn("目标基线", summary)
        self.assertIn("检查统计", summary)

    async def test_real_a0_self_test_subprocess(self):
        runner = SubprocessRunner()
        plan = build_a0_plan(subcommand="self-test")
        result = await runner.run(plan.argv, env=_child_env())
        self.assertEqual(result.exit_code, 0, result.stderr)
        parsed = parse_stdout_json(result.stdout)
        self.assertIsNone(parsed.error)
        payload = parsed.payload
        assert payload is not None
        self.assertEqual(payload["kind"], "self-test")
        self.assertTrue(payload["ok"])
        verdict = classify_result(plan, result, parsed)
        self.assertEqual(verdict.kind, "success")
        summary = summarize_a0(payload, verdict, confirmed=False)
        self.assertIn("self-test", summary)
        self.assertIn("只读或离线命令，不发帧", summary)

    @unittest.skipUnless((ARTIFACTS / "cap157.pcap").is_file(), "sample scan pcap not present")
    async def test_real_scan_pcap_replay(self):
        runner = SubprocessRunner()
        plan = build_scan_plan(
            source="pcap",
            pcap="artifacts/selftest/cap157.pcap",
            channel=157,
            band="5GHz",
            width=20,
            min_downlink=1,
        )
        result = await runner.run(plan.argv, env=_child_env())
        self.assertEqual(result.exit_code, 0, result.stderr)
        parsed = parse_stdout_json(result.stdout)
        self.assertIsNone(parsed.error)
        payload = parsed.payload
        assert payload is not None
        self.assertEqual(payload["meta"]["channel"], 157)
        self.assertGreater(payload["meta"]["total_frames"], 0)
        self.assertIsInstance(payload["aps"], list)
        self.assertIsInstance(payload["clients"], list)
        self.assertIsInstance(payload["relay_only"], list)
        verdict = classify_result(plan, result, parsed)
        self.assertEqual(verdict.kind, "success")
        summary = summarize_scan(payload)
        self.assertIn("meta 摘要", summary)
        rows = scan_rows(payload)
        self.assertTrue(rows)
        self.assertIn("AP", {row[0] for row in rows})

    @unittest.skipUnless(
        (ARTIFACTS / "cap153.pcap").is_file() and (ARTIFACTS / "cap157.pcap").is_file(),
        "sample hop pcaps not present",
    )
    async def test_real_hop_pcap_replay(self):
        runner = SubprocessRunner()
        plan = build_hop_plan(
            target_mode="mac",
            mac="ac:3d:cb:5d:d7:25",
            source="pcap",
            pcap="153:artifacts/selftest/cap153.pcap,157:artifacts/selftest/cap157.pcap",
        )
        result = await runner.run(plan.argv, env=_child_env())
        self.assertEqual(result.exit_code, 0, result.stderr)
        parsed = parse_stdout_json(result.stdout)
        self.assertIsNone(parsed.error)
        payload = parsed.payload
        assert payload is not None
        self.assertEqual(payload["conclusion"]["most_likely_channel"], 153)
        self.assertEqual(payload["conclusion"]["confidence"], "high")
        self.assertTrue(payload["per_channel"])
        self.assertTrue(payload["hop_log"])
        verdict = classify_result(plan, result, parsed)
        self.assertEqual(verdict.kind, "success")
        summary = summarize_hop(payload)
        self.assertIn("最可能信道 153", summary)
        self.assertIn("置信度 high", summary)
        log = hop_log_lines(payload)
        self.assertTrue(any("cap153.pcap" in line for line in log))

    async def test_real_hop_all_pcap_replay(self):
        runner = SubprocessRunner()
        plan = build_hop_plan(
            target_mode="all",
            source="pcap",
            pcap="153:artifacts/selftest/cap153.pcap,157:artifacts/selftest/cap157.pcap",
        )
        result = await runner.run(plan.argv, env=_child_env())
        self.assertEqual(result.exit_code, 0, result.stderr)
        parsed = parse_stdout_json(result.stdout)
        self.assertIsNone(parsed.error)
        payload = parsed.payload
        assert payload is not None
        self.assertEqual(payload["meta"]["mode"], "all")
        self.assertEqual(payload["meta"]["target"], "all")
        self.assertIn(153, payload["meta"]["channels"])
        self.assertIn("summary", payload)
        self.assertIn("devices", payload)
        self.assertEqual(len(payload["per_channel"]), 2)
        verdict = classify_result(plan, result, parsed)
        self.assertEqual(verdict.kind, "success")
        summary = summarize_hop(payload)
        self.assertIn("全频带设备扫描", summary)
        self.assertIn("设备: AP", summary)
        rows = hop_rows(payload)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][0], "5GHz")
        log = hop_log_lines(payload)
        self.assertTrue(any("cap153.pcap" in line for line in log))

    async def test_real_scan_missing_pcap_failure_rendering(self):
        runner = SubprocessRunner()
        plan = build_scan_plan(source="pcap", pcap="artifacts/selftest/does-not-exist.pcap")
        result = await runner.run(plan.argv, env=_child_env())
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.stdout, "")
        parsed = parse_stdout_json(result.stdout)
        self.assertIsNotNone(parsed.error)
        verdict = classify_result(plan, result, parsed)
        self.assertEqual(verdict.kind, "invalid_json")
        summary = build_failure_summary(plan, verdict, result, parsed)
        self.assertIn("退出码: 2", summary)
        self.assertIn("stdout 尾部", summary)
        self.assertIn("stderr 尾部", summary)
        self.assertIn("mmcd scan", summary)
        self.assertIn("does-not-exist.pcap", summary)
        error_text = build_error_output(verdict, result, parsed, None)
        self.assertIn("退出码: 2", error_text)
        self.assertIn("mmcd scan", error_text)


if __name__ == "__main__":
    unittest.main()
