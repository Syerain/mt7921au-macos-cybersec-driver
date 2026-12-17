"""Textual Pilot tests for the mmcdvo TUI.

Run with the optional [tui] dependency available, for example::

    $env:PYTHONPATH = "Z:\\tmp\\mmcdvo-deps;src"
    python -m unittest discover -s tests -t . -q

When Textual is not installed every test in this module is skipped, so the
base test suite still passes.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
import unittest

try:  # Textual is the optional [tui] extra.
    import textual  # noqa: F401

    from textual.widgets import (
        Button,
        Collapsible,
        DataTable,
        Input,
        RichLog,
        Select,
        Static,
        Switch,
        TabbedContent,
    )

    _TEXTUAL_AVAILABLE = True
    _TEXTUAL_IMPORT_ERROR = ""
except Exception as exc:  # pragma: no cover - exercised only without Textual
    _TEXTUAL_AVAILABLE = False
    _TEXTUAL_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"

from mmcdvo.commands import (
    A0_TRANSMIT_SUBCOMMANDS,
    TRANSMIT_FLAG,
    build_a0_plan,
    build_doctor_plan,
    build_hop_plan,
    build_scan_plan,
    build_selftest_plan,
)
from mmcdvo.runner import (
    STATUS_CANCELLED,
    STATUS_TIMEOUT,
    JobResult,
    SubprocessRunner,
)

if _TEXTUAL_AVAILABLE:  # pragma: no branch - module import guard
    from mmcdvo.app import MmcdvoApp


SKIP_REASON = "需要 Textual（可选依赖 [tui]）；当前环境未安装或导入失败: " + _TEXTUAL_IMPORT_ERROR


# ---------------------------------------------------------------------------
# test doubles and payloads
# ---------------------------------------------------------------------------


class FakeRunner:
    """Injected runner returning scripted JobResults and recording argv."""

    def __init__(self, *results):
        self.results = list(results)
        self.calls: list[tuple[str, ...]] = []
        self.kwargs: list[dict] = []

    async def run(self, argv, *, env=None, cwd=None, timeout=None):
        self.calls.append(tuple(argv))
        self.kwargs.append({"env": env, "cwd": cwd, "timeout": timeout})
        if not self.results:
            raise AssertionError("FakeRunner 没有更多脚本结果")
        result = self.results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result


class BlockingRunner:
    """Blocks the first job until cancelled; later calls return next_result."""

    def __init__(self, next_result: JobResult | None = None):
        self.calls: list[tuple[str, ...]] = []
        self.started = asyncio.Event()
        self.cancelled = False
        self.next_result = next_result

    async def run(self, argv, *, env=None, cwd=None, timeout=None):
        self.calls.append(tuple(argv))
        if len(self.calls) == 1:
            self.started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                self.cancelled = True
                return JobResult(
                    argv=tuple(argv),
                    exit_code=None,
                    stdout="",
                    stderr="",
                    duration_s=0.05,
                    status=STATUS_CANCELLED,
                    error="作业被取消，子进程已终止",
                )
        assert self.next_result is not None, "BlockingRunner 缺少后续结果"
        return self.next_result


class SlowSubprocessRunner(SubprocessRunner):
    """Real subprocess runner that runs a long sleep instead of mmcd."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.seen_argv: list[tuple[str, ...]] = []

    async def run(self, argv, *, env=None, cwd=None, timeout=None):
        self.seen_argv.append(tuple(argv))
        sleep_argv = [sys.executable, "-c", "import time; time.sleep(30)"]
        return await super().run(sleep_argv, env=env, cwd=cwd, timeout=timeout)


def make_result(
    payload: dict | None = None,
    *,
    exit_code: int | None = 0,
    stdout: str | None = None,
    stderr: str = "",
    status: str = "exited",
    error: str | None = None,
    duration_s: float = 0.12,
) -> JobResult:
    if stdout is None:
        stdout = "" if payload is None else json.dumps(payload, ensure_ascii=False)
    return JobResult(
        argv=(),
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_s=duration_s,
        status=status,
        error=error,
    )


def doctor_payload(*, ok: bool = False) -> dict:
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
                "system": "Windows",
                "machine": "AMD64",
                "macos_version": None,
                "python_version": "3.13.13",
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
        "notes": ["本命令只读：不发送帧、不打开 USB 句柄。"],
    }


def scan_payload() -> dict:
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


def hop_payload() -> dict:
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


def hop_all_payload() -> dict:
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
                "aps": [
                    {"bssid": "02:00:5e:10:00:08", "ssid": "ExampleAP", "rssi": -41, "beacons": 30, "channel": 6},
                    {"bssid": "02:00:5e:10:00:06", "ssid": "ExampleAP2", "rssi": -24, "beacons": 28, "channel": 6},
                ],
                "clients": [{"mac": "02:00:5e:10:00:07", "associated_to": "02:00:5e:10:00:08"}],
                "relay_only": [{"mac": "02:00:5e:10:00:09"}],
                "error": None,
            },
            {
                "band": "5GHz",
                "channel": 36,
                "verdict": "absent",
                "frames": 0,
                "aps": [],
                "clients": [],
                "relay_only": [],
                "error": None,
            },
            {
                "band": "5GHz",
                "channel": 52,
                "verdict": "error",
                "frames": 0,
                "aps": [],
                "clients": [],
                "relay_only": [],
                "error": "DFS blocked",
            },
        ],
        "devices": {
            "aps": [
                {"band": "2.4GHz", "channel": 6, "bssid": "02:00:5e:10:00:08", "ssid": "ExampleAP", "rssi": -41},
                {"band": "2.4GHz", "channel": 6, "bssid": "02:00:5e:10:00:06", "ssid": "ExampleAP2", "rssi": -24},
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


def selftest_payload(*, ok: bool = True) -> dict:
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


def a0_payload(
    *,
    subcommand: str = "bpf-write-probe",
    check: str = "A0-3",
    verdict: str = "unsupported",
    transmits_by_design: bool = True,
) -> dict:
    return {
        "tool": "a0_platform",
        "version": "1.0.0",
        "check": check,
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


def a0_selftest_payload() -> dict:
    return {
        "tool": "a0_platform",
        "version": "1.0.0",
        "kind": "self-test",
        "generated_at": "2026-12-16T19:20:00+08:00",
        "ok": True,
        "passed": 2,
        "total": 2,
        "tests": [
            {"test": "ioctl 常量检查", "ok": True},
            {"test": "矩阵逻辑检查", "ok": True},
        ],
    }


def a0_matrix_payload() -> dict:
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
            "summary_lines": [
                "A0-1  tuntaposx kext 可用性   unsupported  live",
                "A1  -> unknown   关键项未完成",
            ],
            "primary_recommendation": "待完成 A0-3/A0-4 实测后再定",
            "missing_checks": ["A0-3", "A0-4"],
            "load_errors": [],
        },
        "notes": [],
        "next_steps": [],
    }


# ---------------------------------------------------------------------------
# base helpers
# ---------------------------------------------------------------------------


@unittest.skipUnless(_TEXTUAL_AVAILABLE, SKIP_REASON)
class AppTestBase(unittest.IsolatedAsyncioTestCase):
    def make_app(self, runner, **kwargs):
        return MmcdvoApp(runner=runner, **kwargs)

    async def wait_until(self, pilot, predicate, timeout: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            await pilot.pause()
            if predicate():
                return True
            await asyncio.sleep(0.01)
        await pilot.pause()
        return predicate()

    async def scroll_click(self, pilot, selector: str) -> None:
        app = pilot.app
        widget = app.query_one(selector)
        widget.scroll_visible(animate=False)
        await pilot.pause()
        await pilot.pause()
        clicked = await pilot.click(selector)
        self.assertTrue(clicked, f"点击 {selector} 失败")
        await pilot.pause()

    def set_value(self, app, selector: str, value) -> None:
        app.query_one(selector).value = value

    def text(self, app, selector: str) -> str:
        widget = app.query_one(selector, Static)
        return str(widget.content)

    def table_rows(self, app, selector: str) -> list[list[str]]:
        table = app.query_one(selector, DataTable)
        rows: list[list[str]] = []
        for index in range(table.row_count):
            row = table.get_row_at(index)
            rows.append([cell.plain if hasattr(cell, "plain") else str(cell) for cell in row])
        return rows

    def job_log_text(self, app) -> str:
        log = app.query_one("#job-log", RichLog)
        return "\n".join(strip.text for strip in log.lines)

    async def open_log_tab(self, pilot) -> None:
        await pilot.press("5")
        await pilot.pause()
        await pilot.pause()

    async def start_doctor(self, pilot, app, runner) -> None:
        await self.scroll_click(pilot, "#doctor-run")
        ok = await self.wait_until(
            pilot,
            lambda: app.last_result is not None and app._job_task is None,
        )
        self.assertTrue(ok, "doctor 作业未在超时时间内完成")
        self.assertEqual(runner.calls, [tuple(build_doctor_plan().argv)])

    async def select_a0_command(self, pilot, app, subcommand: str) -> None:
        app.query_one("#a0-command", Select).value = subcommand
        await pilot.pause()
        await pilot.pause()


# ---------------------------------------------------------------------------
# startup, layout, navigation
# ---------------------------------------------------------------------------


class TestStartupAndNavigation(AppTestBase):
    async def test_startup_80x24_layout_and_keyboard_navigation(self):
        runner = FakeRunner()
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            self.assertEqual((app.size.width, app.size.height), (80, 24))
            workspace = app.query_one("#workspace", TabbedContent)
            self.assertEqual(workspace.active, "tab-doctor")
            for pane_id in ("tab-doctor", "tab-scan", "tab-hop", "tab-a0", "tab-log"):
                self.assertIsNotNone(app.query_one(f"#{pane_id}"))

            # Key widgets and ids required for tests and keyboard operation.
            for selector in (
                "#doctor-run",
                "#doctor-summary",
                "#doctor-checks",
                "#doctor-raw-box",
                "#scan-run",
                "#scan-summary",
                "#scan-table",
                "#hop-run",
                "#hop-summary",
                "#hop-table",
                "#hop-log",
                "#a0-run",
                "#a0-summary",
                "#a0-table",
                "#a0-confirm-transmit",
                "#a0-plan",
                "#selftest-run",
                "#selftest-summary",
                "#selftest-tests",
                "#job-log",
                "#error-output",
                "#job-status",
                "#job-command",
                "#job-cancel",
            ):
                self.assertIsNotNone(app.query_one(selector), selector)

            cancel = app.query_one("#job-cancel", Button)
            self.assertTrue(cancel.disabled)
            self.assertIn("空闲", self.text(app, "#job-status"))
            self.assertTrue(app.query_one("#doctor-raw-box", Collapsible).collapsed)

            # Table columns are initialised up front.
            self.assertEqual(len(app.query_one("#doctor-checks", DataTable).columns), 4)
            self.assertEqual(len(app.query_one("#scan-table", DataTable).columns), 3)
            self.assertEqual(len(app.query_one("#hop-table", DataTable).columns), 7)
            self.assertEqual(len(app.query_one("#a0-table", DataTable).columns), 2)
            self.assertEqual(len(app.query_one("#selftest-tests", DataTable).columns), 3)

            # A0 safety switch is off and disabled for the read-only default.
            confirm = app.query_one("#a0-confirm-transmit", Switch)
            self.assertFalse(confirm.value)
            self.assertTrue(confirm.disabled)

            # Digit bindings switch workspaces.
            for key, expected in (
                ("2", "tab-scan"),
                ("3", "tab-hop"),
                ("4", "tab-a0"),
                ("5", "tab-log"),
                ("1", "tab-doctor"),
            ):
                await pilot.press(key)
                await pilot.pause()
                self.assertEqual(workspace.active, expected)

            # No job was started by navigation.
            self.assertEqual(runner.calls, [])
            self.assertIsNone(app.last_result)

    async def test_scan_controls_sync_with_source_select(self):
        app = self.make_app(FakeRunner())
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("2")
            await pilot.pause()
            # Runtime defaults to live capture; pcap replay must be chosen
            # explicitly and is never pre-loaded with the synthetic sample.
            self.assertEqual(app.query_one("#scan-source", Select).value, "live")
            self.assertEqual(app.query_one("#scan-pcap", Input).value, "")
            self.assertTrue(app.query_one("#scan-pcap", Input).disabled)
            self.assertFalse(app.query_one("#scan-duration", Input).disabled)
            self.assertFalse(app.query_one("#scan-fcs-err", Switch).disabled)
            self.assertIn("live 采集", self.text(app, "#scan-hint"))

            self.set_value(app, "#scan-source", "pcap")
            await pilot.pause()
            await pilot.pause()
            self.assertFalse(app.query_one("#scan-pcap", Input).disabled)
            self.assertTrue(app.query_one("#scan-duration", Input).disabled)
            self.assertTrue(app.query_one("#scan-fcs-err", Switch).disabled)
            self.assertIn("pcap 回放", self.text(app, "#scan-hint"))

    async def test_hop_controls_sync_with_target_and_source(self):
        app = self.make_app(FakeRunner())
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("3")
            await pilot.pause()
            # No sample artifacts in the temp dir: live is the default source.
            self.assertEqual(app.query_one("#hop-source", Select).value, "live")
            self.assertFalse(app.query_one("#hop-mac", Input).disabled)
            self.assertTrue(app.query_one("#hop-pcap", Input).disabled)
            self.assertFalse(app.query_one("#hop-channels", Input).disabled)

            self.set_value(app, "#hop-target-mode", "fingerprint")
            await pilot.pause()
            await pilot.pause()
            self.assertTrue(app.query_one("#hop-mac", Input).disabled)
            self.assertIn("Windows 指纹", self.text(app, "#hop-hint"))

            self.set_value(app, "#hop-source", "pcap")
            await pilot.pause()
            await pilot.pause()
            self.assertFalse(app.query_one("#hop-pcap", Input).disabled)
            self.assertTrue(app.query_one("#hop-channels", Input).disabled)
            self.assertTrue(app.query_one("#hop-dwell", Input).disabled)
            self.assertTrue(app.query_one("#hop-rounds", Input).disabled)
            self.assertIn("pcap 映射", self.text(app, "#hop-hint"))

    async def test_sample_artifacts_never_prefill_runtime(self):
        # Even when artifacts/selftest is present in the working directory,
        # the app must open on live capture with blank pcap/target fields.
        app = MmcdvoApp(runner=FakeRunner())
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            self.assertEqual(app.query_one("#scan-source", Select).value, "live")
            self.assertEqual(app.query_one("#scan-pcap", Input).value, "")
            self.assertEqual(app.query_one("#hop-source", Select).value, "live")
            self.assertEqual(app.query_one("#hop-pcap", Input).value, "")
            self.assertEqual(app.query_one("#hop-mac", Input).value, "")

    async def test_default_scan_runs_live_not_sample_pcap(self):
        runner = FakeRunner(make_result(scan_payload(), exit_code=0))
        app = MmcdvoApp(runner=runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("2")
            await pilot.pause()
            await pilot.press("f5")
            ok = await self.wait_until(
                pilot, lambda: app.last_result is not None and app._job_task is None
            )
            self.assertTrue(ok, "默认扫描任务未完成")
            expected = build_scan_plan(
                source="live",
                channel=157,
                band="5GHz",
                width=20,
                center="",
                duration=30.0,
                min_downlink=1,
                fcs_err=False,
                out="",
            )
            self.assertEqual(runner.calls, [tuple(expected.argv)])
            self.assertNotIn("--pcap", runner.calls[0])
            self.assertIn("--duration", runner.calls[0])
            self.assertNotIn("cap157", " ".join(runner.calls[0]))


# ---------------------------------------------------------------------------
# doctor
# ---------------------------------------------------------------------------


class TestDoctorFlow(AppTestBase):
    async def test_doctor_not_ready_summary_table_raw_and_log(self):
        runner = FakeRunner(make_result(doctor_payload(ok=False), exit_code=1))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await self.start_doctor(pilot, app, runner)
            await pilot.pause()

            summary = self.text(app, "#doctor-summary")
            self.assertIn("未就绪（退出码 1，非执行失败）", summary)
            self.assertIn("hardware_verified: false", summary)
            self.assertIn("目标基线", summary)
            self.assertIn("MacBook Air M1", summary)
            self.assertIn("失败项 ID: host.macos, dep.libusb", summary)
            self.assertIn("[host.macos] macOS 版本: 期望 macOS >= 14.5，实际 Windows", summary)
            self.assertIn("检查统计: 共 3 项 · 通过 0 · 警告 1 · 失败 2 · 跳过 0", summary)

            rows = self.table_rows(app, "#doctor-checks")
            self.assertEqual([row[0] for row in rows], ["失败", "失败", "警告"])
            self.assertEqual(rows[0][1], "macOS 版本")
            self.assertEqual(rows[0][3], "Windows")
            self.assertEqual(rows[2][1], "MT7921AU USB 设备")

            raw = self.text(app, "#doctor-raw")
            self.assertIn('"tool": "mmcd-doctor"', raw)
            self.assertIn('"hardware_verified": false', raw)
            self.assertIn('"host.macos"', raw)
            raw_box = app.query_one("#doctor-raw-box", Collapsible)
            self.assertTrue(raw_box.collapsed)
            raw_box.collapsed = False
            await pilot.pause()
            self.assertFalse(raw_box.collapsed)
            # Raw output is still available after expanding.
            self.assertIn('"tool": "mmcd-doctor"', self.text(app, "#doctor-raw"))

            status = self.text(app, "#job-status")
            self.assertIn("未就绪（退出码 1，非执行失败）", status)
            self.assertIn("退出码 1", status)
            self.assertIn("status-warning", app.query_one("#job-status").classes)
            self.assertNotIn("status-error", app.query_one("#job-status").classes)
            self.assertIn("最近命令: python -m mmcd doctor --json", self.text(app, "#job-command"))
            self.assertEqual(self.text(app, "#error-output"), "（无错误输出）")
            self.assertTrue(app.query_one("#job-cancel", Button).disabled)
            self.assertEqual(app.last_result.exit_code, 1)
            self.assertEqual(app.last_verdict.kind, "not_ready")

            # Job log records start and finish; the log panel is populated.
            history = "\n".join(app.job_history)
            self.assertIn("启动 体检 doctor", history)
            self.assertIn("完成 体检 doctor", history)
            await self.open_log_tab(pilot)
            log_text = self.job_log_text(app)
            self.assertIn("启动 体检 doctor", log_text)
            self.assertIn("完成 体检 doctor", log_text)
            self.assertIn("未就绪（退出码 1，非执行失败）", log_text)

    async def test_doctor_ready_is_success(self):
        payload = doctor_payload(ok=True)
        runner = FakeRunner(make_result(payload, exit_code=0))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await self.start_doctor(pilot, app, runner)
            summary = self.text(app, "#doctor-summary")
            self.assertIn("体检就绪（退出码 0）", summary)
            self.assertIn("hardware_verified: false", summary)
            self.assertIn("失败项明细: 无", summary)
            rows = self.table_rows(app, "#doctor-checks")
            self.assertEqual([row[0] for row in rows], ["通过", "通过", "跳过"])
            self.assertIn("status-success", app.query_one("#job-status").classes)
            self.assertEqual(self.text(app, "#error-output"), "（无错误输出）")

    async def test_doctor_exit_one_without_json_is_execution_failure(self):
        result = make_result(stdout="", stderr="mmcd doctor: 写入失败", exit_code=1)
        runner = FakeRunner(result)
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await self.start_doctor(pilot, app, runner)
            summary = self.text(app, "#doctor-summary")
            self.assertIn("命令退出码 1，且 stdout 不是合法 JSON", summary)
            self.assertIn("退出码: 1", summary)
            self.assertIn("stdout 尾部", summary)
            self.assertIn("stderr 尾部", summary)
            self.assertIn("mmcd doctor: 写入失败", summary)
            self.assertIn("status-error", app.query_one("#job-status").classes)
            error_output = self.text(app, "#error-output")
            self.assertIn("退出码: 1", error_output)
            self.assertIn("mmcd doctor: 写入失败", error_output)
            self.assertIn("mmcd doctor: 写入失败", self.text(app, "#doctor-raw"))
            self.assertEqual(app.last_verdict.kind, "invalid_json")
            self.assertEqual(self.table_rows(app, "#doctor-checks"), [])

    async def test_doctor_out_path_is_passed_verbatim(self):
        runner = FakeRunner(make_result(doctor_payload(ok=True), exit_code=0))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            self.set_value(app, "#doctor-out", "out dir/doctor report.json")
            await pilot.pause()
            await self.scroll_click(pilot, "#doctor-run")
            ok = await self.wait_until(pilot, lambda: app.last_result is not None and app._job_task is None)
            self.assertTrue(ok)
            expected = build_doctor_plan(out="out dir/doctor report.json")
            self.assertEqual(runner.calls, [tuple(expected.argv)])
            self.assertEqual(
                runner.calls[0][-2:],
                ("--out", "out dir/doctor report.json"),
            )


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


class TestScanFlow(AppTestBase):
    async def test_scan_pcap_command_summary_table_and_raw(self):
        runner = FakeRunner(make_result(scan_payload(), exit_code=0))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("2")
            await pilot.pause()
            self.set_value(app, "#scan-source", "pcap")
            self.set_value(app, "#scan-pcap", "artifacts/selftest/cap157.pcap")
            await pilot.pause()
            await pilot.pause()
            await self.scroll_click(pilot, "#scan-run")
            ok = await self.wait_until(pilot, lambda: app.last_result is not None and app._job_task is None)
            self.assertTrue(ok)

            expected = build_scan_plan(source="pcap", pcap="artifacts/selftest/cap157.pcap")
            self.assertEqual(runner.calls, [tuple(expected.argv)])
            self.assertNotIn("--duration", runner.calls[0])
            self.assertNotIn("--out", runner.calls[0])

            summary = self.text(app, "#scan-summary")
            self.assertIn("meta 摘要", summary)
            self.assertIn("信道 157", summary)
            self.assertIn("总帧数 422", summary)
            self.assertIn("对象统计: AP 1 个 · 客户端 1 个 · 仅中继 1 个", summary)
            self.assertIn("采集说明", summary)

            rows = self.table_rows(app, "#scan-table")
            self.assertEqual([row[0] for row in rows], ["AP", "客户端", "仅中继"])
            self.assertIn("SSID （隐藏）", rows[0][2])
            self.assertIn("下行/上行 30/5", rows[1][2])
            self.assertIn("Windows 是", rows[1][2])
            self.assertIn("addr3 帧 17", rows[2][2])

            raw = self.text(app, "#scan-raw")
            self.assertIn('"relay_only"', raw)
            self.assertIn('"1a:5a:ed:c5:a9:20"', raw)
            self.assertIn("扫描完成（退出码 0）", self.text(app, "#job-status"))
            self.assertIn("status-success", app.query_one("#job-status").classes)
            self.assertEqual(self.text(app, "#error-output"), "（无错误输出）")
            self.assertIn("python -m mmcd scan --pcap artifacts/selftest/cap157.pcap", self.text(app, "#job-command"))

    async def test_scan_live_form_fields_and_fcs_switch(self):
        runner = FakeRunner(make_result(scan_payload(), exit_code=0))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("2")
            await pilot.pause()
            self.set_value(app, "#scan-source", "live")
            await pilot.pause()
            await pilot.pause()
            self.set_value(app, "#scan-pcap", "should-be-ignored.pcap")
            self.set_value(app, "#scan-channel", "161")
            self.set_value(app, "#scan-band", "2.4GHz")
            self.set_value(app, "#scan-width", "40")
            self.set_value(app, "#scan-center", "7")
            self.set_value(app, "#scan-duration", "12.5")
            self.set_value(app, "#scan-min-downlink", "2")
            self.set_value(app, "#scan-fcs-err", True)
            self.set_value(app, "#scan-out", "out dir/scan live.json")
            await pilot.pause()
            await pilot.press("f5")
            ok = await self.wait_until(pilot, lambda: app.last_result is not None and app._job_task is None)
            self.assertTrue(ok, "live 扫描任务未完成")

            expected = build_scan_plan(
                source="live",
                pcap="should-be-ignored.pcap",
                channel=161,
                band="2.4GHz",
                width=40,
                center=7,
                duration=12.5,
                min_downlink=2,
                fcs_err=True,
                out="out dir/scan live.json",
            )
            self.assertEqual(runner.calls, [tuple(expected.argv)])
            self.assertEqual(
                runner.calls[0][3:],
                (
                    "scan",
                    "--duration",
                    "12.5",
                    "--center",
                    "7",
                    "--fcs-err",
                    "--channel",
                    "161",
                    "--band",
                    "2.4GHz",
                    "--width",
                    "40",
                    "--min-downlink",
                    "2",
                    "--out",
                    "out dir/scan live.json",
                ),
            )
            self.assertNotIn("--pcap", runner.calls[0])
            self.assertIn("扫描完成（退出码 0）", self.text(app, "#job-status"))

    async def test_scan_validation_error_blocks_launch(self):
        runner = FakeRunner()
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("2")
            await pilot.pause()
            self.set_value(app, "#scan-source", "pcap")
            await pilot.pause()
            self.set_value(app, "#scan-pcap", "")
            await pilot.pause()
            await pilot.press("f5")
            await pilot.pause()
            await pilot.pause()
            self.assertEqual(runner.calls, [])
            self.assertIsNone(app.last_result)
            summary = self.text(app, "#scan-summary")
            self.assertIn("参数校验失败", summary)
            self.assertIn("pcap", summary)
            self.assertIn("未启动任何子进程", summary)
            self.assertIn("参数校验失败", self.text(app, "#error-output"))
            self.assertIn("参数错误", self.text(app, "#job-status"))
            self.assertIn("status-error", app.query_one("#job-status").classes)
            self.assertIn("参数校验失败", self.text(app, "#scan-raw"))
            self.assertEqual(self.table_rows(app, "#scan-table"), [])
            self.assertIn("参数校验失败", "\n".join(app.job_history))


# ---------------------------------------------------------------------------
# hop
# ---------------------------------------------------------------------------


class TestHopFlow(AppTestBase):
    async def test_hop_pcap_mac_summary_table_log_and_raw(self):
        runner = FakeRunner(make_result(hop_payload(), exit_code=0))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("3")
            await pilot.pause()
            self.set_value(app, "#hop-target-mode", "mac")
            self.set_value(app, "#hop-source", "pcap")
            await pilot.pause()
            await pilot.pause()
            self.set_value(app, "#hop-mac", "ac:3d:cb:5d:d7:25")
            self.set_value(
                app,
                "#hop-pcap",
                "153:artifacts/selftest/cap153.pcap,157:artifacts/selftest/cap157.pcap",
            )
            await pilot.pause()
            await pilot.press("f5")
            ok = await self.wait_until(pilot, lambda: app.last_result is not None and app._job_task is None)
            self.assertTrue(ok, "hop 作业未完成")

            expected = build_hop_plan(
                target_mode="mac",
                mac="ac:3d:cb:5d:d7:25",
                source="pcap",
                pcap="153:artifacts/selftest/cap153.pcap,157:artifacts/selftest/cap157.pcap",
            )
            self.assertEqual(runner.calls, [tuple(expected.argv)])
            self.assertNotIn("--channels", runner.calls[0])
            self.assertNotIn("--dwell", runner.calls[0])

            summary = self.text(app, "#hop-summary")
            self.assertIn("meta 摘要", summary)
            self.assertIn("目标 ac:3d:cb:5d:d7:25", summary)
            self.assertIn("最可能信道 153", summary)
            self.assertIn("置信度 high", summary)
            self.assertIn("命中集中于 ch153", summary)
            self.assertIn("present 信道: ch153", summary)

            rows = self.table_rows(app, "#hop-table")
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0][:3], ["153", "present", "40"])
            self.assertEqual(rows[0][4], "40/0/0")
            self.assertEqual(rows[1][1], "absent")

            log_text = "\n".join(strip.text for strip in app.query_one("#hop-log", RichLog).lines)
            self.assertIn("第 1 轮", log_text)
            self.assertIn("信道 153", log_text)
            self.assertIn("cap153.pcap", log_text)
            self.assertIn("事件 replay", log_text)

            raw = self.text(app, "#hop-raw")
            self.assertIn('"hop_log"', raw)
            self.assertIn('"most_likely_channel": 153', raw)
            self.assertIn("跳频完成（退出码 0）", self.text(app, "#job-status"))
            self.assertIn("status-success", app.query_one("#job-status").classes)

    async def test_hop_fingerprint_live_fields(self):
        runner = FakeRunner(make_result(hop_payload(), exit_code=0))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("3")
            await pilot.pause()
            self.set_value(app, "#hop-target-mode", "fingerprint")
            self.set_value(app, "#hop-source", "live")
            await pilot.pause()
            await pilot.pause()
            self.set_value(app, "#hop-mac", "ignored-target")
            self.set_value(app, "#hop-channels", "36, 149")
            self.set_value(app, "#hop-dwell", "1.5")
            self.set_value(app, "#hop-rounds", "3")
            await pilot.pause()
            await pilot.press("f5")
            ok = await self.wait_until(pilot, lambda: app.last_result is not None and app._job_task is None)
            self.assertTrue(ok, "live 跳频任务未完成")

            expected = build_hop_plan(
                target_mode="fingerprint",
                mac="ignored-target",
                source="live",
                channels="36, 149",
                band="5GHz",
                dwell=1.5,
                rounds=3,
            )
            self.assertEqual(runner.calls, [tuple(expected.argv)])
            self.assertEqual(
                runner.calls[0][3:],
                (
                    "hop",
                    "--fingerprint",
                    "windows",
                    "--channels",
                    "36,149",
                    "--band",
                    "5GHz",
                    "--dwell",
                    "1.5",
                    "--rounds",
                    "3",
                ),
            )
            self.assertNotIn("--mac", runner.calls[0])
            self.assertNotIn("--pcap", runner.calls[0])
            self.assertIn("最可能信道 153", self.text(app, "#hop-summary"))

    async def test_hop_all_live_defaults_and_result_rendering(self):
        runner = FakeRunner(make_result(hop_all_payload(), exit_code=0))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("3")
            await pilot.pause()
            self.set_value(app, "#hop-target-mode", "all")
            await pilot.pause()
            await pilot.pause()
            self.assertEqual(app.query_one("#hop-band", Select).value, "all")
            self.assertEqual(app._input("hop-channels"), "")
            self.assertEqual(app._input("hop-rounds"), "1")
            self.assertTrue(app.query_one("#hop-mac", Input).disabled)
            self.assertFalse(app.query_one("#hop-channels", Input).disabled)
            hint = self.text(app, "#hop-hint")
            self.assertIn("全频带设备模式", hint)
            self.assertIn("轮数默认 1", hint)

            await pilot.press("f5")
            ok = await self.wait_until(
                pilot, lambda: app.last_result is not None and app._job_task is None
            )
            self.assertTrue(ok, "全频带跳频任务未完成")

            expected = build_hop_plan(
                target_mode="all",
                source="live",
                channels="",
                band="all",
                dwell=2.0,
                rounds=1,
            )
            self.assertEqual(runner.calls, [tuple(expected.argv)])
            self.assertIn("--all", runner.calls[0])
            self.assertNotIn("--mac", runner.calls[0])
            self.assertNotIn("--channels", runner.calls[0])
            self.assertEqual(
                runner.calls[0][3:],
                ("hop", "--all", "--band", "all", "--dwell", "2", "--rounds", "1"),
            )

            summary = self.text(app, "#hop-summary")
            self.assertIn("全频带设备扫描", summary)
            self.assertIn("频段 2.4GHz、5GHz", summary)
            self.assertIn("present 信道: 2.4GHz ch6", summary)
            self.assertIn("AP: ExampleAP@2.4GHz:ch6", summary)

            headers = [
                str(col.label)
                for col in app.query_one("#hop-table", DataTable).columns.values()
            ]
            self.assertEqual(headers, ["频段", "信道", "判定", "帧", "AP", "客户端", "relay"])
            rows = self.table_rows(app, "#hop-table")
            self.assertEqual(rows[0][:3], ["2.4GHz", "6", "present"])
            self.assertEqual(rows[0][3:], ["80", "2", "1", "1"])
            self.assertEqual(rows[2][2], "error")

            log_text = "\n".join(strip.text for strip in app.query_one("#hop-log", RichLog).lines)
            self.assertIn("2.4GHz", log_text)
            self.assertIn("帧 80/80", log_text)
            self.assertIn("tune_rejected", log_text)
            self.assertIn("错误 DFS blocked", log_text)
            raw = self.text(app, "#hop-raw")
            self.assertIn('"mode": "all"', raw)
            self.assertIn("全频带设备扫描", raw)

    async def test_hop_all_pcap_controls_and_band_filter(self):
        runner = FakeRunner(make_result(hop_all_payload(), exit_code=0))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("3")
            await pilot.pause()
            self.set_value(app, "#hop-target-mode", "all")
            await pilot.pause()
            await pilot.pause()
            self.set_value(app, "#hop-source", "pcap")
            await pilot.pause()
            await pilot.pause()
            self.assertTrue(app.query_one("#hop-channels", Input).disabled)
            self.assertTrue(app.query_one("#hop-dwell", Input).disabled)
            self.assertTrue(app.query_one("#hop-rounds", Input).disabled)
            self.assertFalse(app.query_one("#hop-band", Select).disabled)
            hint = self.text(app, "#hop-hint")
            self.assertIn("pcap 映射", hint)
            self.assertIn("频段可用于筛选", hint)

            self.set_value(app, "#hop-band", "5GHz")
            self.set_value(app, "#hop-pcap", "149:artifacts/selftest/cap149.pcap")
            await pilot.pause()
            await pilot.press("f5")
            ok = await self.wait_until(
                pilot, lambda: app.last_result is not None and app._job_task is None
            )
            self.assertTrue(ok, "全频带 pcap 任务未完成")
            expected = build_hop_plan(
                target_mode="all",
                source="pcap",
                pcap="149:artifacts/selftest/cap149.pcap",
                band="5GHz",
            )
            self.assertEqual(runner.calls, [tuple(expected.argv)])
            self.assertEqual(
                runner.calls[0][3:],
                ("hop", "--all", "--band", "5GHz", "--pcap", "149:artifacts/selftest/cap149.pcap"),
            )

    async def test_hop_validation_error_blocks_launch(self):
        runner = FakeRunner()
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("3")
            await pilot.pause()
            self.set_value(app, "#hop-target-mode", "mac")
            self.set_value(app, "#hop-source", "live")
            await pilot.pause()
            await pilot.pause()
            self.set_value(app, "#hop-mac", "")
            await pilot.pause()
            await pilot.press("f5")
            await pilot.pause()
            await pilot.pause()
            self.assertEqual(runner.calls, [])
            self.assertIsNone(app.last_result)
            summary = self.text(app, "#hop-summary")
            self.assertIn("参数校验失败", summary)
            self.assertIn("目标 MAC", summary)
            self.assertIn("参数错误", self.text(app, "#job-status"))


# ---------------------------------------------------------------------------
# A0
# ---------------------------------------------------------------------------


class TestA0Flow(AppTestBase):
    async def _select_command(self, pilot, app, subcommand: str) -> None:
        self.set_value(app, "#a0-command", subcommand)
        await pilot.pause()
        await pilot.pause()

    async def test_a0_tx_defaults_are_dry_run_and_never_add_flag(self):
        payloads = [
            a0_payload(subcommand="bpf-write-probe", check="A0-3"),
            a0_payload(subcommand="bpf-srcmac-check", check="A0-4"),
            a0_payload(subcommand="hoststack-check", check="A0-6"),
        ]
        runner = FakeRunner(*[make_result(item, exit_code=0) for item in payloads])
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("4")
            await pilot.pause()
            confirm = app.query_one("#a0-confirm-transmit", Switch)

            # --- bpf-write-probe: iface, witness, count, witness-count, extra
            await self._select_command(pilot, app, "bpf-write-probe")
            self.assertFalse(confirm.disabled)
            self.assertFalse(confirm.value)
            self.set_value(app, "#a0-iface", "en5")
            self.set_value(app, "#a0-witness-iface", "en6")
            self.set_value(app, "#a0-extra", "--count 3 --witness-count 2")
            await pilot.pause()
            plan_text = self.text(app, "#a0-plan")
            self.assertIn("命令预览: python -m mmcd a0 bpf-write-probe en5", plan_text)
            self.assertIn("演练 dry-run", plan_text)
            self.assertIn("未追加 --i-know-this-transmits", plan_text)
            self.assertNotIn("danger", app.query_one("#a0-plan").classes)

            await self.scroll_click(pilot, "#a0-run")
            ok = await self.wait_until(pilot, lambda: len(runner.calls) == 1 and app._job_task is None)
            self.assertTrue(ok, "bpf-write-probe 作业未完成")
            expected = build_a0_plan(
                subcommand="bpf-write-probe",
                iface="en5",
                witness_iface="en6",
                extra="--count 3 --witness-count 2",
            ).argv
            self.assertEqual(runner.calls[0], expected)
            self.assertNotIn(TRANSMIT_FLAG, runner.calls[0])
            self.assertFalse(app.last_plan.transmits)
            self.assertTrue(app.last_plan.transmit_capable)
            summary = self.text(app, "#a0-summary")
            self.assertIn("bpf-write-probe", summary)
            self.assertIn("verdict=unsupported", summary)
            self.assertIn("confidence=none", summary)
            self.assertIn("transmits_by_design=true", summary)
            self.assertIn("needs_root=true", summary)
            self.assertIn("演练 dry-run", summary)
            self.assertIn("本次命令未追加 --i-know-this-transmits，不发帧", summary)
            self.assertNotIn("真发帧已确认", summary)
            self.assertIn("planned_frames", [row[0] for row in self.table_rows(app, "#a0-table")])
            raw = self.text(app, "#a0-raw")
            self.assertIn('"check_name": "bpf-write-probe"', raw)
            self.assertIn('"transmits_by_design": true', raw)
            self.assertIn("status-success", app.query_one("#job-status").classes)
            self.assertEqual(self.text(app, "#error-output"), "（无错误输出）")

            # --- bpf-srcmac-check: spoof-mac, witness-src-mac, skip-control, count
            await self._select_command(pilot, app, "bpf-srcmac-check")
            self.set_value(app, "#a0-extra", "")
            self.set_value(app, "#a0-iface", "en5")
            self.set_value(app, "#a0-witness-iface", "en6")
            self.set_value(app, "#a0-count", "4")
            self.set_value(app, "#a0-spoof-mac", "02:11:22:33:44:55")
            self.set_value(app, "#a0-witness-src-mac", "02:aa:bb:cc:dd:ee")
            self.set_value(app, "#a0-skip-control", True)
            await pilot.pause()
            await self.scroll_click(pilot, "#a0-run")
            ok = await self.wait_until(pilot, lambda: len(runner.calls) == 2 and app._job_task is None)
            self.assertTrue(ok, "bpf-srcmac-check 作业未完成")
            self.assertEqual(
                runner.calls[1],
                tuple(
                    build_a0_plan(
                        subcommand="bpf-srcmac-check",
                        iface="en5",
                        witness_iface="en6",
                        count="4",
                        spoof_mac="02:11:22:33:44:55",
                        witness_src_mac="02:aa:bb:cc:dd:ee",
                        skip_control=True,
                    ).argv
                ),
            )
            self.assertNotIn(TRANSMIT_FLAG, runner.calls[1])
            self.assertEqual(
                runner.calls[1][3:],
                (
                    "a0",
                    "bpf-srcmac-check",
                    "en5",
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

            # --- hoststack-check: optional iface, test-ip, skip-arp, direct-link
            await self._select_command(pilot, app, "hoststack-check")
            self.set_value(app, "#a0-iface", "")
            self.set_value(app, "#a0-witness-iface", "")
            self.set_value(app, "#a0-count", "2")
            self.set_value(app, "#a0-test-ip", "10.0.0.9")
            self.set_value(app, "#a0-skip-arp-cache-probe", True)
            self.set_value(app, "#a0-direct-link", True)
            await pilot.pause()
            await self.scroll_click(pilot, "#a0-run")
            ok = await self.wait_until(pilot, lambda: len(runner.calls) == 3 and app._job_task is None)
            self.assertTrue(ok, "hoststack-check 作业未完成")
            self.assertEqual(
                runner.calls[2],
                tuple(
                    build_a0_plan(
                        subcommand="hoststack-check",
                        count="2",
                        test_ip="10.0.0.9",
                        skip_arp_cache_probe=True,
                        direct_link=True,
                    ).argv
                ),
            )
            self.assertEqual(
                runner.calls[2][3:],
                (
                    "a0",
                    "hoststack-check",
                    "--count",
                    "2",
                    "--test-ip",
                    "10.0.0.9",
                    "--skip-arp-cache-probe",
                    "--direct-link",
                ),
            )
            self.assertNotIn(TRANSMIT_FLAG, runner.calls[2])
            self.assertFalse(confirm.value)
            self.assertFalse(confirm.disabled)

    async def test_a0_confirm_switch_adds_flag_once_and_resets(self):
        runner = FakeRunner(
            make_result(a0_payload(subcommand="bpf-loopback-check", check="A0-5"), exit_code=0),
            make_result(a0_payload(subcommand="bpf-loopback-check", check="A0-5"), exit_code=0),
        )
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("4")
            await pilot.pause()
            await self._select_command(pilot, app, "bpf-loopback-check")
            confirm = app.query_one("#a0-confirm-transmit", Switch)
            self.assertFalse(confirm.disabled)
            self.assertFalse(confirm.value)
            self.set_value(app, "#a0-iface", "en5")
            await pilot.pause()
            self.assertIn("演练 dry-run", self.text(app, "#a0-plan"))
            self.assertNotIn("danger", app.query_one("#a0-plan").classes)

            # Explicitly arm the confirmation switch.
            confirm.value = True
            await pilot.pause()
            await pilot.pause()
            self.assertTrue(confirm.value)
            plan_text = self.text(app, "#a0-plan")
            self.assertIn("真发帧已确认", plan_text)
            self.assertIn("--i-know-this-transmits", plan_text)
            self.assertIn("需要 root", plan_text)
            self.assertIn("danger", app.query_one("#a0-plan").classes)

            await self.scroll_click(pilot, "#a0-run")
            ok = await self.wait_until(pilot, lambda: len(runner.calls) == 1 and app._job_task is None)
            self.assertTrue(ok, "确认发帧作业未完成")
            self.assertEqual(runner.calls[0].count(TRANSMIT_FLAG), 1)
            self.assertEqual(
                runner.calls[0],
                tuple(build_a0_plan(subcommand="bpf-loopback-check", iface="en5", confirm_transmit=True).argv),
            )
            self.assertTrue(app.last_plan.transmits)
            summary = self.text(app, "#a0-summary")
            self.assertIn("真发帧已确认", summary)
            self.assertIn("本次命令包含 --i-know-this-transmits", summary)
            self.assertIn("transmits_by_design=true", summary)
            self.assertIn("（真发帧已确认）", self.text(app, "#job-command"))
            self.assertTrue(any("安全标记" in line for line in app.job_history))

            # The switch auto-resets; the next launch is a dry-run again.
            self.assertFalse(confirm.value)
            self.assertFalse(confirm.disabled)
            self.assertIn("演练 dry-run", self.text(app, "#a0-plan"))
            self.assertNotIn("danger", app.query_one("#a0-plan").classes)

            await pilot.press("f5")
            ok = await self.wait_until(pilot, lambda: len(runner.calls) == 2 and app._job_task is None)
            self.assertTrue(ok, "复位后的演练作业未完成")
            self.assertNotIn(TRANSMIT_FLAG, runner.calls[1])
            self.assertEqual(
                runner.calls[1],
                tuple(build_a0_plan(subcommand="bpf-loopback-check", iface="en5").argv),
            )
            summary = self.text(app, "#a0-summary")
            self.assertIn("演练 dry-run", summary)
            self.assertNotIn("真发帧已确认", summary)
            self.assertIn("本次命令未追加 --i-know-this-transmits，不发帧", summary)

    async def test_a0_readonly_and_matrix_never_add_flag(self):
        runner = FakeRunner(
            make_result(
                a0_payload(subcommand="uplink-check", check="A0-7", verdict="unsupported", transmits_by_design=False),
                exit_code=0,
            ),
            make_result(
                a0_payload(subcommand="utun-check", check="A0-2", verdict="unsupported", transmits_by_design=False),
                exit_code=0,
            ),
            make_result(a0_matrix_payload(), exit_code=0),
            make_result(a0_selftest_payload(), exit_code=0),
        )
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("4")
            await pilot.pause()
            confirm = app.query_one("#a0-confirm-transmit", Switch)

            # uplink-check --usb
            await self._select_command(pilot, app, "uplink-check")
            self.assertTrue(confirm.disabled)
            self.assertFalse(confirm.value)
            self.set_value(app, "#a0-usb", True)
            await pilot.pause()
            await self.scroll_click(pilot, "#a0-run")
            ok = await self.wait_until(pilot, lambda: len(runner.calls) == 1 and app._job_task is None)
            self.assertTrue(ok)
            self.assertEqual(
                runner.calls[0],
                tuple(build_a0_plan(subcommand="uplink-check", usb=True).argv),
            )
            self.assertEqual(runner.calls[0][3:], ("a0", "uplink-check", "--usb"))
            self.assertNotIn(TRANSMIT_FLAG, runner.calls[0])
            self.assertIn("只读或离线命令，不发帧", self.text(app, "#a0-summary"))
            self.assertIn("只读或离线命令，不发帧", self.text(app, "#a0-plan"))

            # utun-check --create-probe
            await self._select_command(pilot, app, "utun-check")
            self.set_value(app, "#a0-create-probe", True)
            await pilot.pause()
            await self.scroll_click(pilot, "#a0-run")
            ok = await self.wait_until(pilot, lambda: len(runner.calls) == 2 and app._job_task is None)
            self.assertTrue(ok)
            self.assertEqual(runner.calls[1][3:], ("a0", "utun-check", "--create-probe"))
            self.assertNotIn(TRANSMIT_FLAG, runner.calls[1])

            # matrix with --usb and --results split on whitespace and commas
            await self._select_command(pilot, app, "matrix")
            self.assertTrue(confirm.disabled)
            self.assertFalse(confirm.value)
            # Force the switch on programmatically: the builder must still
            # ignore it for a non-transmit subcommand.
            confirm.value = True
            await pilot.pause()
            self.set_value(app, "#a0-results", '"dir with space/a.json", b.json')
            await pilot.pause()
            plan_text = self.text(app, "#a0-plan")
            self.assertIn("只读或离线命令，不发帧", plan_text)
            self.assertNotIn("真发帧已确认", plan_text)
            self.assertNotIn("danger", app.query_one("#a0-plan").classes)
            await self.scroll_click(pilot, "#a0-run")
            ok = await self.wait_until(pilot, lambda: len(runner.calls) == 3 and app._job_task is None)
            self.assertTrue(ok)
            self.assertEqual(
                runner.calls[2],
                tuple(
                    build_a0_plan(
                        subcommand="matrix",
                        usb=True,
                        results='"dir with space/a.json", b.json',
                    ).argv
                ),
            )
            self.assertEqual(
                runner.calls[2][3:],
                ("a0", "matrix", "--usb", "--results", "dir with space/a.json", "b.json"),
            )
            self.assertNotIn(TRANSMIT_FLAG, runner.calls[2])
            self.assertFalse(app.last_plan.transmits)
            summary = self.text(app, "#a0-summary")
            self.assertIn("matrix", summary)
            self.assertIn("verdict=inconclusive", summary)
            self.assertIn("决策摘要", summary)
            self.assertIn("A0-1  tuntaposx kext 可用性", summary)
            self.assertIn("主推荐: 待完成 A0-3/A0-4 实测后再定", summary)
            self.assertIn("只读或离线命令，不发帧", summary)
            rows = self.table_rows(app, "#a0-table")
            row_map = {row[0]: row[1] for row in rows}
            self.assertIn("checks.A0-1", row_map)
            self.assertIn("unsupported / live", row_map["checks.A0-1"])
            self.assertIn("tuntaposx kext 可用性", row_map["checks.A0-1"])
            raw = self.text(app, "#a0-raw")
            self.assertIn('"summary_lines"', raw)
            self.assertIn('"primary_recommendation"', raw)

            # self-test: A0 offline self-test is rendered with its own summary.
            await self._select_command(pilot, app, "self-test")
            self.assertTrue(confirm.disabled)
            await pilot.pause()
            await self.scroll_click(pilot, "#a0-run")
            ok = await self.wait_until(pilot, lambda: len(runner.calls) == 4 and app._job_task is None)
            self.assertTrue(ok)
            self.assertEqual(runner.calls[3][3:], ("a0", "self-test"))
            self.assertNotIn(TRANSMIT_FLAG, runner.calls[3])
            summary = self.text(app, "#a0-summary")
            self.assertIn("self-test", summary)
            self.assertIn("A0 离线自检", summary)
            self.assertIn("通过 2 / 共 2 项", summary)
            self.assertIn("只读或离线命令，不发帧", summary)
            rows = self.table_rows(app, "#a0-table")
            self.assertEqual(len(rows), 2)
            self.assertIn("tests.1", rows[0][0])
            self.assertIn("通过", rows[0][1])
            self.assertIn("status-success", app.query_one("#job-status").classes)

    async def test_a0_extra_args_cannot_smuggle_transmit_flag(self):
        runner = FakeRunner()
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("4")
            await pilot.pause()
            await self._select_command(pilot, app, "bpf-write-probe")
            self.set_value(app, "#a0-iface", "en5")
            for token in (TRANSMIT_FLAG, "--i-know"):
                self.set_value(app, "#a0-extra", token)
                await pilot.pause()
                await pilot.pause()
                await self.scroll_click(pilot, "#a0-run")
                await pilot.pause()
                await pilot.pause()
                self.assertEqual(runner.calls, [], f"附加参数 {token} 不应启动子进程")
                self.assertIsNone(app.last_result)
                summary = self.text(app, "#a0-summary")
                self.assertIn("参数校验失败", summary)
                self.assertIn("附加参数不得包含 --i-know-this-transmits", summary)
                self.assertIn("未启动任何子进程", summary)
                error_output = self.text(app, "#error-output")
                self.assertIn("附加参数不得包含 --i-know-this-transmits", error_output)
                self.assertIn("参数错误", self.text(app, "#job-status"))
                self.assertIn("status-error", app.query_one("#job-status").classes)
                self.assertIn("参数校验失败", self.text(app, "#a0-raw"))
                self.assertFalse(app.query_one("#a0-confirm-transmit", Switch).value)
                # Reset the visible status so the next iteration starts clean.
                self.assertIn("参数校验失败", "\n".join(app.job_history))

    async def test_a0_validation_error_for_missing_iface_and_bad_mac(self):
        runner = FakeRunner()
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("4")
            await pilot.pause()
            await self._select_command(pilot, app, "bpf-write-probe")
            self.set_value(app, "#a0-iface", "")
            await pilot.pause()
            self.assertIn("参数待完善", self.text(app, "#a0-plan"))
            await pilot.press("f5")
            await pilot.pause()
            await pilot.pause()
            self.assertEqual(runner.calls, [])
            summary = self.text(app, "#a0-summary")
            self.assertIn("参数校验失败", summary)
            self.assertIn("接口名", summary)

            await self._select_command(pilot, app, "bpf-srcmac-check")
            self.set_value(app, "#a0-iface", "en5")
            self.set_value(app, "#a0-spoof-mac", "not-a-mac")
            await pilot.pause()
            self.assertIn("参数待完善", self.text(app, "#a0-plan"))
            await pilot.press("f5")
            await pilot.pause()
            await pilot.pause()
            self.assertEqual(runner.calls, [])
            self.assertIn("伪造源 MAC", self.text(app, "#a0-summary"))


# ---------------------------------------------------------------------------
# selftest and logs
# ---------------------------------------------------------------------------


class TestSelftestAndLogs(AppTestBase):
    async def test_selftest_click_shows_summary_table_raw_log_and_error_area(self):
        runner = FakeRunner(make_result(selftest_payload(ok=True), exit_code=0))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("5")
            await pilot.pause()
            await self.scroll_click(pilot, "#selftest-run")
            ok = await self.wait_until(pilot, lambda: app.last_result is not None and app._job_task is None)
            self.assertTrue(ok, "selftest 作业未完成")
            self.assertEqual(runner.calls, [tuple(build_selftest_plan().argv)])

            summary = self.text(app, "#selftest-summary")
            self.assertIn("自检全部通过（退出码 0）", summary)
            self.assertIn("通过 2 / 共 2 项", summary)
            self.assertIn("hardware_verified: false", summary)
            self.assertIn("失败项: 无", summary)

            rows = self.table_rows(app, "#selftest-tests")
            self.assertEqual([row[0] for row in rows], ["通过", "通过"])
            self.assertEqual(rows[0][2], "（无）")
            self.assertIn("radiotap", rows[0][1])

            raw = self.text(app, "#selftest-raw")
            self.assertIn('"tool": "mmcd-selftest"', raw)
            self.assertIn('"ok": true', raw)

            self.assertIn("自检全部通过（退出码 0）", self.text(app, "#job-status"))
            self.assertIn("status-success", app.query_one("#job-status").classes)
            self.assertEqual(self.text(app, "#error-output"), "（无错误输出）")
            log_text = self.job_log_text(app)
            self.assertIn("启动 离线自检 selftest: python -m mmcd selftest", log_text)
            self.assertIn("完成 离线自检 selftest", log_text)

    async def test_selftest_failed_checks_are_warning_not_error(self):
        runner = FakeRunner(make_result(selftest_payload(ok=False), exit_code=1))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("5")
            await pilot.pause()
            await self.scroll_click(pilot, "#selftest-run")
            ok = await self.wait_until(pilot, lambda: app.last_result is not None and app._job_task is None)
            self.assertTrue(ok)
            summary = self.text(app, "#selftest-summary")
            self.assertIn("自检存在失败项（退出码 1，非执行失败）", summary)
            self.assertIn("通过 2 / 共 3 项", summary)
            self.assertIn("目标策略判定", summary)
            self.assertIn("AssertionError", summary)
            rows = self.table_rows(app, "#selftest-tests")
            self.assertEqual([row[0] for row in rows], ["通过", "通过", "失败"])
            self.assertIn("目标策略判定", rows[2][1])
            self.assertIn("AssertionError", rows[2][2])
            self.assertIn("status-warning", app.query_one("#job-status").classes)
            self.assertEqual(self.text(app, "#error-output"), "（无错误输出）")
            self.assertIn("自检存在失败项", self.text(app, "#job-status"))


# ---------------------------------------------------------------------------
# errors, async behaviour, cancel, timeout, shutdown
# ---------------------------------------------------------------------------


class TestErrorsAndAsync(AppTestBase):
    async def test_invalid_json_shows_exit_code_stdout_and_stderr_tails(self):
        result = make_result(
            stdout="not json stdout-tail",
            stderr="mmcd scan: stderr-tail-marker",
            exit_code=2,
        )
        runner = FakeRunner(result)
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("2")
            await pilot.pause()
            self.set_value(app, "#scan-source", "pcap")
            await pilot.pause()
            self.set_value(app, "#scan-pcap", "missing.pcap")
            await pilot.pause()
            await pilot.press("f5")
            ok = await self.wait_until(pilot, lambda: app.last_result is not None and app._job_task is None)
            self.assertTrue(ok, "失败作业未结束")
            summary = self.text(app, "#scan-summary")
            self.assertIn("命令退出码 2，且 stdout 不是合法 JSON", summary)
            self.assertIn("退出码: 2", summary)
            self.assertIn("stdout 尾部", summary)
            self.assertIn("stderr 尾部", summary)
            self.assertIn("not json stdout-tail", summary)
            self.assertIn("stderr-tail-marker", summary)
            self.assertIn("解析错误", summary)
            raw = self.text(app, "#scan-raw")
            self.assertIn("not json stdout-tail", raw)
            self.assertIn("--- stderr ---", raw)
            self.assertIn("stderr-tail-marker", raw)
            error_output = self.text(app, "#error-output")
            self.assertIn("退出码: 2", error_output)
            self.assertIn("not json stdout-tail", error_output)
            self.assertIn("stderr-tail-marker", error_output)
            self.assertIn("status-error", app.query_one("#job-status").classes)
            self.assertEqual(self.table_rows(app, "#scan-table"), [])
            self.assertEqual(app.last_verdict.kind, "invalid_json")
            self.assertIn("完成 扫描 scan（pcap 回放）", "\n".join(app.job_history))

    async def test_a0_error_payload_shows_error_traceback_and_raw(self):
        payload = {
            "tool": "a0_platform",
            "version": "1.0.0",
            "check": "A0-7",
            "check_name": "uplink-check",
            "verdict": "error",
            "confidence": "none",
            "error": "RuntimeError: boom",
            "traceback": "Traceback (most recent call last):\n  File x\nRuntimeError: boom",
            "fields": {},
            "notes": [],
        }
        runner = FakeRunner(make_result(payload, exit_code=1))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("4")
            await pilot.pause()
            await self.select_a0_command(pilot, app, "uplink-check")
            await pilot.press("f5")
            ok = await self.wait_until(pilot, lambda: app.last_result is not None and app._job_task is None)
            self.assertTrue(ok)
            summary = self.text(app, "#a0-summary")
            self.assertIn("A0 执行异常", summary)
            self.assertIn("RuntimeError: boom", summary)
            self.assertIn("status-error", app.query_one("#job-status").classes)
            error_output = self.text(app, "#error-output")
            self.assertIn("A0 执行异常", error_output)
            self.assertIn("RuntimeError: boom", error_output)
            self.assertIn("回溯", error_output)
            self.assertIn("File x", error_output)
            raw = self.text(app, "#a0-raw")
            self.assertIn('"verdict": "error"', raw)
            self.assertIn("Traceback", raw)
            self.assertEqual(self.text(app, "#a0-plan").count("只读或离线命令"), 1)

    async def test_runner_exception_becomes_readable_launch_error(self):
        runner = FakeRunner(RuntimeError("runner exploded"))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("f5")  # doctor tab
            ok = await self.wait_until(pilot, lambda: app.last_result is not None and app._job_task is None)
            self.assertTrue(ok, "异常作业未结束")
            self.assertEqual(app.last_result.status, "launch_error")
            summary = self.text(app, "#doctor-summary")
            self.assertIn("子进程启动失败", summary)
            self.assertIn("RuntimeError: runner exploded", summary)
            self.assertIn("退出码: 无", summary)
            self.assertIn("status-error", app.query_one("#job-status").classes)
            self.assertIn("runner exploded", self.text(app, "#error-output"))

    async def test_busy_refusal_cancel_and_restart(self):
        ready = make_result(doctor_payload(ok=True), exit_code=0)
        runner = BlockingRunner(next_result=ready)
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.click("#doctor-run")
            ok = await self.wait_until(pilot, lambda: runner.started.is_set())
            self.assertTrue(ok, "第一个作业未启动")
            await pilot.pause()

            # Running state, elapsed timer, cancel button enabled.
            status = self.text(app, "#job-status")
            self.assertIn("运行中", status)
            self.assertIn("已用时", status)
            self.assertIn("status-running", app.query_one("#job-status").classes)
            self.assertFalse(app.query_one("#job-cancel", Button).disabled)
            self.assertIn("运行中", self.text(app, "#doctor-summary"))
            await asyncio.sleep(0.35)
            await pilot.pause()
            status = self.text(app, "#job-status")
            self.assertIn("运行中", status)
            self.assertNotIn("已用时 0.0s", status)

            # A second launch is refused; the runner is not called again.
            await pilot.click("#doctor-run")
            await pilot.pause()
            await pilot.pause()
            self.assertEqual(len(runner.calls), 1)
            self.assertIn("未启动（已有作业运行中）", self.text(app, "#job-command"))
            self.assertIn("拒绝启动", "\n".join(app.job_history))
            self.assertIn("运行中", self.text(app, "#job-status"))

            # Cancel through the always-visible job-bar button.
            await pilot.click("#job-cancel")
            ok = await self.wait_until(
                pilot,
                lambda: app.last_result is not None and app._job_task is None,
            )
            self.assertTrue(ok, "取消后作业未结束")
            self.assertTrue(runner.cancelled)
            self.assertEqual(app.last_result.status, STATUS_CANCELLED)
            summary = self.text(app, "#doctor-summary")
            self.assertIn("作业已取消", summary)
            self.assertIn("子进程已终止", summary)
            self.assertIn("退出码: 无", summary)
            self.assertIn("stdout 尾部", summary)
            self.assertIn("stderr 尾部", summary)
            self.assertIn("作业已取消", self.text(app, "#job-status"))
            self.assertIn("status-warning", app.query_one("#job-status").classes)
            self.assertTrue(app.query_one("#job-cancel", Button).disabled)
            self.assertIn("作业已取消", self.text(app, "#error-output"))
            await self.open_log_tab(pilot)
            self.assertIn("请求取消当前作业", self.job_log_text(app))
            self.assertIn("作业已取消", self.job_log_text(app))

            # The app is usable again after cancellation.
            await pilot.press("1")
            await pilot.pause()
            await self.scroll_click(pilot, "#doctor-run")
            ok = await self.wait_until(
                pilot,
                lambda: len(runner.calls) == 2 and app.last_result is not None and app._job_task is None,
            )
            self.assertTrue(ok, "取消后的新作业未完成")
            self.assertEqual(app.last_result.exit_code, 0)
            self.assertIn("体检就绪（退出码 0）", self.text(app, "#doctor-summary"))
            self.assertIn("status-success", app.query_one("#job-status").classes)
            self.assertIn("体检就绪（退出码 0）", self.text(app, "#job-status"))

    async def test_timeout_with_real_subprocess_is_readable_error(self):
        runner = SlowSubprocessRunner(terminate_grace=0.5)
        app = self.make_app(runner, job_timeout=0.4)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.click("#doctor-run")
            ok = await self.wait_until(
                pilot,
                lambda: app.last_result is not None and app._job_task is None,
                timeout=12.0,
            )
            self.assertTrue(ok, "超时作业未结束")
            self.assertEqual(app.last_result.status, STATUS_TIMEOUT)
            self.assertIsNotNone(app.last_result.exit_code)
            self.assertEqual(runner.seen_argv, [tuple(build_doctor_plan().argv)])
            self.assertIsNone(runner.active_process)
            self.assertIsNotNone(runner.last_returncode)
            summary = self.text(app, "#doctor-summary")
            self.assertIn("作业超时并被终止", summary)
            self.assertIn("退出码:", summary)
            self.assertIn("stdout 尾部", summary)
            self.assertIn("stderr 尾部", summary)
            self.assertIn("status-error", app.query_one("#job-status").classes)
            error_output = self.text(app, "#error-output")
            self.assertIn("作业超时并被终止", error_output)
            self.assertIn("终止", error_output)
            self.assertIn("超时", self.text(app, "#job-status"))

    async def test_exit_terminates_running_child(self):
        runner = SlowSubprocessRunner(terminate_grace=0.5)
        app = self.make_app(runner)
        proc = None
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.click("#doctor-run")

            ok = await self.wait_until(pilot, lambda: runner.active_process is not None)
            self.assertTrue(ok, "真实子进程未启动")
            proc = runner.active_process
            await asyncio.sleep(0.15)
            assert proc is not None
            self.assertIsNone(proc.returncode, "子进程在退出应用前不应结束")
        # Leaving the context exits the app: on_unmount must
        # have terminated the child before shutdown completed.
        self.assertIsNotNone(proc, "未捕获到子进程对象")
        assert proc is not None
        self.assertIsNotNone(proc.returncode, "退出应用后子进程仍在运行")
        self.assertIsNone(runner.active_process)
        self.assertIsNotNone(app.last_result)
        self.assertEqual(app.last_result.status, STATUS_CANCELLED)
        self.assertIsNone(app._job_task)

    async def test_large_json_is_parsed_and_raw_display_is_truncated(self):
        payload = doctor_payload(ok=False)
        payload["blob"] = "x" * 150000
        stdout = json.dumps(payload, ensure_ascii=False)
        self.assertGreater(len(stdout), 150000)
        runner = FakeRunner(make_result(stdout=stdout, exit_code=1))
        app = self.make_app(runner)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.click("#doctor-run")
            ok = await self.wait_until(
                pilot,
                lambda: app.last_result is not None and app._job_task is None,
                timeout=12.0,
            )
            self.assertTrue(ok, "大 JSON 作业未结束")
            # Complete stdout was captured by the app ...
            self.assertEqual(len(app.last_result.stdout), len(stdout))
            # ... structured summary is still rendered ...
            summary = self.text(app, "#doctor-summary")
            self.assertIn("未就绪（退出码 1，非执行失败）", summary)
            self.assertIn("失败项 ID: host.macos, dep.libusb", summary)
            # ... and raw display is capped with a clear truncation notice.
            raw = self.text(app, "#doctor-raw")
            self.assertIn("显示已截断", raw)
            self.assertLess(len(raw), len(stdout))
            self.assertIn('"tool": "mmcd-doctor"', raw)
            self.assertEqual(self.table_rows(app, "#doctor-checks")[0][0], "失败")
            self.assertIn("未就绪", self.text(app, "#job-status"))


if __name__ == "__main__":
    unittest.main()
