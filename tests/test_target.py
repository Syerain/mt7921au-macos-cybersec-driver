"""Tests for target baseline policy, config resolution, and doctor diagnostics."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from mmcd import config, doctor, target
from mmcd.config import RuntimeConfig
from mmcd.errors import FirmwareError

TARGET_HOST = target.HostFacts(
    system="Darwin",
    machine="arm64",
    macos_version="14.5",
    python_version=(3, 15, 0),
    executable="/usr/bin/python3.15",
    device_model="MacBookAir10,1",
    euid=501,
)

WINDOWS_HOST = target.HostFacts(
    system="Windows",
    machine="AMD64",
    macos_version=None,
    python_version=(3, 13, 13),
    executable="C:/Python/python.exe",
    device_model=None,
    euid=None,
)

FAKE_BUNDLE = SimpleNamespace(
    version="0.3.0-test",
    mt7921u=SimpleNamespace(CHIP_MT7921="mt7921"),
)
FAKE_CONFIG = RuntimeConfig(
    driver_path=Path("/tmp/fake-driver"),
    firmware_dir=Path("/tmp/fake-firmware"),
    usb_id="0e8d:7961",
    usb_address=None,
)


def _by_id(report: dict) -> dict:
    return {check["id"]: check for check in report["checks"]}


class TestTargetPolicy(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(target.parse_version("14.5"), (14, 5))
        self.assertEqual(target.parse_version("14.5.1"), (14, 5, 1))
        self.assertEqual(target.parse_version(None), ())
        self.assertEqual(target.parse_version("bad"), ())

    def test_target_host_passes_all_checks(self):
        checks = target.evaluate_target(TARGET_HOST)
        self.assertTrue(checks)
        self.assertTrue(all(item["status"] == "pass" for item in checks), checks)

    def test_old_macos_fails(self):
        host = target.HostFacts("Darwin", "arm64", "14.4", (3, 15, 0), "/py", "MacBookAir10,1", 501)
        checks = {item["id"]: item for item in target.evaluate_target(host)}
        self.assertEqual(checks["host.macos"]["status"], "fail")

    def test_wrong_arch_fails(self):
        host = target.HostFacts("Darwin", "x86_64", "14.5", (3, 15, 0), "/py", "MacBookAir10,1", 501)
        checks = {item["id"]: item for item in target.evaluate_target(host)}
        self.assertEqual(checks["host.arch"]["status"], "fail")

    def test_wrong_model_fails(self):
        host = target.HostFacts("Darwin", "arm64", "14.5", (3, 15, 0), "/py", "MacBookPro18,3", 501)
        checks = {item["id"]: item for item in target.evaluate_target(host)}
        self.assertEqual(checks["host.model"]["status"], "fail")

    def test_unknown_model_warns(self):
        host = target.HostFacts("Darwin", "arm64", "14.5", (3, 15, 0), "/py", None, 501)
        checks = {item["id"]: item for item in target.evaluate_target(host)}
        self.assertEqual(checks["host.model"]["status"], "warn")

    def test_old_python_fails(self):
        host = target.HostFacts("Darwin", "arm64", "14.5", (3, 14, 7), "/py", "MacBookAir10,1", 501)
        checks = {item["id"]: item for item in target.evaluate_target(host)}
        self.assertEqual(checks["runtime.python"]["status"], "fail")

    def test_windows_host_fails(self):
        checks = {item["id"]: item for item in target.evaluate_target(WINDOWS_HOST)}
        for key in ("host.macos", "host.arch", "host.model", "runtime.python"):
            self.assertEqual(checks[key]["status"], "fail", key)

    def test_target_status_shape(self):
        report = target.target_status(TARGET_HOST)
        self.assertTrue(report["ok"])
        self.assertEqual(report["usb_id"], "0e8d:7961")
        self.assertEqual(report["host"]["python_version"], "3.15.0")
        self.assertIn("M1 Max", report["baseline_note"])


class TestConfigResolution(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mmcd-config-"))
        for name in ("mt7921u.py", "rxd.py"):
            (self.tmp / name).write_text("# test\n", encoding="utf-8")

    def test_explicit_driver_path(self):
        self.assertEqual(config.resolve_driver_path(self.tmp), self.tmp.resolve())

    def test_env_driver_path(self):
        with mock.patch.dict(os.environ, {"MMCD_DRIVER_PATH": str(self.tmp)}, clear=False):
            self.assertEqual(config.resolve_driver_path(), self.tmp.resolve())

    def test_missing_driver_raises(self):
        with mock.patch.dict(os.environ, {"MMCD_DRIVER_PATH": str(self.tmp / "missing")}, clear=False):
            with self.assertRaises(config.ConfigError):
                config.resolve_driver_path()

    def test_firmware_explicit_and_env(self):
        fw = self.tmp / "fw"
        fw.mkdir()
        self.assertEqual(config.resolve_firmware_dir(fw, self.tmp), fw.resolve())
        with mock.patch.dict(os.environ, {"MMCD_FW_DIR": str(fw)}, clear=False):
            self.assertEqual(config.resolve_firmware_dir(), fw.resolve())

    def test_firmware_legacy_env(self):
        fw = self.tmp / "legacy"
        fw.mkdir()
        # A real target run may export the higher-priority MMCD_FW_DIR; the
        # legacy-name test must isolate the environment to observe MT76_FW_DIR.
        env = {
            key: value
            for key, value in os.environ.items()
            if key not in ("MMCD_FW_DIR", "MT76_FW_DIR", "MT7921_FW_DIR")
        }
        env["MT76_FW_DIR"] = str(fw)
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(config.resolve_firmware_dir(), fw.resolve())

    def test_usb_id_default_and_override(self):
        env = {k: v for k, v in os.environ.items() if k not in ("MMCD_USB_ID", "MT76_USB_ID")}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(config.resolve_usb_id(), "0e8d:7961")
            self.assertEqual(config.resolve_usb_id("0e8d:7925"), "0e8d:7925")
        with mock.patch.dict(os.environ, {"MMCD_USB_ID": "0E8D:7925"}, clear=False):
            self.assertEqual(config.resolve_usb_id(), "0e8d:7925")

    def test_usb_legacy_env_and_single_letter_env_do_not_leak(self):
        # Regression: legacy env names must be tuples, not strings. Unpacking a
        # string made _env_value() read one-letter variables such as zsh's "_".
        with mock.patch.dict(os.environ, {"MT76_USB_ID": "0e8d:7925"}, clear=True):
            self.assertEqual(config.resolve_usb_id(), "0e8d:7925")
        with mock.patch.dict(
            os.environ,
            {"_": "/usr/bin/python", "M": "bad", "T": "bad", "7": "bad", "U": "bad"},
            clear=True,
        ):
            self.assertEqual(config.resolve_usb_id(), "0e8d:7961")
            self.assertIsNone(config.resolve_usb_address())
        with mock.patch.dict(os.environ, {"MT76_USB_ADDR": "1:2"}, clear=True):
            self.assertEqual(config.resolve_usb_address(), "1:2")

    def test_resolve_config(self):
        cfg = config.resolve_config(
            driver_path=self.tmp,
            firmware_dir=self.tmp / "fw",
            usb_id="0e8d:7961",
        )
        self.assertEqual(cfg.driver_path, self.tmp.resolve())
        self.assertEqual(cfg.firmware_dir, (self.tmp / "fw").resolve())
        self.assertEqual(cfg.usb_id, "0e8d:7961")


class TestDoctor(unittest.TestCase):
    def _patches(self, *, usb_adapters=None, pyusb_ok=True, firmware_error=None):
        adapters = usb_adapters if usb_adapters is not None else [
            {"usb_id": "0e8d:7961", "address": "1:2", "manufacturer": "MediaTek", "product": "MT7921"}
        ]
        patches = [
            mock.patch.object(doctor, "_libusb_info", return_value={"found": True, "paths": ["/opt/homebrew/lib/libusb-1.0.dylib"]}),
            mock.patch.object(
                doctor,
                "_pyusb_info",
                return_value=({"available": True, "version": "1.3.1", "backend": True} if pyusb_ok
                              else {"available": False, "error": "No module named 'usb'"}),
            ),
            mock.patch.object(doctor.driver_adapter, "load_driver", return_value=FAKE_BUNDLE),
            mock.patch.object(
                doctor.driver_adapter,
                "load_firmware",
                side_effect=firmware_error if firmware_error else None,
                return_value=(b"patch", b"ram") if not firmware_error else None,
            ),
            mock.patch.object(doctor.driver_adapter, "list_adapters", return_value=adapters),
        ]
        return patches

    def _run(self, **kwargs):
        patches = self._patches(**kwargs)
        for p in patches:
            p.start()
        try:
            return doctor.collect_doctor_report(host=TARGET_HOST, config=FAKE_CONFIG)
        finally:
            for p in reversed(patches):
                p.stop()

    def test_ready_target_report(self):
        report = self._run()
        self.assertTrue(report["ok"], report["summary"])
        self.assertFalse(report["hardware_verified"])
        self.assertEqual(report["summary"]["failed"], 0)
        checks = _by_id(report)
        for key in (
            "host.macos", "host.arch", "host.model", "runtime.python",
            "dep.libusb", "dep.pyusb", "driver.path", "driver.load",
            "firmware.verify", "usb.device",
        ):
            self.assertEqual(checks[key]["status"], "pass", key)

    def test_missing_usb_fails(self):
        report = self._run(usb_adapters=[])
        self.assertFalse(report["ok"])
        self.assertIn("usb.device", report["summary"]["failed_ids"])

    def test_multiple_usb_adapters_fail(self):
        report = self._run(usb_adapters=[{"usb_id": "0e8d:7961"}, {"usb_id": "0e8d:7961"}])
        self.assertFalse(report["ok"])
        self.assertEqual(_by_id(report)["usb.device"]["status"], "fail")

    def test_pyusb_missing_fails(self):
        report = self._run(pyusb_ok=False)
        self.assertFalse(report["ok"])
        self.assertEqual(_by_id(report)["dep.pyusb"]["status"], "fail")

    def test_firmware_missing_fails(self):
        report = self._run(firmware_error=FirmwareError("firmware missing"))
        self.assertFalse(report["ok"])
        self.assertEqual(_by_id(report)["firmware.verify"]["status"], "fail")

    def test_no_usb_flag_skips_device(self):
        patches = self._patches()
        for p in patches:
            p.start()
        try:
            report = doctor.collect_doctor_report(
                host=TARGET_HOST, config=FAKE_CONFIG, include_usb=False
            )
        finally:
            for p in reversed(patches):
                p.stop()
        checks = _by_id(report)
        self.assertEqual(checks["usb.device"]["status"], "skip")
        self.assertEqual(checks["usb.device"]["required"], False)
        self.assertTrue(report["ok"])

    def test_render_text_ready_and_not_ready(self):
        ready = self._run()
        text = doctor.render_text(ready)
        self.assertIn("READY", text)
        self.assertIn("hardware_verified=false", text)
        broken = self._run(usb_adapters=[])
        self.assertIn("NOT READY", doctor.render_text(broken))

    def test_real_windows_host_not_ready(self):
        report = doctor.collect_doctor_report(host=WINDOWS_HOST, include_usb=False)
        self.assertFalse(report["ok"])
        self.assertFalse(report["hardware_verified"])
        self.assertIn("host.macos", report["summary"]["failed_ids"])


if __name__ == "__main__":
    unittest.main()
