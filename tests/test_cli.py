"""CLI contract tests for unified mmcd commands."""

from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mmcd.cli import main as cli_main
from mmcd.protocol import frames
from mmcd.protocol.badframes import BadFrameWriter
from mmcd.protocol.pcap import iter_pcap

BSSID = "08:68:8d:91:8e:c4"
CLIENT = "0a:5a:ed:c5:a9:20"
TARGET = "ac:3d:cb:5d:d7:25"


def m(text: str) -> bytes:
    return bytes(int(part, 16) for part in text.split(":"))


def hdr(fc: int, a1: bytes, a2: bytes, a3: bytes, seq: int = 0) -> bytes:
    return struct.pack("<HH", fc, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xFFF) << 4)


def rt_packet(frame: bytes, rssi: int = -44, freq: int = 5180) -> bytes:
    body = bytes([0]) + b"\x00" + struct.pack("<HH", freq, 0x0100) + bytes([rssi & 0xFF])
    return struct.pack("<BBHI", 0, 0, 8 + len(body), (1 << 1) | (1 << 3) | (1 << 5)) + body + frame


def write_pcap(path: str | os.PathLike, packets: list[bytes], ts0: float = 1731928000.0) -> None:
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        for index, packet in enumerate(packets):
            ts = ts0 + index * 0.01
            fh.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(packet), len(packet)))
            fh.write(packet)


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli_main.main(argv)
        except SystemExit as exc:
            rc = exc.code
    return rc, out.getvalue(), err.getvalue()


class TestCliBasics(unittest.TestCase):
    def test_version(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                cli_main.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("mmcd 0.4.0", out.getvalue())

    def test_help_lists_commands(self):
        rc, out, _err = run_cli(["--help"])
        self.assertEqual(rc, 0)
        for command in ("scan", "hop", "doctor", "selftest", "a0"):
            self.assertIn(command, out)

    def test_unknown_command_exits_two(self):
        rc, _out, err = run_cli(["does-not-exist"])
        self.assertEqual(rc, 2)
        self.assertTrue(err)


class TestScanCli(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mmcd-cli-"))
        self.pcap = self.tmp / "scan.pcap"
        beacon = frames.beacon("CLI-TEST", m(BSSID), channel=36)
        downlink = hdr(0x0008 | 0x0200, m(CLIENT), m(BSSID), m(BSSID)) + b"\x00\x01\x02"
        packets = [rt_packet(beacon, freq=5180)]
        packets += [rt_packet(downlink, freq=5180) for _ in range(4)]
        write_pcap(self.pcap, packets)

    def test_scan_pcap_json_and_out(self):
        out_path = self.tmp / "report.json"
        rc, out, err = run_cli(
            ["scan", "--pcap", str(self.pcap), "--channel", "36", "--out", str(out_path)]
        )
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertEqual(report["meta"]["channel"], 36)
        self.assertEqual(report["aps"][0]["ssid"], "CLI-TEST")
        self.assertEqual([c["mac"] for c in report["clients"]], [CLIENT])
        self.assertIn("written", err)
        self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), report)

    def test_scan_missing_pcap_returns_two(self):
        rc, out, err = run_cli(["scan", "--pcap", str(self.tmp / "missing.pcap")])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("mmcd scan", err)

    def test_scan_rejects_24ghz_wide_before_opening_device(self):
        with mock.patch("mmcd.radio.device.open_probe") as open_probe:
            rc, out, err = run_cli(
                ["scan", "--band", "2.4GHz", "--width", "40", "--duration", "1"]
            )
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("2.4GHz", err)
        open_probe.assert_not_called()

    def test_scan_fcs_err_saves_default_bad_file(self):
        bad_src = self.tmp / "badonly.pcap"
        bad_frame = frames.deauth(m(BSSID), m(CLIENT), reason=7)
        with BadFrameWriter(bad_src, band="2.4GHz") as writer:
            writer.write(bad_frame, {"rssi": -50, "channel": 6, "ts": 1731928000.0})
        out_json = self.tmp / "fcs.json"
        rc, out, err = run_cli(
            [
                "scan", "--pcap", str(bad_src), "--channel", "6", "--band", "2.4GHz",
                "--fcs-err", "--out", str(out_json),
            ]
        )
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertEqual(report["meta"]["total_frames"], 1)
        self.assertEqual(report["meta"]["fcs_err_frames"], 1)
        self.assertEqual(report["clients"], [])
        bad_path = self.tmp / "fcs.bad"
        self.assertTrue(bad_path.is_file())
        self.assertIn("bad frames saved:", err)
        saved = list(iter_pcap(str(bad_path), fcs_errors=True))
        self.assertEqual([frame for frame, _meta in saved], [bad_frame])
        self.assertTrue(saved[0][1]["fcs_err"])

    def test_scan_live_bad_out_requires_fcs_err(self):
        with mock.patch("mmcd.radio.device.open_probe") as open_probe:
            rc, out, err = run_cli(
                ["scan", "--bad-out", str(self.tmp / "x.bad"), "--duration", "1"]
            )
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("--fcs-err", err)
        open_probe.assert_not_called()


class TestHopCli(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mmcd-cli-hop-"))
        self.p36 = self.tmp / "c36.pcap"
        self.p149 = self.tmp / "c149.pcap"
        self.p6 = self.tmp / "c6.pcap"
        target = m(TARGET)
        ap = m(BSSID)
        hits = [hdr(0x0008 | 0x0200, target, ap, ap, seq=i) for i in range(12)]
        write_pcap(self.p36, [rt_packet(frame, freq=5180) for frame in hits])
        write_pcap(self.p149, [rt_packet(frames.beacon("X", ap, channel=149), freq=5745)])
        ap6 = frames.beacon("SIX", m(BSSID), channel=6)
        client6 = m(CLIENT)
        down = hdr(0x0008 | 0x0200, client6, ap, ap) + b"\x00\x01\x02"
        write_pcap(
            self.p6,
            [rt_packet(ap6, freq=2437)]
            + [rt_packet(down, freq=2437) for _ in range(4)],
        )

    def test_hop_pcap_mac(self):
        rc, out, err = run_cli(
            ["hop", "--mac", TARGET, "--pcap", f"36:{self.p36},149:{self.p149}"]
        )
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertEqual(report["conclusion"]["most_likely_channel"], 36)
        self.assertEqual(report["conclusion"]["confidence"], "high")
        self.assertEqual(report["meta"]["rounds"], 1)

    def test_hop_requires_mode(self):
        rc, _out, err = run_cli(["hop"])
        self.assertEqual(rc, 2)
        self.assertIn("one of the arguments", err)

    def test_hop_bad_pcap_format(self):
        rc, out, err = run_cli(["hop", "--mac", TARGET, "--pcap", "bad"])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("mmcd hop", err)

    def test_hop_all_pcap_lists_devices(self):
        rc, out, err = run_cli(
            ["hop", "--all", "--pcap", f"6:{self.p6},149:{self.p149}"]
        )
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertEqual(report["meta"]["mode"], "all")
        self.assertEqual(report["meta"]["target"], "all")
        self.assertEqual(report["meta"]["bands"], ["2.4GHz", "5GHz"])
        self.assertEqual(report["meta"]["channels"], [6, 149])
        per = {item["channel"]: item for item in report["per_channel"]}
        self.assertEqual(per[6]["verdict"], "present")
        self.assertEqual(per[6]["aps"][0]["ssid"], "SIX")
        self.assertEqual(len(per[6]["clients"]), 1)
        self.assertEqual(per[149]["verdict"], "present")
        self.assertEqual(report["summary"]["channels_present"], 2)
        self.assertEqual(report["summary"]["aps"], 2)
        self.assertEqual(report["summary"]["clients"], 1)
        self.assertEqual(report["summary"]["frames"], 6)
        self.assertEqual(report["devices"]["aps"][0]["band"], "2.4GHz")
        self.assertEqual(report["devices"]["clients"][0]["channel"], 6)
        self.assertEqual(len(report["present_channels"]), 2)

    def test_hop_all_band_selection_pcap(self):
        rc, out, err = run_cli(
            ["hop", "--all", "--band", "2.4GHz", "--pcap", f"6:{self.p6}"]
        )
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertEqual(report["meta"]["bands"], ["2.4GHz"])
        self.assertEqual(report["meta"]["channels"], [6])
        self.assertEqual(report["meta"]["channels_by_band"], {"2.4GHz": [6]})
        self.assertEqual(report["per_channel"][0]["band"], "2.4GHz")

    def test_hop_all_rejects_channel_outside_selected_band(self):
        rc, out, err = run_cli(
            ["hop", "--all", "--band", "2.4GHz", "--pcap", f"149:{self.p149}"]
        )
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("不属于所选频段", err)

    def test_hop_all_live_defaults_to_full_bands(self):
        with (
            mock.patch("mmcd.cli.hop.bandscan.scan_live", return_value=[]) as scan,
            mock.patch("mmcd.cli.hop.build_config", return_value=None),
        ):
            rc, out, err = run_cli(
                ["hop", "--all", "--dwell", "0.5", "--rounds", "2"]
            )
        self.assertEqual(rc, 0, err)
        call = scan.call_args
        channels_by_band = call.args[0]
        self.assertEqual(list(channels_by_band), ["2.4GHz", "5GHz"])
        self.assertEqual(channels_by_band["2.4GHz"], list(range(1, 15)))
        self.assertEqual(len(channels_by_band["5GHz"]), 28)
        self.assertEqual(call.args[2], 2)
        self.assertEqual(call.args[1], 0.5)
        self.assertIsNone(call.kwargs["config"])
        report = json.loads(out)
        self.assertEqual(report["summary"]["channels_scanned"], 0)
        self.assertEqual(report["meta"]["rounds"], 2)

    def test_hop_all_live_band_and_channel_subset(self):
        with (
            mock.patch("mmcd.cli.hop.bandscan.scan_live", return_value=[]) as scan,
            mock.patch("mmcd.cli.hop.build_config", return_value=None),
        ):
            rc, out, err = run_cli(
                ["hop", "--all", "--band", "2.4GHz", "--channels", "11,6", "--dwell", "0.2"]
            )
        self.assertEqual(rc, 0, err)
        channels_by_band = scan.call_args.args[0]
        self.assertEqual(channels_by_band, {"2.4GHz": [6, 11]})
        self.assertEqual(scan.call_args.args[2], 1)
        report = json.loads(out)
        self.assertEqual(report["meta"]["bands"], ["2.4GHz"])
        self.assertEqual(report["meta"]["channels"], [6, 11])

    def test_hop_band_all_rejected_for_target_modes(self):
        rc, out, err = run_cli(["hop", "--mac", TARGET, "--band", "all"])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("仅用于 --all", err)


class TestDoctorCli(unittest.TestCase):
    def _report(self, ok: bool) -> dict:
        return {
            "tool": "mmcd-doctor",
            "version": "0.4.0",
            "hardware_verified": False,
            "target": {
                "device": "MacBook Air M1",
                "device_model": "MacBookAir10,1",
                "macos_min": "14.5",
                "python_min": "3.15",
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
                    "actual": "14.5",
                    "detail": "ok" if ok else "bad",
                }
            ],
            "ok": ok,
            "summary": {
                "passed": 1 if ok else 0,
                "failed": 0 if ok else 1,
                "warnings": 0,
                "skipped": 0,
                "failed_ids": [] if ok else ["host.macos"],
                "ready": ok,
            },
        }

    def test_doctor_json_success(self):
        with mock.patch("mmcd.cli.doctor.collect_doctor_report", return_value=self._report(True)):
            rc, out, err = run_cli(["doctor", "--json"])
        self.assertEqual(rc, 0, err)
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertFalse(report["hardware_verified"])

    def test_doctor_json_not_ready_exit_one(self):
        with mock.patch("mmcd.cli.doctor.collect_doctor_report", return_value=self._report(False)):
            rc, out, _err = run_cli(["doctor", "--json"])
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["ok"])

    def test_doctor_text_and_out(self):
        out_path = Path(tempfile.mkdtemp(prefix="mmcd-cli-doc-")) / "doctor.json"
        with mock.patch("mmcd.cli.doctor.collect_doctor_report", return_value=self._report(True)):
            rc, out, err = run_cli(["doctor", "--out", str(out_path)])
        self.assertEqual(rc, 0, err)
        self.assertIn("READY", out)
        self.assertIn("hardware_verified=false", out)
        self.assertTrue(json.loads(out_path.read_text(encoding="utf-8"))["ok"])
        self.assertIn("written", err)


if __name__ == "__main__":
    unittest.main()
