"""Tests for the ``*.bad`` FCS-error frame writer (radiotap pcap)."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from mmcd.protocol import frames, radiotap
from mmcd.protocol.badframes import BadFrameWriter, build_bad_radiotap
from mmcd.protocol.pcap import iter_pcap
from mmcd.recon import scanner

BSSID = bytes.fromhex("02005e100002")
CLIENT = bytes.fromhex("02005e100003")


def _write_pcap(path, packets, ts0=1731928000.0):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        for index, packet in enumerate(packets):
            ts = ts0 + index * 0.01
            fh.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(packet), len(packet)))
            fh.write(packet)


def _good_packet(frame, rssi=-45, freq=2437):
    body = bytes([0]) + b"\x00" + struct.pack("<HH", freq, 0x0100) + bytes([rssi & 0xFF])
    return struct.pack("<BBHI", 0, 0, 8 + len(body), (1 << 1) | (1 << 3) | (1 << 5)) + body + frame


class TestChannelMapping(unittest.TestCase):
    def test_round_trip_targets(self):
        self.assertEqual(radiotap.channel_to_freq(6, "2.4GHz"), 2437)
        self.assertEqual(radiotap.channel_to_freq(14, "2.4GHz"), 2484)
        self.assertEqual(radiotap.channel_to_freq(149, "5GHz"), 5745)
        self.assertEqual(radiotap.channel_to_freq(157, "5GHz"), 5785)
        self.assertEqual(radiotap.channel_to_freq(6), 2437)
        self.assertEqual(radiotap.channel_to_freq(149), 5745)
        self.assertEqual(radiotap.channel_to_freq(0), None)
        self.assertEqual(radiotap.channel_to_freq(None), None)


class TestBadRadiotap(unittest.TestCase):
    def test_header_parses_as_badfcs_with_rssi_and_channel(self):
        header = build_bad_radiotap(-61, 6, "2.4GHz")
        self.assertEqual(len(header), 15)
        packet = header + frames.deauth(BSSID, CLIENT, reason=7)
        rssi, channel, it_len = radiotap.parse_radiotap(packet)
        self.assertEqual((rssi, channel, it_len), (-61, 6, 15))
        self.assertTrue(radiotap.radiotap_badfcs(packet))

    def test_5ghz_channel(self):
        header = build_bad_radiotap(-50, 149, "5GHz")
        packet = header + frames.deauth(BSSID, CLIENT, reason=7)
        self.assertEqual(radiotap.parse_radiotap(packet)[:2], (-50, 149))
        self.assertTrue(radiotap.radiotap_badfcs(packet))


class TestBadFrameWriter(unittest.TestCase):
    def test_roundtrip_only_bad_frames(self):
        tmp = Path(tempfile.mkdtemp(prefix="mmcd-bad-"))
        path = tmp / "cap.bad"
        f1 = frames.deauth(BSSID, CLIENT, reason=7)
        f2 = frames.disassoc(BSSID, CLIENT, reason=8)
        with BadFrameWriter(path) as writer:
            writer.write(f1, {"rssi": -44, "channel": 6, "ts": 1731928000.25})
            writer.write(f2, {"rssi": -52, "channel": 149, "ts": 1731928001.5})
        self.assertEqual(writer.count, 2)

        bad = list(iter_pcap(str(path), fcs_errors=True))
        self.assertEqual([frame for frame, _meta in bad], [f1, f2])
        self.assertTrue(all(meta["fcs_err"] for _frame, meta in bad))
        self.assertEqual([meta["rssi"] for _frame, meta in bad], [-44, -52])
        self.assertEqual([meta["channel"] for _frame, meta in bad], [6, 149])
        self.assertEqual([meta["ts"] for _frame, meta in bad], [1731928000.25, 1731928001.5])

        # The same file obeys the default drop policy.
        self.assertEqual(list(iter_pcap(str(path))), [])

    def test_empty_writer_is_valid_empty_pcap(self):
        tmp = Path(tempfile.mkdtemp(prefix="mmcd-bad-empty-"))
        path = tmp / "empty.bad"
        with BadFrameWriter(path, band="5GHz"):
            pass
        self.assertEqual(list(iter_pcap(str(path), fcs_errors=True)), [])


class TestScanWithBadOutput(unittest.TestCase):
    def test_scan_pcap_saves_bad_frames_without_polluting_clients(self):
        tmp = Path(tempfile.mkdtemp(prefix="mmcd-bad-scan-"))
        good_frame = frames.beacon("BAD-TEST", BSSID, channel=6)
        bad_frame = frames.deauth(BSSID, CLIENT, reason=7)
        bad_packet = build_bad_radiotap(-50, 6, "2.4GHz") + bad_frame
        src = tmp / "mixed.pcap"
        _write_pcap(src, [_good_packet(good_frame), bad_packet])
        bad_out = tmp / "mixed.bad"

        report = scanner.scan_pcap(
            str(src), channel=6, band="2.4GHz", width=20, bad_out=str(bad_out)
        )
        self.assertEqual(report["meta"]["total_frames"], 2)
        self.assertEqual(report["meta"]["fcs_err_frames"], 1)
        self.assertEqual(len(report["aps"]), 1)
        self.assertEqual(report["clients"], [])

        saved = list(iter_pcap(str(bad_out), fcs_errors=True))
        self.assertEqual([frame for frame, _meta in saved], [bad_frame])
        self.assertTrue(saved[0][1]["fcs_err"])
        self.assertEqual(saved[0][1]["channel"], 6)
        self.assertEqual(saved[0][1]["rssi"], -50)


if __name__ == "__main__":
    unittest.main()
