"""Tests for full-band hopping device discovery (``mmcd hop --all``)."""

from __future__ import annotations

import os
import struct
import tempfile
import unittest
from pathlib import Path

from mmcd.protocol import frames
from mmcd.recon import bandscan

BSSID_24 = bytes.fromhex("08688d918ec4")
CLIENT_24 = bytes.fromhex("0a5aedc5a920")
BSSID_5 = bytes.fromhex("58b38f8d9380")
CLIENT_5 = bytes.fromhex("2689cf3cac26")


def _hdr(fc, a1, a2, a3, seq=0):
    return (
        struct.pack("<HH", fc, 0)
        + a1
        + a2
        + a3
        + struct.pack("<H", (seq & 0xFFF) << 4)
    )


def _rt(frame, rssi=-45, freq=2437):
    body = bytes([0]) + b"\x00" + struct.pack("<HH", freq, 0x0100) + bytes([rssi & 0xFF])
    return struct.pack("<BBHI", 0, 0, 8 + len(body), (1 << 1) | (1 << 3) | (1 << 5)) + body + frame


def _write_pcap(path, packets, ts0=1731928000.0):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        for index, packet in enumerate(packets):
            ts = ts0 + index * 0.01
            fh.write(
                struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(packet), len(packet))
            )
            fh.write(packet)


def _downlink(client, bssid, seq=0):
    return _hdr(0x0008 | 0x0200, client, bssid, bssid, seq=seq) + b"\x00\x01\x02"


class TestBandChannels(unittest.TestCase):
    def test_full_band_channel_tables(self):
        self.assertEqual(bandscan.channels_for_band("2.4GHz"), tuple(range(1, 15)))
        five = bandscan.channels_for_band("5GHz")
        self.assertEqual(len(five), 28)
        for ch in (36, 48, 52, 64, 100, 144, 149, 165, 177):
            self.assertIn(ch, five)
        self.assertEqual(bandscan.channel_band(6), "2.4GHz")
        self.assertEqual(bandscan.channel_band(14), "2.4GHz")
        self.assertEqual(bandscan.channel_band(149), "5GHz")
        self.assertIsNone(bandscan.channel_band(35))
        self.assertIsNone(bandscan.channel_band(178))

    def test_unknown_band_rejected(self):
        with self.assertRaisesRegex(ValueError, "频段"):
            bandscan.channels_for_band("6GHz")


class TestBandScanPcap(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mmcd-bandscan-"))
        self.p24 = self.tmp / "ch6.pcap"
        self.p5 = self.tmp / "ch149.pcap"
        ap24 = frames.beacon("BAND-24", BSSID_24, channel=6)
        packets = [_rt(ap24, freq=2437)]
        packets += [_rt(_downlink(CLIENT_24, BSSID_24, seq=i), freq=2437) for i in range(4)]
        _write_pcap(self.p24, packets)
        ap5 = frames.beacon("BAND-5", BSSID_5, channel=149)
        _write_pcap(self.p5, [_rt(ap5, freq=5745)])

    def test_offline_report_lists_devices_and_present_channels(self):
        hop_log = []
        entries = bandscan.scan_pcap({6: str(self.p24), 149: str(self.p5)}, hop_log)
        report = bandscan.build_report(
            entries, ["2.4GHz", "5GHz"], [6, 149], 1, 0.0, hop_log
        )
        self.assertEqual(report["meta"]["mode"], "all")
        self.assertEqual(report["meta"]["bands"], ["2.4GHz", "5GHz"])
        self.assertEqual(report["meta"]["target"], "all")
        self.assertEqual(report["meta"]["channels"], [6, 149])
        self.assertEqual(report["meta"]["channels_by_band"], {"2.4GHz": [6], "5GHz": [149]})

        per = {item["channel"]: item for item in report["per_channel"]}
        self.assertEqual(set(per), {6, 149})
        self.assertEqual(per[6]["band"], "2.4GHz")
        self.assertEqual(per[6]["verdict"], "present")
        self.assertEqual(len(per[6]["aps"]), 1)
        self.assertEqual(per[6]["aps"][0]["ssid"], "BAND-24")
        self.assertEqual(len(per[6]["clients"]), 1)
        self.assertEqual(per[6]["clients"][0]["mac"], ":".join(f"{b:02x}" for b in CLIENT_24))
        self.assertEqual(per[149]["band"], "5GHz")
        self.assertEqual(per[149]["verdict"], "present")
        self.assertEqual(len(per[149]["aps"]), 1)
        self.assertEqual(per[149]["aps"][0]["ssid"], "BAND-5")

        self.assertEqual(report["summary"]["channels_scanned"], 2)
        self.assertEqual(report["summary"]["channels_present"], 2)
        self.assertEqual(report["summary"]["channels_absent"], 0)
        self.assertEqual(report["summary"]["aps"], 2)
        self.assertEqual(report["summary"]["clients"], 1)
        self.assertEqual(len(report["present_channels"]), 2)
        self.assertEqual(report["conclusion"]["most_likely_channel"], None)
        self.assertIn("全频带设备扫描", report["conclusion"]["note"])
        self.assertEqual([item["event"] for item in hop_log], ["replay", "replay"])

    def test_empty_channel_is_absent_not_error(self):
        empty = self.tmp / "empty.pcap"
        _write_pcap(empty, [])
        hop_log = []
        entries = bandscan.scan_pcap({36: str(empty)}, hop_log)
        report = bandscan.build_report(entries, ["5GHz"], [36], 1, 0.0, hop_log)
        self.assertEqual(report["per_channel"][0]["verdict"], "absent")
        self.assertEqual(report["summary"]["channels_absent"], 1)
        self.assertEqual(report["devices"], {"aps": [], "clients": [], "relay_only": []})

    def test_unknown_channel_rejected(self):
        with self.assertRaisesRegex(ValueError, "信道"):
            bandscan.scan_pcap({999: str(self.p24)}, [])

    def test_observed_channel_is_not_overridden_by_beacon_channel(self):
        # A beacon advertising channel 6 observed while dwelling on channel 5
        # must keep the observed dwell channel in ``channel``.
        ap = frames.beacon("ADJ", BSSID_24, channel=6)
        pcap = self.tmp / "adj.pcap"
        _write_pcap(pcap, [_rt(ap, freq=2437)])
        entries = bandscan.scan_pcap({5: str(pcap)}, [])
        report = bandscan.build_report(entries, ["2.4GHz"], [5], 1, 0.0, [])
        ap_out = report["devices"]["aps"][0]
        self.assertEqual(ap_out["channel"], 5)
        self.assertEqual(ap_out["observed_channel"], 5)
        self.assertEqual(ap_out["reported_channel"], 6)


if __name__ == "__main__":
    unittest.main()
