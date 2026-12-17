"""Additional protocol tests for the refactored parsing layer."""

from __future__ import annotations

import struct
import unittest

from mmcd.protocol import evidence, frames, ieee80211, radiotap, relay_core

BSSID = "08:68:8d:91:8e:c4"
CLIENT = "0a:5a:ed:c5:a9:20"
BCAST = "ff:ff:ff:ff:ff:ff"


def m(text: str) -> bytes:
    return bytes(int(part, 16) for part in text.split(":"))


def hdr(fc: int, a1: str, a2: str, a3: str) -> bytes:
    return struct.pack("<HH", fc, 0) + m(a1) + m(a2) + m(a3) + struct.pack("<H", 0)


def llc(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return b"\xaa\xaa\x03\x00\x00\x00" + struct.pack(">H", ethertype) + payload


def ip4_udp(ttl: int, sport: int, dport: int) -> bytes:
    udp = struct.pack(">HHHH", sport, dport, 8, 0)
    return struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, ttl, 17, 0,
        b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02",
    ) + udp


class TestMgmtMeta(unittest.TestCase):
    def test_beacon_ssid_and_ds_channel(self):
        frame = frames.beacon("REFACTOR-NET", m(BSSID), channel=36)
        meta = ieee80211.parse_mgmt_meta(frame)
        self.assertEqual(meta["ssid"], "REFACTOR-NET")
        self.assertEqual(meta["channel"], 36)

    def test_hidden_ssid(self):
        frame = frames.beacon("", m(BSSID), channel=36)
        self.assertEqual(ieee80211.parse_mgmt_meta(frame)["ssid"], "<hidden>")

    def test_assoc_resp_aid(self):
        frame = frames.assoc_resp(m(BSSID), m(CLIENT), aid=42)
        meta = ieee80211.parse_mgmt_meta(frame)
        self.assertEqual(meta["aid"], 42)

    def test_assoc_req_ssid(self):
        frame = frames.assoc_req(m(BSSID), "REFACTOR-NET", src_mac=m(CLIENT))
        meta = ieee80211.parse_mgmt_meta(frame)
        self.assertEqual(meta["ssid"], "REFACTOR-NET")

    def test_non_mgmt_returns_empty(self):
        frame = hdr(0x0008, CLIENT, BSSID, BSSID) + b"\x00" * 8
        self.assertEqual(ieee80211.parse_mgmt_meta(frame), {})

    def test_beacon_is_not_a_capability_source(self):
        frame = frames.beacon("REFACTOR-NET", m(BSSID), channel=36)
        self.assertEqual(ieee80211.mgmt_caps(frame), {})


class TestEvidenceNonQos(unittest.TestCase):
    """Regression for the old parser skipping two payload bytes on non-QoS Data."""

    def test_uplink_non_qos_ipv4(self):
        payload = llc(ip4_udp(ttl=128, sport=5353, dport=137))
        frame = hdr(0x0008 | 0x0100, BSSID, CLIENT, BSSID) + payload
        items = evidence.frame_ip_evidence(frame)
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertTrue(item["uplink"])
        self.assertEqual(item["ttl"], 128)
        self.assertEqual(item["port"], 137)
        self.assertTrue(item["nbns"])
        self.assertGreaterEqual(evidence.windows_score(item), 6)

    def test_downlink_non_qos(self):
        payload = llc(ip4_udp(ttl=64, sport=443, dport=51000))
        frame = hdr(0x0008 | 0x0200, CLIENT, BSSID, BSSID) + payload
        items = evidence.frame_ip_evidence(frame)
        self.assertEqual(len(items), 1)
        self.assertFalse(items[0]["uplink"])
        self.assertEqual(items[0]["port"], 443)
        self.assertEqual(evidence.windows_score(items[0]), 0)


class TestRadiotapExtras(unittest.TestCase):
    def test_badfcs_flag(self):
        # present bit1 (Flags) at offset 8; BADFCS = 0x40.
        pkt = bytearray(struct.pack("<BBHI", 0, 0, 9, 1 << 1) + b"\x40")
        self.assertTrue(radiotap.radiotap_badfcs(bytes(pkt)))
        pkt[8] = 0
        self.assertFalse(radiotap.radiotap_badfcs(bytes(pkt)))

    def test_strip_radiotap(self):
        sample = bytes.fromhex("00001c002a002000" "00851640" "01c3" + "00" * 14)
        frame = b"\x80\x00" + b"\x00" * 22
        self.assertEqual(radiotap.strip_radiotap(sample + frame), frame)


class TestRelayCoreSmoke(unittest.TestCase):
    def test_deauth_classification(self):
        frame = frames.deauth(m(BSSID), m(CLIENT), reason=7)
        self.assertEqual(relay_core.classify_link_local(frame), "deauth")
        self.assertEqual(relay_core.seq_of(frame), 0)


if __name__ == "__main__":
    unittest.main()
