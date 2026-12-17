#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""无硬件单元测试：radiotap、802.11 解析与证据、pcap 回放、chanscan、hopsearch。

运行：``python -m unittest tests.test_probe``（纯标准库 unittest，Windows/macOS 均可）
"""

import json
import os
import struct
import tempfile
import unittest

from mmcd.protocol import evidence
from mmcd.protocol import ieee80211 as ie
from mmcd.protocol import pcap as pcap_io
from mmcd.protocol import radiotap as rt
from mmcd.protocol import relay_core as rc
from mmcd.radio import device as live
from mmcd.recon import hop as hopsearch
from mmcd.recon import scanner as chanscan


# ---------------------------------------------------------------------------
# 帧构造辅助
# ---------------------------------------------------------------------------


def hdr(fc, a1, a2, a3, seq=0):
    return struct.pack("<HH", fc, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xFFF) << 4)


def M(mac):  # "ac:3d:cb:5d:d7:25" -> bytes
    return bytes(int(x, 16) for x in mac.split(":"))


FC_DATA = 0x0008          # Data, subtype 0
FC_QOS_DATA = 0x0088      # QoS Data, subtype 8
FC_BEACON = 0x0080
FC_ASSOC_RESP = 0x0010
TODS = 1 << 8
FROMDS = 1 << 9


def ip4_udp(ttl=128, sport=137, dport=137, payload=b"\x00" * 8):
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    ih = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0, 0, ttl, 17, 0,
                     b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    return ih + udp


def llc(payload, ethertype=0x0800):
    return b"\xaa\xaa\x03\x00\x00\x00" + struct.pack(">H", ethertype) + payload


def amsdu_sub(da, sa, msdu):
    # A-MSDU 子帧 Length 字段是网络字节序（大端）——验收缺陷 #1 回归锁定
    sub = da + sa + struct.pack(">H", len(msdu)) + msdu
    return sub + b"\x00" * ((4 - len(sub) % 4) % 4)


# ---------------------------------------------------------------------------
# 阶段 1：单元测试
# ---------------------------------------------------------------------------


class TestParseRadiotap(unittest.TestCase):
    def test_task_sample(self):
        """任务书固定样本 → RSSI = −61。"""
        sample = bytes.fromhex("00001c002a002000" "00851640" "01c3" + "00" * 14)
        rssi, ch, ln = rt.parse_radiotap(sample)
        self.assertEqual(rssi, -61)
        self.assertEqual(ch, 153)
        self.assertEqual(ln, 28)

    def test_aligned_layout(self):
        """驱动 sniff_to_pcap.py 的对齐布局：flags@8 pad@9 channel@10 signal@14。"""
        body = bytes([0])
        body += b"\x00"                       # pad to 2
        body += struct.pack("<HH", 5785, 0x0100)  # ch157, 5GHz OFDM
        body += bytes([0xc3])                 # -61
        pkt = struct.pack("<BBHI", 0, 0, 8 + len(body), (1 << 1) | (1 << 3) | (1 << 5)) + body
        rssi, ch, ln = rt.parse_radiotap(pkt)
        self.assertEqual(rssi, -61)
        self.assertEqual(ch, 157)
        self.assertEqual(ln, len(pkt))

    def test_short(self):
        self.assertEqual(rt.parse_radiotap(b"\x00" * 4), (None, None, 0))


class TestScaffold(unittest.TestCase):
    def test_scaffold(self):
        f = hdr(FC_DATA, M("aa:aa:aa:aa:aa:aa"), M("aa:aa:aa:aa:aa:aa"),
                M("aa:aa:aa:aa:aa:aa")) + b"\x00" * 10
        self.assertTrue(ie.is_scaffold(f))

    def test_normal(self):
        f = hdr(FC_DATA, M("0a:5a:ed:c5:a9:20"), M("08:68:8d:91:8e:c4"),
                M("08:68:8d:91:8e:c4")) + b"\x01\x02\x03"
        self.assertFalse(ie.is_scaffold(f))


class TestAddrRoles(unittest.TestCase):
    def test_downlink(self):
        f = hdr(FC_DATA | FROMDS, M("0a:5a:ed:c5:a9:20"), M("08:68:8d:91:8e:c4"),
                M("08:68:8d:91:8e:c4"))
        ta, ra, a3 = ie.addr_roles(f)
        self.assertEqual(ta, "08:68:8d:91:8e:c4")   # AP
        self.assertEqual(ra, "0a:5a:ed:c5:a9:20")   # client
        self.assertIsNotNone(a3)

    def test_uplink(self):
        f = hdr(FC_DATA | TODS, M("08:68:8d:91:8e:c4"), M("0a:5a:ed:c5:a9:20"),
                M("08:68:8d:91:8e:c4"))
        ta, ra, a3 = ie.addr_roles(f)
        self.assertEqual(ta, "0a:5a:ed:c5:a9:20")
        self.assertEqual(ra, "08:68:8d:91:8e:c4")


class TestSplitAmsdu(unittest.TestCase):
    def test_three_subframes(self):
        subs = [
            amsdu_sub(M("0a:5a:ed:c5:a9:20"), M("08:68:8d:91:8e:c4"), llc(ip4_udp())),
            amsdu_sub(M("0a:5a:ed:c5:a9:20"), M("08:68:8d:91:8e:c4"), llc(ip4_udp(ttl=64))),
            amsdu_sub(M("0a:5a:ed:c5:a9:20"), M("08:68:8d:91:8e:c4"), llc(ip4_udp(ttl=255))),
        ]
        qos = struct.pack("<H", 0x0080 | 6)   # A-MSDU present + TID 6
        f = hdr(FC_QOS_DATA | FROMDS, M("0a:5a:ed:c5:a9:20"),
                M("08:68:8d:91:8e:c4"), M("08:68:8d:91:8e:c4")) + qos + b"".join(subs)
        self.assertTrue(ie.is_amsdu(f))
        out = ie.split_amsdu(f)
        self.assertEqual(len(out), 3)
        # 验收缺陷 #1 回归：子帧含 14B DA/SA/LEN 头，IP 证据必须逐子帧解出
        evs = evidence.frame_ip_evidence(f)
        self.assertEqual(len(evs), 3)
        self.assertEqual(sorted(e["ttl"] for e in evs), [64, 128, 255])

    def test_real_shape_len(self):
        """验收意见给的实测形状：LEN 大端 0x0594=1428。"""
        msdu = llc(b"\x45" + b"\x00" * 1419)
        sub = amsdu_sub(M("6e:7e:e3:17:02:af"), M("00:00:5e:00:01:11"), msdu)
        self.assertEqual(struct.unpack_from(">H", sub, 12)[0], len(msdu))

    def test_non_amsdu_passthrough(self):
        f = hdr(FC_DATA, M("0a:5a:ed:c5:a9:20"), M("08:68:8d:91:8e:c4"),
                M("08:68:8d:91:8e:c4")) + b"\x01"
        self.assertEqual(ie.split_amsdu(f), [f])


class TestWindowsEvidence(unittest.TestCase):
    def test_ttl128_alone_not_windows(self):
        self.assertEqual(evidence.windows_score({"ttl": 128, "uplink": True}), 3)   # <4

    def test_downlink_server_ttl_gated(self):
        """验收缺陷 #2：下行 TTL=128 是 Windows 服务器的，不得计分。"""
        self.assertEqual(evidence.windows_score({"ttl": 128, "uplink": False}), 0)
        ev = evidence.frame_ip_evidence(
            hdr(FC_QOS_DATA | FROMDS, M("0a:5a:ed:c5:a9:20"), M("08:68:8d:91:8e:c4"),
                M("08:68:8d:91:8e:c4")) + struct.pack("<H", 0)
            + llc(ip4_udp(ttl=128, sport=80, dport=51000))
        )
        self.assertEqual(ev[0]["ttl"], 128)
        self.assertEqual(evidence.windows_score(ev[0]), 0)

    def test_ttl128_plus_nbns(self):
        # 上行：客户端 -> NBNS 137
        ev = evidence.frame_ip_evidence(
            hdr(FC_QOS_DATA | TODS, M("08:68:8d:91:8e:c4"), M("0a:5a:ed:c5:a9:20"),
                M("08:68:8d:91:8e:c4")) + struct.pack("<H", 0)
            + llc(ip4_udp(ttl=128, sport=5353, dport=137))
        )
        self.assertTrue(ev)
        self.assertGreaterEqual(evidence.windows_score(ev[0]), 6)

    def test_downlink_server_port_direction(self):
        """陷阱 #4：下行的服务端口是 sport（443），不是 min(sport,dport)。"""
        ev = evidence.frame_ip_evidence(
            hdr(FC_QOS_DATA | FROMDS, M("0a:5a:ed:c5:a9:20"), M("08:68:8d:91:8e:c4"),
                M("08:68:8d:91:8e:c4")) + struct.pack("<H", 0)
            + llc(ip4_udp(ttl=64, sport=443, dport=51000, payload=b"\x00" * 8))
        )
        self.assertEqual(ev[0]["port"], 443)
        self.assertEqual(ev[0]["uplink"], False)

    def test_ipv6_hop_limit(self):
        """陷阱 #3：IPv6 Hop Limit = 128 也计 3 分。"""
        udp = struct.pack(">HHHH", 5353, 137, 8, 0)
        v6 = struct.pack(">IHBB16s16s", 0x60000000, 0, 17, 128,
                         b"\x20\x01" + b"\x00" * 14, b"\x20\x01" + b"\x00" * 14) + udp
        ev = evidence.frame_ip_evidence(
            hdr(FC_QOS_DATA | TODS, M("08:68:8d:91:8e:c4"), M("0a:5a:ed:c5:a9:20"),
                M("08:68:8d:91:8e:c4")) + struct.pack("<H", 0)
            + llc(v6, ethertype=0x86DD)
        )
        self.assertEqual(ev[0]["ttl"], 128)
        self.assertEqual(evidence.windows_score(ev[0]), 6)   # TTL128 + NBNS

    def test_ms_dns(self):
        q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" \
            b"\x0c\x6d\x73\x66\x74\x6e\x63\x73\x69\x03\x63\x6f\x6d\x00\x00\x01\x00\x01"
        ev = evidence.frame_ip_evidence(
            hdr(FC_QOS_DATA | TODS, M("08:68:8d:91:8e:c4"), M("0a:5a:ed:c5:a9:20"),
                M("08:68:8d:91:8e:c4")) + struct.pack("<H", 0)
            + llc(ip4_udp(ttl=128, sport=49152, dport=53, payload=q))
        )
        self.assertTrue(ev[0]["ms_dns"])
        self.assertGreaterEqual(evidence.windows_score(ev[0]), 6)

    def test_macos_ttl_not_windows(self):
        """macOS 查微软域名也常见：TTL=64 单独不得判 Windows。"""
        ev = evidence.frame_ip_evidence(
            hdr(FC_QOS_DATA | TODS, M("08:68:8d:91:8e:c4"), M("0a:5a:ed:c5:a9:20"),
                M("08:68:8d:91:8e:c4")) + struct.pack("<H", 0)
            + llc(ip4_udp(ttl=64, sport=49152, dport=443))
        )
        self.assertEqual(evidence.windows_score(ev[0]), 0)


# ---------------------------------------------------------------------------
# 离线回放：合成 pcap -> chanscan / hopsearch
# ---------------------------------------------------------------------------


def rt_packet(frame, rssi=-44, freq=5745):
    body = bytes([0]) + b"\x00" + struct.pack("<HH", freq, 0x0100) + bytes([rssi & 0xFF])
    hdrp = struct.pack("<BBHI", 0, 0, 8 + len(body), (1 << 1) | (1 << 3) | (1 << 5))
    return hdrp + body + frame


def write_pcap(path, packets, ts0=1731928000.0):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        for i, pkt in enumerate(packets):
            ts = ts0 + i * 0.01
            fh.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(pkt), len(pkt)))
            fh.write(pkt)


BSSID = "08:68:8d:91:8e:c4"
CLI = "0a:5a:ed:c5:a9:20"
CLI2 = "1a:5a:ed:c5:a9:21"
RELAY = "50:2b:73:a9:6c:d7"


def beacon(seq=0):
    body = struct.pack("<QHHH", 0, 100, 0x0411, seq)
    body += bytes([0, 5]) + b"probe"   # SSID（短名避免 IE 解析歧义）
    return hdr(FC_BEACON, b"\xff" * 6, M(BSSID), M(BSSID)) + body


def downlink(client, qos=False, payload=None, seq=0):
    fc = (FC_QOS_DATA if qos else FC_DATA) | FROMDS
    f = hdr(fc, M(client), M(BSSID), M(BSSID), seq)
    if qos:
        f += struct.pack("<H", 0x0080 | 6)
    if payload:
        f += payload
    return f


def uplink(client, qos=False, payload=None, seq=0):
    fc = (FC_QOS_DATA if qos else FC_DATA) | TODS
    f = hdr(fc, M(BSSID), M(client), M(BSSID), seq)
    if qos:
        f += struct.pack("<H", 6)
    if payload:
        f += payload
    return f


def relay_frame(dst=RELAY):
    """组播帧里 addr3 出现 RELAY（FromDS 下行组播）。"""
    return hdr(FC_DATA | FROMDS, b"\x01\x00\x5e\x00\x00\xfb", M(BSSID), M(dst)) + b"\x00\x01"


class TestReplayScan(unittest.TestCase):
    def setUp(self):
        self.chanscan = chanscan
        self.tmp = tempfile.mkdtemp()
        pkts = []
        for i in range(20):
            pkts.append(rt_packet(beacon(i), rssi=-43))
        for i in range(50):
            pkts.append(rt_packet(downlink(CLI, qos=True, seq=i % 4096), rssi=-44))
            pkts.append(rt_packet(downlink(CLI2, seq=i % 4096), rssi=-50))
        for i in range(10):
            pkts.append(rt_packet(uplink(CLI, qos=True, seq=i), rssi=-40))
        for i in range(17):
            pkts.append(rt_packet(relay_frame(), rssi=-60))
        self.path = os.path.join(self.tmp, "cap157.pcap")
        write_pcap(self.path, pkts)

    def test_scan_pcap(self):
        rep = self.chanscan.scan_pcap(self.path, channel=157)
        self.assertEqual(rep["meta"]["channel"], 157)
        self.assertEqual(len(rep["aps"]), 1)
        self.assertEqual(rep["aps"][0]["bssid"], BSSID)
        self.assertEqual(rep["aps"][0]["ssid"], "probe")
        self.assertEqual(rep["aps"][0]["channel"], 149)
        macs = [c["mac"] for c in rep["clients"]]
        self.assertIn(CLI, macs)
        self.assertIn(CLI2, macs)
        cli = next(c for c in rep["clients"] if c["mac"] == CLI)
        self.assertIn("unicast_downlink", cli["association_proof"])
        self.assertEqual(cli["uplink_frames"], 10)
        self.assertEqual(cli["tid_set"], [6])
        # relay_only：只出现在 addr3、从未 TA/RA
        self.assertIn(RELAY, [r["mac"] for r in rep["relay_only"]])
        # 组播地址不得进 clients
        for c in rep["clients"]:
            self.assertFalse(ie.is_multicast(c["mac"]))

    def test_windows_client_detected(self):
        pkts = [rt_packet(downlink(CLI, qos=True, seq=i),
                          rssi=-44,
                          ) for i in range(3)]
        # Windows 证据走上行：TTL128 + NBNS
        win_payload = llc(ip4_udp(ttl=128, sport=5353, dport=137))
        pkts += [rt_packet(uplink(CLI, qos=True, payload=win_payload, seq=i), rssi=-44)
                 for i in range(3)]
        pkts += [rt_packet(downlink(CLI, qos=True, seq=100 + i), rssi=-44) for i in range(5)]
        p = os.path.join(self.tmp, "win.pcap")
        write_pcap(p, pkts)
        rep = chanscan.scan_pcap(p, channel=157)
        cli = rep["clients"][0]
        self.assertTrue(cli["is_windows"])
        self.assertIn(128, cli["ttl_set"])
        self.assertIn("UDP/137", cli["top_ports"])

    def test_macos_client_not_windows(self):
        payload = llc(ip4_udp(ttl=64, sport=49152, dport=443))
        pkts = [rt_packet(downlink(CLI, qos=True, seq=i), rssi=-44) for i in range(5)]
        pkts += [rt_packet(uplink(CLI, qos=True, payload=payload, seq=i), rssi=-44)
                 for i in range(3)]
        p = os.path.join(self.tmp, "mac.pcap")
        write_pcap(p, pkts)
        rep = chanscan.scan_pcap(p, channel=157)
        self.assertFalse(rep["clients"][0]["is_windows"])


class TestHopsearch(unittest.TestCase):
    def test_mac_hit_roles(self):
        f = downlink(CLI)          # a1=CLI -> ra
        self.assertEqual(hopsearch.mac_hit(f, CLI), "ra")
        self.assertEqual(hopsearch.mac_hit(f, BSSID), "ta")
        self.assertEqual(hopsearch.mac_hit(f, "de:ad:be:ef:00:01"), None)

    def test_conclude_present_and_absent(self):
        agg = {153: {"hits": 20, "rssis": [-58, -55], "roles": {"ra": 18, "ta": 2, "addr3": 0},
                     "first_s": 1.0, "last_s": 30.0, "win_scores": []},
               157: {"hits": 2, "rssis": [], "roles": {"ra": 0, "ta": 0, "addr3": 2},
                     "first_s": None, "last_s": None, "win_scores": []}}
        per, concl = hopsearch.conclude(agg, "ac:3d:cb:5d:d7:25", None)
        by = {e["channel"]: e for e in per}
        self.assertEqual(by[153]["verdict"], "present")
        self.assertEqual(by[157]["verdict"], "relay_only")
        self.assertEqual(concl["most_likely_channel"], 153)
        # 完全不在场
        agg2 = {ch: {"hits": 0, "rssis": [], "roles": {"ra": 0, "ta": 0, "addr3": 0},
                     "first_s": None, "last_s": None, "win_scores": []} for ch in (36, 149)}
        per2, concl2 = hopsearch.conclude(agg2, "ac:3d:cb:5d:d7:25", None)
        self.assertTrue(all(e["verdict"] == "absent" for e in per2))
        self.assertIsNone(concl2["most_likely_channel"])

    def test_hop_pcap(self):
        tmp = tempfile.mkdtemp()
        target = "ac:3d:cb:5d:d7:25"
        ap = "08:68:8d:91:8e:c0"
        pkts = [rt_packet(hdr(FC_DATA | FROMDS, M(target), M(ap), M(ap), seq=i), rssi=-58,
                          freq=5765)
                for i in range(30)]
        p153 = os.path.join(tmp, "cap153.pcap")
        write_pcap(p153, pkts)
        p36 = os.path.join(tmp, "cap36.pcap")
        write_pcap(p36, [rt_packet(beacon(), freq=5180)] * 5)
        agg = hopsearch.hop_pcap(target, None, {153: p153, 36: p36}, [])
        per, concl = hopsearch.conclude(agg, target, None)
        by = {e["channel"]: e for e in per}
        self.assertEqual(by[153]["verdict"], "present")
        self.assertEqual(by[36]["verdict"], "absent")
        self.assertEqual(concl["most_likely_channel"], 153)


class TestFingerprintHopsearch(unittest.TestCase):
    def test_windows_fingerprint_present_with_candidates(self):
        """验收缺陷 #3：指纹模式 verdict 须基于候选 TA/RA + ≥4 分，且输出 candidates。"""
        agg = {153: hopsearch._blank_ch(), 157: hopsearch._blank_ch()}
        # ch157：只有下行 TTL=128（Windows 服务器）→ 不得出现候选
        dl = hdr(FC_QOS_DATA | FROMDS, M("1a:5a:ed:c5:a9:20"), M("08:68:8d:91:8e:c4"),
                 M("08:68:8d:91:8e:c4")) + struct.pack("<H", 0) \
            + llc(ip4_udp(ttl=128, sport=80, dport=51000))
        for _ in range(5):
            agg[157]["win"].note_role(dl)
            agg[157]["hits"] += agg[157]["win"].note_evidence(dl)
        per, concl = hopsearch.conclude(agg, None, "windows")
        by = {e["channel"]: e for e in per}
        self.assertEqual(by[157]["verdict"], "absent")
        self.assertEqual(by[157]["candidates"], [])
        # ch153：ac:3d:cb 上行 TTL=128 + NBNS（≥4 分）且 TA/RA 在场 → present
        win = hdr(FC_QOS_DATA | TODS, M("08:68:8d:91:8e:c0"), M("ac:3d:cb:5d:d7:25"),
                  M("08:68:8d:91:8e:c0")) + struct.pack("<H", 0) \
            + llc(ip4_udp(ttl=128, sport=5353, dport=137))
        for i in range(10):
            agg[153]["win"].note_role(win, rssi=-58)
            agg[153]["hits"] += agg[153]["win"].note_evidence(win)
        per, concl = hopsearch.conclude(agg, None, "windows")
        by = {e["channel"]: e for e in per}
        self.assertEqual(by[153]["verdict"], "present")
        cand = by[153]["candidates"][0]
        self.assertEqual(cand["mac"], "ac:3d:cb:5d:d7:25")
        self.assertEqual(cand["score"], 6)
        self.assertIn("ttl128", cand["evidence"])
        self.assertIn("nbns", cand["evidence"])
        self.assertGreater(cand["ta"], 0)
        self.assertEqual(concl["most_likely_channel"], 153)


class TestRadiotapHardening(unittest.TestCase):
    """验收结论 261119-0019 §五：it_len 一致性第一判据 + freq 值域第二判据。"""

    def test_aligned_walk_end_matches_it_len(self):
        body = bytes([0]) + b"\x00" + struct.pack("<HH", 5785, 0x0100) + bytes([0xc3])
        pkt = struct.pack("<BBHI", 0, 0, 8 + len(body), (1 << 1) | (1 << 3) | (1 << 5)) + body
        rssi, ch, ln = rt.parse_radiotap(pkt)
        self.assertEqual((rssi, ch, ln), (-61, 157, len(pkt)))   # walk_end==it_len 命中

    def test_packed_sample_still_works(self):
        sample = bytes.fromhex("00001c002a002000" "00851640" "01c3" + "00" * 14)
        self.assertEqual(rt.parse_radiotap(sample)[:2], (-61, 153))

    def test_garbage_layout_no_crash(self):
        pkt = struct.pack("<BBHI", 0, 0, 12, 0xFFFFFFFF) + b"\x00" * 4
        rssi, ch, ln = rt.parse_radiotap(pkt)
        self.assertIn(rssi, (None, 0))   # 不崩溃、不猜


def assoc_req(client, bssid, ies=b"", reassoc=False, seq=0):
    """AssocReq/ReassocReq：24B 头 + 固定字段（4/10B）+ IE 链。"""
    fc = 0x0010 if reassoc else 0x0000
    f = hdr(fc, M(bssid), M(client), M(bssid), seq)
    fixed = struct.pack("<HH", 0x0011, 10) + (M(bssid) + b"\x00" * 4 if reassoc else b"")
    return f + fixed + ies


def probe_req(client, ies=b"", seq=0):
    return hdr(0x0040, b"\xff" * 6, M(client), b"\xff" * 6, seq) + ies


IE_HT = bytes([45, 2, 0, 0])
IE_VHT = lambda b0: bytes([191, 8, b0, 0, 0, 0, 0, 0, 0, 0])
IE_HE = bytes([255, 3, 35, 0, 0])


class TestMgmtCaps(unittest.TestCase):
    """S5 判据：VHT 160MHz 位 + HE 有无 → 区分 AC9560 / RTL8822CE。

    2026-11-23 修正：VHT Supported Channel Width Set 是 **B0-B1**
    （0=20/40, 1=80, 2=160, 3=80+80），不是 bit2（bit2 是 Rx LDPC）。
    固件真值样本：DFC4 的 VHT Cap `b2 01 80 03` → B0-B1=2 → 160MHz。
    """

    def test_ac9560_shape(self):
        # width set = 2 (160MHz)
        f = assoc_req(CLI, BSSID, ies=IE_HT + IE_VHT(0x02))
        caps = ie.mgmt_caps(f)
        self.assertEqual(caps, {"ht": True, "vht": True, "vht_160": True, "he": False})
        self.assertIn("AC9560", ie.classify_phy(caps))

    def test_rtl8822ce_shape(self):
        # width set = 0 (20/40 only)
        f = probe_req(CLI, ies=IE_HT + IE_VHT(0x00))
        caps = ie.mgmt_caps(f)
        self.assertEqual(caps["vht_160"], False)
        self.assertEqual(caps["he"], False)
        self.assertIn("RTL8822CE", ie.classify_phy(caps))

    def test_wifi6_shape(self):
        f = assoc_req(CLI, BSSID, ies=IE_HT + IE_VHT(0x02) + IE_HE)
        caps = ie.mgmt_caps(f)
        self.assertTrue(caps["he"])
        self.assertEqual(ie.classify_phy(caps), "wifi6_or_newer")

    def test_80plus80_counts_as_wide(self):
        # width set = 3 (80+80) 同属宽带类
        f = assoc_req(CLI, BSSID, ies=IE_HT + IE_VHT(0x03))
        self.assertTrue(ie.mgmt_caps(f)["vht_160"])

    def test_real_dfc4_vht_bytes(self):
        # 真机黄金样本：DFC4 AssocReq 的 VHT IE = b2 01 80 03 f5 ff 00 00 f5 ff 00 20
        real = bytes([191, 12]) + bytes.fromhex("b2018003f5ff0000f5ff0020")
        f = assoc_req(CLI, BSSID, ies=IE_HT + real)
        caps = ie.mgmt_caps(f)
        self.assertTrue(caps["vht_160"], "DFC4 的 width set=2 应判为 160MHz")
        self.assertIn("AC9560", ie.classify_phy(caps))

    def test_beacon_not_parsed(self):
        self.assertEqual(ie.mgmt_caps(beacon()), {})


def dhcp_udp(msg_type, uplink=True):
    bootp = b"\x00" * 236 + b"\x63\x82\x53\x63" + bytes([53, 1, msg_type, 255])
    if uplink:
        return ip4_udp(ttl=128, sport=68, dport=67, payload=bootp)
    return ip4_udp(ttl=64, sport=67, dport=68, payload=bootp)


class TestDhcpDora(unittest.TestCase):
    def test_dora_sequence(self):
        up = hdr(FC_QOS_DATA | TODS, M(BSSID), M(CLI), M(BSSID)) + struct.pack("<H", 0)
        dn = hdr(FC_QOS_DATA | FROMDS, M(CLI), M(BSSID), M(BSSID)) + struct.pack("<H", 0)
        seq = [("discover", up, dhcp_udp(1)), ("offer", dn, dhcp_udp(2, uplink=False)),
               ("request", up, dhcp_udp(3)), ("ack", dn, dhcp_udp(5, uplink=False))]
        sc = chanscan.Scanner()
        sc.feed(dn, {"rssi": -50})   # 先确立客户端（判据①）
        for _name, f, pay in seq:
            sc.feed(f + llc(pay), {"rssi": -50})
        cli = sc.clients[CLI]
        self.assertEqual(cli.dhcp, ["discover", "offer", "request", "ack"])

    def test_no_cookie_no_dhcp(self):
        fake = ip4_udp(ttl=128, sport=68, dport=67, payload=b"\x00" * 250)
        ev = evidence.frame_ip_evidence(
            hdr(FC_QOS_DATA | TODS, M(BSSID), M(CLI), M(BSSID)) + struct.pack("<H", 0)
            + llc(fake))
        self.assertNotIn("dhcp_type", ev[0])


class TestRelayCore(unittest.TestCase):
    """A3 空中中继帧层（GUIDE-A3-261120 §三/§四）。"""

    def setUp(self):
        self.rc = rc
        self.fake = bytes.fromhex("02005e100002")
        self.real = bytes.fromhex("02005e100001")
        self.tgt = bytes.fromhex("02005e100003")
        self.gw = bytes.fromhex("02005e100005")

    def test_uplink_rewrites_only_a1(self):
        up = self.rc.qos_data(7, 6, self.tgt, self.fake, payload=b"\x00" * 16)
        up = up[:16] + self.gw + up[22:]          # A3 = 网关 DA
        fwd = self.rc.relay_uplink(up, self.real)
        self.assertIsNotNone(fwd)
        self.assertEqual(fwd[4:10], self.real)     # A1 改
        self.assertEqual(fwd[10:16], self.tgt)     # A2 不动
        self.assertEqual(fwd[16:22], self.gw)      # A3（DA）不动
        self.assertEqual(self.rc.seq_of(fwd), 7)   # Seq 原样
        self.assertEqual(fwd[24] & 0xF, 6)         # TID 原样（QoS@24-25）
        self.assertEqual(fwd[26:], up[26:])        # 载荷完全一致
        self.assertNotEqual(fwd[2:4], up[2:4])     # NAV 已重算（单播）

    def test_uplink_rejects_wrong_direction(self):
        dn = self.rc.qos_data(0, 0, self.tgt, self.fake, to_ds=False)
        self.assertIsNone(self.rc.relay_uplink(dn, self.real))
        mgmt = hdr(FC_BEACON, b"\xff" * 6, M("02:00:5e:10:00:01"), M("02:00:5e:10:00:01"))
        self.assertIsNone(self.rc.relay_uplink(mgmt, self.real))

    def test_downlink_rewrites_only_a2(self):
        dn = (struct.pack("<HH", 0x0208, 0) + self.tgt + self.real + self.gw
              + struct.pack("<H", 0x50) + b"\x01\x02\x03")
        fwd = self.rc.relay_downlink(dn, self.fake)
        self.assertIsNotNone(fwd)
        self.assertEqual(fwd[10:16], self.fake)    # A2 改
        self.assertEqual(fwd[4:10], self.tgt)      # RA 不动
        self.assertEqual(fwd[16:22], self.gw)      # SA 不动
        self.assertEqual(fwd[24:], dn[24:])        # 载荷原样

    def test_multicast_nav_zero(self):
        bcast = b"\xff" * 6
        dn = (struct.pack("<HH", 0x0208, 0) + bcast + self.real + self.gw
              + struct.pack("<H", 0) + b"\x00")
        fwd_dn = self.rc.relay_downlink(dn, self.fake)
        self.assertEqual(fwd_dn[2:4], b"\x00\x00")  # RA 组播 → NAV 0
        up = self.rc.qos_data(0, 0, self.tgt, bcast)
        fwd_up = self.rc.relay_uplink(up, self.real)
        self.assertEqual(fwd_up[2:4], b"\x3a\x01")  # A1 改写为单播 BSSID → NAV 0x013A（LE）

    def test_link_local_classification(self):
        rc = self.rc
        B, C = M("02:00:5e:10:00:02"), M("02:00:5e:10:00:03")
        addba = hdr(0x00D0, B, C, B) + bytes([3, 0]) + b"\x00" * 8
        self.assertEqual(rc.classify_link_local(addba), "action_addba")
        auth = hdr(0x00B0, B, C, B) + b"\x00" * 6
        self.assertEqual(rc.classify_link_local(auth), "auth")
        ba = hdr(0x0094, B, C, B) + b"\x00" * 6    # ctrl(1) subtype 9 = BlockAck
        self.assertEqual(rc.classify_link_local(ba), "blockack")
        psp = hdr(0x00A4, B, C, B) + b"\x00" * 6
        self.assertEqual(rc.classify_link_local(psp), "ps_poll")
        data = rc.qos_data(0, 0, self.tgt, self.fake)
        self.assertIsNone(rc.classify_link_local(data))   # 数据帧可转发

    def test_pm_and_flush(self):
        rc = self.rc
        # PM 位在 FC **bit12**（0x1000，字节1 的 bit4）；
        # bit10(字节1 的 bit2) 是 More Fragments —— 2026-11-23 修正
        awake = bytearray(rc.qos_data(0, 0, self.tgt, self.fake))
        awake[1] &= ~0x10                            # FC bit12 清零 → PM=0
        self.assertEqual(rc.pm_state(bytes(awake)), 0)
        asleep = bytearray(rc.qos_data(0, 0, self.tgt, self.fake))
        asleep[1] |= 0x10                            # 置位 → PM=1
        self.assertEqual(rc.pm_state(bytes(asleep)), 1)
        # 反向保护：bit10(MoreFrag) 不得被误读成 PM
        morefrag = bytearray(rc.qos_data(0, 0, self.tgt, self.fake))
        morefrag[1] |= 0x04
        self.assertEqual(rc.pm_state(bytes(morefrag)), 0,
                         "MoreFrag(bit10) 不得被当成 Power Management")
        self.assertTrue(rc.should_flush(0, 3))
        self.assertFalse(rc.should_flush(1, 3))
        self.assertFalse(rc.should_flush(0, 0))

    def test_a31_seq_frame(self):
        """A3-1 实测用帧：Seq 写入 bytes 22-23（左移 4，frag=0）。"""
        rc = self.rc
        f0 = rc.qos_data(0, 0, self.tgt, self.fake)
        f99 = rc.qos_data(99, 0, self.tgt, self.fake)
        self.assertEqual(rc.seq_of(f0), 0)
        self.assertEqual(rc.seq_of(f99), 99)
        self.assertEqual(struct.unpack_from("<H", f99, 22)[0], 99 << 4)


class TestFcsCaptureRouteC(unittest.TestCase):
    """路线 C：RFCR FCS 位开关 + 错帧管线闸门（分析报告 261120 §三）。"""

    def test_enable_disable_calls_set_rxfilter(self):
        """清位=mode2/CLR/FCSFAIL；复原=mode2/SET——与仓库 probe 行为一致。"""
        calls = []

        class FakeDev:
            def set_rxfilter(self, fif, bit_op=0, bit_map=0):
                calls.append((fif, bit_op, bit_map))

        live.enable_fcs_capture(FakeDev())
        self.assertEqual(calls[-1], (0, live.FIF_BIT_CLR, live.RFCR_DROP_FCSFAIL))
        live.disable_fcs_capture(FakeDev())
        self.assertEqual(calls[-1], (0, live.FIF_BIT_SET, live.RFCR_DROP_FCSFAIL))
        # 常量值与 mt7921u.py 逐位一致
        self.assertEqual((live.FIF_BIT_SET, live.FIF_BIT_CLR, live.RFCR_DROP_FCSFAIL), (1, 2, 2))

    def test_iter_pcap_badfcs_detect_and_filter(self):
        def pkt_badfcs(bad):
            flags = 0x40 if bad else 0x00
            body = bytes([flags]) + b"\x00" + struct.pack("<HH", 5785, 0x0100) + bytes([0xc3])
            rt = struct.pack("<BBHI", 0, 0, 8 + len(body), (1 << 1) | (1 << 3) | (1 << 5))
            return rt + body + beacon()

        good, bad = pkt_badfcs(False), pkt_badfcs(True)
        p = os.path.join(tempfile.mkdtemp(), "fcs.pcap")
        write_pcap(p, [good, bad, good])
        # 默认：错帧剔除
        n = sum(1 for _f, m in pcap_io.iter_pcap(p))
        self.assertEqual(n, 2)
        # 透传：meta 标记 fcs_err
        seen = [bool(m["fcs_err"]) for _f, m in pcap_io.iter_pcap(p, fcs_errors=True)]
        self.assertEqual(seen, [False, True, False])

    def test_chanscan_gate_counts_not_aggregates(self):
        """错帧只计数：假 MAC/TTL128 证据不得污染 clients/指纹。"""
        sc = chanscan.Scanner()
        sc.feed(downlink(CLI, qos=True), {"rssi": -44, "ts": 1})          # 确立客户端
        win = llc(ip4_udp(ttl=128, sport=5353, dport=137))
        sc.feed(uplink(CLI, qos=True, payload=win),
                {"rssi": -44, "ts": 2, "fcs_err": True})                  # 错帧证据
        sc.feed(downlink("da:ad:be:ef:00:01"), {"rssi": -60, "ts": 3, "fcs_err": True})
        cli = sc.clients[CLI]
        self.assertEqual(sc.fcs_err_frames, 2)
        self.assertEqual(cli.ttls, set())            # TTL128 未被计入
        self.assertNotIn("da:ad:be:ef:00:01", sc.clients)
        rep = sc.report(157, "5GHz", 20, "", 3)
        self.assertEqual(rep["meta"]["fcs_err_frames"], 2)

    def test_relay_fcs_whitewash_gate(self):
        """硬闸门：错帧一律拒绝转发（防 FCS 重算洗白）。"""
        tgt = bytes.fromhex("02005e100003")
        fake = bytes.fromhex("02005e100002")
        real = bytes.fromhex("02005e100001")
        gw = bytes.fromhex("02005e100005")
        up = rc.qos_data(5, 0, tgt, fake)
        self.assertIsNotNone(rc.relay_uplink(up, real))
        self.assertIsNone(rc.relay_uplink(up, real, fcs_err=True))
        dn = (struct.pack("<HH", 0x0208, 0) + tgt + real + gw
              + struct.pack("<H", 0) + b"\x00")
        self.assertIsNotNone(rc.relay_downlink(dn, fake))
        self.assertIsNone(rc.relay_downlink(dn, fake, fcs_err=True))

    def test_hopsearch_pcap_skips_fcs_err(self):
        tgt = "ac:3d:cb:5d:d7:25"
        ap = "08:68:8d:91:8e:c0"

        def rt_bad(frame, bad):
            flags = 0x40 if bad else 0
            body = bytes([flags]) + b"\x00" + struct.pack("<HH", 5765, 0x0100) + bytes([0xc3])
            rt = struct.pack("<BBHI", 0, 0, 8 + len(body), (1 << 1) | (1 << 3) | (1 << 5))
            return rt + body + frame

        frames = [hdr(FC_DATA | FROMDS, M(tgt), M(ap), M(ap), seq=i) for i in range(10)]
        pkts = [rt_bad(f, i % 2 == 0) for i, f in enumerate(frames)]   # 一半错帧
        p = os.path.join(tempfile.mkdtemp(), "fcs153.pcap")
        write_pcap(p, pkts)
        agg = hopsearch.hop_pcap(tgt, None, {153: p}, [])
        self.assertEqual(agg[153]["roles"]["ra"], 5)     # 只有好帧计命中


if __name__ == "__main__":
    unittest.main(verbosity=2)
