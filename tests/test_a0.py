"""A0 平台检查的离线单元测试。

覆盖：ioctl 常量、MAC/IP、以太/ARP/token、BPF 缓冲解析、ifconfig/arp/usb 采集、
决策矩阵、--results 加载、非 macOS 降级、发帧 dry-run 确认闸、CLI 参数与自检接口。
所有用例均为标准库 unittest，不调用真实 BPF/TAP/utun，也不执行系统探测命令。
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import io
import json
import os
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from mmcd.platform.a0 import checks_bpf as a0_checks_bpf
from mmcd.platform.a0 import checks_common as a0_checks_common
from mmcd.platform.a0 import checks_srcmac as a0_checks_srcmac
from mmcd.platform.a0 import checks_tap as a0_checks_tap
from mmcd.platform.a0 import checks_utun as a0_checks_utun
from mmcd.platform.a0 import checks_uplink as a0_checks_uplink
from mmcd.platform.a0 import cli as a0_cli
from mmcd.platform.a0 import host as a0_host
from mmcd.platform.a0 import matrix as a0_matrix
from mmcd.platform.a0 import netif as a0_netif
from mmcd.platform.a0 import selftest as a0_selftest
from mmcd.platform.a0.bpf import (
    BPFDevice,
    _bpf_device_candidates,
    _ioctl_name,
    _parse_bpf_buffer,
    _strerr,
)
from mmcd.platform.a0.checks_bpf import (
    _pick_test_ip,
    check_bpf_loopback,
    check_bpf_write_probe,
    check_hoststack,
)
from mmcd.platform.a0.checks_common import _flatten_observations, _round_observations
from mmcd.platform.a0.checks_srcmac import _src_counts, check_bpf_srcmac
from mmcd.platform.a0.checks_tap import check_tuntaposx
from mmcd.platform.a0.checks_utun import check_utun
from mmcd.platform.a0.checks_uplink import check_uplink
from mmcd.platform.a0.constants import (
    BIOCFLUSH,
    BIOCGBLEN,
    BIOCGDLT,
    BIOCGHDRCMPLT,
    BIOCGSEESENT,
    BIOCGSTATS,
    BIOCIMMEDIATE,
    BIOCPROMISC,
    BIOCSBLEN,
    BIOCSDLT,
    BIOCSETIF,
    BIOCSHDRCMPLT,
    BIOCSSEESENT,
    BIOCVERSION,
    BPF_BUFFER_DEFAULT,
    BPF_D_IN,
    BPF_D_INOUT,
    BPF_D_OUT,
    CLI_PROG,
    DLT_EN10MB,
    DLT_NAMES,
    DLT_NULL,
    ETHERTYPE_A0_PROBE,
    ETHERTYPE_ARP,
    ETHERTYPE_IPV4,
    IOC_IN,
    IOC_INOUT,
    IOC_OUT,
    IOC_VOID,
    IOCPARM_MASK,
    IOCTL_NAMES,
    IOCTL_REFERENCE,
    MAX_BPF_OPEN,
    SUDO_CLI_PROG,
    TOKEN_PREFIX,
    TOOL,
    VERSION,
    _IO,
    _IOC,
    _IOR,
    _IOW,
    _IOWR,
)
from mmcd.platform.a0.ethernet import (
    _random_locally_administered_mac,
    arp_frame,
    eth_frame,
    frame_dst_mac,
    frame_ethertype,
    frame_src_mac,
    ip_to_bytes,
    ip_to_str,
    is_valid_ipv4,
    is_valid_mac,
    mac_to_bytes,
    mac_to_str,
    match_tokens,
    normalize_mac,
    parse_arp,
    probe_frame,
    probe_token,
    summarize_matches,
)


def _states(**overrides):
    """决策矩阵测试基线：全绿（A1 走 BPF、有线上行、2 张射频）。"""
    base = {
        "A0-1": {"verdict": "fail", "fields": {"tap_available": False}, "source": "live"},
        "A0-2": {
            "verdict": "fail",
            "fields": {"l2_capable": False, "l3_capable": True},
            "source": "live",
        },
        "A0-3": {"verdict": "pass", "fields": {"delivered": True}, "source": "file"},
        "A0-4": {"verdict": "pass", "fields": {"preserved": True}, "source": "file"},
        "A0-5": {"verdict": "pass", "fields": {"suppressible": True}, "source": "file"},
        "A0-6": {
            "verdict": "pass",
            "fields": {"host_stack_processes_injected": False},
            "source": "file",
        },
        "A0-7": {
            "verdict": "pass",
            "fields": {"wired_uplink": True, "wifi_uplink": True, "radio_count": 2},
            "source": "live",
        },
    }
    for cid, item in overrides.items():
        base[cid] = item
    return base


def _pad4(n):
    return (4 - n % 4) % 4


def _bpf_record(payload, tv_sec=1, tv_usec=2, hdrlen=18, caplen=None, datalen=None):
    """构造一条 macOS bpf_hdr + payload 记录（含 4 字节对齐填充）。"""
    caplen = len(payload) if caplen is None else caplen
    datalen = len(payload) if datalen is None else datalen
    hdr = struct.pack("<iiIIH", tv_sec, tv_usec, caplen, datalen, hdrlen)
    if hdrlen > 18:
        hdr += b"\x00" * (hdrlen - 18)
    rec = hdr + payload
    return rec + b"\x00" * _pad4(len(rec))


class IoctlConstantsTest(unittest.TestCase):
    def test_bioc_values_match_xnu_reference(self):
        table = {
            "BIOCGBLEN": BIOCGBLEN,
            "BIOCSBLEN": BIOCSBLEN,
            "BIOCFLUSH": BIOCFLUSH,
            "BIOCPROMISC": BIOCPROMISC,
            "BIOCGDLT": BIOCGDLT,
            "BIOCSETIF": BIOCSETIF,
            "BIOCGSTATS": BIOCGSTATS,
            "BIOCIMMEDIATE": BIOCIMMEDIATE,
            "BIOCVERSION": BIOCVERSION,
            "BIOCGHDRCMPLT": BIOCGHDRCMPLT,
            "BIOCSHDRCMPLT": BIOCSHDRCMPLT,
            "BIOCGSEESENT": BIOCGSEESENT,
            "BIOCSSEESENT": BIOCSSEESENT,
            "BIOCSDLT": BIOCSDLT,
        }
        self.assertEqual(table, IOCTL_REFERENCE)
        self.assertEqual(BIOCSETIF, 0x8020426C)
        self.assertEqual(BIOCSHDRCMPLT, 0x80044275)
        self.assertEqual(BIOCSSEESENT, 0x80044277)
        self.assertEqual(BIOCGBLEN, 0x40044266)

    def test_ioctl_formula_and_names(self):
        self.assertEqual(IOCPARM_MASK, 0x1FFF)
        self.assertEqual(IOC_VOID, 0x20000000)
        self.assertEqual(IOC_OUT, 0x40000000)
        self.assertEqual(IOC_IN, 0x80000000)
        self.assertEqual(IOC_INOUT, IOC_IN | IOC_OUT)
        self.assertEqual(_IOC(IOC_OUT, "B", 102, 4), 0x40044266)
        self.assertEqual(_IO("B", 104), 0x20004268)
        self.assertEqual(_IOR("B", 102, 4), 0x40044266)
        self.assertEqual(_IOW("B", 117, 4), 0x80044275)
        self.assertEqual(_IOWR("B", 102, 4), 0xC0044266)
        self.assertEqual(_ioctl_name(BIOCGDLT), "BIOCGDLT")
        self.assertEqual(_ioctl_name(0x12345678), "0x12345678")
        self.assertEqual(set(IOCTL_NAMES), set(IOCTL_REFERENCE.values()))
        self.assertIsNone(_strerr(0))
        self.assertTrue(_strerr(errno.ENOENT))

    def test_dlt_ethertype_and_buffer_constants(self):
        self.assertEqual((DLT_NULL, DLT_EN10MB), (0, 1))
        self.assertEqual(DLT_NAMES[DLT_EN10MB], "DLT_EN10MB(1) 以太网")
        self.assertIn(DLT_NULL, DLT_NAMES)
        self.assertEqual((BPF_D_IN, BPF_D_OUT, BPF_D_INOUT), (1, 2, 3))
        self.assertEqual(ETHERTYPE_ARP, 0x0806)
        self.assertEqual(ETHERTYPE_IPV4, 0x0800)
        self.assertEqual(ETHERTYPE_A0_PROBE, 0x88B5)
        self.assertEqual(BPF_BUFFER_DEFAULT, 262144)
        self.assertEqual(MAX_BPF_OPEN, 64)
        self.assertEqual(TOKEN_PREFIX, b"A0P-")
        self.assertEqual((TOOL, VERSION), ("a0_platform", "1.0.0"))


class EthernetTest(unittest.TestCase):
    def test_mac_roundtrip_and_normalize(self):
        raw = mac_to_bytes("aa:bb:cc:dd:ee:ff")
        self.assertEqual(raw, bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]))
        self.assertEqual(mac_to_str(raw), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        # 非补零 MAC 也应按字节解析并规范化
        self.assertEqual(normalize_mac("0:11:22:33:44:55"), "00:11:22:33:44:55")
        self.assertEqual(normalize_mac("2:aa:bb:cc:dd:ee"), "02:aa:bb:cc:dd:ee")
        self.assertIsNone(mac_to_str(b"\x01\x02"))
        self.assertIsNone(mac_to_str(None))

    def test_mac_rejects_invalid(self):
        self.assertTrue(is_valid_mac("02:00:00:00:00:01"))
        for bad in ("zz:00:00:00:00:01", "02:00:00:00:00", "02:00:00:00:00:00:00", "", "0x02:00:00:00:00:01"):
            self.assertFalse(is_valid_mac(bad), bad)
            with self.assertRaises(ValueError):
                mac_to_bytes(bad)

    def test_ipv4_helpers(self):
        raw = ip_to_bytes("10.164.90.69")
        self.assertEqual(raw, bytes([10, 164, 90, 69]))
        self.assertEqual(ip_to_str(raw), "10.164.90.69")
        self.assertTrue(is_valid_ipv4("192.0.2.1"))
        self.assertFalse(is_valid_ipv4("192.0.2"))
        self.assertFalse(is_valid_ipv4("999.1.1.1"))
        self.assertIsNone(ip_to_str(b"\x01\x02"))
        self.assertEqual(ip_to_bytes("255.255.254.0"), b"\xff\xff\xfe\x00")

    def test_probe_frame_layout(self):
        frame = probe_frame("ff:ff:ff:ff:ff:ff", "02:00:5e:00:53:01", b"TOKEN123")
        self.assertGreaterEqual(len(frame), 60)
        self.assertEqual(frame[12:14], struct.pack("!H", ETHERTYPE_A0_PROBE))
        self.assertEqual(frame_src_mac(frame), "02:00:5e:00:53:01")
        self.assertEqual(frame_dst_mac(frame), "ff:ff:ff:ff:ff:ff")
        self.assertEqual(frame_ethertype(frame), ETHERTYPE_A0_PROBE)
        self.assertIn(b"TOKEN123", frame)
        # 短 payload 自动补齐到至少 32 字节再按 60 字节补零
        short = probe_frame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01", b"x")
        self.assertEqual(len(short), 60)
        self.assertEqual(frame_ethertype(short), ETHERTYPE_A0_PROBE)

    def test_arp_frame_and_parse(self):
        req = arp_frame(
            1,
            "02:00:00:00:00:11",
            "198.18.0.251",
            "00:00:00:00:00:00",
            "10.164.90.69",
            "ff:ff:ff:ff:ff:ff",
        )
        self.assertGreaterEqual(len(req), 60)
        parsed = parse_arp(req)
        self.assertEqual(parsed["op"], 1)
        self.assertEqual(parsed["sha"], "02:00:00:00:00:11")
        self.assertEqual(parsed["spa"], "198.18.0.251")
        self.assertEqual(parsed["tha"], "00:00:00:00:00:00")
        self.assertEqual(parsed["tpa"], "10.164.90.69")
        rep = arp_frame(
            2,
            "02:00:00:00:00:22",
            "10.164.90.250",
            "aa:bb:cc:dd:ee:ff",
            "10.164.90.69",
            "aa:bb:cc:dd:ee:ff",
        )
        parsed = parse_arp(rep)
        self.assertEqual(parsed["op"], 2)
        self.assertEqual(parsed["tha"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(parsed["tpa"], "10.164.90.69")

    def test_parse_arp_rejects_non_arp_or_short(self):
        self.assertIsNone(parse_arp(None))
        self.assertIsNone(parse_arp(b"\x00" * 42))
        ip_frame = eth_frame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01", ETHERTYPE_IPV4, b"\x00" * 46)
        self.assertIsNone(parse_arp(ip_frame))
        self.assertIsNone(parse_arp(arp_frame(1, "02:00:00:00:00:01", "10.0.0.1", "00:00:00:00:00:00", "10.0.0.2", "ff:ff:ff:ff:ff:ff")[:41]))

    def test_frame_header_accessors_on_short_data(self):
        self.assertIsNone(frame_src_mac(None))
        self.assertIsNone(frame_dst_mac(b"\x00" * 11))
        self.assertIsNone(frame_ethertype(b"\x00" * 13))
        self.assertIsNone(frame_ethertype(None))
        self.assertEqual(frame_src_mac(b"\x00" * 6 + b"\x02\x00\x00\x00\x00\x01"), "02:00:00:00:00:01")

    def test_token_prefix_uniqueness_and_index(self):
        tok = probe_token("x", 3)
        self.assertTrue(tok.startswith(TOKEN_PREFIX))
        self.assertIn(TOKEN_PREFIX + b"x-" + struct.pack("!I", 3), tok)
        self.assertNotEqual(tok, probe_token("x", 3))
        # tag 截断到 8 字节
        long_tok = probe_token("toolongtag", 1)
        self.assertTrue(long_tok.startswith(TOKEN_PREFIX + b"toolongt-"))
        frame = probe_frame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01", tok)
        self.assertIn(tok, frame)
        self.assertEqual(len(tok), len(TOKEN_PREFIX) + 1 + 1 + 4 + 4)

    def test_random_locally_administered_mac(self):
        for _ in range(5):
            mac = _random_locally_administered_mac()
            self.assertTrue(mac.startswith("02:"), mac)
            self.assertTrue(is_valid_mac(mac), mac)

    def test_match_tokens_and_summarize(self):
        tok1 = probe_token("a", 1)
        tok2 = probe_token("a", 2)
        f1 = probe_frame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01", tok1)
        f2 = probe_frame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:02", tok2)
        packets = [
            {"data": f1, "caplen": len(f1)},
            {"data": f2, "caplen": len(f2)},
            {"data": b"\x00" * 60, "caplen": 60},
        ]
        found = match_tokens(packets, [tok1, tok2])
        self.assertEqual(set(found), {tok1, tok2})
        self.assertEqual(len(found[tok1]), 1)
        summary = summarize_matches({tok1: found[tok1]})
        self.assertEqual(
            summary,
            [
                {
                    "token": tok1.hex(),
                    "src_mac": "02:00:00:00:00:01",
                    "dst_mac": "ff:ff:ff:ff:ff:ff",
                    "ethertype": "0x88b5",
                    "caplen": len(f1),
                }
            ],
        )
        hits = _round_observations(packets, [tok1, tok2])
        self.assertEqual(set(hits), {tok1, tok2})
        flat = _flatten_observations(hits)
        self.assertEqual(len(flat), 2)
        self.assertEqual(_flatten_observations({}), [])
        self.assertEqual(_flatten_observations(None), [])

    def test_src_counts(self):
        hits = {
            b"t1": [
                {"src_mac": "aa:bb:cc:dd:ee:ff"},
                {"src_mac": "aa:bb:cc:dd:ee:ff"},
                {"src_mac": None},
            ],
            b"t2": [{"src_mac": "02:00:00:00:00:01"}],
        }
        self.assertEqual(
            _src_counts(hits),
            {"aa:bb:cc:dd:ee:ff": 2, "02:00:00:00:00:01": 1},
        )
        self.assertEqual(_src_counts({}), {})


class BpfBufferTest(unittest.TestCase):
    def test_parse_two_packets_with_alignment(self):
        payload1 = b"hello-bpf-1"
        payload2 = b"hello-bpf-2-longer"
        buf = _bpf_record(payload1, tv_sec=100, tv_usec=200)
        buf += _bpf_record(payload2, tv_sec=101, tv_usec=201)
        packets = _parse_bpf_buffer(buf)
        self.assertEqual(len(packets), 2)
        self.assertEqual(packets[0]["data"], payload1)
        self.assertEqual(packets[1]["data"], payload2)
        self.assertEqual(packets[0]["tv_sec"], 100)
        self.assertEqual(packets[0]["tv_usec"], 200)
        self.assertEqual(packets[1]["tv_sec"], 101)
        self.assertEqual(packets[0]["caplen"], len(payload1))
        self.assertEqual(packets[1]["caplen"], len(payload2))
        self.assertEqual(packets[0]["hdrlen"], 18)
        # 第二个包应位于 4 字节对齐后的偏移
        second_off = (18 + len(payload1) + 3) & ~3
        self.assertEqual(packets[1]["data"], buf[second_off + 18 : second_off + 18 + len(payload2)])

    def test_parse_empty_and_garbage(self):
        self.assertEqual(_parse_bpf_buffer(b""), [])
        self.assertEqual(_parse_bpf_buffer(b"\x00" * 5), [])
        self.assertEqual(_parse_bpf_buffer(b"\x00" * 17), [])
        # 18 字节全零：hdrlen=0 < 18，直接截断
        self.assertEqual(_parse_bpf_buffer(b"\x00" * 18), [])

    def test_parse_rejects_bad_headers_and_truncated_data(self):
        self.assertEqual(_parse_bpf_buffer(_bpf_record(b"abcdef", hdrlen=17)), [])
        self.assertEqual(_parse_bpf_buffer(_bpf_record(b"abcdef", hdrlen=129)), [])
        self.assertEqual(_parse_bpf_buffer(_bpf_record(b"", caplen=262145)), [])
        self.assertEqual(_parse_bpf_buffer(_bpf_record(b"", datalen=262145)), [])
        rec = _bpf_record(b"abcdef")
        self.assertEqual(_parse_bpf_buffer(rec[:-3]), [])
        # 第一条合法、第二条损坏时只返回第一条
        buf = _bpf_record(b"ok") + b"\x00" * 18
        packets = _parse_bpf_buffer(buf)
        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0]["data"], b"ok")

    def test_parse_supports_hdrlen_above_18(self):
        packets = _parse_bpf_buffer(_bpf_record(b"x", hdrlen=20))
        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0]["hdrlen"], 20)
        self.assertEqual(packets[0]["data"], b"x")

    def test_bpf_device_candidates_are_ordered_and_unique(self):
        cands = _bpf_device_candidates()
        self.assertGreaterEqual(len(cands), MAX_BPF_OPEN)
        self.assertEqual(len(cands), len(set(cands)))
        self.assertIn("/dev/bpf0", cands)
        self.assertIn("/dev/bpf63", cands)
        self.assertLess(cands.index("/dev/bpf0"), cands.index("/dev/bpf1"))
        self.assertLess(cands.index("/dev/bpf1"), cands.index("/dev/bpf2"))

    def test_bpf_device_bind_rejects_bad_iface_name(self):
        self.assertEqual(
            BPFDevice("").bind(),
            {"ok": False, "reason": "invalid_iface_name", "iface": ""},
        )
        self.assertEqual(
            BPFDevice("x" * 16).bind(),
            {"ok": False, "reason": "invalid_iface_name", "iface": "x" * 16},
        )

    def test_bpf_device_write_on_closed_fd_reports_errno(self):
        dev = BPFDevice("en5")
        res = dev.write_frame(b"\x00" * 60)
        self.assertFalse(res["ok"])
        self.assertEqual(res["n"], 0)
        self.assertEqual(res["errno"], errno.EBADF)
        self.assertTrue(res["err"])
        self.assertEqual(dev.fd, -1)


class NetifTest(unittest.TestCase):
    IFCONFIG_SAMPLE = (
        "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
        "\tinet 127.0.0.1 netmask 0xff000000\n"
        "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
        "\tether 3c:22:fb:11:22:33\n"
        "\tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0x4\n"
        "\tmedia: autoselect\n"
        "\tstatus: active\n"
        "en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
        "\tether 00:11:22:33:44:55\n"
        "\tinet 10.164.90.50 netmask 255.255.254.0 broadcast 10.164.91.255\n"
        "\tstatus: active\n"
        "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
        "\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffffff\n"
    )
    ARP_SAMPLE = (
        "? (10.164.90.1) at aa:bb:cc:dd:ee:ff on en5 ifscope [ethernet]\n"
        "? (10.164.90.20) at 0:11:22:33:44:55 on en5 ifscope [ethernet]\n"
        "? (10.164.90.30) at 2:aa:bb:cc:dd:ee on en5 ifscope [ethernet]\n"
        "? (10.164.90.99) at (incomplete) on en5 ifscope [ethernet]\n"
    )

    def test_parse_ifconfig(self):
        parsed = a0_netif.parse_ifconfig(self.IFCONFIG_SAMPLE)
        self.assertEqual(set(parsed), {"lo0", "en0", "en5", "utun3"})
        en5 = parsed["en5"]
        self.assertEqual(en5["ipv4"], "10.164.90.50")
        self.assertEqual(en5["netmask"], "255.255.254.0")
        self.assertEqual(en5["netmask_hex"], 0xFFFFFE00)
        # 旧解析器只在独立行识别 broadcast；与 inet 同行的 broadcast 保持不采集
        self.assertIsNone(en5["broadcast"])
        self.assertEqual(en5["ether"], "00:11:22:33:44:55")
        self.assertIn("RUNNING", en5["flags"])
        self.assertEqual(en5["status"], "active")
        en0 = parsed["en0"]
        self.assertEqual(en0["ether"], "3c:22:fb:11:22:33")
        self.assertEqual(en0["media"], "autoselect")
        self.assertEqual(en0["inet6"], ["fe80::1"])
        utun = parsed["utun3"]
        self.assertIsNone(utun["ether"])
        self.assertIn("POINTOPOINT", utun["flags"])
        # 旧正则要求 inet 后紧跟 netmask，utun 的 "--> " 行不解析出 IPv4，保持既有行为
        self.assertIsNone(utun["ipv4"])
        self.assertEqual(parsed["lo0"]["netmask_hex"], 0xFF000000)
        self.assertEqual(a0_netif.parse_ifconfig(""), {})
        self.assertEqual(a0_netif.parse_ifconfig(None), {})

    def test_parse_arp_table_accepts_non_zero_padded_mac(self):
        table, meta = a0_netif.parse_arp_table(self.ARP_SAMPLE)
        self.assertEqual(table["10.164.90.1"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(table["10.164.90.20"], "00:11:22:33:44:55")
        self.assertEqual(table["10.164.90.30"], "02:aa:bb:cc:dd:ee")
        self.assertNotIn("10.164.90.99", table)
        self.assertEqual(meta["count"], 4)
        self.assertEqual(len(meta["raw_lines"]), 4)

    def test_arp_table_fake_macos_run(self):
        with mock.patch.object(a0_host, "_is_macos", return_value=True), mock.patch.object(
            a0_host,
            "_run",
            return_value={"ok": True, "rc": 0, "out": self.ARP_SAMPLE, "err": "", "cmd": ["arp", "-an"]},
        ) as run:
            table, meta = a0_netif.arp_table()
        run.assert_called_once_with(["arp", "-an"], timeout=8)
        self.assertEqual(table["10.164.90.20"], "00:11:22:33:44:55")
        self.assertEqual(meta["count"], 4)

    def test_arp_table_non_macos_safe(self):
        with mock.patch.object(a0_host, "_is_macos", return_value=False):
            table, meta = a0_netif.arp_table()
        self.assertEqual(table, {})
        self.assertIsInstance(meta, dict)
        self.assertTrue(meta.get("skipped"))
        self.assertFalse(meta.get("ok"))

    def test_arp_delete_non_macos_safe(self):
        with mock.patch.object(a0_host, "_is_macos", return_value=False):
            res = a0_netif.arp_delete("198.18.0.77")
        self.assertEqual(res["ip"], "198.18.0.77")
        self.assertFalse(res["ok"])

    def test_iface_info_non_macos_without_run(self):
        with mock.patch.object(a0_host, "_is_macos", return_value=False), mock.patch.object(
            a0_host, "_run", side_effect=AssertionError("非 macOS 不应执行 ifconfig")
        ):
            info = a0_netif.iface_info("en5")
        self.assertEqual(info["name"], "en5")
        self.assertIsNone(info["exists"])
        self.assertIn("非 macOS", info["reason"])

    def test_iface_info_fake_macos(self):
        with mock.patch.object(a0_host, "_is_macos", return_value=True), mock.patch.object(
            a0_host,
            "_run",
            return_value={"ok": True, "rc": 0, "out": self.IFCONFIG_SAMPLE, "err": "", "cmd": []},
        ):
            info = a0_netif.iface_info("en5")
            missing = a0_netif.iface_info("en9")
            ifaces, res = a0_netif.list_interfaces()
        self.assertTrue(info["exists"])
        self.assertTrue(info["is_up"])
        self.assertTrue(info["is_running"])
        self.assertTrue(info["has_ipv4"])
        self.assertFalse(info["is_loopback"])
        self.assertFalse(missing["exists"])
        self.assertEqual(ifaces["en5"]["ether"], "00:11:22:33:44:55")
        self.assertTrue(res["ok"])

    def test_default_route_parse(self):
        out = (
            "   route to: default\n"
            "destination: default\n"
            "       mask: default\n"
            "    gateway: 10.164.90.1\n"
            "  interface: en5\n"
            "      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n"
        )
        with mock.patch.object(
            a0_host, "_run", return_value={"ok": True, "rc": 0, "out": out, "err": "", "cmd": []}
        ):
            route = a0_netif.default_route()
        self.assertTrue(route["ok"])
        self.assertEqual(route["gateway"], "10.164.90.1")
        self.assertEqual(route["interface"], "en5")
        with mock.patch.object(
            a0_host, "_run", return_value={"ok": False, "skipped": True, "reason": "x", "cmd": []}
        ):
            route = a0_netif.default_route()
        self.assertFalse(route["ok"])
        self.assertIsNone(route["interface"])

    def test_hardware_ports_parse(self):
        out = (
            "Hardware Port: Wi-Fi\n"
            "Device: en0\n"
            "Ethernet Address: 3c:22:fb:11:22:33\n"
            "\n"
            "Hardware Port: USB 10/100/1000 LAN\n"
            "Device: en5\n"
            "Ethernet Address: 00:11:22:33:44:55\n"
        )
        with mock.patch.object(
            a0_host, "_run", return_value={"ok": True, "rc": 0, "out": out, "err": "", "cmd": []}
        ):
            ports = a0_netif.hardware_ports()
        self.assertEqual(ports, {"en0": "Wi-Fi", "en5": "USB 10/100/1000 LAN"})
        with mock.patch.object(
            a0_host, "_run", return_value={"ok": False, "skipped": True, "reason": "x", "cmd": []}
        ):
            self.assertEqual(a0_netif.hardware_ports(), {})

    def test_classify_wifi(self):
        ports = {
            "en0": "Wi-Fi",
            "en5": "USB 10/100/1000 LAN",
            "en6": "Thunderbolt Ethernet",
            "en7": "Wireless",
            "en8": "Foo Port",
        }
        self.assertIs(a0_netif.classify_wifi("en0", ports), True)
        self.assertIs(a0_netif.classify_wifi("en5", ports), False)
        self.assertIs(a0_netif.classify_wifi("en6", ports), False)
        self.assertIs(a0_netif.classify_wifi("en7", ports), True)
        self.assertIsNone(a0_netif.classify_wifi("en8", ports))
        self.assertIs(a0_netif.classify_wifi("en0", {}), True)
        self.assertIsNone(a0_netif.classify_wifi("en5", {}))

    def test_iface_network_and_same_subnet(self):
        fake = {
            "en5": {"has_ipv4": True, "ipv4": "10.164.90.50", "netmask_hex": 0xFFFFFE00},
            "en6": {"has_ipv4": True, "ipv4": "10.164.90.60", "netmask_hex": 0xFFFFFE00},
            "en0": {"has_ipv4": True, "ipv4": "192.168.1.5", "netmask_hex": 0xFFFFFF00},
            "en7": {"has_ipv4": False},
        }
        with mock.patch.object(a0_netif, "iface_info", side_effect=lambda name: fake[name]):
            self.assertEqual(
                a0_netif.iface_network("en5"),
                (
                    struct.unpack("!I", socket.inet_aton("10.164.90.0"))[0],
                    0xFFFFFE00,
                    struct.unpack("!I", socket.inet_aton("10.164.90.50"))[0],
                ),
            )
            self.assertIs(a0_netif.same_subnet("en5", "en6"), True)
            self.assertIs(a0_netif.same_subnet("en5", "en0"), False)
            self.assertIsNone(a0_netif.same_subnet("en5", "en7"))
            self.assertIsNone(a0_netif.iface_network("en7"))

    def test_wifi_ssid(self):
        with mock.patch.object(
            a0_host,
            "_run",
            return_value={"ok": True, "rc": 0, "out": "Current Wi-Fi Network: CampusNet\n", "err": "", "cmd": []},
        ):
            self.assertEqual(a0_netif.wifi_ssid("en0"), "CampusNet")
        with mock.patch.object(
            a0_host,
            "_run",
            return_value={
                "ok": True,
                "rc": 0,
                "out": "You are not associated with an AirPort network.\n",
                "err": "",
                "cmd": [],
            },
        ):
            self.assertIsNone(a0_netif.wifi_ssid("en0"))
        with mock.patch.object(
            a0_host, "_run", return_value={"ok": False, "skipped": True, "reason": "x", "cmd": []}
        ):
            self.assertIsNone(a0_netif.wifi_ssid("en0"))

    def test_usb_wifi_adapters_target_chip_only_and_no_serial(self):
        payload = {
            "SPUSBDataType": [
                {
                    "_name": "USB 3.1 Bus",
                    "_items": [
                        {
                            "_name": "MT7921AU",
                            "vendor_id": "0x0e8d",
                            "product_id": "0x7961",
                            "manufacturer": "MediaTek Inc.",
                            "serial_num": "SN-TARGET-1",
                        },
                        {
                            "_name": "802.11ax Wireless USB Adapter",
                            "vendor_id": "0x1234",
                            "product_id": "0x5678",
                            "serial_num": "SN-DECOY-1",
                        },
                        {
                            "_name": "MT7921AU clone",
                            "vendor_id": "0x1234",
                            "product_id": "0x1111",
                            "serial_num": "SN-DECOY-2",
                        },
                        {
                            "_name": "Hub",
                            "_items": [
                                {
                                    "_name": "Nested MT7921AU",
                                    "vendor_id": "0x0e8d",
                                    "product_id": "0x7961",
                                    "serial_num": "SN-TARGET-2",
                                }
                            ],
                        },
                    ],
                }
            ]
        }
        with mock.patch.object(
            a0_host,
            "_run",
            return_value={"ok": True, "rc": 0, "out": json.dumps(payload), "err": "", "cmd": []},
        ):
            adapters, status = a0_netif.usb_wifi_adapters()
        self.assertTrue(status["ok"])
        self.assertEqual([item["name"] for item in adapters], ["MT7921AU", "Nested MT7921AU"])
        for item in adapters:
            self.assertNotIn("serial_num", item)
        text = json.dumps(adapters, ensure_ascii=False)
        self.assertNotIn("SN-", text)
        self.assertNotIn("802.11ax", text)

    def test_usb_wifi_adapters_bad_json_and_non_macos(self):
        with mock.patch.object(
            a0_host, "_run", return_value={"ok": True, "rc": 0, "out": "not json", "err": "", "cmd": []}
        ):
            adapters, status = a0_netif.usb_wifi_adapters()
        self.assertEqual(adapters, [])
        self.assertFalse(status["ok"])
        self.assertIn("非 JSON", status["reason"])
        with mock.patch.object(a0_host, "_is_macos", return_value=False):
            adapters, status = a0_netif.usb_wifi_adapters()
        self.assertEqual(adapters, [])
        self.assertFalse(status["ok"])
        self.assertEqual(status["reason"], "非 macOS，未执行")


class MatrixTest(unittest.TestCase):
    def test_all_green_prefers_a1_bpf(self):
        m = a0_matrix.compute_matrix(_states())
        self.assertEqual(m["paths"]["A1"]["state"], "feasible")
        self.assertEqual(m["paths"]["A1"]["carrier"], "bpf")
        self.assertEqual(m["paths"]["A2"]["state"], "feasible")
        self.assertEqual(m["paths"]["A2"]["carrier"], "utun_l3")
        self.assertEqual(m["paths"]["A3"]["state"], "independent_of_A0")
        self.assertEqual(m["paths"]["VM"]["state"], "standby")
        self.assertIn("A1", m["primary_recommendation"])
        self.assertEqual(set(m["checks"]), {"A0-1", "A0-2", "A0-3", "A0-4", "A0-5", "A0-6", "A0-7"})

    def test_a04_fail_kills_a1_and_recommends_a2_a3_vm(self):
        m = a0_matrix.compute_matrix(
            _states(**{"A0-4": {"verdict": "fail", "fields": {"preserved": False}, "source": "file"}})
        )
        self.assertEqual(m["paths"]["A1"]["state"], "dead")
        self.assertEqual(m["paths"]["A2"]["state"], "feasible")
        self.assertEqual(m["paths"]["VM"]["state"], "recommended_fallback")
        self.assertIn("A1 死亡", m["if_a0_4_fails"])
        self.assertIn("A2", m["if_a0_4_fails"])
        self.assertIn("A3", m["if_a0_4_fails"])
        self.assertIn("虚拟机", m["if_a0_4_fails"])
        self.assertIn("A3", m["primary_recommendation"])  # 射频就绪时优先 A3

    def test_tap_carrier_ignores_a04_failure(self):
        m = a0_matrix.compute_matrix(
            _states(
                **{
                    "A0-1": {"verdict": "pass", "fields": {"tap_available": True}, "source": "live"},
                    "A0-4": {"verdict": "fail", "fields": {"preserved": False}, "source": "file"},
                }
            )
        )
        self.assertEqual(m["paths"]["A1"]["state"], "feasible")
        self.assertEqual(m["paths"]["A1"]["carrier"], "tap_kext")

    def test_a2_not_gated_by_a04(self):
        m = a0_matrix.compute_matrix(
            _states(
                **{
                    "A0-2": {
                        "verdict": "fail",
                        "fields": {"l2_capable": False, "l3_capable": False},
                        "source": "live",
                    },
                    "A0-4": {"verdict": "fail", "fields": {"preserved": False}, "source": "file"},
                    "A0-7": {
                        "verdict": "pass",
                        "fields": {"wired_uplink": True, "wifi_uplink": False, "radio_count": 2},
                        "source": "live",
                    },
                }
            )
        )
        self.assertEqual(m["paths"]["A1"]["state"], "dead")
        self.assertEqual(m["paths"]["A2"]["state"], "feasible")
        self.assertEqual(m["paths"]["A2"]["carrier"], "bpf")

    def test_a03_fail_kills_a1(self):
        m = a0_matrix.compute_matrix(
            _states(**{"A0-3": {"verdict": "fail", "fields": {"delivered": False}, "source": "file"}})
        )
        self.assertEqual(m["paths"]["A1"]["state"], "dead")
        self.assertIn("A0-3 失败", " ".join(m["paths"]["A1"]["reasons"]))

    def test_loopback_fail_gives_workaround(self):
        m = a0_matrix.compute_matrix(
            _states(
                **{"A0-5": {"verdict": "fail", "fields": {"suppressible": False}, "source": "file"}}
            )
        )
        self.assertEqual(m["paths"]["A1"]["state"], "feasible_with_workaround")
        self.assertEqual(m["paths"]["A1"]["carrier"], "bpf")
        self.assertIn("A1（BPF + 软件回环去重）", m["primary_recommendation"])

    def test_no_wired_blocks_a1_but_a2_wifi_feasible(self):
        m = a0_matrix.compute_matrix(
            _states(
                **{
                    "A0-3": {"verdict": "inconclusive", "fields": {"delivered": None}, "source": "file"},
                    "A0-4": {"verdict": "not_run", "fields": {"preserved": None}, "source": None},
                    "A0-7": {
                        "verdict": "fail",
                        "fields": {"wired_uplink": False, "wifi_uplink": True, "radio_count": 1},
                        "source": "live",
                    },
                }
            )
        )
        self.assertEqual(m["paths"]["A1"]["state"], "blocked")
        self.assertEqual(m["paths"]["A2"]["state"], "feasible")
        self.assertIn("射频不足", str(m["paths"]["A3"]["hardware"]))
        self.assertEqual(m["paths"]["VM"]["state"], "recommended_fallback")

    def test_empty_input_is_unknown_not_crash(self):
        m = a0_matrix.compute_matrix({})
        self.assertEqual(m["paths"]["A1"]["state"], "unknown")
        self.assertIn("未完成", " ".join(m["paths"]["A1"]["reasons"]))
        self.assertEqual(m["paths"]["A2"]["state"], "unknown")
        self.assertEqual(m["paths"]["A3"]["state"], "independent_of_A0")
        self.assertEqual(m["paths"]["VM"]["state"], "standby")

    def test_a3_hardware_counts(self):
        cases = (
            ({"radio_count": 2}, "已就绪"),
            ({"radio_count": 1}, "射频不足"),
            ({"radio_count": None}, "unknown"),
            ({}, "unknown"),
        )
        for fields, expected in cases:
            m = a0_matrix.compute_matrix(
                _states(**{"A0-7": {"verdict": "pass", "fields": {"wired_uplink": True, **fields}, "source": "live"}})
            )
            self.assertIn(expected, str(m["paths"]["A3"]["hardware"]), fields)

    def test_recommended_order_uses_mmcd_a0_commands(self):
        order = a0_matrix.RECOMMENDED_ORDER
        self.assertEqual(len(order), 7)
        self.assertEqual([item["step"] for item in order], list(range(1, 8)))
        self.assertEqual(
            {item["check"] for item in order},
            {"A0-1", "A0-2", "A0-3", "A0-4", "A0-5", "A0-6", "A0-7"},
        )
        for item in order:
            cmd = item["cmd"]
            self.assertNotIn("a0_platform.py", cmd)
            if item["needs_root"]:
                self.assertTrue(cmd.startswith(SUDO_CLI_PROG + " "), cmd)
            else:
                self.assertTrue(cmd.startswith(CLI_PROG + " "), cmd)
                self.assertFalse(cmd.startswith("sudo "), cmd)
            self.assertTrue(item["gate"])
            self.assertTrue(item["time_estimate"])

    def test_load_results_files_and_errors(self):
        with tempfile.TemporaryDirectory(prefix="a0-test-results-") as tmp:
            p4 = os.path.join(tmp, "a0_A0-4.json")
            with open(p4, "w", encoding="utf-8") as fp:
                json.dump({"check": "A0-4", "verdict": "fail", "fields": {"preserved": False}}, fp)
            matrix_file = os.path.join(tmp, "a0_matrix.json")
            with open(matrix_file, "w", encoding="utf-8") as fp:
                json.dump(
                    {
                        "checks": {
                            "A0-3": {"verdict": "pass", "fields": {"delivered": True}},
                            "A0-1": {"verdict": "fail", "fields": {"tap_available": False}},
                        }
                    },
                    fp,
                )
            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w", encoding="utf-8") as fp:
                fp.write("{not json")
            other = os.path.join(tmp, "other.json")
            with open(other, "w", encoding="utf-8") as fp:
                json.dump({"foo": "bar"}, fp)
            loaded = a0_matrix.load_results([p4, matrix_file, bad, other])
            self.assertEqual(loaded["A0-4"]["verdict"], "fail")
            self.assertIs(loaded["A0-4"]["fields"]["preserved"], False)
            self.assertEqual(loaded["A0-4"]["source"], "file:a0_A0-4.json")
            self.assertEqual(loaded["A0-3"]["source"], "file:a0_matrix.json")
            self.assertEqual(loaded["A0-1"]["source"], "file:a0_matrix.json")
            self.assertEqual(len(loaded["_errors"]), 1)
            self.assertIn("bad.json", loaded["_errors"][0]["file"])
            # 目录展开：目录内全部 *.json 都读取
            loaded_dir = a0_matrix.load_results([tmp])
            self.assertEqual(loaded_dir["A0-4"]["verdict"], "fail")
            self.assertEqual(loaded_dir["A0-3"]["verdict"], "pass")
            self.assertEqual(len(loaded_dir["_errors"]), 1)
            self.assertEqual(a0_matrix.load_results([]), {})

    def test_check_matrix_all_green_from_live_and_files(self):
        with tempfile.TemporaryDirectory(prefix="a0-test-matrix-") as tmp:
            for cid, verdict, fields in (
                ("A0-3", "pass", {"delivered": True}),
                ("A0-4", "pass", {"preserved": True}),
                ("A0-5", "pass", {"suppressible": True}),
                ("A0-6", "pass", {"host_stack_processes_injected": False}),
            ):
                path = os.path.join(tmp, "%s.json" % cid)
                with open(path, "w", encoding="utf-8") as fp:
                    json.dump({"check": cid, "verdict": verdict, "fields": fields}, fp)
            live = {
                "A0-1": {"verdict": "fail", "fields": {"tap_available": False}},
                "A0-2": {"verdict": "fail", "fields": {"l2_capable": False, "l3_capable": True}},
                "A0-7": {
                    "verdict": "pass",
                    "fields": {"wired_uplink": True, "wifi_uplink": True, "radio_count": 2},
                },
            }
            with mock.patch.object(a0_host, "_is_macos", return_value=True), mock.patch.object(
                a0_host, "_platform_summary", return_value={"is_macos": True}
            ), mock.patch.object(a0_matrix, "check_tuntaposx", return_value=live["A0-1"]), mock.patch.object(
                a0_matrix, "check_utun", return_value=live["A0-2"]
            ), mock.patch.object(
                a0_matrix, "check_uplink", return_value=live["A0-7"]
            ):
                env = a0_matrix.check_matrix(argparse.Namespace(results=[tmp], usb=False, out=None))
        self.assertEqual(env["check"], "MATRIX")
        self.assertEqual(env["title"], "A0 决策矩阵（7 项 → A1/A2/A3/VM）")
        self.assertEqual(env["verdict"], "pass")
        self.assertEqual(env["confidence"], "high")
        self.assertIs(env["transmitted"], False)
        matrix = env["fields"]
        self.assertEqual(matrix["missing_checks"], [])
        self.assertEqual(matrix["next_commands"], [])
        self.assertEqual(matrix["load_errors"], [])
        self.assertEqual(matrix["paths"]["A1"]["state"], "feasible")
        self.assertEqual(matrix["inputs"]["A0-1"], {"verdict": "fail", "source": "live"})
        self.assertEqual(matrix["inputs"]["A0-4"], {"verdict": "pass", "source": "file:A0-4.json"})
        self.assertTrue(any("主推荐：" in line for line in matrix["summary_lines"]))
        self.assertTrue(any("A1" in line for line in matrix["summary_lines"]))

    def test_check_matrix_non_macos_reports_missing(self):
        with mock.patch.object(a0_host, "_is_macos", return_value=False), mock.patch.object(
            a0_host, "_run", side_effect=AssertionError("matrix 非 macOS 分支不应执行系统命令")
        ):
            env = a0_matrix.check_matrix(argparse.Namespace(results=[], usb=False, out=None))
        self.assertEqual(env["verdict"], "inconclusive")
        self.assertEqual(env["confidence"], "low")
        matrix = env["fields"]
        self.assertEqual(
            matrix["missing_checks"],
            ["A0-1", "A0-2", "A0-3", "A0-4", "A0-5", "A0-6", "A0-7"],
        )
        self.assertEqual(len(matrix["next_commands"]), 7)
        self.assertEqual(matrix["paths"]["A1"]["state"], "unknown")
        self.assertEqual(matrix["paths"]["A2"]["state"], "unknown")
        self.assertEqual(matrix["load_errors"], [])
        self.assertEqual(matrix["inputs"]["A0-1"], {"verdict": "unsupported", "source": "live"})
        self.assertEqual(matrix["inputs"]["A0-7"], {"verdict": "unsupported", "source": "live"})
        self.assertEqual(matrix["inputs"]["A0-4"], {"verdict": None, "source": None})

    def test_check_matrix_records_load_errors(self):
        missing = os.path.join(tempfile.gettempdir(), "a0-not-exist-%d.json" % os.getpid())
        with mock.patch.object(a0_host, "_is_macos", return_value=False):
            env = a0_matrix.check_matrix(argparse.Namespace(results=[missing], usb=False, out=None))
        matrix = env["fields"]
        self.assertEqual(len(matrix["load_errors"]), 1)
        self.assertIn("a0-not-exist", matrix["load_errors"][0]["file"])
        self.assertEqual(env["verdict"], "inconclusive")


@contextlib.contextmanager
def _offline_guard():
    """强制非 macOS 并禁止系统命令/BPF 设备，用于验证降级与 dry-run 分支。"""
    with mock.patch.object(a0_host, "_is_macos", return_value=False), mock.patch.object(
        a0_host, "_run", side_effect=AssertionError("离线用例不应执行系统命令")
    ), mock.patch.object(
        a0_checks_bpf, "BPFDevice", side_effect=AssertionError("离线用例不应打开 BPF")
    ), mock.patch.object(
        a0_checks_srcmac, "BPFDevice", side_effect=AssertionError("离线用例不应打开 BPF")
    ):
        yield


class ChecksDegradeTest(unittest.TestCase):
    def test_readonly_checks_unsupported_without_system_calls(self):
        cases = (
            (
                check_tuntaposx,
                argparse.Namespace(out=None),
                {"tap_available": None, "kext_present": None, "kext_arch_arm64": None},
            ),
            (
                check_utun,
                argparse.Namespace(create_probe=False, out=None),
                {"utun_present": None, "dlt": None, "l2_capable": False, "l3_capable": True},
            ),
            (
                check_uplink,
                argparse.Namespace(usb=False, out=None),
                {
                    "wired_uplink": None,
                    "wifi_uplink": None,
                    "uplink_any": None,
                    "radio_count": None,
                    "recommended_uplink": None,
                },
            ),
        )
        with _offline_guard():
            for fn, ns, fields in cases:
                env = fn(ns)
                self.assertEqual(env["verdict"], "unsupported", fn.__name__)
                self.assertEqual(env["confidence"], "none")
                self.assertIs(env["transmitted"], False)
                self.assertEqual(env["fields"], fields, fn.__name__)
                self.assertEqual(env["evidence"], {}, fn.__name__)
                self.assertTrue(any("不是 macOS" in note for note in env["notes"]), fn.__name__)
                self.assertTrue(env["next_steps"], fn.__name__)
                self.assertIn("mmcd a0", " ".join(env["next_steps"]))
                self.assertNotIn("a0_platform.py", json.dumps(env, ensure_ascii=False))

    def test_tx_checks_unsupported_when_transmit_confirmed(self):
        cases = (
            (
                check_bpf_write_probe,
                argparse.Namespace(iface="en5", i_know_this_transmits=True, out=None),
                {"delivered": None, "write_ok": None},
            ),
            (
                check_bpf_srcmac,
                argparse.Namespace(iface="en5", i_know_this_transmits=True, out=None),
                {"preserved": None, "preserved_ratio": None},
            ),
            (
                check_bpf_loopback,
                argparse.Namespace(iface="en5", i_know_this_transmits=True, out=None),
                {"suppressible": None, "default_sees_own": None, "in_only_sees_own": None},
            ),
            (
                check_hoststack,
                argparse.Namespace(iface="en5", i_know_this_transmits=True, out=None),
                {"host_stack_processes_injected": None, "h1_replies": None},
            ),
        )
        with _offline_guard(), mock.patch.object(
            a0_checks_bpf, "iface_info", side_effect=AssertionError("guard 应先于 iface_info 返回")
        ):
            for fn, ns, fields in cases:
                env = fn(ns)
                self.assertEqual(env["verdict"], "unsupported", fn.__name__)
                self.assertEqual(env["confidence"], "none")
                self.assertIs(env["transmitted"], False, fn.__name__)
                self.assertEqual(env["fields"], fields, fn.__name__)
                self.assertTrue(any("不是 macOS" in note for note in env["notes"]), fn.__name__)
                self.assertTrue(env["next_steps"], fn.__name__)
                self.assertNotIn("a0_platform.py", json.dumps(env, ensure_ascii=False))

    def test_hoststack_autodetect_without_iface_is_blocked(self):
        with mock.patch.object(a0_host, "_is_macos", return_value=False), mock.patch(
            "subprocess.run", side_effect=AssertionError("不应启动子进程")
        ):
            env = check_hoststack(
                argparse.Namespace(iface=None, i_know_this_transmits=False, out=None)
            )
        self.assertEqual(env["verdict"], "blocked")
        self.assertEqual(env["fields"], {"host_stack_processes_injected": None, "h1_replies": None})
        self.assertIs(env["transmitted"], False)
        self.assertTrue(any("自动探测失败" in note for note in env["notes"]))
        self.assertTrue(any("uplink-check" in step for step in env["next_steps"]))

    def test_autodetect_uplink_priority(self):
        wired = [{"iface": "en5"}, {"iface": "en6"}]
        cases = (
            ({"default_route": {"interface": "en6"}, "wired_uplinks": wired, "wifi_uplinks": [{"iface": "en0"}]}, "en6"),
            ({"default_route": {"interface": "en0"}, "wired_uplinks": wired, "wifi_uplinks": [{"iface": "en0"}]}, "en5"),
            ({"default_route": {"interface": "en0"}, "wired_uplinks": [], "wifi_uplinks": [{"iface": "en0"}]}, "en0"),
            ({"default_route": {"interface": None}, "wired_uplinks": [], "wifi_uplinks": [{"iface": "en0"}]}, "en0"),
            ({"default_route": {"interface": None}, "wired_uplinks": [], "wifi_uplinks": []}, None),
        )
        for state, expected in cases:
            with mock.patch.object(a0_checks_uplink, "collect_uplink_state", return_value=state):
                self.assertEqual(a0_checks_uplink._autodetect_uplink(), expected, state)
        with mock.patch.object(
            a0_checks_uplink, "collect_uplink_state", side_effect=RuntimeError("boom")
        ):
            self.assertIsNone(a0_checks_uplink._autodetect_uplink())

    def test_pick_test_ip(self):
        info = {"ipv4": "10.164.90.50", "netmask_hex": 0xFFFFFE00}
        with mock.patch.object(a0_checks_bpf, "iface_info", return_value=info):
            ip, reason = _pick_test_ip("en5", {"10.164.90.250": "aa:bb:cc:dd:ee:ff"})
            self.assertEqual(ip, "10.164.90.251")
            self.assertIn(".251", reason)
            ip, reason = _pick_test_ip("en5", {}, override="192.0.2.9")
            self.assertEqual((ip, reason), ("192.0.2.9", "命令行覆盖"))
        with mock.patch.object(a0_checks_bpf, "iface_info", return_value={}):
            ip, reason = _pick_test_ip("en5", {})
        self.assertEqual(ip, "198.18.0.77")
        self.assertIn("RFC 2544", reason)


class DryRunTest(unittest.TestCase):
    def test_write_probe_dry_run_outputs_plan_only(self):
        with _offline_guard():
            env = check_bpf_write_probe(
                argparse.Namespace(
                    iface="en5", count=3, i_know_this_transmits=False, witness_iface=None, witness_count=0, out=None
                )
            )
        self.assertEqual(env["check"], "A0-3")
        self.assertEqual(env["check_name"], "bpf-write-probe")
        self.assertIs(env["transmitted"], False)
        self.assertEqual(env["verdict"], "unsupported")
        self.assertIs(env["transmits_by_design"], True)
        self.assertIs(env["needs_root"], True)
        planned = env["evidence"]["planned_frames"]
        self.assertEqual(len(planned), 3)
        self.assertEqual(len(env["evidence"]["tokens"]), 3)
        for idx, item in enumerate(planned):
            self.assertEqual(item["index"], idx)
            self.assertEqual(item["dst"], "ff:ff:ff:ff:ff:ff")
            self.assertEqual(item["ethertype"], "0x88b5")
            self.assertGreaterEqual(item["len"], 60)
            self.assertTrue(item["src"].startswith("02:"), item["src"])
            self.assertTrue(is_valid_mac(item["src"]))
            raw = bytes.fromhex(item["hex"])
            self.assertEqual(len(raw), item["len"])
            self.assertEqual(raw[12:14], struct.pack("!H", ETHERTYPE_A0_PROBE))
        self.assertTrue(any("sudo mmcd a0 bpf-write-probe en5" in step for step in env["next_steps"]))
        self.assertTrue(any("--i-know-this-transmits" in note for note in env["notes"]))
        self.assertIn("external_witness_howto", env["evidence"])
        self.assertNotIn("a0_platform.py", json.dumps(env, ensure_ascii=False))

    def test_srcmac_dry_run_control_and_enforce_rounds(self):
        with _offline_guard():
            env = check_bpf_srcmac(
                argparse.Namespace(
                    iface="en5",
                    count=4,
                    i_know_this_transmits=False,
                    spoof_mac="02:AA:BB:CC:DD:EE",
                    skip_control=False,
                    out=None,
                )
            )
            env_skip = check_bpf_srcmac(
                argparse.Namespace(
                    iface="en5",
                    count=4,
                    i_know_this_transmits=False,
                    spoof_mac=None,
                    skip_control=True,
                    out=None,
                )
            )
        self.assertEqual(env["check"], "A0-4")
        self.assertIs(env["transmitted"], False)
        self.assertEqual(env["verdict"], "unsupported")
        self.assertEqual(env["evidence"]["spoof_mac"], "02:aa:bb:cc:dd:ee")
        planned = env["evidence"]["planned_frames"]
        self.assertEqual(len(planned), 8)  # 4 实验组 + 4 对照组
        self.assertEqual({item["src"] for item in planned}, {"02:aa:bb:cc:dd:ee"})
        self.assertEqual(env["evidence"]["control_round"]["BIOCSHDRCMPLT"], 0)
        self.assertEqual(env["evidence"]["enforce_round"]["BIOCSHDRCMPLT"], 1)
        self.assertEqual(len(env["evidence"]["tokens"]["enforce"]), 4)
        self.assertEqual(len(env["evidence"]["tokens"]["control"]), 4)
        self.assertTrue(
            any("sudo mmcd a0 bpf-srcmac-check en5" in step for step in env["next_steps"])
        )
        self.assertEqual(len(env_skip["evidence"]["planned_frames"]), 4)
        # skip-control 只跳过对照组帧；control token 仍先构造并记录，便于对照分析
        self.assertEqual(len(env_skip["evidence"]["tokens"]["control"]), 4)
        self.assertTrue(env_skip["evidence"]["spoof_mac"].startswith("02:"))
        self.assertTrue(is_valid_mac(env_skip["evidence"]["spoof_mac"]))
        self.assertNotIn("a0_platform.py", json.dumps(env, ensure_ascii=False))

    def test_loopback_dry_run_phases(self):
        with _offline_guard():
            env = check_bpf_loopback(
                argparse.Namespace(iface="en5", count=2, i_know_this_transmits=False, out=None)
            )
        self.assertEqual(env["check"], "A0-5")
        self.assertIs(env["transmitted"], False)
        self.assertEqual(env["verdict"], "unsupported")
        self.assertEqual(len(env["evidence"]["planned_frames"]), 4)
        phases = env["evidence"]["phases"]
        self.assertEqual(len(phases["phase1"]["tokens"]), 2)
        self.assertEqual(len(phases["phase2"]["tokens"]), 2)
        self.assertIn("BIOCSSEESENT=0", phases["phase2"]["说明"])
        self.assertTrue(any("sudo mmcd a0 bpf-loopback-check en5" in s for s in env["next_steps"]))
        self.assertNotIn("a0_platform.py", json.dumps(env, ensure_ascii=False))

    def test_hoststack_dry_run_builds_h1_h2_plan(self):
        fake_iface = {
            "name": "en5",
            "exists": True,
            "is_up": True,
            "is_running": True,
            "is_loopback": False,
            "is_pointopoint": False,
            "has_ipv4": True,
            "ipv4": "10.164.90.50",
            "netmask": "255.255.254.0",
            "netmask_hex": 0xFFFFFE00,
            "ether": "00:11:22:33:44:55",
        }
        with _offline_guard(), mock.patch.object(
            a0_checks_bpf, "iface_info", return_value=fake_iface
        ), mock.patch.object(
            a0_checks_common, "iface_info", return_value=fake_iface
        ), mock.patch.object(
            a0_checks_bpf, "arp_table", return_value=({}, {"ok": True, "count": 0, "raw_lines": []})
        ):
            env = check_hoststack(
                argparse.Namespace(
                    iface="en5",
                    i_know_this_transmits=False,
                    count=2,
                    test_ip=None,
                    skip_arp_cache_probe=False,
                    direct_link=False,
                    out=None,
                )
            )
        self.assertEqual(env["check"], "A0-6")
        self.assertIs(env["transmitted"], False)
        self.assertEqual(env["verdict"], "unsupported")
        self.assertEqual(env["evidence"]["iface_autodetect"], {"autodetected": False, "iface": "en5"})
        planned = env["evidence"]["planned_frames"]
        self.assertEqual(len(planned), 2)
        self.assertEqual({item["ethertype"] for item in planned}, {"0x0806"})
        self.assertEqual(env["evidence"]["host"]["test_ip"], "10.164.90.250")
        self.assertEqual(env["evidence"]["host"]["ipv4"], "10.164.90.50")
        self.assertEqual(len(env["evidence"]["method"]), 3)
        self.assertTrue(any("sudo mmcd a0 hoststack-check en5" in s for s in env["next_steps"]))
        self.assertNotIn("a0_platform.py", json.dumps(env, ensure_ascii=False))


class CliTest(unittest.TestCase):
    def _run_cli(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = a0_cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_build_parser_prog_and_subcommands(self):
        parser = a0_cli.build_parser()
        self.assertEqual(parser.prog, "mmcd a0")
        sub = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
        self.assertEqual(len(sub), 1)
        self.assertEqual(
            set(sub[0].choices),
            {
                "tuntaposx-check",
                "utun-check",
                "uplink-check",
                "bpf-write-probe",
                "bpf-srcmac-check",
                "bpf-loopback-check",
                "hoststack-check",
                "matrix",
                "self-test",
                "help",
            },
        )
        self.assertEqual(a0_cli.build_parser(prog="custom").prog, "custom")
        # 命令提示与 prog 都指向 mmcd a0，不再出现旧单文件脚本名
        self.assertIn("mmcd a0", parser.format_usage())

    def test_parser_accepts_all_documented_flags(self):
        parser = a0_cli.build_parser()
        ns = parser.parse_args(["tuntaposx-check", "--out", "a.json"])
        self.assertEqual((ns.command, ns.out), ("tuntaposx-check", "a.json"))
        ns = parser.parse_args(["utun-check", "--create-probe", "--out", "a.json"])
        self.assertIs(ns.create_probe, True)
        self.assertEqual(ns.out, "a.json")
        ns = parser.parse_args(["uplink-check", "--usb", "--out", "a.json"])
        self.assertIs(ns.usb, True)
        ns = parser.parse_args(
            [
                "bpf-write-probe",
                "en5",
                "--i-know-this-transmits",
                "--witness-iface",
                "en0",
                "--count",
                "5",
                "--witness-count",
                "2",
                "--out",
                "a.json",
            ]
        )
        self.assertEqual(ns.iface, "en5")
        self.assertIs(ns.i_know_this_transmits, True)
        self.assertEqual(ns.witness_iface, "en0")
        self.assertEqual(ns.count, 5)
        self.assertEqual(ns.witness_count, 2)
        self.assertEqual(ns.out, "a.json")
        defaults = parser.parse_args(["bpf-write-probe", "en5"])
        self.assertIs(defaults.i_know_this_transmits, False)
        self.assertIsNone(defaults.witness_iface)
        self.assertEqual(defaults.count, 8)
        self.assertEqual(defaults.witness_count, 0)
        ns = parser.parse_args(
            [
                "bpf-srcmac-check",
                "en5",
                "--i-know-this-transmits",
                "--spoof-mac",
                "02:00:00:00:00:01",
                "--skip-control",
                "--witness-src-mac",
                "02:00:00:00:00:01",
                "--count",
                "3",
            ]
        )
        self.assertEqual(ns.spoof_mac, "02:00:00:00:00:01")
        self.assertIs(ns.skip_control, True)
        self.assertEqual(ns.witness_src_mac, "02:00:00:00:00:01")
        self.assertEqual(ns.count, 3)
        ns = parser.parse_args(["bpf-loopback-check", "en5", "--count", "2"])
        self.assertEqual(ns.count, 2)
        ns = parser.parse_args(
            [
                "hoststack-check",
                "--test-ip",
                "198.18.0.77",
                "--skip-arp-cache-probe",
                "--direct-link",
                "--count",
                "4",
            ]
        )
        self.assertIsNone(ns.iface)
        self.assertEqual(ns.test_ip, "198.18.0.77")
        self.assertIs(ns.skip_arp_cache_probe, True)
        self.assertIs(ns.direct_link, True)
        self.assertEqual(ns.count, 4)
        ns = parser.parse_args(["hoststack-check", "en5"])
        self.assertEqual(ns.iface, "en5")
        self.assertEqual(ns.count, 2)
        self.assertIs(ns.i_know_this_transmits, False)
        ns = parser.parse_args(["matrix", "--results", "a.json", "b.json", "--usb"])
        self.assertEqual(ns.results, ["a.json", "b.json"])
        self.assertIs(ns.usb, True)

    def test_help_subcommand_empty_argv_and_version(self):
        code, out, err = self._run_cli(["help"])
        self.assertEqual(code, 0)
        self.assertIn("mmcd a0", out)
        self.assertIn("bpf-write-probe", out)
        self.assertIn("self-test", out)
        self.assertEqual(err, "")
        code, out, err = self._run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("usage: mmcd a0", out)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
            a0_cli.main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(buf.getvalue().strip(), "mmcd a0 1.0.0")

    def test_readonly_commands_non_macos_json(self):
        with _offline_guard():
            for cmd in ("tuntaposx-check", "utun-check", "uplink-check"):
                code, out, err = self._run_cli([cmd])
                self.assertEqual(code, 0, cmd)
                self.assertEqual(err, "", cmd)
                data = json.loads(out)
                self.assertEqual(data["verdict"], "unsupported", cmd)
                self.assertEqual(data["confidence"], "none", cmd)
                self.assertIs(data["transmitted"], False, cmd)
                self.assertIsInstance(data["fields"], dict, cmd)
                self.assertTrue(data["platform"]["is_macos"] is False)
                self.assertNotIn("a0_platform.py", out)
        # 即使 --out 落盘，stdout 仍是同一份 JSON
        with _offline_guard(), tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a0_A0-7.json")
            code, out, err = self._run_cli(["uplink-check", "--out", path])
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            with open(path, "r", encoding="utf-8") as fp:
                self.assertEqual(json.load(fp), json.loads(out))

    def test_dry_run_write_probe_cli_and_out_file(self):
        with _offline_guard(), tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a0_A0-3.json")
            code, out, err = self._run_cli(
                ["bpf-write-probe", "en5", "--count", "3", "--out", path]
            )
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            data = json.loads(out)
            with open(path, "r", encoding="utf-8") as fp:
                on_disk = json.load(fp)
        self.assertEqual(on_disk, data)
        self.assertEqual(data["check"], "A0-3")
        self.assertIs(data["transmitted"], False)
        self.assertEqual(data["verdict"], "unsupported")
        self.assertEqual(len(data["evidence"]["planned_frames"]), 3)
        self.assertTrue(any("sudo mmcd a0 bpf-write-probe en5" in s for s in data["next_steps"]))
        self.assertNotIn("a0_platform.py", out)

    def test_dry_run_srcmac_gate_and_unsupported_without_bpf(self):
        with _offline_guard():
            code, out, err = self._run_cli(["bpf-srcmac-check", "en5", "--count", "2"])
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertEqual(data["check"], "A0-4")
            self.assertIs(data["transmitted"], False)
            self.assertEqual(len(data["evidence"]["planned_frames"]), 4)
            self.assertTrue(any("sudo mmcd a0 bpf-srcmac-check en5" in s for s in data["next_steps"]))
            # 即使显式确认发帧，非 macOS 也必须在打开 BPF 前返回 unsupported
            code, out, err = self._run_cli(
                ["bpf-srcmac-check", "en5", "--count", "2", "--i-know-this-transmits"]
            )
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertEqual(data["verdict"], "unsupported")
            self.assertIs(data["transmitted"], False)
            self.assertEqual(data["fields"], {"preserved": None, "preserved_ratio": None})
            self.assertTrue(any("不是 macOS" in note for note in data["notes"]))

    def test_hoststack_autodetect_cli_blocked(self):
        with mock.patch.object(a0_host, "_is_macos", return_value=False), mock.patch(
            "subprocess.run", side_effect=AssertionError("不应启动子进程")
        ):
            code, out, err = self._run_cli(["hoststack-check"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["check"], "A0-6")
        self.assertEqual(data["verdict"], "blocked")
        self.assertIs(data["transmitted"], False)
        self.assertEqual(
            data["fields"], {"host_stack_processes_injected": None, "h1_replies": None}
        )

    def test_self_test_cli_output_and_exit_zero(self):
        code, out, err = self._run_cli(["self-test"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["kind"], "self-test")
        self.assertEqual(data["tool"], TOOL)
        self.assertTrue(data["ok"])
        self.assertEqual(data["passed"], data["total"])
        self.assertGreaterEqual(data["total"], 18)
        self.assertTrue(all(item["ok"] for item in data["tests"]))
        self.assertIsInstance(data["platform"], dict)
        self.assertIsInstance(data["platform"]["is_macos"], bool)

    def test_error_envelope_returns_one(self):
        with mock.patch.object(a0_host, "_is_macos", return_value=False), mock.patch.object(
            a0_host, "_run", side_effect=AssertionError("不应调用 _run")
        ), mock.patch.object(
            a0_cli, "check_tuntaposx", side_effect=RuntimeError("boom")
        ):
            code, out, err = self._run_cli(["tuntaposx-check"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["check"], "tuntaposx-check")
        self.assertEqual(data["verdict"], "error")
        self.assertIn("RuntimeError: boom", data["error"])
        self.assertIn("traceback", data)
        self.assertEqual(data["tool"], TOOL)
        self.assertEqual(data["version"], VERSION)
        self.assertIsInstance(data["platform"], dict)

    def test_keyboard_interrupt_returns_130(self):
        with mock.patch.object(a0_cli, "check_tuntaposx", side_effect=KeyboardInterrupt):
            code, out, err = self._run_cli(["tuntaposx-check"])
        self.assertEqual(code, 130)
        self.assertEqual(out, "")
        self.assertIn("已中断", err)


class SelfTestTest(unittest.TestCase):
    def test_run_self_test_structured_and_silent(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            out = a0_selftest.run_self_test()
        self.assertEqual(buf.getvalue(), "")
        self.assertEqual(out["tool"], TOOL)
        self.assertEqual(out["version"], VERSION)
        self.assertEqual(out["kind"], "self-test")
        self.assertTrue(out["ok"])
        self.assertEqual(out["passed"], out["total"])
        self.assertGreaterEqual(out["total"], 18)
        self.assertEqual(len(out["tests"]), out["total"])
        names = [item["test"] for item in out["tests"]]
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(all(item["ok"] for item in out["tests"]))
        for expected in (
            "ioctl 编码常量（XNU bpf.h）",
            "MAC 解析",
            "IPv4 解析",
            "以太探针帧",
            "ARP 帧构造/解析",
            "探针 token 唯一性",
            "BPF 缓冲区解析（bpf_hdr 布局/对齐）",
            "ifconfig 解析（en0 Wi-Fi / en5 有线 / utun L3）",
            "ARP 表解析（含非补零 MAC）",
            "目标 USB 芯片识别（0e8d/7961，无 serial_num）",
            "决策矩阵：全绿 → A1 可行",
            "决策矩阵：TAP 可用时 A1 走 TAP（不受 A0-4 影响）",
            "决策矩阵：A0-4 失败 → A1 死亡 → A2/A3/VM",
            "决策矩阵：A2 不被 A0-4 否决（NAT 不要求保留源 MAC）",
            "决策矩阵：A0-3 失败 → A1 死亡",
            "决策矩阵：A0-5 失败 → A1 带 workaround 可行",
            "决策矩阵：无有线 → A1 blocked / A2 仍可行 / A3 缺卡",
            "决策矩阵：空输入不崩",
            "非 macOS 降级不崩（强制 patch 平台事实，unsupported JSON）",
            "发帧 dry-run 只输出计划（无系统调用）",
            "命令提示统一为 mmcd a0 形式",
            "--results 文件加载",
        ):
            self.assertIn(expected, names)

    def test_run_self_test_makes_no_subprocess_calls(self):
        with mock.patch("subprocess.run", side_effect=AssertionError("自检不应启动子进程")):
            out = a0_selftest.run_self_test()
        self.assertTrue(out["ok"], [item for item in out["tests"] if not item["ok"]])
        self.assertEqual(out["passed"], out["total"])
        self.assertNotIn("a0_platform.py", json.dumps(out, ensure_ascii=False))

    def test_self_test_prints_json_and_returns_zero(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = a0_selftest.self_test()
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["kind"], "self-test")
        self.assertTrue(data["ok"])
        self.assertEqual(data["passed"], data["total"])
        self.assertTrue(all(item["ok"] for item in data["tests"]))

    def test_run_self_test_reports_failure_and_self_test_returns_one(self):
        with mock.patch.object(a0_selftest, "_parse_bpf_buffer", return_value=[]):
            out = a0_selftest.run_self_test()
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = a0_selftest.self_test()
        self.assertFalse(out["ok"])
        self.assertEqual(out["passed"], out["total"] - 1)
        failed = [item for item in out["tests"] if not item["ok"]]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["test"], "BPF 缓冲区解析（bpf_hdr 布局/对齐）")
        self.assertIn("error", failed[0])
        self.assertEqual(code, 1)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["ok"])
        self.assertEqual(data["passed"], data["total"] - 1)


_LIVE_IFACE = {
    "name": "en5",
    "exists": True,
    "is_up": True,
    "is_running": True,
    "is_loopback": False,
    "is_pointopoint": False,
    "has_ipv4": True,
    "ipv4": "10.164.90.50",
    "netmask": "255.255.254.0",
    "netmask_hex": 0xFFFFFE00,
    "ether": "00:11:22:33:44:55",
}
_LIVE_HOST_MAC = bytes.fromhex("001122334455")


def _fake_bpf(state):
    """构造模拟 BPFDevice：记录写入帧并按 mode 返回观察结果。

    state:
        frames: 已写入帧列表（共享）
        mode:   all（A0-3/A0-4）、loopback（A0-5）、hoststack（A0-6）
        rewrite: hdrcmplt=0 时是否把源 MAC 改写成网卡 MAC（模拟内核）
        reply_packets: hoststack 模式下读侧返回的包
    """

    class FakeBPF:
        def __init__(self, iface):
            self.iface = iface
            self.fd = 100 + len(state["devices"])
            state["devices"].append(self)
            self.hdrcmplt = 0
            self.seesent = 1
            self.blen = 4096

        def setup(self, buffer_bytes=262144, immediate=True, promiscuous=False):
            return {
                "iface": self.iface,
                "open": {"ok": True},
                "bind": {"ok": True},
                "dlt": 1,
                "blen": 4096,
                "version": {"major": 2, "minor": 0},
                "hdrcmplt": 0,
                "seesent": 1,
            }

        def flush(self):
            return True

        def close(self):
            self.fd = -1

        def set_hdrcmplt(self, on):
            self.hdrcmplt = 1 if on else 0
            return {"ok": True, "errno": 0, "err": None}

        def get_hdrcmplt(self):
            return self.hdrcmplt

        def set_seesent(self, on):
            self.seesent = 1 if on else 0
            return {"ok": True, "errno": 0, "err": None}

        def get_seesent(self):
            return self.seesent

        def write_frame(self, frame):
            data = bytes(frame)
            if self.hdrcmplt == 0 and state.get("rewrite", True):
                data = data[:6] + _LIVE_HOST_MAC + data[12:]
            state["frames"].append(data)
            return {"ok": True, "n": len(frame), "errno": 0, "err": None}

        def read_packets(self, duration_s, max_packets=4096):
            mode = state["mode"]
            if mode == "hoststack":
                return list(state.get("reply_packets", []))
            if mode == "loopback" and not self.seesent:
                return []
            return [{"data": frame, "caplen": len(frame)} for frame in state["frames"]]

    return FakeBPF


@contextlib.contextmanager
def _live_env(state, extra=()):
    """模拟 macOS 运行环境：关键平台事实与 BPF 设备全部替换为内存桩。"""
    fake = _fake_bpf(state)
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(a0_host, "_is_macos", return_value=True))
        stack.enter_context(mock.patch.object(a0_host, "_is_root", return_value=True))
        stack.enter_context(mock.patch.object(a0_host, "_platform_summary", return_value={"is_macos": True}))
        stack.enter_context(mock.patch.object(a0_checks_bpf, "iface_info", return_value=_LIVE_IFACE))
        stack.enter_context(mock.patch.object(a0_checks_srcmac, "iface_info", return_value=_LIVE_IFACE))
        stack.enter_context(mock.patch.object(a0_checks_common, "iface_info", return_value=_LIVE_IFACE))
        stack.enter_context(mock.patch.object(a0_checks_common, "same_subnet", return_value=True))
        stack.enter_context(mock.patch.object(a0_checks_bpf, "BPFDevice", fake))
        stack.enter_context(mock.patch.object(a0_checks_srcmac, "BPFDevice", fake))
        stack.enter_context(mock.patch.object(a0_checks_common, "BPFDevice", fake))
        stack.enter_context(mock.patch.object(time, "sleep", return_value=None))
        for patcher in extra:
            stack.enter_context(patcher)
        yield fake


class LivePathMockTest(unittest.TestCase):
    """在内存桩上执行 A0-3 至 A0-7 的真实发帧判定分支（不接触真实 BPF/网卡）。"""

    def test_a0_3_delivered_via_witness(self):
        state = {"frames": [], "devices": [], "mode": "all", "rewrite": False}
        with _live_env(state):
            env = check_bpf_write_probe(
                argparse.Namespace(
                    iface="en5", count=2, i_know_this_transmits=True, witness_iface="en0", witness_count=0, out=None
                )
            )
        self.assertEqual(env["verdict"], "pass", env["notes"])
        self.assertEqual(env["confidence"], "high")
        self.assertIs(env["fields"]["delivered"], True)
        self.assertIs(env["fields"]["write_ok"], True)
        self.assertEqual(env["fields"]["witness_observed"], 2)
        self.assertEqual(env["evidence"]["witness_observations"][0]["src_mac"], "00:11:22:33:44:55")

    def test_a0_4_preserves_spoofed_src_mac(self):
        state = {"frames": [], "devices": [], "mode": "all", "rewrite": True}
        with _live_env(state):
            env = check_bpf_srcmac(
                argparse.Namespace(
                    iface="en5",
                    count=2,
                    i_know_this_transmits=True,
                    spoof_mac="02:aa:bb:cc:dd:ee",
                    skip_control=False,
                    witness_iface="en0",
                    witness_src_mac=None,
                    out=None,
                )
            )
        self.assertEqual(env["verdict"], "pass", env["notes"])
        self.assertEqual(env["confidence"], "high")
        self.assertIs(env["fields"]["preserved"], True)
        self.assertEqual(env["fields"]["preserved_ratio"], 1.0)
        self.assertIs(env["fields"]["kernel_rewrites_src"], True)
        self.assertIs(env["fields"]["eafnosupport_bug"], False)
        self.assertEqual(env["evidence"]["control_round"]["self_src_counts"], {"00:11:22:33:44:55": 2})
        self.assertEqual(env["evidence"]["enforce_round"]["witness_src_counts"], {"02:aa:bb:cc:dd:ee": 2})

    def test_a0_4_manual_witness_src_mac(self):
        state = {"frames": [], "devices": [], "mode": "all", "rewrite": True}
        with _live_env(state):
            env = check_bpf_srcmac(
                argparse.Namespace(
                    iface="en5",
                    count=2,
                    i_know_this_transmits=True,
                    spoof_mac="02:aa:bb:cc:dd:ee",
                    skip_control=True,
                    witness_iface=None,
                    witness_src_mac="02:AA:BB:CC:DD:EE",
                    out=None,
                )
            )
        self.assertEqual(env["verdict"], "pass", env["notes"])
        self.assertIs(env["fields"]["preserved"], True)
        self.assertEqual(env["evidence"]["manual_witness_src_mac"], "02:aa:bb:cc:dd:ee")

    def test_a0_5_suppresses_own_frames_after_seesent_zero(self):
        state = {"frames": [], "devices": [], "mode": "loopback", "rewrite": False}
        with _live_env(state):
            env = check_bpf_loopback(
                argparse.Namespace(iface="en5", count=2, i_know_this_transmits=True, out=None)
            )
        self.assertEqual(env["verdict"], "pass", env["notes"])
        self.assertEqual(env["confidence"], "high")
        self.assertIs(env["fields"]["suppressible"], True)
        self.assertEqual(env["fields"]["default_sees_own"], 2)
        self.assertEqual(env["fields"]["in_only_sees_own"], 0)
        self.assertIs(env["fields"]["seesent_set_ok"], True)

    def test_a0_6_hoststack_negative_and_h1_positive(self):
        arp_patch = mock.patch.object(
            a0_checks_bpf, "arp_table", return_value=({}, {"ok": True, "count": 0, "raw_lines": []})
        )
        delete_patch = mock.patch.object(
            a0_checks_bpf, "arp_delete", return_value={"ip": "10.164.90.250", "ok": True}
        )
        state = {"frames": [], "devices": [], "mode": "hoststack", "rewrite": False, "reply_packets": []}
        with _live_env(state, extra=[arp_patch, delete_patch]):
            env = check_hoststack(
                argparse.Namespace(
                    iface="en5",
                    i_know_this_transmits=True,
                    count=2,
                    test_ip=None,
                    skip_arp_cache_probe=False,
                    direct_link=False,
                    out=None,
                )
            )
        self.assertEqual(env["verdict"], "pass", env["notes"])
        self.assertEqual(env["confidence"], "medium")
        self.assertIs(env["fields"]["host_stack_processes_injected"], False)
        self.assertEqual(env["fields"]["h1_replies"], 0)
        self.assertIs(env["fields"]["h2_arp_cached"], False)
        self.assertEqual(env["evidence"]["host"]["test_ip"], "10.164.90.250")

        reply = arp_frame(
            2, "00:11:22:33:44:55", "10.164.90.50", "02:00:00:00:00:01", "198.18.0.251", "02:00:00:00:00:01"
        )
        state = {
            "frames": [],
            "devices": [],
            "mode": "hoststack",
            "rewrite": False,
            "reply_packets": [{"data": reply, "caplen": len(reply)}],
        }
        with _live_env(state):
            env = check_hoststack(
                argparse.Namespace(
                    iface="en5",
                    i_know_this_transmits=True,
                    count=2,
                    test_ip=None,
                    skip_arp_cache_probe=True,
                    direct_link=False,
                    out=None,
                )
            )
        self.assertEqual(env["verdict"], "fail", env["notes"])
        self.assertEqual(env["confidence"], "high")
        self.assertIs(env["fields"]["host_stack_processes_injected"], True)
        self.assertEqual(env["fields"]["h1_replies"], 1)

    def test_a0_7_recommends_wired_uplink_and_counts_target_radios(self):
        ifconfig = (
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tether 3c:22:fb:11:22:33\n"
            "\tinet 10.164.90.60 netmask 0xfffffe00 broadcast 10.164.91.255\n"
            "\tstatus: active\n"
            "en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tether 00:11:22:33:44:55\n"
            "\tinet 10.164.90.50 netmask 0xfffffe00 broadcast 10.164.91.255\n"
            "\tstatus: active\n"
            "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
        )
        ifaces = a0_netif.parse_ifconfig(ifconfig)
        extra = [
            mock.patch.object(a0_netif, "list_interfaces", return_value=(ifaces, {"ok": True})),
            mock.patch.object(
                a0_netif, "hardware_ports", return_value={"en0": "Wi-Fi", "en5": "USB 10/100/1000 LAN"}
            ),
            mock.patch.object(
                a0_netif,
                "default_route",
                return_value={"ok": True, "gateway": "10.164.90.1", "interface": "en5"},
            ),
            mock.patch.object(
                a0_netif,
                "usb_wifi_adapters",
                return_value=(
                    [
                        {"name": "MT7921AU", "vendor_id": "0x0e8d", "product_id": "0x7961", "manufacturer": "MediaTek Inc."},
                        {"name": "MT7921AU #2", "vendor_id": "0x0e8d", "product_id": "0x7961", "manufacturer": "MediaTek Inc."},
                    ],
                    {"ok": True, "reason": None},
                ),
            ),
            mock.patch.object(a0_netif, "wifi_ssid", return_value="CampusNet"),
        ]
        with _live_env({"frames": [], "devices": [], "mode": "all"}, extra=extra):
            env = check_uplink(argparse.Namespace(usb=True, out=None))
        self.assertEqual(env["verdict"], "pass", env["notes"])
        self.assertIs(env["fields"]["wired_uplink"], True)
        self.assertIs(env["fields"]["wifi_uplink"], True)
        self.assertEqual(env["fields"]["recommended_uplink"], "en5")
        self.assertEqual(env["fields"]["radio_count"], 2)
        self.assertIs(env["fields"]["default_route_is_wifi"], False)
        self.assertEqual(env["evidence"]["wifi_ssid"], {"en0": "CampusNet"})

    def test_a0_1_tap_pass_and_fail(self):
        extra = [
            mock.patch.object(
                a0_checks_tap, "_scan_tap_devices", return_value=[{"path": "/dev/tap0", "open_ok": True}]
            ),
            mock.patch.object(a0_checks_tap, "_scan_kexts", return_value=[]),
            mock.patch.object(a0_checks_tap, "_loaded_kexts", return_value={"ok": True, "matched": []}),
            mock.patch.object(
                a0_checks_tap,
                "_bpf_preflight",
                return_value={"bind": {"ok": True}, "dlt": 1, "dlt_name": "DLT_EN10MB(1) 以太网"},
            ),
            mock.patch.object(
                a0_host, "_run", return_value={"ok": True, "out": "", "err": "", "rc": 0, "cmd": []}
            ),
        ]
        with _live_env({"frames": [], "devices": [], "mode": "all"}, extra=extra):
            env = check_tuntaposx(argparse.Namespace(out=None))
        self.assertEqual(env["verdict"], "pass", env["notes"])
        self.assertEqual(env["confidence"], "high")
        self.assertIs(env["fields"]["tap_available"], True)
        self.assertIs(env["evidence"]["tap_bpf_dlt_proof"][0]["dlt_is_en10mb"], True)

        extra = [
            mock.patch.object(a0_checks_tap, "_scan_tap_devices", return_value=[]),
            mock.patch.object(a0_checks_tap, "_scan_kexts", return_value=[]),
            mock.patch.object(a0_checks_tap, "_loaded_kexts", return_value={"ok": True, "matched": []}),
            mock.patch.object(
                a0_host, "_run", return_value={"ok": True, "out": "", "err": "", "rc": 0, "cmd": []}
            ),
        ]
        with _live_env({"frames": [], "devices": [], "mode": "all"}, extra=extra):
            env = check_tuntaposx(argparse.Namespace(out=None))
        self.assertEqual(env["verdict"], "fail", env["notes"])
        self.assertIs(env["fields"]["tap_available"], False)

    def test_a0_2_utun_l3_only(self):
        extra = [
            mock.patch.object(
                a0_checks_utun,
                "list_interfaces",
                return_value=(
                    {
                        "utun3": {
                            "flags": ["UP", "POINTOPOINT", "RUNNING"],
                            "ether": None,
                            "ipv4": None,
                            "inet6": [],
                        }
                    },
                    {"ok": True},
                ),
            ),
            mock.patch.object(
                a0_checks_utun,
                "_bpf_preflight",
                return_value={"bind": {"ok": True}, "dlt": 0, "dlt_name": "DLT_NULL(0) 无链路层头/回环"},
            ),
        ]
        with _live_env({"frames": [], "devices": [], "mode": "all"}, extra=extra):
            env = check_utun(argparse.Namespace(create_probe=False, out=None))
        self.assertEqual(env["verdict"], "fail", env["notes"])
        self.assertEqual(env["confidence"], "high")
        self.assertIs(env["fields"]["l2_capable"], False)
        self.assertIs(env["fields"]["l3_capable"], True)
        self.assertEqual(env["fields"]["dlt"], 0)
        self.assertIs(env["fields"]["utun_present"], True)

    def test_a0_2_utun_present_but_bpf_bind_failed(self):
        extra = [
            mock.patch.object(
                a0_checks_utun,
                "list_interfaces",
                return_value=(
                    {
                        "utun0": {
                            "flags": ["UP", "POINTOPOINT", "RUNNING"],
                            "ether": None,
                            "ipv4": None,
                            "inet6": [],
                        }
                    },
                    {"ok": True},
                ),
            ),
            mock.patch.object(
                a0_checks_utun,
                "_bpf_preflight",
                return_value={
                    "bind": {"ok": False, "reason": "no_such_interface", "errno": 6},
                    "dlt": None,
                    "dlt_name": None,
                },
            ),
        ]
        with _live_env({"frames": [], "devices": [], "mode": "all"}, extra=extra):
            env = check_utun(argparse.Namespace(create_probe=False, out=None))
        self.assertEqual(env["verdict"], "fail")
        self.assertEqual(env["confidence"], "medium")
        self.assertIsNone(env["fields"]["dlt"])
        self.assertIs(env["fields"]["utun_present"], True)
        basis = env["evidence"]["basis"]
        self.assertIn("存在 1 个 utun", basis)
        self.assertIn("BPF 绑定或打开未获得 DLT", basis)
        self.assertNotIn("无现存 utun 实例", basis)


if __name__ == "__main__":
    unittest.main()
