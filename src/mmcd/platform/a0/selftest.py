"""A0 离线自检。

自检不执行任何系统探测命令，也不打开 BPF/TAP/utun 设备：
- 纯解析、帧构造、常量与矩阵逻辑直接断言；
- 非 macOS 降级分支通过临时替换 host._is_macos 与 host._run 强制进入，
  因此在 macOS 探针机上运行也完全离线；
- 需要系统命令参与的用例（arp_table、usb_wifi_adapters）注入伪输出。

对外接口：
    run_self_test() -> dict   只返回结构化结果，不打印；
    self_test() -> int        打印 JSON 并返回 0（全部通过）或 1（存在失败）。
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import tempfile

from . import host, netif
from .bpf import _parse_bpf_buffer
from .checks_bpf import check_bpf_loopback, check_bpf_write_probe, check_hoststack
from .checks_srcmac import check_bpf_srcmac
from .checks_tap import check_tuntaposx
from .checks_utun import check_utun
from .checks_uplink import check_uplink
from .constants import (
    BIOCGBLEN,
    BIOCGDLT,
    BIOCGSEESENT,
    BIOCGHDRCMPLT,
    BIOCGSTATS,
    BIOCIMMEDIATE,
    BIOCPROMISC,
    BIOCSBLEN,
    BIOCSDLT,
    BIOCSETIF,
    BIOCSHDRCMPLT,
    BIOCSSEESENT,
    BIOCVERSION,
    BIOCFLUSH,
    CLI_PROG,
    ETHERTYPE_A0_PROBE,
    IOCTL_REFERENCE,
    SUDO_CLI_PROG,
    TOKEN_PREFIX,
    TOOL,
    VERSION,
)
from .ethernet import (
    arp_frame,
    frame_dst_mac,
    frame_ethertype,
    frame_src_mac,
    ip_to_bytes,
    ip_to_str,
    is_valid_ipv4,
    is_valid_mac,
    mac_to_bytes,
    mac_to_str,
    normalize_mac,
    parse_arp,
    probe_frame,
    probe_token,
)
from .matrix import RECOMMENDED_ORDER, compute_matrix, load_results


def _matrix_states(**overrides):
    """决策矩阵自检的基线状态：全绿（A1 走 BPF、有线可用、2 张射频）。"""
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


def _forbid_system(*args, **kwargs):
    raise AssertionError("离线自检不应执行系统命令: %r" % (args,))


def _offline_platform_summary():
    """生成 platform 概要但不执行任何外部命令。

    macOS 上 _platform_summary 会调用 sw_vers/sysctl；自检临时把 host._run 换成
    跳过桩，版本号回退到 platform.mac_ver()（读取系统 plist，不起子进程），
    macos_build 为 null。
    """
    orig_run = host._run
    try:
        host._run = lambda cmd, timeout=10: {
            "ok": False,
            "skipped": True,
            "reason": "离线自检不执行系统命令",
            "cmd": cmd,
        }
        return host._platform_summary()
    finally:
        host._run = orig_run


def run_self_test():
    """运行全部离线自检并返回结构化结果，不打印。"""
    results = []

    def check(name, fn):
        try:
            fn()
            results.append({"test": name, "ok": True})
        except AssertionError as exc:
            results.append({"test": name, "ok": False, "error": "assert: %s" % exc})
        except Exception as exc:  # noqa: BLE001
            results.append({"test": name, "ok": False, "error": "%s: %s" % (type(exc).__name__, exc)})

    # ---- ioctl 编码 ----
    def t_ioctl():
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
        assert table == IOCTL_REFERENCE, table
        assert BIOCSETIF == 0x8020426C
        assert BIOCSHDRCMPLT == 0x80044275
        assert BIOCSSEESENT == 0x80044277

    check("ioctl 编码常量（XNU bpf.h）", t_ioctl)

    # ---- MAC / IP ----
    def t_mac():
        raw = mac_to_bytes("aa:bb:cc:dd:ee:ff")
        assert raw == bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        assert mac_to_str(raw) == "aa:bb:cc:dd:ee:ff"
        assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
        assert is_valid_mac("02:00:00:00:00:01")
        assert not is_valid_mac("zz:00:00:00:00:01")
        assert not is_valid_mac("02:00:00:00:00")

    check("MAC 解析", t_mac)

    def t_ip():
        raw = ip_to_bytes("10.164.90.69")
        assert raw == bytes([10, 164, 90, 69])
        assert ip_to_str(raw) == "10.164.90.69"
        assert is_valid_ipv4("192.0.2.1")
        assert not is_valid_ipv4("192.0.2")

    check("IPv4 解析", t_ip)

    # ---- 以太帧 / ARP / token ----
    def t_frames():
        frame = probe_frame("ff:ff:ff:ff:ff:ff", "02:00:5e:00:53:01", b"TOKEN123")
        assert len(frame) >= 60
        assert frame[12:14] == struct.pack("!H", ETHERTYPE_A0_PROBE)
        assert frame_src_mac(frame) == "02:00:5e:00:53:01"
        assert frame_dst_mac(frame) == "ff:ff:ff:ff:ff:ff"
        assert b"TOKEN123" in frame

    check("以太探针帧", t_frames)

    def t_arp_frames():
        req = arp_frame(
            1,
            "02:00:00:00:00:11",
            "198.18.0.251",
            "00:00:00:00:00:00",
            "10.164.90.69",
            "ff:ff:ff:ff:ff:ff",
        )
        assert len(req) >= 60
        parsed = parse_arp(req)
        assert parsed["op"] == 1
        assert parsed["sha"] == "02:00:00:00:00:11"
        assert parsed["spa"] == "198.18.0.251"
        assert parsed["tpa"] == "10.164.90.69"
        rep = arp_frame(
            2,
            "02:00:00:00:00:22",
            "10.164.90.250",
            "aa:bb:cc:dd:ee:ff",
            "10.164.90.69",
            "aa:bb:cc:dd:ee:ff",
        )
        parsed = parse_arp(rep)
        assert parsed["op"] == 2
        assert parsed["tha"] == "aa:bb:cc:dd:ee:ff"

    check("ARP 帧构造/解析", t_arp_frames)

    def t_token():
        tok = probe_token("x", 3)
        assert tok.startswith(TOKEN_PREFIX)
        tok2 = probe_token("x", 3)
        assert tok != tok2, "token 必须带随机后缀保证唯一"
        frame = probe_frame("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01", tok)
        assert tok in frame

    check("探针 token 唯一性", t_token)

    # ---- BPF 缓冲区解析（macOS LP64: bpf_hdr = 18 字节 + 4 字节对齐） ----
    def t_bpf_parse():
        payload1 = b"hello-bpf-1"
        payload2 = b"hello-bpf-2-longer"

        def pad4(n):
            return (4 - n % 4) % 4

        hdr1 = struct.pack("<iiIIH", 100, 200, len(payload1), len(payload1), 18)
        hdr2 = struct.pack("<iiIIH", 101, 201, len(payload2), len(payload2), 18)
        buf = hdr1 + payload1 + b"\x00" * pad4(18 + len(payload1))
        buf += hdr2 + payload2 + b"\x00" * pad4(18 + len(payload2))
        packets = _parse_bpf_buffer(buf)
        assert len(packets) == 2, packets
        assert packets[0]["data"] == payload1
        assert packets[1]["data"] == payload2
        assert packets[0]["tv_sec"] == 100
        assert packets[1]["caplen"] == len(payload2)
        # 空/垃圾缓冲不崩
        assert _parse_bpf_buffer(b"") == []
        assert _parse_bpf_buffer(b"\x00" * 5) == []
        # hdrlen 必须是 18 的假定由内核保证；异常值直接截断
        assert _parse_bpf_buffer(b"\x00" * 18) == []

    check("BPF 缓冲区解析（bpf_hdr 布局/对齐）", t_bpf_parse)

    # ---- ifconfig 解析 ----
    def t_ifconfig():
        sample = (
            "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
            "\tinet 127.0.0.1 netmask 0xff000000\n"
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tether 3c:22:fb:11:22:33\n"
            "\tmedia: autoselect\n"
            "\tstatus: active\n"
            "en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tether 00:11:22:33:44:55\n"
            "\tinet 10.164.90.50 netmask 0xfffffe00 broadcast 10.164.91.255\n"
            "\tstatus: active\n"
            "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
            "\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffffff\n"
        )
        parsed = netif.parse_ifconfig(sample)
        assert set(parsed) == {"lo0", "en0", "en5", "utun3"}
        assert parsed["en5"]["ipv4"] == "10.164.90.50"
        assert parsed["en5"]["netmask_hex"] == 0xFFFFFE00
        assert parsed["en5"]["ether"] == "00:11:22:33:44:55"
        assert "RUNNING" in parsed["en5"]["flags"]
        assert parsed["utun3"]["ether"] is None
        assert "POINTOPOINT" in parsed["utun3"]["flags"]
        # 子网计算
        ip_int = struct.unpack("!I", socket.inet_aton("10.164.90.50"))[0]
        net = ip_int & parsed["en5"]["netmask_hex"]
        assert net == struct.unpack("!I", socket.inet_aton("10.164.90.0"))[0]

    check("ifconfig 解析（en0 Wi-Fi / en5 有线 / utun L3）", t_ifconfig)

    # ---- ARP 表解析（含非补零 MAC；arp_table 非 macOS 安全） ----
    def t_arp_parse():
        sample = (
            "? (10.164.90.1) at aa:bb:cc:dd:ee:ff on en5 ifscope [ethernet]\n"
            "? (10.164.90.20) at 0:11:22:33:44:55 on en5 ifscope [ethernet]\n"
            "? (10.164.90.99) at (incomplete) on en5 ifscope [ethernet]\n"
        )
        table, meta = netif.parse_arp_table(sample)
        assert table["10.164.90.1"] == "aa:bb:cc:dd:ee:ff", table
        assert table["10.164.90.20"] == "00:11:22:33:44:55", table
        assert "10.164.90.99" not in table
        assert meta["count"] == 3, meta
        # 非 macOS：_run 返回 skipped 时 arp_table 返回空表且不崩
        orig_run = host._run
        try:
            host._run = lambda cmd, timeout=10: {
                "ok": False,
                "skipped": True,
                "reason": "非 macOS，未执行",
                "cmd": cmd,
            }
            empty, meta2 = netif.arp_table()
        finally:
            host._run = orig_run
        assert empty == {}, empty
        assert isinstance(meta2, dict)

    check("ARP 表解析（含非补零 MAC）", t_arp_parse)

    # ---- 目标芯片识别（0e8d/7961；不输出 serial_num） ----
    def t_usb_adapters():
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
                    ],
                }
            ]
        }
        orig_run = host._run
        try:
            host._run = lambda cmd, timeout=10: {
                "ok": True,
                "rc": 0,
                "out": json.dumps(payload),
                "err": "",
                "cmd": cmd,
            }
            adapters, status = netif.usb_wifi_adapters()
        finally:
            host._run = orig_run
        assert status["ok"] is True, status
        assert len(adapters) == 1, adapters
        assert adapters[0]["name"] == "MT7921AU"
        assert "serial_num" not in adapters[0]
        assert "SN-TARGET-1" not in json.dumps(adapters)

    check("目标 USB 芯片识别（0e8d/7961，无 serial_num）", t_usb_adapters)

    # ---- 决策矩阵 ----
    def t_matrix_all_pass():
        m = compute_matrix(_matrix_states())
        assert m["paths"]["A1"]["state"] == "feasible", m["paths"]["A1"]
        assert m["paths"]["A1"]["carrier"] == "bpf"
        assert m["paths"]["A2"]["state"] == "feasible"
        assert m["paths"]["A3"]["state"] == "independent_of_A0"
        assert m["paths"]["VM"]["state"] == "standby"
        assert "A1" in m["primary_recommendation"]

    check("决策矩阵：全绿 → A1 可行", t_matrix_all_pass)

    def t_matrix_tap_carrier():
        m = compute_matrix(
            _matrix_states(
                **{
                    "A0-1": {"verdict": "pass", "fields": {"tap_available": True}, "source": "live"},
                    "A0-4": {"verdict": "fail", "fields": {"preserved": False}, "source": "file"},
                }
            )
        )
        # TAP 是独立载体：BPF 的 A0-4 失败不否决 TAP 路线
        assert m["paths"]["A1"]["state"] == "feasible", m["paths"]["A1"]
        assert m["paths"]["A1"]["carrier"] == "tap_kext"

    check("决策矩阵：TAP 可用时 A1 走 TAP（不受 A0-4 影响）", t_matrix_tap_carrier)

    def t_matrix_a04_fail():
        m = compute_matrix(
            _matrix_states(
                **{"A0-4": {"verdict": "fail", "fields": {"preserved": False}, "source": "file"}}
            )
        )
        assert m["paths"]["A1"]["state"] == "dead", m["paths"]["A1"]
        assert m["paths"]["A2"]["state"] == "feasible"
        assert m["paths"]["VM"]["state"] == "recommended_fallback"
        assert "A1 死亡" in m["if_a0_4_fails"]
        assert "A2" in m["if_a0_4_fails"] and "虚拟机" in m["if_a0_4_fails"]

    check("决策矩阵：A0-4 失败 → A1 死亡 → A2/A3/VM", t_matrix_a04_fail)

    def t_matrix_a2_not_gated_by_a04():
        m = compute_matrix(
            _matrix_states(
                **{
                    "A0-2": {
                        "verdict": "fail",
                        "fields": {"l2_capable": False, "l3_capable": False},
                        "source": "live",
                    },
                    "A0-4": {
                        "verdict": "fail",
                        "fields": {"preserved": False},
                        "source": "file",
                    },
                    "A0-7": {
                        "verdict": "pass",
                        "fields": {"wired_uplink": True, "wifi_uplink": False, "radio_count": 2},
                        "source": "live",
                    },
                }
            )
        )
        assert m["paths"]["A1"]["state"] == "dead"
        # NAT 本来就要改写源 MAC，A0-4 失败不阻碍 A2（只需要 A0-3 写 + A0-5 读）
        assert m["paths"]["A2"]["state"] == "feasible", m["paths"]["A2"]
        assert m["paths"]["A2"]["carrier"] == "bpf"

    check("决策矩阵：A2 不被 A0-4 否决（NAT 不要求保留源 MAC）", t_matrix_a2_not_gated_by_a04)

    def t_matrix_a03_fail():
        m = compute_matrix(
            _matrix_states(
                **{"A0-3": {"verdict": "fail", "fields": {"delivered": False}, "source": "file"}}
            )
        )
        assert m["paths"]["A1"]["state"] == "dead"

    check("决策矩阵：A0-3 失败 → A1 死亡", t_matrix_a03_fail)

    def t_matrix_loopback_fail():
        m = compute_matrix(
            _matrix_states(
                **{"A0-5": {"verdict": "fail", "fields": {"suppressible": False}, "source": "file"}}
            )
        )
        assert m["paths"]["A1"]["state"] == "feasible_with_workaround", m["paths"]["A1"]
        assert m["paths"]["A1"]["carrier"] == "bpf"

    check("决策矩阵：A0-5 失败 → A1 带 workaround 可行", t_matrix_loopback_fail)

    def t_matrix_no_wired():
        m = compute_matrix(
            _matrix_states(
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
        assert m["paths"]["A1"]["state"] == "blocked", m["paths"]["A1"]
        assert m["paths"]["A2"]["state"] == "feasible"  # utun L3 + Wi-Fi
        assert "射频不足" in str(m["paths"]["A3"]["hardware"])

    check("决策矩阵：无有线 → A1 blocked / A2 仍可行 / A3 缺卡", t_matrix_no_wired)

    def t_matrix_unknown():
        m = compute_matrix({})
        assert m["paths"]["A1"]["state"] == "unknown", m["paths"]["A1"]
        assert "未完成" in " ".join(m["paths"]["A1"]["reasons"])
        assert m["paths"]["VM"]["state"] == "standby"

    check("决策矩阵：空输入不崩", t_matrix_unknown)

    # ---- 非 macOS 降级（强制 patch 平台事实，macOS 上也完全离线） ----
    def t_degrade():
        orig_platform = host._is_macos
        orig_run = host._run
        cases = (
            (check_tuntaposx, argparse.Namespace(out=None)),
            (check_utun, argparse.Namespace(create_probe=False, out=None)),
            (check_uplink, argparse.Namespace(usb=False, out=None)),
            (check_bpf_write_probe, argparse.Namespace(iface="en5", i_know_this_transmits=True)),
            (check_bpf_srcmac, argparse.Namespace(iface="en5", i_know_this_transmits=True)),
            (check_bpf_loopback, argparse.Namespace(iface="en5", i_know_this_transmits=True)),
            (check_hoststack, argparse.Namespace(iface="en5", i_know_this_transmits=True)),
        )
        try:
            host._is_macos = lambda: False
            host._run = _forbid_system
            for fn, ns in cases:
                env = fn(ns)
                assert env["verdict"] == "unsupported", (fn.__name__, env["verdict"])
                assert isinstance(env.get("fields"), dict), fn.__name__
        finally:
            host._is_macos = orig_platform
            host._run = orig_run

    check("非 macOS 降级不崩（强制 patch 平台事实，unsupported JSON）", t_degrade)

    # ---- 发帧 dry-run 只输出计划且不发帧（离线） ----
    def t_dry_run():
        orig_platform = host._is_macos
        orig_run = host._run
        try:
            host._is_macos = lambda: False
            host._run = _forbid_system
            env = check_bpf_write_probe(
                argparse.Namespace(iface="en5", count=3, i_know_this_transmits=False, out=None)
            )
            assert env["transmitted"] is False
            assert env["verdict"] == "unsupported"
            assert len(env["evidence"]["planned_frames"]) == 3
            assert len(env["evidence"]["tokens"]) == 3
            assert any(("sudo mmcd a0 bpf-write-probe" in s) for s in env["next_steps"])
            assert any("--i-know-this-transmits" in s for s in env["notes"])
        finally:
            host._is_macos = orig_platform
            host._run = orig_run

    check("发帧 dry-run 只输出计划（无系统调用）", t_dry_run)

    # ---- 命令提示已迁移到 mmcd a0 ----
    def t_commands():
        assert len(RECOMMENDED_ORDER) == 7, len(RECOMMENDED_ORDER)
        for entry in RECOMMENDED_ORDER:
            cmd = entry["cmd"]
            assert "a0_platform.py" not in cmd, cmd
            if entry["needs_root"]:
                assert cmd.startswith(SUDO_CLI_PROG + " "), cmd
            else:
                assert cmd.startswith(CLI_PROG + " "), cmd
                assert not cmd.startswith("sudo "), cmd

    check("命令提示统一为 mmcd a0 形式", t_commands)

    def t_load_results():
        with tempfile.TemporaryDirectory(prefix="a0-selftest-") as tmp:
            path = os.path.join(tmp, "r.json")
            with open(path, "w", encoding="utf-8") as fp:
                json.dump({"check": "A0-4", "verdict": "fail", "fields": {"preserved": False}}, fp)
            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w", encoding="utf-8") as fp:
                fp.write("{not json")
            loaded = load_results([tmp, bad])
            assert loaded["A0-4"]["verdict"] == "fail"
            assert loaded["A0-4"]["fields"]["preserved"] is False
            assert loaded.get("_errors")

    check("--results 文件加载", t_load_results)

    ok = all(item["ok"] for item in results)
    return {
        "tool": TOOL,
        "version": VERSION,
        "kind": "self-test",
        "generated_at": host._now_iso(),
        "platform": _offline_platform_summary(),
        "ok": ok,
        "passed": sum(1 for item in results if item["ok"]),
        "total": len(results),
        "tests": results,
    }


def self_test():
    """打印自检 JSON 并返回退出码：0 = 全部通过，1 = 存在失败。"""
    out = run_self_test()
    host._emit(out)
    return 0 if out["ok"] else 1
