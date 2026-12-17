"""A0-3、A0-5、A0-6：BPF 写可达性、回环抑制与宿主协议栈耦合。

这三个检查都会发帧，必须显式 --i-know-this-transmits 才真正发送；默认只输出发帧计划。
A0-3 的 dry-run 与所有发帧检查共用 checks_common 的预检与观察整理。
"""

from __future__ import annotations

import socket
import struct
import time

from . import host
from .bpf import BPFDevice
from .checks_common import (
    _flatten_observations,
    _open_observers,
    _round_observations,
    _tx_plan,
    _tx_preflight,
)
from .checks_uplink import _autodetect_uplink
from .constants import SUDO_CLI_PROG, TOKEN_PREFIX
from .ethernet import (
    _random_locally_administered_mac,
    arp_frame,
    parse_arp,
    probe_frame,
    probe_token,
)
from .netif import arp_delete, arp_table, iface_info


# ============================================================================
# 11. A0-3 BPF 写物理网卡能否送达
# ============================================================================


def check_bpf_write_probe(args):
    iface = args.iface
    count = max(1, min(int(getattr(args, "count", 8) or 8), 64))
    env = host._envelope(
        "A0-3",
        "bpf-write-probe",
        transmits=True,
        verdict="not_run",
        confidence="none",
    )
    if getattr(args, "i_know_this_transmits", False) and host._guard_macos(env):
        env["fields"] = {"delivered": None, "write_ok": None}
        return env

    src_mac = iface_info(iface).get("ether") or _random_locally_administered_mac()
    tokens = [probe_token("w", i) for i in range(count)]
    frames = [probe_frame("ff:ff:ff:ff:ff:ff", src_mac, tok) for tok in tokens]

    if not getattr(args, "i_know_this_transmits", False):
        _tx_plan(env, iface, frames)
        env["evidence"]["tokens"] = [tok.hex() for tok in tokens]
        env["evidence"]["external_witness_howto"] = {
            "为什么必须独立观察": (
                "本机读侧的 OUT tap 只能证明帧进入驱动；只有同二层域的另一设备收到，"
                "才能证明帧真的上了线。"
            ),
            "方法A": "在探针机上另接一个同 VLAN 接口并用 --witness-iface 指定（工具会自动观察）。",
            "方法B": "在另一台主机上 sudo tcpdump -i <iface> -e -xx -c %d 'ether proto 0x88b5'，"
            "数出 token 帧个数后用 --witness-count N 回填重跑本命令。" % count,
            "token_prefix": TOKEN_PREFIX.decode(),
        }
        env["next_steps"].append(
            "%s bpf-write-probe %s --i-know-this-transmits "
            "--witness-iface <第二接口> --out a0_A0-3.json" % (SUDO_CLI_PROG, iface)
        )
        host._dry_run_platform_note(env, {"delivered": None, "write_ok": None})
        return env

    ok, _pre = _tx_preflight(env, iface)
    if not ok:
        return env

    write_dev = BPFDevice(iface)
    write_report = write_dev.setup(promiscuous=False, immediate=True)
    env["evidence"]["writer"] = write_report
    if not write_report.get("bind", {}).get("ok"):
        write_dev.close()
        env["verdict"] = "blocked"
        env["notes"].append("写 fd 绑定 BPF 失败：%s" % write_report.get("bind", {}).get("reason"))
        return env

    # A0-3 用 BIOCSHDRCMPLT=1：以太头由我们给全（与 A1 实际用法一致）
    hdr = write_dev.set_hdrcmplt(1)
    env["evidence"]["writer_hdrcmplt_set"] = hdr

    self_dev, witness_dev, observer_info = _open_observers(env, args, iface)
    env["evidence"]["observers"] = observer_info
    try:
        if write_dev.fd >= 0:
            write_dev.flush()
        if self_dev.fd >= 0:
            self_dev.flush()
        if witness_dev is not None and witness_dev.fd >= 0:
            witness_dev.flush()

        writes = []
        t0 = time.monotonic()
        for idx, frame in enumerate(frames):
            res = write_dev.write_frame(frame)
            res["index"] = idx
            res["token"] = tokens[idx].hex()
            writes.append(res)
            time.sleep(0.01)
        elapsed = round(time.monotonic() - t0, 3)

        self_packets = self_dev.read_packets(1.2)
        self_hits = _round_observations(self_packets, tokens)
        witness_hits = {}
        witness_packets = []
        if witness_dev is not None:
            witness_packets = witness_dev.read_packets(1.8)
            witness_hits = _round_observations(witness_packets, tokens)

        write_ok_count = sum(1 for w in writes if w["ok"])
        self_tap_count = sum(len(v) for v in self_hits.values())
        witness_count = sum(len(v) for v in witness_hits.values())
        manual_count = int(getattr(args, "witness_count", 0) or 0)

        fields = {
            "delivered": None,
            "write_ok": write_ok_count == len(frames),
            "write_ok_count": write_ok_count,
            "write_total": len(frames),
            "self_tap_observed": self_tap_count,
            "witness_observed": witness_count,
            "manual_witness_count": manual_count,
        }
        evidence = env["evidence"]
        evidence["writes"] = writes
        evidence["elapsed_s"] = elapsed
        evidence["self_observations"] = _flatten_observations(self_hits)
        evidence["witness_observations"] = _flatten_observations(witness_hits)
        evidence["witness_packet_count"] = len(witness_packets)
        evidence["same_subnet"] = observer_info.get("witness", {}).get("same_subnet")
        evidence["write_errors"] = [
            {"index": w["index"], "errno": w["errno"], "err": w["err"]}
            for w in writes
            if not w["ok"]
        ]

        if write_ok_count == 0:
            env["verdict"] = "fail"
            env["confidence"] = "high"
            env["notes"].append("所有 write() 都失败：BPF 写路径在该接口上不可用。")
        elif manual_count > 0:
            fields["delivered"] = True
            env["verdict"] = "pass"
            env["confidence"] = "high"
            env["notes"].append("外部独立抓包确认收到 %d 帧（--witness-count）。" % manual_count)
        elif witness_count > 0:
            fields["delivered"] = True
            env["verdict"] = "pass"
            env["confidence"] = "high"
            env["notes"].append(
                "第二接口 %s 在同二层域观察到 %d 帧 → BPF 写路径可达。"
                % (getattr(args, "witness_iface", "?"), witness_count)
            )
            if evidence.get("same_subnet") is False:
                env["notes"].append(
                    "注意：witness 接口与注入接口不同子网（可能跨 VLAN），但仍收到广播帧，"
                    "说明两者处于同一二层域，结论成立。"
                )
        elif self_tap_count > 0:
            env["verdict"] = "inconclusive"
            env["confidence"] = "low"
            env["notes"].append(
                "只在本机 OUT tap 看到 %d 帧，缺少独立接收方证据 → 不能证明真的上了线。" % self_tap_count
            )
            env["next_steps"].append(
                "用 --witness-iface 指定同 VLAN 第二接口，或在另一台主机 tcpdump 后用 "
                "--witness-count N 回填重跑。"
            )
        else:
            env["verdict"] = "inconclusive"
            env["confidence"] = "low"
            env["notes"].append(
                "write() 返回成功，但本机与 witness 都没看到 token 帧 → 帧很可能在驱动/固件层被丢弃。"
            )
            env["next_steps"].append(
                "换有线接口（USB/雷雳以太网）重试；确认 ifconfig enX 为 status: active；"
                "必要时先用 tcpdump 验证该接口能收包。"
            )
        env["fields"] = fields
    finally:
        self_dev.close()
        if witness_dev is not None:
            witness_dev.close()
        write_dev.close()
    return env


# ============================================================================
# 13. A0-5 回环抑制
# ============================================================================


def check_bpf_loopback(args):
    iface = args.iface
    count = max(1, min(int(getattr(args, "count", 8) or 8), 64))
    env = host._envelope(
        "A0-5",
        "bpf-loopback-check",
        transmits=True,
        verdict="not_run",
        confidence="none",
    )
    if getattr(args, "i_know_this_transmits", False) and host._guard_macos(env):
        env["fields"] = {"suppressible": None, "default_sees_own": None, "in_only_sees_own": None}
        return env

    src_mac = iface_info(iface).get("ether") or _random_locally_administered_mac()
    p1_tokens = [probe_token("l1", i) for i in range(count)]
    p2_tokens = [probe_token("l2", i) for i in range(count)]
    p1_frames = [probe_frame("ff:ff:ff:ff:ff:ff", src_mac, tok) for tok in p1_tokens]
    p2_frames = [probe_frame("ff:ff:ff:ff:ff:ff", src_mac, tok) for tok in p2_tokens]

    if not getattr(args, "i_know_this_transmits", False):
        _tx_plan(env, iface, p1_frames + p2_frames)
        env["evidence"]["phases"] = {
            "phase1": {
                "说明": "默认方向（BIOCSSEESENT=1 / INOUT）：验证读侧能看到自己注入的帧",
                "tokens": [tok.hex() for tok in p1_tokens],
            },
            "phase2": {
                "说明": "BIOCSSEESENT=0（只入向）：验证方向过滤后不再读回自己的帧",
                "tokens": [tok.hex() for tok in p2_tokens],
            },
        }
        env["next_steps"].append(
            "%s bpf-loopback-check %s --i-know-this-transmits "
            "--out a0_A0-5.json" % (SUDO_CLI_PROG, iface)
        )
        host._dry_run_platform_note(
            env, {"suppressible": None, "default_sees_own": None, "in_only_sees_own": None}
        )
        return env

    ok, _pre = _tx_preflight(env, iface)
    if not ok:
        return env

    write_dev = BPFDevice(iface)
    write_report = write_dev.setup(promiscuous=False, immediate=True)
    env["evidence"]["writer"] = write_report
    if not write_report.get("bind", {}).get("ok"):
        write_dev.close()
        env["verdict"] = "blocked"
        env["notes"].append("写 fd 绑定 BPF 失败")
        return env
    write_dev.set_hdrcmplt(1)

    reader = BPFDevice(iface)
    reader_report = reader.setup(promiscuous=False, immediate=True)
    env["evidence"]["reader"] = reader_report
    if not reader_report.get("bind", {}).get("ok"):
        reader.close()
        write_dev.close()
        env["verdict"] = "blocked"
        env["notes"].append("读 fd 绑定 BPF 失败")
        return env

    try:
        reader.flush()
        write_dev.flush()
        p1_writes = []
        for frame in p1_frames:
            p1_writes.append(write_dev.write_frame(frame))
            time.sleep(0.01)
        p1_packets = reader.read_packets(1.5)
        p1_hits = _round_observations(p1_packets, p1_tokens)

        seesent_before = reader.get_seesent()
        seesent_set = reader.set_seesent(0)
        seesent_after = reader.get_seesent()
        reader.flush()
        p2_writes = []
        for frame in p2_frames:
            p2_writes.append(write_dev.write_frame(frame))
            time.sleep(0.01)
        p2_packets = reader.read_packets(1.5)
        p2_hits = _round_observations(p2_packets, p2_tokens)

        p1_count = sum(len(v) for v in p1_hits.values())
        p2_count = sum(len(v) for v in p2_hits.values())
        write_ok = sum(1 for w in p1_writes + p2_writes if w["ok"])

        evidence = env["evidence"]
        evidence["phase1"] = {
            "seesent_before": seesent_before,
            "writes_ok": sum(1 for w in p1_writes if w["ok"]),
            "observed_own_frames": p1_count,
            "observations": _flatten_observations(p1_hits),
            "packets_read": len(p1_packets),
        }
        evidence["phase2"] = {
            "seesent_before": seesent_before,
            "seesent_set": seesent_set,
            "seesent_after": seesent_after,
            "writes_ok": sum(1 for w in p2_writes if w["ok"]),
            "observed_own_frames": p2_count,
            "observations": _flatten_observations(p2_hits),
            "packets_read": len(p2_packets),
        }
        evidence["macos_direction_note"] = (
            "macOS bpf.h 没有 BIOCSDIRECTION/BIOCGDIRECTION（那是 FreeBSD 的），"
            "只有 BIOCSSEESENT/BIOCGSEESENT：0=不捕获本机发出的帧（BPF_D_IN），1=入向+出向（BPF_D_INOUT）。"
        )

        fields = {
            "suppressible": None,
            "default_sees_own": p1_count,
            "in_only_sees_own": p2_count,
            "seesent_set_ok": bool(seesent_set.get("ok")),
            "writes_ok": write_ok,
        }
        if write_ok == 0:
            env["verdict"] = "inconclusive"
            env["confidence"] = "low"
            env["notes"].append("写入全部失败，无法测试回环抑制。")
        elif p1_count == 0:
            env["verdict"] = "inconclusive"
            env["confidence"] = "low"
            env["notes"].append(
                "phase1（默认 INOUT）也没读到自己的注入帧：可能是写没进驱动，也可能是该接口不 tap 出向帧。"
            )
            env["next_steps"].append("先跑 A0-3 确认写可达，再重试本项。")
        elif p2_count == 0:
            fields["suppressible"] = True
            env["verdict"] = "pass"
            env["confidence"] = "high"
            env["notes"].append(
                "BIOCSSEESENT=0 后不再读回自己注入的帧（%d→0）→ 中继读侧可用方向过滤避免回环。"
                % p1_count
            )
        else:
            fields["suppressible"] = False
            env["verdict"] = "fail"
            env["confidence"] = "medium"
            env["notes"].append(
                "BIOCSSEESENT=0 后仍读回 %d 个自己的 token 帧 → 方向过滤不能完全抑制回环。" % p2_count
            )
            env["notes"].append(
                "替代方案（不致命）：中继引擎维护“最近注入帧指纹（token/字节哈希）”环形表，"
                "读侧命中即丢弃；成本 O(1)，对 ~59 帧/s 的流量可忽略。"
            )
        env["fields"] = fields
    finally:
        reader.close()
        write_dev.close()
    return env


# ============================================================================
# 14. A0-6 宿主协议栈是否处理注入帧（ARP 污染）
# ============================================================================


def _pick_test_ip(iface, arp_before, override=None):
    """挑一个测试 IP：不占用真实地址，优先落在接口子网内的高位地址。"""
    if override:
        return override, "命令行覆盖"
    ip = iface_info(iface).get("ipv4")
    netmask = iface_info(iface).get("netmask_hex")
    if ip and netmask:
        ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
        net = ip_int & netmask
        host_last = ip_int & 0xFF
        for last in (250, 251, 252, 253, 249, 248):
            if last == host_last:
                continue
            cand = net | last
            cand_ip = socket.inet_ntoa(struct.pack("!I", cand))
            if cand_ip not in arp_before:
                return cand_ip, "接口子网内未使用的 .%d（实验结束会清理）" % last
    fallback = "198.18.0.77"  # RFC 2544 基准测试保留段
    return fallback, "接口无 IPv4 时的基准测试保留地址（RFC 2544）"


def check_hoststack(args):
    iface = getattr(args, "iface", None)
    auto_info = {"autodetected": iface is None, "iface": iface}
    if iface is None:
        iface = _autodetect_uplink()
        auto_info["iface"] = iface
    env = host._envelope(
        "A0-6",
        "hoststack-check",
        transmits=True,
        verdict="not_run",
        confidence="none",
    )
    if iface is None:
        env["verdict"] = "blocked"
        env["fields"] = {"host_stack_processes_injected": None, "h1_replies": None}
        env["notes"].append("未指定 iface 且自动探测失败（没有可用上行接口）")
        env["next_steps"].append("先跑 uplink-check 找到有线接口名，再显式传入 <iface>。")
        return env
    env["evidence"]["iface_autodetect"] = auto_info
    if getattr(args, "i_know_this_transmits", False) and host._guard_macos(env):
        env["fields"] = {"host_stack_processes_injected": None, "h1_replies": None}
        return env

    info = iface_info(iface)
    host_mac = info.get("ether")
    host_ip = info.get("ipv4")
    synthetic_mac = _random_locally_administered_mac()
    synthetic_ip = "198.18.0.251"  # RFC 2544 保留段，不作为真实主机地址
    arp_before, arp_meta = arp_table()
    test_ip, test_ip_reason = _pick_test_ip(iface, arp_before, getattr(args, "test_ip", None))
    test_mac = _random_locally_administered_mac()

    h1_frame = None
    h2_frame = None
    if host_ip is not None:
        h1_frame = arp_frame(
            1, synthetic_mac, synthetic_ip, "00:00:00:00:00:00", host_ip, "ff:ff:ff:ff:ff:ff"
        )
    if host_ip is not None and host_mac is not None:
        h2_frame = arp_frame(2, test_mac, test_ip, host_mac, host_ip, host_mac)

    if not getattr(args, "i_know_this_transmits", False):
        planned = [f for f in (h1_frame, h2_frame) if f]
        _tx_plan(env, iface, planned)
        env["evidence"]["host"] = {
            "iface": iface,
            "mac": host_mac,
            "ipv4": host_ip,
            "synthetic_mac": synthetic_mac,
            "synthetic_ip": synthetic_ip,
            "test_mac": test_mac,
            "test_ip": test_ip,
            "test_ip_reason": test_ip_reason,
        }
        env["evidence"]["arp_before"] = arp_before
        env["evidence"]["method"] = {
            "H1（主判据，不受交换机回环干扰）": (
                "广播一条“who-has <本机 IP> tell %s”的 ARP 请求。"
                "广播帧不会被交换机回灌到注入口，因此若宿主回 ARP Reply，只能是 BPF 写路径"
                "把帧送进了本机协议栈。" % synthetic_ip
            ),
            "H2（辅判据，作为 ARP 污染风险实测，会被交换机回环污染）": (
                "注入一条 ARP Reply 声称 %s 在 %s，目的地址=本机 MAC；"
                "随后查 arp 表并清理。若宿主 MAC 表出现该条目，可能是 L2 回环或协议栈耦合。"
                % (test_ip, test_mac)
            ),
            "安全": "两条帧都只影响本机/实验地址；H2 的测试 ARP 表项由工具自动删除。",
        }
        env["next_steps"].append(
            "%s hoststack-check %s --i-know-this-transmits "
            "--out a0_A0-6.json" % (SUDO_CLI_PROG, iface)
        )
        host._dry_run_platform_note(
            env, {"host_stack_processes_injected": None, "h1_replies": None, "h2_arp_cached": None}
        )
        return env

    ok, _pre = _tx_preflight(env, iface)
    if not ok:
        return env
    if host_ip is None or host_mac is None:
        env["verdict"] = "blocked"
        env["notes"].append("接口 %s 没有 IPv4/MAC，无法构造 ARP 探针" % iface)
        return env

    write_dev = BPFDevice(iface)
    writer_report = write_dev.setup(promiscuous=False, immediate=True)
    env["evidence"]["writer"] = writer_report
    if not writer_report.get("bind", {}).get("ok"):
        write_dev.close()
        env["verdict"] = "blocked"
        env["notes"].append("写 fd 绑定 BPF 失败")
        return env
    write_dev.set_hdrcmplt(1)

    reader = BPFDevice(iface)
    reader_report = reader.setup(promiscuous=False, immediate=True)
    env["evidence"]["reader"] = reader_report
    if not reader_report.get("bind", {}).get("ok"):
        reader.close()
        write_dev.close()
        env["verdict"] = "blocked"
        env["notes"].append("读 fd 绑定 BPF 失败")
        return env

    evidence = env["evidence"]
    evidence["host"] = {
        "iface": iface,
        "mac": host_mac,
        "ipv4": host_ip,
        "synthetic_mac": synthetic_mac,
        "synthetic_ip": synthetic_ip,
        "test_mac": test_mac,
        "test_ip": test_ip,
        "test_ip_reason": test_ip_reason,
    }
    evidence["arp_before"] = arp_before
    h1_replies = []
    h2_cached = None
    arp_after = {}
    cleanup = None
    try:
        if write_dev.fd >= 0:
            write_dev.flush()
        reader.flush()

        # ---- H1：ARP request（广播）→ 期待宿主回 ARP reply，如果协议栈能看到注入帧 ----
        h1_write = write_dev.write_frame(h1_frame)
        packets = reader.read_packets(2.0)
        for pkt in packets:
            arp = parse_arp(pkt.get("data"))
            if not arp:
                continue
            if arp["op"] == 2 and arp["spa"] == host_ip and arp["tpa"] == synthetic_ip:
                h1_replies.append(arp)
        h1 = {
            "frame_hex": h1_frame.hex(),
            "write": h1_write,
            "replies": h1_replies,
            "reply_count": len(h1_replies),
            "packets_read": len(packets),
        }

        # ---- H2：ARP reply（单播到本机）→ 查宿主 ARP 表 ----
        h2 = None
        if not getattr(args, "skip_arp_cache_probe", False):
            h2_write = write_dev.write_frame(h2_frame)
            time.sleep(0.4)
            arp_after, arp_after_meta = arp_table()
            h2_cached = test_ip in arp_after
            if h2_cached:
                cleanup = arp_delete(test_ip)
            h2 = {
                "frame_hex": h2_frame.hex(),
                "write": h2_write,
                "test_ip": test_ip,
                "test_mac": test_mac,
                "arp_entry_appeared": h2_cached,
                "arp_after": arp_after,
                "cleanup": cleanup,
            }
        evidence["H1"] = h1
        evidence["H2"] = h2

        direct_link = bool(getattr(args, "direct_link", False))
        fields = {
            "host_stack_processes_injected": None,
            "h1_replies": len(h1_replies),
            "h2_arp_cached": h2_cached,
            "echo_confound": None,
        }
        if len(h1_replies) > 0:
            fields["host_stack_processes_injected"] = True
            env["verdict"] = "fail"
            env["confidence"] = "high"
            env["notes"].append(
                "H1 阳性：注入的广播 ARP 请求让宿主生成了 ARP Reply → BPF 写路径把帧送进了本机协议栈。"
            )
        elif h2_cached is True:
            fields["echo_confound"] = not direct_link
            if direct_link:
                fields["host_stack_processes_injected"] = True
                env["verdict"] = "fail"
                env["confidence"] = "medium"
                env["notes"].append("H2 阳性且声明了直连链路 → 宿主协议栈处理了注入帧。")
            else:
                env["verdict"] = "inconclusive"
                env["confidence"] = "medium"
                env["notes"].append(
                    "H2 阳性但 H1 阴性：H2 的单播帧可能被交换机回灌到本机口（L2 回环），"
                    "不能据此断定协议栈耦合；请在直连链路（或用 --direct-link 声明）下复测 H2。"
                )
                env["next_steps"].append("在直连主机/无交换机的链路下重跑，或加 --direct-link 重跑。")
        else:
            fields["host_stack_processes_injected"] = False
            env["verdict"] = "pass"
            env["confidence"] = "medium"
            env["notes"].append(
                "H1 阴性且 H2 未污染 ARP 表 → 宿主协议栈没有处理注入帧（阴性结论，confidence=medium）。"
            )
        env["fields"] = fields
    finally:
        reader.close()
        write_dev.close()
        # 防御性清理：即使中途异常也删掉测试 ARP 表项
        if h2_cached:
            arp_delete(test_ip)
    return env
