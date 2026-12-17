"""A0-4：BPF 写是否保留源 MAC（A1 go/no-go）。

对照组 BIOCSHDRCMPLT=0（内核重建以太头）与实验组 BIOCSHDRCMPLT=1（原样发出）各发一轮，
比较本机 OUT tap 与 witness 观察到的源 MAC；也支持用 --witness-src-mac 回填外部抓包结果。
默认只输出发帧计划，必须显式 --i-know-this-transmits 才真正发送。
"""

from __future__ import annotations

import errno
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
from .constants import CLI_PROG, SUDO_CLI_PROG
from .ethernet import (
    _random_locally_administered_mac,
    normalize_mac,
    probe_frame,
    probe_token,
)
from .netif import iface_info


def _src_counts(hits):
    counts = {}
    for observations in hits.values():
        for obs in observations:
            src = obs.get("src_mac")
            if src:
                counts[src] = counts.get(src, 0) + 1
    return counts


def check_bpf_srcmac(args):
    iface = args.iface
    count = max(1, min(int(getattr(args, "count", 8) or 8), 64))
    env = host._envelope(
        "A0-4",
        "bpf-srcmac-check",
        transmits=True,
        verdict="not_run",
        confidence="none",
    )
    if getattr(args, "i_know_this_transmits", False) and host._guard_macos(env):
        env["fields"] = {"preserved": None, "preserved_ratio": None}
        return env

    info = iface_info(iface)
    iface_mac = info.get("ether")
    spoof_mac = normalize_mac(getattr(args, "spoof_mac", None) or "") or _random_locally_administered_mac()
    if spoof_mac == iface_mac:
        spoof_mac = _random_locally_administered_mac()

    control_tokens = [probe_token("c", i) for i in range(count)]
    enforce_tokens = [probe_token("e", i) for i in range(count)]
    control_frames = [probe_frame("ff:ff:ff:ff:ff:ff", spoof_mac, tok) for tok in control_tokens]
    enforce_frames = [probe_frame("ff:ff:ff:ff:ff:ff", spoof_mac, tok) for tok in enforce_tokens]

    planned = enforce_frames + ([] if getattr(args, "skip_control", False) else control_frames)
    if not getattr(args, "i_know_this_transmits", False):
        _tx_plan(env, iface, planned)
        env["evidence"]["iface_mac"] = iface_mac
        env["evidence"]["spoof_mac"] = spoof_mac
        env["evidence"]["control_round"] = {
            "BIOCSHDRCMPLT": 0,
            "说明": "对照组：BIOCSHDRCMPLT=0（内核重建以太头，预期源 MAC 变成网卡 MAC）",
        }
        env["evidence"]["enforce_round"] = {
            "BIOCSHDRCMPLT": 1,
            "说明": "实验组：BIOCSHDRCMPLT=1（以太头已完整，预期原样发出）",
        }
        env["evidence"]["tokens"] = {
            "enforce": [tok.hex() for tok in enforce_tokens],
            "control": [tok.hex() for tok in control_tokens],
        }
        env["evidence"]["external_witness_howto"] = {
            "方法A": "同 VLAN 第二接口：--witness-iface en0",
            "方法B": "另一台主机：sudo tcpdump -i <iface> -e -xx -c %d 'ether proto 0x88b5'，"
            "观察 src MAC 是否等于 %s，再用 --witness-src-mac %s 回填重跑" % (count, spoof_mac, spoof_mac),
        }
        env["next_steps"].append(
            "%s bpf-srcmac-check %s --i-know-this-transmits "
            "--out a0_A0-4.json" % (SUDO_CLI_PROG, iface)
        )
        host._dry_run_platform_note(env, {"preserved": None, "preserved_ratio": None})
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

    self_dev, witness_dev, observer_info = _open_observers(env, args, iface)
    env["evidence"]["observers"] = observer_info
    evidence = env["evidence"]
    evidence["iface_mac"] = iface_mac
    evidence["spoof_mac"] = spoof_mac

    control_result = None
    enforce_result = None
    eafnosupport_bug = False
    try:
        # ---------- 对照组：BIOCSHDRCMPLT=0 ----------
        if not getattr(args, "skip_control", False):
            set_res = write_dev.set_hdrcmplt(0)
            writes = []
            if set_res.get("ok"):
                if write_dev.fd >= 0:
                    write_dev.flush()
                for idx, frame in enumerate(control_frames):
                    res = write_dev.write_frame(frame)
                    res["index"] = idx
                    res["token"] = control_tokens[idx].hex()
                    writes.append(res)
                    time.sleep(0.01)
            self_packets = self_dev.read_packets(1.2)
            control_hits = _round_observations(self_packets, control_tokens)
            witness_hits = {}
            if witness_dev is not None:
                witness_packets = witness_dev.read_packets(1.2)
                witness_hits = _round_observations(witness_packets, control_tokens)
            control_result = {
                "hdr_cmplt": 0,
                "hdrcmplt_set": set_res,
                "writes_ok": sum(1 for w in writes if w["ok"]),
                "writes_total": len(control_frames),
                "write_errors": [
                    {"errno": w["errno"], "err": w["err"]} for w in writes if not w["ok"]
                ],
                "self_src_counts": _src_counts(control_hits),
                "witness_src_counts": _src_counts(witness_hits),
                "self_observations": _flatten_observations(control_hits),
                "witness_observations": _flatten_observations(witness_hits),
            }

        # ---------- 实验组：BIOCSHDRCMPLT=1 ----------
        set_res = write_dev.set_hdrcmplt(1)
        writes = []
        if set_res.get("ok"):
            if write_dev.fd >= 0:
                write_dev.flush()
            for idx, frame in enumerate(enforce_frames):
                res = write_dev.write_frame(frame)
                res["index"] = idx
                res["token"] = enforce_tokens[idx].hex()
                writes.append(res)
                time.sleep(0.01)
        else:
            writes = [
                {"ok": False, "n": 0, "errno": set_res.get("errno"), "err": set_res.get("err"), "index": -1}
            ]

        enforce_write_errors = [w for w in writes if not w["ok"]]
        if any(w.get("errno") == errno.EAFNOSUPPORT for w in enforce_write_errors):
            eafnosupport_bug = True
            env["notes"].append(
                "写入返回 EAFNOSUPPORT，这是 libpcap 记录过的 macOS 已知缺陷："
                "BIOCSHDRCMPLT=1 时 write 会失败。A1 需要的“原样以太头”路径不可用。"
            )

        self_packets = self_dev.read_packets(1.2)
        enforce_hits = _round_observations(self_packets, enforce_tokens)
        witness_hits = {}
        if witness_dev is not None:
            witness_packets = witness_dev.read_packets(1.8)
            witness_hits = _round_observations(witness_packets, enforce_tokens)

        self_src = _src_counts(enforce_hits)
        witness_src = _src_counts(witness_hits)
        combined_src = dict(self_src)
        for mac, cnt in witness_src.items():
            combined_src[mac] = combined_src.get(mac, 0) + cnt

        total_observed = sum(combined_src.values())
        preserved = combined_src.get(spoof_mac, 0)
        ratio = (preserved / total_observed) if total_observed else None
        others = {mac: cnt for mac, cnt in combined_src.items() if mac != spoof_mac}

        enforce_result = {
            "hdr_cmplt": 1,
            "hdrcmplt_set": set_res,
            "writes_ok": sum(1 for w in writes if w["ok"]),
            "writes_total": len(enforce_frames),
            "write_errors": [
                {"errno": w["errno"], "err": w["err"]} for w in writes if not w["ok"]
            ],
            "self_src_counts": self_src,
            "witness_src_counts": witness_src,
            "self_observations": _flatten_observations(enforce_hits),
            "witness_observations": _flatten_observations(witness_hits),
        }
        evidence["control_round"] = control_result
        evidence["enforce_round"] = enforce_result
        evidence["preserved_ratio"] = ratio
        evidence["observed_src_counts"] = combined_src
        evidence["other_src_counts"] = others

        manual_mac = normalize_mac(getattr(args, "witness_src_mac", None) or "")
        if manual_mac:
            evidence["manual_witness_src_mac"] = manual_mac

        fields = {
            "preserved": None,
            "preserved_ratio": ratio,
            "observed_total": total_observed,
            "spoof_mac": spoof_mac,
            "iface_mac": iface_mac,
            "kernel_rewrites_src": None,
            "eafnosupport_bug": eafnosupport_bug,
        }
        if control_result:
            ctrl = control_result["self_src_counts"] or control_result["witness_src_counts"]
            fields["kernel_rewrites_src"] = (
                bool(ctrl) and iface_mac in ctrl and spoof_mac not in ctrl
            )

        if eafnosupport_bug and enforce_result["writes_ok"] == 0:
            fields["preserved"] = False
            env["verdict"] = "fail"
            env["confidence"] = "high"
        elif manual_mac:
            fields["preserved"] = manual_mac == spoof_mac
            env["verdict"] = "pass" if fields["preserved"] else "fail"
            env["confidence"] = "high"
            env["notes"].append("以 --witness-src-mac 的独立观察结果为准。")
        elif total_observed == 0:
            env["verdict"] = "inconclusive"
            env["confidence"] = "low"
            env["notes"].append(
                "实验组写入成功但没有观察到任何 token 帧 → 源 MAC 是否保留无法判定。"
            )
            env["next_steps"].append(
                "先跑 A0-3 确认 BPF 写可达；再用 --witness-iface 或另一台主机 tcpdump 观察源 MAC，"
                "并用 --witness-src-mac 回填。"
            )
        elif ratio is not None and ratio >= 0.75 and preserved >= 1:
            fields["preserved"] = True
            env["verdict"] = "pass"
            if witness_src.get(spoof_mac) or manual_mac:
                env["confidence"] = "high"
            elif fields.get("kernel_rewrites_src"):
                env["confidence"] = "high"
            else:
                env["confidence"] = "medium"
        elif ratio is not None and ratio <= 0.25:
            fields["preserved"] = False
            env["verdict"] = "fail"
            env["confidence"] = "high" if total_observed >= max(2, count // 2) else "medium"
        else:
            env["verdict"] = "inconclusive"
            env["confidence"] = "medium"
            env["notes"].append("保留比例 %s 处于灰区（0.25-0.75），证据不足。" % ratio)
        env["fields"] = fields
    finally:
        self_dev.close()
        if witness_dev is not None:
            witness_dev.close()
        write_dev.close()

    if env["verdict"] == "fail":
        env["notes"].append(
            "A0-4 失败 ⇒ A1（透明 L2 桥接、靶机保持原 IP/原会话）死亡；"
            "转 A2（NAT：改写源 MAC + NAT，靶机换 IP、需重认证）或 A3（空中中继，两射频）。"
        )
        env["next_steps"].append(
            "把本 JSON 交给 matrix：%s matrix --results a0_A0-*.json" % CLI_PROG
        )
    elif env["verdict"] == "pass":
        env["notes"].append(
            "A0-4 通过只解除“源 MAC 被内核覆盖”这一项否决；MAC 漂移（端口安全/802.1X MAB/"
            "DHCP Snooping）仍是 A1 的外部风险。"
        )
    return env
