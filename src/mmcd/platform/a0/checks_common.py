"""会发帧的 4 个检查（A0-3 至 A0-6）共用的计划输出、预检与观察整理。"""

from __future__ import annotations

from . import host
from .bpf import BPFDevice
from .ethernet import (
    frame_dst_mac,
    frame_ethertype,
    frame_src_mac,
    match_tokens,
    summarize_matches,
)
from .netif import iface_info, same_subnet


def _tx_plan(env, iface, frames):
    """dry-run 的 JSON：计划发什么、怎么真发、风险提示。"""
    env["transmitted"] = False
    env["verdict"] = "not_run"
    env["confidence"] = "none"
    env["evidence"]["iface_info"] = iface_info(iface)
    env["evidence"]["planned_frames"] = [
        {
            "index": idx,
            "hex": frame.hex(),
            "len": len(frame),
            "dst": frame_dst_mac(frame),
            "src": frame_src_mac(frame),
            "ethertype": "0x%04x" % frame_ethertype(frame),
        }
        for idx, frame in enumerate(frames)
    ]
    if host._is_root() is False:
        env["notes"].append("当前非 root：/dev/bpf* 为 root:wheel 0600，真发帧必须 sudo。")
    env["notes"].append(
        "默认不发帧。确认计划无误后，在命令末尾加 --i-know-this-transmits 才真正发送。"
    )


def _tx_preflight(env, iface):
    """真发帧之前的通用检查；返回 (ok, preflight_dict)。"""
    pre = {
        "iface_info": iface_info(iface),
        "is_root": host._is_root(),
        "is_macos": host._is_macos(),
    }
    if not host._is_macos():
        env["verdict"] = "unsupported"
        return False, pre
    if not pre["iface_info"].get("exists"):
        env["verdict"] = "blocked"
        env["notes"].append("接口 %s 不存在：%s" % (iface, pre["iface_info"].get("reason")))
        return False, pre
    if not pre["iface_info"].get("is_up"):
        env["verdict"] = "blocked"
        env["notes"].append("接口 %s 未 UP：先 sudo ifconfig %s up" % (iface, iface))
        return False, pre
    if pre["is_root"] is False:
        env["verdict"] = "blocked"
        env["notes"].append("需要 root（/dev/bpf* 只有 root 可打开）。请用 sudo 重跑。")
        return False, pre
    env["evidence"]["preflight"] = pre
    return True, pre


def _open_observers(env, args, iface):
    """打开本机观察 fd 与（可选）第二接口 witness fd。返回 (self_fd, witness_fd, info)。"""
    info = {}
    self_dev = BPFDevice(iface)
    self_report = self_dev.setup(promiscuous=False, immediate=True)
    info["self_observer"] = self_report
    if not self_report.get("bind", {}).get("ok"):
        return self_dev, None, info
    witness_dev = None
    witness_iface = getattr(args, "witness_iface", None)
    if witness_iface:
        if witness_iface == iface:
            info["witness_error"] = "witness-iface 不能与注入接口相同"
        else:
            witness_dev = BPFDevice(witness_iface)
            witness_report = witness_dev.setup(promiscuous=False, immediate=True)
            if witness_report.get("bind", {}).get("ok"):
                witness_report["same_subnet"] = same_subnet(iface, witness_iface)
                info["witness"] = witness_report
            else:
                info["witness"] = witness_report
                info["witness_error"] = "witness 接口绑定 BPF 失败"
                witness_dev.close()
                witness_dev = None
    return self_dev, witness_dev, info


def _round_observations(packets, tokens, limit_notes=None):
    """把 token 命中整理成 {token: [观测, ...]}（观测已是可 JSON 化的摘要）。"""
    found = match_tokens(packets, tokens)
    out = {}
    for tok, pkts in found.items():
        out[tok] = summarize_matches({tok: pkts})
    return out


def _flatten_observations(hits):
    """{token: [观测]} → [观测]（用于写进 evidence）。"""
    out = []
    for observations in (hits or {}).values():
        out.extend(observations)
    return out
