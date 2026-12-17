"""A0 决策矩阵：把 7 项检查结果汇总为 A1/A2/A3/VM 路线判定。

- compute_matrix 是纯函数，输入 {check_id: {verdict, fields, source}}；
- RECOMMENDED_ORDER 给出建议执行顺序与命令提示（统一为 mmcd a0 形式）；
- load_results 读取各检查 --out 的 JSON（支持目录）；
- check_matrix 只现场运行无副作用的 A0-1/A0-2/A0-7，其余结果由 --results 传入。
"""

from __future__ import annotations

import argparse
import glob
import json
import os

from . import host
from .checks_tap import check_tuntaposx
from .checks_utun import check_utun
from .checks_uplink import check_uplink
from .constants import CHECK_META, CLI_PROG, SUDO_CLI_PROG

RECOMMENDED_ORDER = [
    {
        "step": 1,
        "check": "A0-7",
        "cmd": "%s uplink-check --usb --out a0_A0-7.json" % CLI_PROG,
        "needs_root": False,
        "transmits": False,
        "time_estimate": "1-2 分钟（--usb 会多 3-10 秒）",
        "why": "先确定有没有有线口（A1 前提）与射频数量（A3 前提）；没有有线口则 A1 连实测都没法做。",
        "gate": "wired_uplink=true",
    },
    {
        "step": 2,
        "check": "A0-2",
        "cmd": "%s utun-check --out a0_A0-2.json" % CLI_PROG,
        "needs_root": False,
        "transmits": False,
        "time_estimate": "1 分钟",
        "why": "1 分钟排除 utun 做 L2 的幻想，同时确认它是 A2 NAT 的合法承载层。",
        "gate": "l2_capable=false（预期）",
    },
    {
        "step": 3,
        "check": "A0-1",
        "cmd": "%s tuntaposx-check --out a0_A0-1.json" % CLI_PROG,
        "needs_root": False,
        "transmits": False,
        "time_estimate": "1 分钟",
        "why": "确认 TAP kext 在 macOS 14/M1 上不可用；若意外可用则 L2 承载层有原生解。",
        "gate": "tap_available=false（预期）",
    },
    {
        "step": 4,
        "check": "A0-3",
        "cmd": "%s bpf-write-probe <enX> --i-know-this-transmits --witness-iface <enY> --out a0_A0-3.json"
        % SUDO_CLI_PROG,
        "needs_root": True,
        "transmits": True,
        "time_estimate": "3-5 分钟（含独立接收方确认；无第二接口则用另一台主机 tcpdump）",
        "why": "第一次真正发帧：验证 BPF 写能否把以太帧送上物理网线（独立接收方确认）。",
        "gate": "delivered=true",
    },
    {
        "step": 5,
        "check": "A0-5",
        "cmd": "%s bpf-loopback-check <enX> --i-know-this-transmits --out a0_A0-5.json"
        % SUDO_CLI_PROG,
        "needs_root": True,
        "transmits": True,
        "time_estimate": "2 分钟",
        "why": "回环抑制决定中继读侧配置（BIOCSSEESENT=0）；失败也有软件去重兜底。",
        "gate": "suppressible=true（失败可绕过）",
    },
    {
        "step": 6,
        "check": "A0-4",
        "cmd": "%s bpf-srcmac-check <enX> --i-know-this-transmits --witness-iface <enY> --out a0_A0-4.json"
        % SUDO_CLI_PROG,
        "needs_root": True,
        "transmits": True,
        "time_estimate": "4-6 分钟（对照组 + 实验组 + 独立观察；外部回填另算）",
        "why": "A1 的 go/no-go：BIOCSHDRCMPLT=1 时源 MAC 是否被内核覆盖。",
        "gate": "preserved=true（preserved_ratio>=0.75）",
    },
    {
        "step": 7,
        "check": "A0-6",
        "cmd": "%s hoststack-check <enX> --i-know-this-transmits --out a0_A0-6.json"
        % SUDO_CLI_PROG,
        "needs_root": True,
        "transmits": True,
        "time_estimate": "3-4 分钟",
        "why": "最后做，因为它触碰 ARP 语义；确认宿主协议栈不会吃掉注入帧/污染 ARP。",
        "gate": "host_stack_processes_injected=false",
    },
]

IF_A0_4_FAILS = (
    "A0-4（源 MAC 保留）失败 ⇒ 内核会把我们注入帧的源 MAC 改写成网卡 MAC，"
    "上游看到的就不是靶机 MAC，A1（透明 L2 桥接、靶机保持原 IP / 原认证会话）不成立，A1 死亡。"
    "此时：① 转 A2（NAT）：自己发 DHCP、改写源 MAC 做 NAT，代价是靶机换 IP、必须重认证；"
    "② 同优先级转 A3（空中中继）：两张射频在 802.11 层原样中继，靶机 MAC 从不进入有线侧，"
    "Windows 看不到上游有线口。但 A3 需要自己的 A3-1/A3-2/A3-3 三项实测通过；"
    "③ 若 A3 也受限（重放窗口/重复关联踢除/射频不足），用虚拟机 Linux 桥接兜底："
    "QEMU + libusb USB 透传把 MT7921AU 交给 Linux guest，guest 内有原生 mt76 netdev + "
    "TAP/bridge，A1/A2 的承载层问题在 VM 内彻底消失，代价是虚拟化时延与操作复杂度。"
)


def _check_state(checks, check_id):
    state = checks.get(check_id) or {}
    return {
        "verdict": state.get("verdict") or "not_run",
        "fields": state.get("fields") or {},
        "source": state.get("source"),
        "title": CHECK_META.get(check_id, {}).get("title", ""),
    }


def compute_matrix(states):
    """纯函数：{check_id: {verdict, fields, source}} → 决策矩阵。self-test 直接调用。"""

    def F(cid, key, default=None):
        st = states.get(cid) or {}
        return (st.get("fields") or {}).get(key, default)

    def V(cid):
        st = states.get(cid) or {}
        return st.get("verdict") or "not_run"

    tap = F("A0-1", "tap_available")
    utun_l3 = F("A0-2", "l3_capable")
    delivered = F("A0-3", "delivered")
    preserved = F("A0-4", "preserved")
    suppressible = F("A0-5", "suppressible")
    hoststack = F("A0-6", "host_stack_processes_injected")
    wired = F("A0-7", "wired_uplink")
    wifi = F("A0-7", "wifi_uplink")
    radio_count = F("A0-7", "radio_count")

    # ---------------- A1 ----------------
    a1 = {"state": "unknown", "carrier": None, "reasons": [], "mitigations": []}
    if tap is True:
        # TAP 是独立载体，A0-4 的 BPF 结论不影响它
        a1["state"] = "feasible"
        a1["carrier"] = "tap_kext"
        a1["reasons"].append("A0-1 通过：存在可用 TAP，macOS 用户态 L2 载体成立")
    elif preserved is False:
        a1["state"] = "dead"
        a1["reasons"].append(
            "A0-4 失败：内核覆盖源 MAC → 上游看不到靶机 MAC（A1 的一票否决项）"
        )
    elif delivered is False:
        a1["state"] = "dead"
        a1["reasons"].append("A0-3 失败：BPF 注入帧无法送达有线侧")
    elif wired is False:
        a1["state"] = "blocked"
        a1["reasons"].append(
            "A0-7 失败：无可用有线上行（M1 MacBook Air 需 USB/雷雳以太网适配器）"
        )
    elif delivered is True and preserved is True:
        if suppressible is False:
            a1["state"] = "feasible_with_workaround"
            a1["carrier"] = "bpf"
            a1["reasons"].append(
                "A0-3+A0-4 通过；A0-5 失败 → 中继引擎需加注入指纹去重（软件回环抑制）"
            )
        else:
            a1["state"] = "feasible"
            a1["carrier"] = "bpf"
            a1["reasons"].append(
                "A0-3+A0-4 通过：BPF 用户态 L2 载体成立（BIOCSHDRCMPLT=1 保留源 MAC）"
            )
        if suppressible is None:
            a1["reasons"].append("A0-5 未测：读侧方向过滤待确认")
    else:
        a1["reasons"].append(
            "关键项未完成：A0-3=%s / A0-4=%s → A1 尚未可判定"
            % (V("A0-3"), V("A0-4"))
        )
    if hoststack is True:
        a1["mitigations"].append(
            "A0-6：宿主协议栈处理注入帧 → 注入白名单（目的地址不复用中继机 IP/MAC）+ "
            "关闭中继机 DHCP 等会抢答的服务"
        )
    elif hoststack is None:
        a1["mitigations"].append("A0-6 未测：ARP 污染风险未量化")
    a1["condition"] = (
        "需 root（/dev/bpf* 0600）；需网络侧时间窗协调（MAC 漂移：端口安全/802.1X MAB/DHCP Snooping）"
    )
    a1["kill_risks"] = [
        "MAC 漂移触发交换机端口安全 / 802.1X MAB（外部风险，与硬件无关）",
        "DHCP Snooping 丢弃非信任端口的 DHCP 请求",
        "A0-4 源 MAC 覆盖（本工具实测项）",
    ]

    # ---------------- A2 ----------------
    a2 = {"state": "unknown", "carrier": None, "reasons": [], "cost": "靶机换 IP + 需重认证"}
    # 注意：A2（NAT）不需要 A0-4 的源 MAC 保留（改写源 MAC 本来就是 NAT 的一部分），
    # 只需要“能写、能读”的 L2 载体（A0-3 + A0-5）或原生 TAP。
    l2_carrier_ok = (tap is True) or (delivered is True and suppressible is not False)
    l2_carrier_name = "tap_kext" if tap is True else ("bpf" if l2_carrier_ok else None)
    l3_carrier_ok = utun_l3 is True
    if wired is True or wifi is True:
        uplink_any = True
    elif wired is None and wifi is None:
        uplink_any = None  # A0-7 未测，不能断言 "无上行"
    else:
        uplink_any = False
    if not l3_carrier_ok and not l2_carrier_ok:
        if utun_l3 is None and delivered is None:
            a2["state"] = "unknown"
            a2["reasons"].append("A0-2/A0-3 未测：NAT 承载层尚未判定")
        else:
            a2["state"] = "blocked"
            a2["reasons"].append("既无可用 L3 utun，也无可用 L2 载体，NAT 没有承载层")
    elif uplink_any is False:
        a2["state"] = "blocked"
        a2["reasons"].append("无可用上行（有线或 Wi-Fi/热点都没有）")
    elif uplink_any is None:
        a2["state"] = "unknown"
        a2["reasons"].append("A0-7 未测：上行类型未知（有线/ Wi-Fi / 4G 热点皆可承载 NAT）")
        a2["carrier"] = "utun_l3" if l3_carrier_ok else l2_carrier_name
    elif l3_carrier_ok:
        a2["state"] = "feasible"
        a2["carrier"] = "utun_l3"
        a2["reasons"].append("utun 是原生 L3 点对点载体，正好匹配 NAT 形态；A0-2 的 L2 失败不影响 A2")
    elif l2_carrier_ok:
        a2["state"] = "feasible"
        a2["carrier"] = l2_carrier_name
        a2["reasons"].append(
            "BPF/TAP 的 L2 载体也可承载 NAT 形态（NAT 本来就要改写源 MAC，不依赖 A0-4）"
        )
    if a2["state"] == "feasible" and wifi is True and wired is not True:
        a2["reasons"].append("可用 Wi-Fi/热点作上行（NAT 不要求有线）")
    a2["residual_risks"] = [
        "靶机换 IP → 原认证会话丢失，需要重新认证（与目标机行为相关）",
        "NCSI/connecttest 必须在 NAT 后可访问，否则 Windows 判无 Internet",
    ]

    # ---------------- A3 ----------------
    a3 = {
        "state": "independent_of_A0",
        "carrier": "two_radios_libusb",
        "hardware": "unknown",
        "reasons": [
            "A3 走两射频 + libusb 用户态 802.11 帧中继，不使用 macOS netdev/TAP/BPF，"
            "因此 A0-1..A0-6 的任何失败都不杀死 A3。"
        ],
        "gates": [
            "A3-1：真实 AP 重新关联后是否重置重放窗口",
            "A3-2：控制器是否做重复关联踢除",
            "A3-3：单卡能否并发 AP+STA（否则需要第二张射频）",
        ],
    }
    a3_ready = isinstance(radio_count, int) and radio_count >= 2
    a3_unknown = radio_count is None
    if a3_unknown:
        a3["hardware"] = "unknown（跑 uplink-check --usb 统计 MT7921AU 数量）"
    elif radio_count >= 2:
        a3["hardware"] = "%d 张射频已就绪（≥2）" % radio_count
    else:
        a3["hardware"] = "射频不足（%d/2），需第二张 MT7921AU" % radio_count

    # ---------------- VM 兜底 ----------------
    vm = {"state": "standby", "reasons": []}
    if a1["state"] in ("dead", "blocked"):
        vm["state"] = "recommended_fallback"
        vm["reasons"].append(
            "A1 不可行 ⇒ Linux VM + USB 透传（QEMU libusb usb-host）在 guest 内获得原生 mt76 "
            "netdev + TAP/bridge，把 A1/A2 放进 VM 内实现，绕开 macOS 承载层限制"
        )
    if a1["state"] == "dead" and (a3_unknown or not a3_ready):
        vm["reasons"].append(
            "A3 的射频条件未确认或不满足 ⇒ VM 是确定性兜底（A3 三项 go/no-go 未通过时亦然）"
        )
    vm["cost"] = "虚拟化依赖 + 时延/吞吐开销（目标流量 ~59 帧/s、~1 MB/90 s，余量充足）+ 两套环境的操作复杂度"

    # ---------------- 主推荐 ----------------
    if a1["state"] == "feasible":
        primary = "A1（BPF 承载、保留靶机 MAC）：性能最好，但需网络侧协调窗口"
    elif a1["state"] == "feasible_with_workaround":
        primary = "A1（BPF + 软件回环去重）：可行但需额外实现"
    elif a1["state"] == "dead":
        if a3_ready:
            primary = "A3（空中中继）：A1 已死亡且射频就绪；先用 A3-1/A3-2 确认 go/no-go"
        elif a2["state"] == "feasible":
            primary = "A2（NAT）为过渡；同时推进 A3 的 A3-1/A3-2 实测；VM 兜底待命"
        else:
            primary = "A2/A3 均未确认 + VM 兜底：先补 A0-7 射频统计与 A3-1/A3-2 实测"
    elif a1["state"] == "blocked":
        primary = "先解决有线上行硬件（A0-7）；在此之前 A2（Wi-Fi/热点 NAT）可先行验证"
    else:
        primary = "待完成 A0-3/A0-4 实测后再定；A2（utun NAT）是低风险并行路线"

    return {
        "checks": {
            cid: {
                "title": CHECK_META[cid]["title"],
                "verdict": (states.get(cid) or {}).get("verdict") or "not_run",
                "source": (states.get(cid) or {}).get("source"),
                "fields": (states.get(cid) or {}).get("fields") or {},
            }
            for cid in CHECK_META
        },
        "paths": {"A1": a1, "A2": a2, "A3": a3, "VM": vm},
        "primary_recommendation": primary,
        "if_a0_4_fails": IF_A0_4_FAILS,
        "recommended_order": RECOMMENDED_ORDER,
    }


def load_results(paths):
    """加载 --results 给出的 JSON 文件/目录；返回 {check_id: {verdict, fields, source}}。"""
    loaded = {}
    files = []
    for path in paths or []:
        if os.path.isdir(path):
            files.extend(sorted(glob.glob(os.path.join(path, "*.json"))))
        else:
            files.append(path)
    for path in files:
        try:
            with open(path, "r", encoding="utf-8") as fp:
                data = json.load(fp)
        except (OSError, ValueError) as exc:
            loaded.setdefault("_errors", []).append({"file": path, "error": str(exc)})
            continue
        if isinstance(data, dict) and data.get("check") in CHECK_META:
            loaded[data["check"]] = {
                "verdict": data.get("verdict", "not_run"),
                "fields": data.get("fields") or {},
                "source": "file:%s" % os.path.basename(path),
            }
        elif isinstance(data, dict) and "checks" in data:
            for cid, item in (data.get("checks") or {}).items():
                if cid in CHECK_META and isinstance(item, dict):
                    loaded.setdefault(
                        cid,
                        {
                            "verdict": item.get("verdict", "not_run"),
                            "fields": item.get("fields") or {},
                            "source": "file:%s" % os.path.basename(path),
                        },
                    )
    return loaded


def check_matrix(args):
    env = host._envelope("MATRIX", "matrix", transmits=False, verdict="not_run", confidence="none")
    env["check"] = "MATRIX"
    env["title"] = "A0 决策矩阵（7 项 → A1/A2/A3/VM）"

    live = {}
    # 只跑无副作用的检查
    if host._is_macos():
        for cid, fn, kwargs in (
            ("A0-1", check_tuntaposx, {"args": argparse.Namespace()}),
            ("A0-2", check_utun, {"args": argparse.Namespace(create_probe=False)}),
            ("A0-7", check_uplink, {"args": argparse.Namespace(usb=bool(getattr(args, "usb", False)))}),
        ):
            try:
                result = fn(kwargs["args"])
                live[cid] = {
                    "verdict": result.get("verdict"),
                    "fields": result.get("fields") or {},
                    "source": "live",
                }
            except Exception as exc:  # 单项失败不影响整体
                live[cid] = {
                    "verdict": "error",
                    "fields": {},
                    "source": "live",
                    "error": str(exc),
                }
    else:
        for cid in ("A0-1", "A0-2", "A0-7"):
            live[cid] = {"verdict": "unsupported", "fields": {}, "source": "live"}

    loaded = load_results(getattr(args, "results", None) or [])
    merged = dict(live)
    for cid, item in loaded.items():
        if cid == "_errors":
            continue
        current = merged.get(cid) or {}
        if current.get("source") == "live" and current.get("verdict") not in (
            None,
            "not_run",
            "unsupported",
            "error",
        ):
            continue
        merged[cid] = item

    matrix = compute_matrix(merged)
    missing = [
        cid for cid in CHECK_META if (merged.get(cid) or {}).get("verdict") in (None, "not_run", "unsupported")
    ]
    matrix["missing_checks"] = missing
    matrix["next_commands"] = [
        {
            "check": entry["check"],
            "cmd": entry["cmd"],
            "gate": entry["gate"],
            "needs_root": entry["needs_root"],
            "transmits": entry["transmits"],
            "time_estimate": entry.get("time_estimate"),
        }
        for entry in RECOMMENDED_ORDER
        if entry["check"] in missing
    ]
    matrix["load_errors"] = loaded.get("_errors", [])
    matrix["inputs"] = {
        cid: {
            "verdict": (merged.get(cid) or {}).get("verdict"),
            "source": (merged.get(cid) or {}).get("source"),
        }
        for cid in CHECK_META
    }

    summary_lines = []
    for cid in CHECK_META:
        item = merged.get(cid) or {}
        summary_lines.append(
            "%-5s %-28s %-12s %s"
            % (cid, CHECK_META[cid]["title"], item.get("verdict") or "not_run", item.get("source") or "-")
        )
    summary_lines.append("")
    for name in ("A1", "A2", "A3", "VM"):
        path = matrix["paths"][name]
        summary_lines.append("%-3s → %-24s %s" % (name, path["state"], "；".join(path.get("reasons", []))))
    summary_lines.append("")
    summary_lines.append("主推荐：" + matrix["primary_recommendation"])
    if missing:
        summary_lines.append("待补测：" + ", ".join(missing))
    if matrix["next_commands"]:
        summary_lines.append("下一步命令（按推荐顺序）：")
        for item in matrix["next_commands"]:
            summary_lines.append("  [%s] %s" % (item["check"], item["cmd"]))
    matrix["summary_lines"] = summary_lines

    env["transmitted"] = False
    env["verdict"] = "pass" if not missing else "inconclusive"
    env["confidence"] = "high" if not missing else "low"
    env["fields"] = matrix
    env["evidence"] = {
        "note": "matrix 只跑只读检查（A0-1/A0-2/A0-7）；发帧检查的结果需用 --results 传入。",
        "recommended_order": RECOMMENDED_ORDER,
        "if_a0_4_fails": IF_A0_4_FAILS,
    }
    return env
