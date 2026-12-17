"""A0 命令行入口：mmcd a0 <command>。

子命令与旧单文件 A0 工具一一对应：
    tuntaposx-check / utun-check / uplink-check / bpf-write-probe /
    bpf-srcmac-check / bpf-loopback-check / hoststack-check / matrix / self-test / help

行为契约：
    * 默认 dry-run，会发帧的 4 个命令必须显式 --i-know-this-transmits；
    * 非 macOS 上只读检查降级为 unsupported，发帧命令只输出计划；
    * 所有子命令输出结构化 JSON，--out 同时落盘供 matrix --results 汇总。
"""

from __future__ import annotations

import argparse
import sys
import traceback

from . import host
from .checks_bpf import check_bpf_loopback, check_bpf_write_probe, check_hoststack
from .checks_srcmac import check_bpf_srcmac
from .checks_tap import check_tuntaposx
from .checks_utun import check_utun
from .checks_uplink import check_uplink
from .constants import TOOL, VERSION
from .matrix import check_matrix
from .selftest import self_test


def _add_out(p):
    p.add_argument(
        "--out",
        metavar="FILE",
        default=None,
        help="把本命令的 JSON 结果同时写入文件（供 matrix --results 汇总）",
    )


def _add_tx_common(p, default_count=8):
    p.add_argument(
        "--i-know-this-transmits",
        dest="i_know_this_transmits",
        action="store_true",
        help="确认知晓本命令会向物理网卡发送测试帧（不加则只输出计划，不发帧）",
    )
    p.add_argument("--count", type=int, default=default_count, help="每轮发送帧数（默认 %d）" % default_count)
    p.add_argument(
        "--witness-iface",
        default=None,
        help="同二层域的第二接口名（工具会在它上面自动观察，作为独立接收方）",
    )


def build_parser(prog="mmcd a0"):
    parser = argparse.ArgumentParser(
        prog=prog,
        description=(
            "A0 macOS 平台承载层可行性验证工具（BPF / TAP / utun / 宿主协议栈）。"
            "所有子命令输出结构化 JSON；会发帧的命令必须显式 --i-know-this-transmits。"
        ),
        epilog=(
            "推荐顺序：uplink-check → utun-check → tuntaposx-check → bpf-write-probe → "
            "bpf-loopback-check → bpf-srcmac-check → hoststack-check → matrix"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = sub.add_parser("tuntaposx-check", help="A0-1：tuntaposx kext 在 macOS 14 + M1 上是否可用（只读）")
    _add_out(p)
    p.set_defaults(func=check_tuntaposx)

    p = sub.add_parser("utun-check", help="A0-2：utun 是否只支持 L3（只读）")
    p.add_argument(
        "--create-probe",
        action="store_true",
        help="尝试创建一个未配置的 utun 探针（关闭 fd 即销毁，需要 root；默认不做）",
    )
    _add_out(p)
    p.set_defaults(func=check_utun)

    p = sub.add_parser("uplink-check", help="A0-7：上行网卡选择 + 射频数量（只读）")
    p.add_argument(
        "--usb",
        action="store_true",
        help="用 system_profiler 统计 USB 无线网卡数量（较慢，约 2-10s）",
    )
    _add_out(p)
    p.set_defaults(func=check_uplink)

    p = sub.add_parser("bpf-write-probe", help="A0-3：BPF 写物理网卡能否送达（默认只输出计划）")
    p.add_argument("iface", help="注入用物理接口名（有线优先，如 en5）")
    _add_tx_common(p)
    p.add_argument("--witness-count", type=int, default=0, help="外部独立抓包已观察到的 token 帧数（回填用）")
    _add_out(p)
    p.set_defaults(func=check_bpf_write_probe)

    p = sub.add_parser(
        "bpf-srcmac-check", help="A0-4：BPF 写是否保留源 MAC（A1 go/no-go，默认只输出计划）"
    )
    p.add_argument("iface", help="注入用物理接口名（有线优先，如 en5）")
    _add_tx_common(p)
    p.add_argument("--spoof-mac", default=None, help="实验组使用的假源 MAC（默认随机本地管理地址 02:xx）")
    p.add_argument("--skip-control", action="store_true", help="跳过 BIOCSHDRCMPLT=0 对照组（少发一轮帧）")
    p.add_argument(
        "--witness-src-mac",
        default=None,
        help="外部独立抓包观察到的源 MAC（回填用；给出后以其为准判定）",
    )
    _add_out(p)
    p.set_defaults(func=check_bpf_srcmac)

    p = sub.add_parser("bpf-loopback-check", help="A0-5：能否不读回自己注入的帧（默认只输出计划）")
    p.add_argument("iface", help="注入/读取接口名")
    _add_tx_common(p)
    _add_out(p)
    p.set_defaults(func=check_bpf_loopback)

    p = sub.add_parser("hoststack-check", help="A0-6：宿主协议栈是否处理注入帧（ARP 污染，默认只输出计划）")
    p.add_argument(
        "iface",
        nargs="?",
        default=None,
        help="注入接口名（省略则自动选推荐有线上行；用 uplink-check 可先确认接口名）",
    )
    _add_tx_common(p, default_count=2)
    p.add_argument("--test-ip", default=None, help="H2 使用的测试 IP（默认在接口子网内自动挑一个未用地址）")
    p.add_argument("--skip-arp-cache-probe", action="store_true", help="跳过 H2（不创建测试 ARP 表项）")
    p.add_argument(
        "--direct-link",
        action="store_true",
        help="声明接口处于直连链路（无交换机回环）；用于把 H2 阳性解释为宿主协议栈耦合",
    )
    _add_out(p)
    p.set_defaults(func=check_hoststack)

    p = sub.add_parser("matrix", help="汇总 7 项结果 → A1/A2/A3/VM 决策矩阵")
    p.add_argument(
        "--results",
        nargs="*",
        default=[],
        metavar="FILE_OR_DIR",
        help="各检查 --out 的 JSON 文件（支持目录，目录内 *.json 全收）",
    )
    p.add_argument("--usb", action="store_true", help="A0-7 时统计 USB 无线网卡数量（较慢）")
    _add_out(p)
    p.set_defaults(func=check_matrix)

    p = sub.add_parser("self-test", help="离线自检：常量/帧/解析/矩阵逻辑（无副作用，非 macOS 可跑）")
    p.set_defaults(func=lambda args: self_test())

    p = sub.add_parser("help", help="显示完整帮助")
    p.set_defaults(func=lambda args: (parser.print_help() or 0))

    return parser


def main(argv=None):
    # 统一 UTF-8 输出：macOS 终端本就是 UTF-8；Windows 开发终端重定向/捕获时避免中文乱码。
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError, OSError):
        pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 0
    try:
        result = func(args)
    except KeyboardInterrupt:
        sys.stderr.write("已中断\n")
        return 130
    except Exception as exc:  # noqa: BLE001 - 工具必须永远输出可解析的 JSON
        err = {
            "tool": TOOL,
            "version": VERSION,
            "check": getattr(args, "command", "unknown"),
            "verdict": "error",
            "error": "%s: %s" % (type(exc).__name__, exc),
            "traceback": traceback.format_exc()[-4000:],
            "generated_at": host._now_iso(),
            "platform": host._platform_summary(),
        }
        host._emit(err, getattr(args, "out", None))
        return 1
    if isinstance(result, int):
        return result
    if isinstance(result, dict):
        host._emit(result, getattr(args, "out", None))
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
