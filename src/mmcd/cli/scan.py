"""``mmcd scan``: single-channel client scan (live or pcap replay)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..errors import MmcdError
from ..radio import device
from ..recon import scanner
from ._io import configure_stdout, emit_json
from ._options import add_runtime_options, build_config

DESCRIPTION = "单信道关联客户端扫描"


def _default_bad_out(out: str | None, channel: int) -> str:
    """Default ``*.bad`` path: mirror --out with .bad, else scan_ch<ch>.bad."""
    if out:
        return str(Path(out).with_suffix(".bad"))
    return f"scan_ch{channel}.bad"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--pcap", help="离线回放 pcap（优先于 live）")
    parser.add_argument("--channel", type=int, default=157)
    parser.add_argument("--band", default="5GHz", choices=["2.4GHz", "5GHz"])
    parser.add_argument("--width", type=int, default=20, choices=[20, 40, 80])
    parser.add_argument("--center", type=int, help="width>20 时的合法 center")
    parser.add_argument("--duration", type=float, default=30.0)
    parser.add_argument(
        "--min-downlink",
        type=int,
        default=1,
        metavar="N",
        help="计入 clients 的最小单播下行帧数（默认 1，严格判据①）",
    )
    parser.add_argument("--out", help="输出 JSON 路径（默认 stdout）")
    parser.add_argument(
        "--fcs-err",
        action="store_true",
        help=(
            "live 时清 RFCR FCS-drop 位（实验路径；错帧只计数不聚合，退出自动复原）。"
            "pcap 回放默认透传错帧；与 --bad-out 或 --out 同用时自动保存 .bad"
        ),
    )
    parser.add_argument(
        "--bad-out",
        metavar="FILE",
        help=(
            "把 FCS 错帧保存为 radiotap pcap（*.bad）。live 需同时给 --fcs-err；"
            "pcap 回放直接生效。缺省时随 --fcs-err 派生为 <out>.bad 或 scan_ch<channel>.bad"
        ),
    )
    add_runtime_options(parser)


def build_parser(prog: str = "mmcd scan") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description=DESCRIPTION)
    add_arguments(parser)
    return parser


def add_parser(subparsers) -> argparse.ArgumentParser:
    parser = subparsers.add_parser("scan", help=DESCRIPTION, description=DESCRIPTION)
    add_arguments(parser)
    parser.set_defaults(func=run)
    return parser


def run(args) -> int:
    bad_out = args.bad_out
    if args.pcap:
        if not bad_out and args.fcs_err:
            bad_out = _default_bad_out(args.out, args.channel)
        try:
            report = scanner.scan_pcap(
                args.pcap,
                args.channel,
                args.band,
                args.width,
                min_down=args.min_downlink,
                bad_out=bad_out,
            )
        except (OSError, ValueError) as exc:
            print(f"mmcd scan: {exc}", file=sys.stderr)
            return 2
    else:
        if bad_out and not args.fcs_err:
            print(
                "mmcd scan: --bad-out 在 live 模式下需要同时指定 --fcs-err",
                file=sys.stderr,
            )
            return 2
        if not bad_out and args.fcs_err:
            bad_out = _default_bad_out(args.out, args.channel)
        try:
            # Reject unsupported target band/width before resolving the driver
            # or touching the adapter; keeps the error independent of ref/ and
            # avoids opening a device for a 2.4GHz 40/80MHz request.
            device.validate_scan_band_width(args.band, args.width)
            config = build_config(args)
            report = scanner.scan_live(
                args.band,
                args.channel,
                args.width,
                args.center,
                args.duration,
                min_down=args.min_downlink,
                fcs_errors=args.fcs_err,
                config=config,
                bad_out=bad_out,
            )
        except (MmcdError, ValueError, OSError) as exc:
            print(f"mmcd scan: {exc}", file=sys.stderr)
            return 2
        if report is None:
            return 2

    if bad_out:
        print(
            f"bad frames saved: {bad_out} ({report['meta']['fcs_err_frames']})",
            file=sys.stderr,
        )
    try:
        emit_json(report, args.out)
    except OSError as exc:
        print(f"mmcd scan: 写入 {args.out} 失败: {exc}", file=sys.stderr)
        return 2
    return 0


def main(argv=None) -> int:
    configure_stdout()
    args = build_parser().parse_args(argv)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
