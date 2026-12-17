"""``mmcd doctor``: read-only target readiness diagnostics."""

from __future__ import annotations

import argparse
import json
import sys

from ..doctor import collect_doctor_report, render_text
from ._io import configure_stdout
from ._options import add_runtime_options

DESCRIPTION = "目标机只读体检（macOS/arm64/Python/libusb/pyusb/驱动/固件/USB）"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="输出完整 JSON（默认人类可读摘要）")
    parser.add_argument("--out", metavar="FILE", help="把完整 JSON 同时写入文件")
    parser.add_argument("--no-usb", action="store_true", help="跳过 USB 设备枚举")
    add_runtime_options(parser)


def build_parser(prog: str = "mmcd doctor") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description=DESCRIPTION)
    add_arguments(parser)
    return parser


def add_parser(subparsers) -> argparse.ArgumentParser:
    parser = subparsers.add_parser("doctor", help=DESCRIPTION, description=DESCRIPTION)
    add_arguments(parser)
    parser.set_defaults(func=run)
    return parser


def run(args) -> int:
    report = collect_doctor_report(
        driver_path=args.driver_path,
        firmware_dir=args.firmware_dir,
        usb_id=args.usb_id,
        usb_address=args.usb_address,
        include_usb=not args.no_usb,
    )
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
        except OSError as exc:
            print(f"mmcd doctor: 写入 {args.out} 失败: {exc}", file=sys.stderr)
            return 2
        print(f"written {args.out}", file=sys.stderr)
    if args.json:
        print(text)
    else:
        print(render_text(report))
    return 0 if report.get("ok") else 1


def main(argv=None) -> int:
    configure_stdout()
    args = build_parser().parse_args(argv)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
