"""``mmcd selftest``: offline protocol, radio, and A0 self-checks."""

from __future__ import annotations

import argparse
import json
import sys

from ..selftest import run_selftest
from ._io import configure_stdout

DESCRIPTION = "离线自检（协议、TXD、目标策略与 A0 逻辑；无硬件、无 USB）"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--no-a0", action="store_true", help="跳过 A0 自检")
    parser.add_argument("--out", metavar="FILE", help="把 JSON 同时写入文件")


def build_parser(prog: str = "mmcd selftest") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description=DESCRIPTION)
    add_arguments(parser)
    return parser


def add_parser(subparsers) -> argparse.ArgumentParser:
    parser = subparsers.add_parser("selftest", help=DESCRIPTION, description=DESCRIPTION)
    add_arguments(parser)
    parser.set_defaults(func=run)
    return parser


def run(args) -> int:
    report = run_selftest(include_a0=not args.no_a0)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
        except OSError as exc:
            print(f"mmcd selftest: 写入 {args.out} 失败: {exc}", file=sys.stderr)
            return 2
        print(f"written {args.out}", file=sys.stderr)
    print(text)
    return 0 if report.get("ok") else 1


def main(argv=None) -> int:
    configure_stdout()
    args = build_parser().parse_args(argv)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
