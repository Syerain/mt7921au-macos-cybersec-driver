"""Unified ``mmcd`` command line entry point."""

from __future__ import annotations

import argparse
import sys

from .. import __version__
from . import doctor, hop, scan, selftest
from ._io import configure_stdout

DESCRIPTION = (
    "MT7921AU macOS 工具栈（目标: MacBook Air M1 + MT7921AU 0e8d:7961；"
    "运行时基线: macOS 14.5 / Apple Silicon / Python 3.15 / pyusb + libusb）"
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mmcd",
        description=DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    scan.add_parser(sub)
    hop.add_parser(sub)
    doctor.add_parser(sub)
    selftest.add_parser(sub)

    # A0 keeps its own subcommand tree; delegate the remaining arguments so
    # ``mmcd a0 --help`` and all legacy A0 flags behave exactly as before.
    p_a0 = sub.add_parser(
        "a0",
        help="A0 平台承载层检查（子命令见 mmcd a0 --help）",
        description="A0 平台承载层检查。使用 mmcd a0 --help 查看子命令。",
        add_help=False,
    )
    p_a0.add_argument("a0_args", nargs=argparse.REMAINDER)
    p_a0.set_defaults(func=_run_a0)
    return parser


def _run_a0(args) -> int:
    from ..platform.a0.cli import main as a0_main

    return a0_main(list(args.a0_args))


def main(argv=None) -> int:
    configure_stdout()
    raw = list(sys.argv[1:] if argv is None else argv)
    # A0 owns a nested subcommand tree. Delegate before the top-level parser
    # so all legacy A0 flags, including --help, reach the A0 parser unchanged.
    if raw and raw[0] == "a0":
        from ..platform.a0.cli import main as a0_main

        return a0_main(raw[1:])
    parser = build_parser()
    args = parser.parse_args(raw)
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
        print("已中断", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 0
    if isinstance(result, int):
        return result
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
