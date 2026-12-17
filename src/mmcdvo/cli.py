"""Command line entry point for the mmcdvo Textual frontend.

``--help`` and ``--version`` never import Textual and never start the TUI, so
they work in a base installation without the optional ``[tui]`` extra. The
Textual app is imported lazily only when the interactive UI is requested.
"""

from __future__ import annotations

import argparse
import sys

from . import __version__

DESCRIPTION = (
    "mmcdvo: MT7921AU 安全研究工具栈（mmcd）的 Textual 终端前端。"
    "所有动作通过 python -m mmcd 子进程执行并解析 stdout JSON；"
    "本前端不导入 mmcd 内部模块，也不直接访问无线设备。"
)

EPILOG = (
    "界面快捷键：1-5 切换工作区，F5 运行当前工作区，Ctrl+X 取消当前作业，Q 退出。"
    "A0 的 4 个发帧子命令默认 dry-run；只有显式打开“确认发送测试帧”开关才会追加 "
    "--i-know-this-transmits。"
)


def _configure_stdio() -> None:
    """Use UTF-8 for help/version output when the stream supports it.

    macOS terminals are UTF-8 already. On Windows development terminals this
    keeps Chinese help text readable when stdout is piped or captured.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def _positive_seconds(text: str) -> float:
    try:
        value = float(text)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError(f"超时秒数必须是数字：{text!r}") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("超时秒数必须大于 0")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mmcdvo",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--timeout",
        type=_positive_seconds,
        metavar="SECONDS",
        default=None,
        help="单个作业的超时秒数（默认不限制）；超时后终止子进程并显示可读错误",
    )
    return parser


def _load_app():
    """Import the Textual app lazily; return (app_class, import_error)."""
    try:
        from .app import MmcdvoApp
    except ImportError as exc:  # Textual is an optional [tui] dependency
        return None, exc
    return MmcdvoApp, None


def main(argv=None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    app_class, import_error = _load_app()
    if app_class is None:
        print(
            "mmcdvo 需要可选的 [tui] 依赖（Textual）。安装方式：python -m pip install 'mmcd[tui]'，"
            "或在项目目录执行 python -m pip install 'textual>=8.2,<9'。",
            file=sys.stderr,
        )
        print(f"导入 mmcdvo.app 失败：{type(import_error).__name__}: {import_error}", file=sys.stderr)
        return 2

    try:
        app = app_class(job_timeout=args.timeout)
        app.run()
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
