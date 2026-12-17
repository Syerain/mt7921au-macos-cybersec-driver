"""JSON output helpers shared by scan and hop commands."""

from __future__ import annotations

import json
import sys


def configure_stdout() -> None:
    """Use UTF-8 for CLI output when the stream supports reconfiguration.

    macOS terminals are UTF-8 already. On Windows development consoles this
    avoids garbled Chinese diagnostics when output is captured or redirected.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def emit_json(obj, out_path: str | None = None) -> None:
    """Print JSON to stdout and optionally mirror it to ``out_path``.

    The ``written <path>`` note goes to stderr, preserving the accepted CLI
    contract: stdout is always a single JSON document.
    """
    text = json.dumps(obj, ensure_ascii=False, indent=2)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"written {out_path}", file=sys.stderr)
    print(text)
