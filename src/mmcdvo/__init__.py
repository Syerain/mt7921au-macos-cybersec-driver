"""mmcdvo: Textual terminal frontend for the mmcd toolkit.

The frontend is an independent package. It never imports ``mmcd`` internals
and never touches the wireless device; every action is executed as an explicit
``[sys.executable, "-m", "mmcd", ...]`` subprocess whose stdout JSON document
is parsed and rendered by the TUI.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__"]
