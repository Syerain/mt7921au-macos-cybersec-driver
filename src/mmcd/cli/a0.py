"""mmcd-a0 入口：薄封装，实际命令实现位于 mmcd.platform.a0.cli。"""

from __future__ import annotations

import sys

from ..platform.a0.cli import main

__all__ = ["main"]


if __name__ == "__main__":
    sys.exit(main())
