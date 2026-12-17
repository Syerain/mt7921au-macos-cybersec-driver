"""Allow ``python -m mmcdvo`` to launch the Textual frontend."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
