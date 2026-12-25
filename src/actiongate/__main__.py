"""Module entrypoint for `python -m actiongate`."""

from __future__ import annotations

from actiongate.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
