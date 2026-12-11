"""Unified CLI entrypoint: `python3 -m snowy_conformance <suite> [args...]`."""

from __future__ import annotations

import sys
from collections.abc import Callable

from snowy_conformance.env import ConformanceError
from snowy_conformance.suites import ceph, litestream, tigris
from snowy_conformance.suites.vectors import runner as vectors

SUITES: dict[str, Callable[[list[str]], int]] = {
    "vectors": vectors.main,
    "litestream": litestream.main,
    "tigris": tigris.main,
    "ceph": ceph.main,
}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help"):
        names = ", ".join(SUITES)
        print(f"Usage: python3 -m snowy_conformance <{names}> [suite-args...]")
        return 0
    suite_name, suite_args = args[0], args[1:]
    handler = SUITES.get(suite_name)
    if handler is None:
        names = ", ".join(SUITES)
        print(f"ERROR: unknown suite {suite_name!r} (expected one of: {names})", file=sys.stderr)
        return 2
    try:
        return handler(suite_args)
    except ConformanceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
