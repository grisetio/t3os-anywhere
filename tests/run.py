#!/usr/bin/env python3
from __future__ import annotations

import io
import pathlib
import sys
import time
import unittest


def main(argv: list[str]) -> int:
    verbose = "--verbose" in argv or "-v" in argv
    unknown = [a for a in argv[1:] if a not in ("--verbose", "-v")]
    if unknown:
        print(f"unknown arguments: {' '.join(unknown)}", file=sys.stderr)
        return 2

    root = pathlib.Path(__file__).resolve().parent.parent
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(root / "tests"), pattern="test_*.py")
    start = time.monotonic()

    if verbose:
        result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    buf = io.StringIO()
    result = unittest.TextTestRunner(stream=buf, verbosity=1).run(suite)
    elapsed = time.monotonic() - start
    if result.wasSuccessful():
        print(f"ok ({result.testsRun} tests in {elapsed:.2f}s)")
        return 0

    sys.stderr.write(buf.getvalue())
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
