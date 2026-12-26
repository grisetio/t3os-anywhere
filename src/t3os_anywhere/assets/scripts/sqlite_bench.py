#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import math
import os
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path


def benchmark(directory: Path, ops: int) -> dict:
    if ops <= 0:
        raise ValueError("ops must be positive")
    timings = []
    with tempfile.TemporaryDirectory(dir=directory) as work:
        db = sqlite3.connect(Path(work, "bench.sqlite"), isolation_level=None)
        try:
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise RuntimeError("WAL mode unavailable")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("CREATE TABLE writes (data BLOB)")
            for _ in range(ops):
                payload = os.urandom(256)
                start = time.perf_counter_ns()
                db.execute("INSERT INTO writes VALUES (?)", (payload,))
                timings.append((time.perf_counter_ns() - start) / 1e6)
            if db.execute("SELECT COUNT(*) FROM writes").fetchone()[0] != ops:
                raise RuntimeError("missing commits")
        finally:
            db.close()
    timings.sort()
    return {
        "dir": str(directory),
        "ops": ops,
        "journal_mode": "wal",
        "synchronous": "FULL",
        "p50_ms": statistics.median(timings),
        "p95_ms": timings[math.ceil(ops * 0.95) - 1],
        "p99_ms": timings[math.ceil(ops * 0.99) - 1],
        "mean_ms": statistics.fmean(timings),
        "commits_per_second": 1000 * ops / sum(timings),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--ops", type=int, default=500)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.ops <= 0:
        parser.error("--ops must be positive")
    result = benchmark(args.dir, args.ops)
    print(
        json.dumps(result)
        if args.json
        else " ".join(f"{key}={value}" for key, value in result.items())
    )


if __name__ == "__main__":
    main()
