#!/usr/bin/env python3
"""Reference diff/bench harness for the slugify fixture.

This is the Python-side reference implementation of the future Zig process
runner. It spawns the original driver and the Zig port, feeds the same JSONL
cases to both, compares the tagged results byte-for-byte, and reports a simple
throughput measurement.

The production runner will be a Zig 0.17.1 binary; this script exists so the
fixture is verifiable now.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent


def default_zig_port() -> Path:
    path = ROOT / "zig" / "zig-out" / "bin" / "slugify-port"
    return path.with_suffix(".exe") if os.name == "nt" else path


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def start_driver(argv: list[str], env: dict[str, str] | None = None) -> subprocess.Popen[str]:
    return subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="strict",
        bufsize=1,
        env=env,
    )


def read_response(process: subprocess.Popen[str]) -> dict[str, Any]:
    assert process.stdout is not None
    line = process.stdout.readline()
    if not line:
        stderr = process.stderr.read() if process.stderr else ""
        raise RuntimeError(f"driver exited before response: {stderr}")
    return json.loads(line)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--zig", type=Path, default=default_zig_port())
    parser.add_argument("--cases", type=Path, default=ROOT / "cases" / "cases.jsonl")
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()

    if args.rounds < 1:
        parser.error("--rounds must be at least 1")

    if not args.zig.exists():
        print(f"Zig port not found: {args.zig}", file=sys.stderr)
        print("Run: cd fixtures/slugify/zig && zig build -Doptimize=ReleaseSafe", file=sys.stderr)
        return 2

    cases = [line for line in args.cases.read_text(encoding="utf-8").splitlines() if line.strip()]
    python_env = os.environ.copy()
    python_env["PYTHONIOENCODING"] = "utf-8"

    python_driver = start_driver(
        [sys.executable, str(ROOT / "python" / "driver.py")],
        python_env,
    )
    zig_driver = start_driver([str(args.zig)])

    try:
        # Warm both processes and verify behavior.
        timings: list[float] = []
        mismatches: list[tuple[str, dict[str, Any], dict[str, Any]]] = []

        # One untimed warmup round keeps process/pipe startup out of the number.
        for round_index in range(args.rounds + 1):
            started = time.perf_counter()
            for line in cases:
                request = json.loads(line)
                payload = line + "\n"
                assert python_driver.stdin is not None and zig_driver.stdin is not None
                python_driver.stdin.write(payload)
                zig_driver.stdin.write(payload)
                python_driver.stdin.flush()
                zig_driver.stdin.flush()

                expected = read_response(python_driver)
                actual = read_response(zig_driver)
                if canonical(expected) != canonical(actual):
                    mismatches.append((line, expected, actual))
            elapsed = time.perf_counter() - started
            if round_index > 0:
                timings.append(elapsed)

        if mismatches:
            print(f"diff: FAIL ({len(mismatches)} mismatch(es))", file=sys.stderr)
            for request, expected, actual in mismatches[:10]:
                print("request:", request, file=sys.stderr)
                print("expected:", canonical(expected), file=sys.stderr)
                print("actual:  ", canonical(actual), file=sys.stderr)
            return 1

        total_cases = len(cases) * len(timings)
        total_seconds = sum(timings)
        print(f"diff: PASS ({len(cases)} cases x {len(timings)} rounds)")
        print(f"throughput: {total_cases / total_seconds:.0f} cases/sec")
        print(f"per-case (both processes): {total_seconds / total_cases * 1_000_000:.0f} us")
        return 0
    finally:
        for process in (python_driver, zig_driver):
            if process.stdin:
                process.stdin.close()
            if process.poll() is None:
                process.terminate()
        for process in (python_driver, zig_driver):
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    raise SystemExit(main())
