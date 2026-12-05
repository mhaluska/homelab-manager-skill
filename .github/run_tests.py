#!/usr/bin/env python3
"""Run the unit tests in parallel: one process per test class, the slowest first (GitHub issue #278).

    python3 .github/run_tests.py [-j N] [MODULE_OR_CLASS ...]     e.g. test_issues  test_proxmox.PveSnapshotTests

The same tests as `python3 -m unittest discover -s tests` (CI keeps running that), each class in a fresh
interpreter, so a class that changes the environment or the working directory affects nothing else. Durations
from the last run (tests/__pycache__/run_tests-times.json, not in Git) put the slowest classes first, so the run is
not left waiting on one at the end. A failing class's output is printed in full. (One process per test method was
tried: more processes made the CPU-bound run slower, 75-81 s against 68 s.)
Exit: 0 all passed; 1 a test failed or errored; 2 usage.
Python 3 stdlib only.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
TIMES = TESTS / "__pycache__" / "run_tests-times.json"


def classes(selected: list[str]) -> dict[str, list[str]]:
    """{module.Class: [test ids]} of the discovered tests, limited to `selected` (modules or classes)."""
    sys.path.insert(0, str(TESTS))
    suite = unittest.defaultTestLoader.discover(str(TESTS), top_level_dir=str(TESTS))
    out: dict[str, list[str]] = {}

    def walk(s):
        for t in s:
            if isinstance(t, unittest.TestSuite):
                walk(t)
            elif isinstance(t, unittest.loader._FailedTest):           # an import error: run the module to show it
                out.setdefault(t.id().split(".")[-1], [t.id().split(".")[-1]])
            else:
                out.setdefault(t.id().rsplit(".", 1)[0], []).append(t.id())
    walk(suite)
    if selected:
        out = {c: n for c, n in out.items() if any(c == s or c.startswith(s + ".") for s in selected)}
    return out


def run_class(name: str) -> tuple[str, float, int, int, str]:
    """(class, seconds, exit code, tests run, output)."""
    t = time.monotonic()
    r = subprocess.run([sys.executable, "-m", "unittest", name], cwd=TESTS, capture_output=True, text=True)
    out = r.stdout + r.stderr
    m = re.search(r"^Ran (\d+) tests?", out, re.M)
    return name, time.monotonic() - t, r.returncode, int(m.group(1)) if m else 0, out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run the unit tests in parallel, one process per test class.")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4, help="parallel processes (default: CPUs)")
    ap.add_argument("only", nargs="*", help="test modules or classes (default: all)")
    a = ap.parse_args(argv)
    todo = classes(a.only)
    if not todo:
        print("No tests match.", file=sys.stderr)
        return 2
    try:
        last = json.loads(TIMES.read_text())
    except (OSError, ValueError):
        last = {}
    order = sorted(todo, key=lambda c: (-float(last.get(c, len(todo[c]) * 0.5)), c))
    start = time.monotonic()
    results = []
    with concurrent.futures.ThreadPoolExecutor(max(1, a.jobs)) as ex:
        for res in concurrent.futures.as_completed([ex.submit(run_class, c) for c in order]):
            results.append(res.result())
            name, secs, rc, _, out = results[-1]
            if rc:
                print(f"\n===== {name} failed ({secs:.1f} s) =====\n{out.rstrip()}\n", flush=True)
    wall = time.monotonic() - start
    TIMES.parent.mkdir(exist_ok=True)
    TIMES.write_text(json.dumps({**last, **{n: round(s, 2) for n, s, *_ in results}}, indent=0, sort_keys=True))
    failed = sorted(n for n, _, rc, _, _ in results if rc)
    ran = sum(r[3] for r in results)
    slow = sorted(results, key=lambda r: -r[1])[:3]
    print(f"Ran {ran} tests in {len(results)} classes in {wall:.0f} s ({a.jobs} processes); slowest: "
          + ", ".join(f"{n} {s:.0f} s" for n, s, *_ in slow))
    if failed:
        print(f"FAILED: {', '.join(failed)}")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
