#!/usr/bin/env python3
"""Run the firmware's `pqcbench` command on a Dabao console port and print its result line.

Usage: pqcbench.py <port> <44|65|87|128f|128s> <runs> <timeout seconds>
"""

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "trng"))

from trng_capture import open_port  # noqa: E402

RESULT_PREFIX = "PQCBENCH set="


def run(port: str, parameter_set: str, runs: int, timeout_s: float) -> str | None:
    """Send the command and return the result line, or None when the timeout expires."""
    fd = open_port(port)
    try:
        os.write(fd, f"pqcbench {parameter_set} {runs}\r".encode())
        deadline = time.monotonic() + timeout_s
        pending = ""
        while time.monotonic() < deadline:
            pending += os.read(fd, 4096).decode("ascii", errors="replace")
            *lines, pending = pending.split("\n")
            for line in lines:
                if line.startswith(RESULT_PREFIX):
                    return line.strip()
                if "PQCBENCH-PROGRESS" in line:
                    print(line.strip().split(" (")[0], file=sys.stderr, flush=True)
    finally:
        os.close(fd)
    return None


def main() -> int:
    port, parameter_set, runs, timeout_s = (
        sys.argv[1],
        sys.argv[2],
        int(sys.argv[3]),
        float(sys.argv[4]),
    )
    result = run(port, parameter_set, runs, timeout_s)
    if result is None:
        print(f"no result within {timeout_s:.0f} s", file=sys.stderr)
        return 1
    print(result, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
