#!/usr/bin/env python3
"""Send one command to a Dabao console port and print what comes back for a few seconds."""

import os
import sys
import time

from trng_capture import open_port


def main() -> int:
    port, command, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
    fd = open_port(port)
    try:
        os.write(fd, command.encode() + b"\r")
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            sys.stdout.write(os.read(fd, 4096).decode("ascii", errors="replace"))
    finally:
        os.close(fd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
