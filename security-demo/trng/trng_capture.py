#!/usr/bin/env python3
"""Capture raw TRNG samples from a Dabao into a binary file for NIST SP 800-90B assessment.

The script types `trng raw <KiB>` into the Dabao's Xous shell (this tree's `dabao-console`
with `extra-cmds`) and reads back what the command prints: a `TRNG-RAW-BEGIN bytes=<n>` line, the samples as
`TR <offset> <hex>` lines and a `TRNG-RAW-END bytes=<n> crc32=<hex>` line (the Xous log puts
a prefix before each and the source location after). It checks that the
lines tile the announced length and that the CRC-32 matches, then writes the bytes, one 8-bit
sample each, in the order the chip produced them.

Uses only the standard library, so it runs with a bare `python3`.
"""

import argparse
import os
import re
import sys
import termios
import time
import zlib
from pathlib import Path

BEGIN = re.compile(r"TRNG-RAW-BEGIN bytes=(\d+)")
LINE = re.compile(r"TR ([0-9a-f]{6}) ((?:[0-9a-f]{2})+)(?![0-9a-f])")
END = re.compile(r"TRNG-RAW-END bytes=(\d+) crc32=([0-9a-f]{8})")
IDLE_TIMEOUT_S = 30


class CaptureError(Exception):
    """The Dabao's output was incomplete or failed its check."""


class Parser:
    """Collects one BEGIN ... END block from console lines."""

    def __init__(self) -> None:
        self.length: int | None = None
        self.chunks: dict[int, bytes] = {}
        self.crc: int | None = None

    def feed(self, line: str) -> bool:
        """Takes one console line; returns True once the END marker has been seen."""
        if match := BEGIN.search(line):
            self.length = int(match.group(1))
            self.chunks.clear()
        elif self.length is None:
            return False
        elif match := LINE.search(line):
            self.chunks[int(match.group(1), 16)] = bytes.fromhex(match.group(2))
        elif match := END.search(line):
            self.crc = int(match.group(2), 16)
            return True
        return False

    def received(self) -> int:
        """Bytes collected so far."""
        return sum(len(chunk) for chunk in self.chunks.values())

    def result(self) -> bytes:
        """The samples in order; raises CaptureError when a line is missing or the CRC differs."""
        if self.length is None or self.crc is None:
            raise CaptureError("no complete TRNG-RAW-BEGIN ... TRNG-RAW-END block in the output")
        data = bytearray()
        for offset in sorted(self.chunks):
            if offset != len(data):
                raise CaptureError(f"no samples at offset {len(data)}")
            data += self.chunks[offset]
        if len(data) != self.length:
            raise CaptureError(f"received {len(data)} bytes, announced {self.length}")
        if zlib.crc32(data) != self.crc:
            raise CaptureError("CRC-32 of the received bytes does not match the Dabao's")
        return bytes(data)


def open_port(port: str) -> int:
    """Opens the console's serial port raw, with a 0.5 s read timeout."""
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY)
    attrs = termios.tcgetattr(fd)
    attrs[0] = 0  # iflag
    attrs[1] = 0  # oflag
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL  # cflag
    attrs[3] = 0  # lflag
    attrs[6][termios.VMIN] = 0
    attrs[6][termios.VTIME] = 5
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    termios.tcflush(fd, termios.TCIOFLUSH)
    return fd


def capture(
    port: str, kib: int, idle_timeout_s: float = IDLE_TIMEOUT_S, quiet: bool = False
) -> bytes:
    """Runs `trng raw <kib>` on the Dabao and returns the checked samples.

    Raises CaptureError when the console stays silent for `idle_timeout_s` or the block fails its
    check. `quiet` turns off the progress line on stderr.
    """
    parser = Parser()
    fd = open_port(port)
    try:
        os.write(fd, f"trng raw {kib}\r".encode())
        pending = b""
        last_data = time.monotonic()
        while time.monotonic() - last_data < idle_timeout_s:
            chunk = os.read(fd, 65536)
            if not chunk:
                continue
            last_data = time.monotonic()
            *lines, pending = (pending + chunk).split(b"\n")
            for raw in lines:
                if parser.feed(raw.decode("ascii", errors="replace")):
                    return parser.result()
            if not quiet:
                print(f"\r{parser.received()} bytes", end="", file=sys.stderr)
    finally:
        os.close(fd)
        if not quiet:
            print(file=sys.stderr)
    raise CaptureError(f"console silent for {idle_timeout_s} s after {parser.received()} bytes")


def main() -> int:
    args = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    args.add_argument("port", help="Xous console port, e.g. /dev/cu.usbmodem<SERIAL>3")
    args.add_argument("out", type=Path, help="binary file to write")
    args.add_argument("--kib", type=int, default=1024, help="KiB of samples (default 1024)")
    opts = args.parse_args()
    try:
        data = capture(opts.port, opts.kib)
    except CaptureError as error:
        print(f"capture failed: {error}", file=sys.stderr)
        return 1
    opts.out.write_bytes(data)
    print(f"{len(data)} samples written to {opts.out}, crc32 {zlib.crc32(data):08x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
