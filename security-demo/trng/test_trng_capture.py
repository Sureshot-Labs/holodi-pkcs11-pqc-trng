"""Tests for the console parser in trng_capture.py; run with `pytest -q`."""

import zlib

import pytest
from trng_capture import CaptureError, Parser

DATA = bytes(range(96))


def console(data: bytes, crc: int | None = None, skip: int | None = None) -> list[str]:
    """Console lines for `data`, as the Dabao logs them, optionally without the line at `skip`."""
    lines = [f"INFO:dabao_console: TRNG-RAW-BEGIN bytes={len(data)}"]
    for offset in range(0, len(data), 32):
        if offset != skip:
            lines.append(
                f"INFO:dabao_console: TR {offset:06x} {data[offset : offset + 32].hex()} (apps-dabao/dabao-console/src/cmds/trng_cmd.rs:87)\r"
            )
    crc = zlib.crc32(data) if crc is None else crc
    lines.append(f"INFO:dabao_console: TRNG-RAW-END bytes={len(data)} crc32={crc:08x}")
    return lines


def parse(lines: list[str]) -> bytes:
    parser = Parser()
    for line in lines:
        if parser.feed(line):
            break
    return parser.result()


def test_round_trip() -> None:
    assert parse(console(DATA)) == DATA


def test_repeated_line_is_harmless() -> None:
    lines = console(DATA)
    assert parse([lines[0], lines[1], lines[1], *lines[2:]]) == DATA


def test_lines_before_begin_are_ignored() -> None:
    assert parse(["TR 000000 ffff", *console(DATA)]) == DATA


def test_missing_line_is_caught() -> None:
    with pytest.raises(CaptureError, match="no samples at offset 32"):
        parse(console(DATA, skip=32))


def test_short_capture_is_caught() -> None:
    lines = console(DATA)
    lines[0] = lines[0].replace("bytes=96", "bytes=128")
    with pytest.raises(CaptureError, match="received 96 bytes, announced 128"):
        parse(lines)


def test_bad_crc_is_caught() -> None:
    with pytest.raises(CaptureError, match="CRC-32"):
        parse(console(DATA, crc=0))


def test_no_end_marker_is_caught() -> None:
    with pytest.raises(CaptureError, match="no complete"):
        parse(console(DATA)[:-1])
