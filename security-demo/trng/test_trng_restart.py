"""Tests for the row bookkeeping in trng_restart.py; run with `pytest -q`."""

from pathlib import Path

import pytest
import trng_restart
from trng_capture import CaptureError
from trng_restart import PowerCycledDabao, collect, rows_done


class FakeBoard:
    """Returns row `n` filled with byte `n`; fails the cycles listed in `fail`."""

    def __init__(self, fail: set[int] | None = None) -> None:
        self.restarts = 0
        self.fail = fail or set()

    def restart(self) -> None:
        self.restarts += 1
        if self.restarts in self.fail:
            raise CaptureError("port did not appear")

    def samples(self, count: int) -> bytes:
        return bytes([self.restarts]) * count


def test_rows_are_appended_in_order(tmp_path: Path) -> None:
    out = tmp_path / "m.bin"
    assert collect(FakeBoard(), out, restarts=3, samples=4) == 0
    assert out.read_bytes() == b"\x01" * 4 + b"\x02" * 4 + b"\x03" * 4


def test_run_resumes_after_last_full_row(tmp_path: Path) -> None:
    out = tmp_path / "m.bin"
    out.write_bytes(b"\xaa" * 4 + b"\xbb" * 2)
    assert rows_done(out, 4) == 1
    board = FakeBoard()
    collect(board, out, restarts=3, samples=4)
    assert out.read_bytes() == b"\xaa" * 4 + b"\x01" * 4 + b"\x02" * 4
    assert board.restarts == 2


def test_failed_cycle_is_retried_with_a_new_restart(tmp_path: Path) -> None:
    out = tmp_path / "m.bin"
    assert collect(FakeBoard(fail={2}), out, restarts=2, samples=4) == 1
    assert out.read_bytes() == b"\x01" * 4 + b"\x03" * 4


def test_three_failures_in_a_row_stop_the_run(tmp_path: Path) -> None:
    out = tmp_path / "m.bin"
    with pytest.raises(CaptureError, match="restart 2 failed 3 times"):
        collect(FakeBoard(fail={2, 3, 4}), out, restarts=3, samples=4)
    assert out.read_bytes() == b"\x01" * 4


class FakeSwitch:
    """Removes the console node on power-off and creates `comes_up` on power-on."""

    def __init__(self, xous: Path, comes_up: Path | None) -> None:
        self.xous = xous
        self.comes_up = comes_up
        self.events: list[str] = []

    def on(self) -> None:
        self.events.append("on")
        if self.comes_up is not None:
            self.comes_up.touch()

    def off(self) -> None:
        self.events.append("off")
        self.xous.unlink(missing_ok=True)


def test_power_cycle_turns_off_then_on_and_waits_for_xous(tmp_path: Path) -> None:
    boot, xous = tmp_path / "boot", tmp_path / "xous"
    xous.touch()
    switch = FakeSwitch(xous, comes_up=xous)
    PowerCycledDabao(str(boot), str(xous), switch, off_s=0).restart()
    assert switch.events == ["off", "on"]
    assert xous.exists()


def test_power_cycle_fails_when_no_port_comes_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(trng_restart, "PORT_TIMEOUT_S", 0.2)
    boot, xous = tmp_path / "boot", tmp_path / "xous"
    xous.touch()
    board = PowerCycledDabao(str(boot), str(xous), FakeSwitch(xous, comes_up=None), off_s=0)
    with pytest.raises(CaptureError, match="no console port"):
        board.restart()
