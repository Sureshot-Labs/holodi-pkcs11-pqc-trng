#!/usr/bin/env python3
"""Collect the NIST SP 800-90B restart-test matrix from a Dabao: N restarts x M raw TRNG samples.

Each cycle types `reboot` into the Xous shell (`dabao-console` with `extra-cmds`), waits for the
board to come back in boot1, types `boot` there, waits for Xous, runs `trng raw 1` and keeps the
first M samples. Rows are appended to the output file in restart order, which is the row dataset
`ea_restart` reads. A run that stops can be started again: it continues after the last full row.

The first row is taken after a reboot too, so every row follows a reset. The samples are the first
ones this command reads after boot, not the first the TRNG produced: the kernel has already drawn
from it by then.

With `--power-port` the cycle cuts the chip's power instead: the DTR line of a USB-UART adapter
drives a transistor that pulls the Dabao's regulator enable pin low (wiring in the bench notes).
The row is then the first samples read after a power-on.

Uses only the standard library, so it runs with a bare `python3`.
"""

import argparse
import fcntl
import os
import struct
import sys
import termios
import time
from pathlib import Path
from typing import Protocol

from trng_capture import CaptureError, capture, open_port

PORT_TIMEOUT_S = 60
REPLUG_TIMEOUT_S = 12 * 3600
SHELL_ATTEMPTS = 10
CYCLE_ATTEMPTS = 3
POLL_S = 0.05


class Board(Protocol):
    """What a restart cycle needs from the board."""

    def restart(self) -> None:
        """Resets the board and brings Xous back up."""
        ...

    def samples(self, count: int) -> bytes:
        """The first `count` raw samples the shell reads."""
        ...


def wait_for(path: str, present: bool, timeout_s: float = PORT_TIMEOUT_S) -> None:
    """Waits until the device node at `path` exists (or is gone); raises CaptureError if not."""
    deadline = time.monotonic() + timeout_s
    while os.path.exists(path) != present:
        if time.monotonic() > deadline:
            state = "appear" if present else "disappear"
            raise CaptureError(f"{path} did not {state} within {timeout_s:.0f} s")
        time.sleep(POLL_S)


def send(port: str, command: str) -> None:
    """Types one command into a console port; a port that vanishes mid-write is not an error."""
    try:
        fd = open_port(port)
    except OSError as error:
        raise CaptureError(f"cannot open {port}: {error}") from error
    try:
        os.write(fd, command.encode() + b"\r")
        time.sleep(0.2)
    except OSError:
        pass
    finally:
        os.close(fd)


class Dabao:
    """A Dabao reached over boot1's console port and the Xous console port."""

    def __init__(self, boot_port: str, xous_port: str) -> None:
        self.boot_port = boot_port
        self.xous_port = xous_port

    def restart(self) -> None:
        if os.path.exists(self.xous_port):
            send(self.xous_port, "reboot")
            wait_for(self.xous_port, present=False)
        elif not os.path.exists(self.boot_port):
            # the board fell off USB (a boot that never brought USB up): only a replug helps
            stamp = time.strftime("%H:%M:%S")
            print(f"\n{stamp} board is off USB; replug it to continue", file=sys.stderr, flush=True)
            wait_for(self.boot_port, present=True, timeout_s=REPLUG_TIMEOUT_S)
            print(f"\n{time.strftime('%H:%M:%S')} board is back", file=sys.stderr, flush=True)
        wait_for(self.boot_port, present=True)
        time.sleep(0.5)
        send(self.boot_port, "boot")
        wait_for(self.xous_port, present=True)

    def samples(self, count: int) -> bytes:
        kib = -(-count // 1024)
        error: Exception = CaptureError("no attempt made")
        for _ in range(SHELL_ATTEMPTS):
            # the port shows up before the shell reads it, so an early command can be lost
            try:
                return capture(self.xous_port, kib, idle_timeout_s=3, quiet=True)[:count]
            except (CaptureError, OSError) as failure:
                error = failure
                time.sleep(0.5)
        raise CaptureError(f"no samples after {SHELL_ATTEMPTS} attempts: {error}")


class Switch(Protocol):
    """Something that turns the board's power on and off."""

    def on(self) -> None: ...

    def off(self) -> None: ...


class DtrSwitch:
    """The DTR line of a USB-UART adapter. Asserted DTR (pin low) is power on: the pin drives the
    gate of a transistor that holds the regulator enable low while the pin is high. The port stays
    open for the life of the object, because closing it releases DTR and cuts the power."""

    def __init__(self, port: str) -> None:
        try:
            self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        except OSError as error:
            raise CaptureError(f"cannot open {port}: {error}") from error

    def _set(self, request: int) -> None:
        fcntl.ioctl(self.fd, request, struct.pack("I", termios.TIOCM_DTR))

    def on(self) -> None:
        self._set(termios.TIOCMBIS)

    def off(self) -> None:
        self._set(termios.TIOCMBIC)


class PowerCycledDabao(Dabao):
    """A Dabao whose restart is a power cut of `off_s` seconds through `switch`."""

    def __init__(self, boot_port: str, xous_port: str, switch: Switch, off_s: float) -> None:
        super().__init__(boot_port, xous_port)
        self.switch = switch
        self.off_s = off_s

    def restart(self) -> None:
        self.switch.off()
        wait_for(self.xous_port, present=False)
        wait_for(self.boot_port, present=False)
        time.sleep(self.off_s)
        self.switch.on()
        deadline = time.monotonic() + PORT_TIMEOUT_S
        while not os.path.exists(self.xous_port):
            if os.path.exists(self.boot_port):
                # a board that waits in boot1 after power-on has to be told to boot
                time.sleep(0.5)
                send(self.boot_port, "boot")
                wait_for(self.xous_port, present=True)
                return
            if time.monotonic() > deadline:
                raise CaptureError(f"no console port within {PORT_TIMEOUT_S} s of power-on")
            time.sleep(POLL_S)


def rows_done(out: Path, samples: int) -> int:
    """Full rows already in `out`; a partial last row is cut off."""
    if not out.exists():
        return 0
    done = out.stat().st_size // samples
    with out.open("r+b") as file:
        file.truncate(done * samples)
    return done


def collect(board: Board, out: Path, restarts: int, samples: int) -> int:
    """Appends rows to `out` until it holds `restarts` of them; returns how many cycles failed."""
    failures = 0
    row = rows_done(out, samples)
    start = time.monotonic()
    first = row
    while row < restarts:
        for attempt in range(1, CYCLE_ATTEMPTS + 1):
            try:
                board.restart()
                data = board.samples(samples)
                break
            except CaptureError as error:
                failures += 1
                print(f"\nrestart {row + 1}, attempt {attempt}: {error}", file=sys.stderr)
        else:
            raise CaptureError(f"restart {row + 1} failed {CYCLE_ATTEMPTS} times; stopping")
        with out.open("ab") as file:
            file.write(data)
        row += 1
        per_cycle = (time.monotonic() - start) / (row - first)
        left_min = per_cycle * (restarts - row) / 60
        print(f"\r{row}/{restarts} rows, {per_cycle:.1f} s each, {left_min:.0f} min left", end="")
    print()
    return failures


def main() -> int:
    args = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    args.add_argument("boot_port", help="boot1 console port, e.g. /dev/cu.usbmodem<SERIAL>1")
    args.add_argument("xous_port", help="Xous console port, e.g. /dev/cu.usbmodem<SERIAL>3")
    args.add_argument("out", type=Path, help="binary file to append rows to")
    args.add_argument("--restarts", type=int, default=1000, help="rows (default 1000)")
    args.add_argument("--samples", type=int, default=1000, help="samples per row (default 1000)")
    args.add_argument("--power-port", help="USB-UART adapter whose DTR switches the board's power")
    args.add_argument("--off-seconds", type=float, default=2.0, help="power-off time (default 2)")
    opts = args.parse_args()
    try:
        if opts.power_port:
            switch = DtrSwitch(opts.power_port)
            board: Board = PowerCycledDabao(
                opts.boot_port, opts.xous_port, switch, opts.off_seconds
            )
        else:
            board = Dabao(opts.boot_port, opts.xous_port)
        failures = collect(board, opts.out, opts.restarts, opts.samples)
    except CaptureError as error:
        print(f"\nstopped: {error}", file=sys.stderr)
        return 1
    print(
        f"{opts.restarts} x {opts.samples} samples in {opts.out}, {failures} failed cycles retried"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
