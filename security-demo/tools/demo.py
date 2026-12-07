#!/usr/bin/env python3
"""Scripted Holodi demo: raw TRNG output, ML-DSA and SLH-DSA on the chip, the PKCS #11 token.

Usage: demo.py <trng|pqc|p11|all|trng-assess> [--port PORT] [--module LIBRARY] [--ea-non-iid BIN]

Each step prints a heading that says what the step shows, then the command and its output. The
first step that fails stops the demo with a message and exit status 1. The PKCS #11 part removes
its two key pairs before it starts and when it ends, so it can be run again after a failed run.

Uses only the standard library; `pkcs11-tool` and `openssl` come from the dev shell.
"""

import argparse
import glob
import hashlib
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "trng"))
sys.path.insert(0, str(ROOT / "tools"))

from pqcbench import run as pqcbench_run  # noqa: E402
from trng_capture import CaptureError, capture, open_port  # noqa: E402

PORT_VARIABLE = "HOLODI_PORT"
BACKEND_VARIABLE = "HOLODI_PKCS11_BACKEND"
PORT_PATTERN = "/dev/cu.usbmodem*3"
RECORDED_90B = ROOT / "trng" / "recorded-90b.txt"
DEFAULT_EA_NON_IID = ROOT / "tools" / "nist-90b" / "cpp" / "ea_non_iid"

HEALTH = re.compile(
    r"TRNG-HEALTH bytes=(\d+) max_run=(\d+) apt_window=(\d+) apt_windows=(\d+) apt_max=(\d+)"
)
BENCH = re.compile(
    r"PQCBENCH set=(?P<set>\S+) runs=(?P<runs>\d+) failures=(?P<failures>\d+) "
    r"keygen_ms=(?P<keygen_ms>\d+) sig_bytes=(?P<sig_bytes>\d+) "
    r"sign: mean_us=(?P<sign_mean_us>\d+) min_ms=(?P<sign_min>\d+) max_ms=(?P<sign_max>\d+) "
    r"verify: mean_us=(?P<verify_mean_us>\d+) min_ms=(?P<verify_min>\d+) max_ms=(?P<verify_max>\d+)"
    r"(?: sha256=(?P<sha256>hardware|software) sha256_blocks=(?P<sha256_blocks>\d+))?"
)
HEX_DUMP_LINE = re.compile(r"^\s+(Value:\s+)?[0-9a-f]{2,64}$")
MIN_ENTROPY = re.compile(r"min\(H_original, 8 X H_bitstring\): ([0-9.]+)")

HEALTH_KIB = 64
CAPTURE_KIB = 64
ASSESS_KIB = 1024
# SP 800-90B sections 4.4.1 and 4.4.2, for the assessed 6.655551 bits per sample and a
# false-positive rate of 2^-20 (results/ea_non_iid.txt).
REPETITION_CUTOFF = 5
PROPORTION_CUTOFF = 20
PROPORTION_WINDOW = 512

BENCH_RUNS = (("65", "ML-DSA-65", 20), ("128f", "SLH-DSA-SHA2-128f", 3))
BENCH_TIMEOUT_S = 60.0


class DemoError(Exception):
    """A demo step did not give the expected result."""


@dataclass(frozen=True)
class KeyDemo:
    """One key pair the PKCS #11 part creates, uses and removes."""

    name: str
    key_type: str
    mechanism: str
    key_id: str
    label: str
    signature_bytes: int


KEY_DEMOS = (
    KeyDemo("ML-DSA-65", "ML-DSA-65", "ML-DSA", "d1", "demo-mldsa65", 3309),
    KeyDemo("SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128F", "SLH-DSA", "d2", "demo-slh128f", 17088),
)


def heading(text: str) -> None:
    """Prints the one-line heading of a step."""
    print(f"\n=== {text}", flush=True)


def note(text: str) -> None:
    """Prints a line of commentary inside a step."""
    print(f"    {text}", flush=True)


def find_port(given: str | None, candidates: list[str] | None = None) -> str:
    """Returns the console port: the one given, `HOLODI_PORT`, or the only board connected.

    Raises DemoError when no port is given and there is not exactly one candidate.
    """
    if given:
        return given
    if from_environment := os.environ.get(PORT_VARIABLE):
        return from_environment
    found = sorted(glob.glob(PORT_PATTERN)) if candidates is None else candidates
    if len(found) == 1:
        return found[0]
    hint = f"pass the Xous console port as argument or set {PORT_VARIABLE}"
    if not found:
        raise DemoError(f"no console port matches {PORT_PATTERN}; is the board connected? ({hint})")
    raise DemoError(f"{len(found)} console ports match {PORT_PATTERN}; {hint}")


def console_line(port: str, command: str, pattern: re.Pattern[str], timeout_s: float) -> re.Match:
    """Types `command` into the console and returns the first output line matching `pattern`.

    Raises DemoError when the port cannot be opened or no such line arrives in `timeout_s`.
    """
    try:
        fd = open_port(port)
    except OSError as error:
        raise DemoError(f"cannot open {port}: {error}") from error
    try:
        os.write(fd, command.encode() + b"\r")
        deadline = time.monotonic() + timeout_s
        pending = ""
        while time.monotonic() < deadline:
            pending += os.read(fd, 4096).decode("ascii", errors="replace")
            *lines, pending = pending.split("\n")
            for line in lines:
                if match := pattern.search(line):
                    return match
    except OSError as error:
        raise DemoError(f"console {port} failed during `{command}`: {error}") from error
    finally:
        os.close(fd)
    raise DemoError(f"no answer to `{command}` on {port} within {timeout_s:.0f} s")


def longest_run(data: bytes) -> int:
    """Length of the longest run of one repeated byte value (repetition count statistic)."""
    longest = 0
    current = 0
    previous = -1
    for value in data:
        current = current + 1 if value == previous else 1
        previous = value
        longest = max(longest, current)
    return longest


def proportion_max(data: bytes, window: int = PROPORTION_WINDOW) -> int:
    """Most occurrences of a window's first value over all full windows (adaptive proportion)."""
    most = 0
    for start in range(0, len(data) - window + 1, window):
        block = data[start : start + window]
        most = max(most, block.count(block[0]))
    return most


def check_health_statistics(data: bytes) -> None:
    """Prints the two health statistics of `data`; raises DemoError when one reaches its cutoff."""
    run = longest_run(data)
    proportion = proportion_max(data)
    counts = [data.count(value) for value in range(256)]
    note(f"byte values seen: {sum(1 for c in counts if c)} of 256")
    note(f"longest run of one value: {run} (cutoff {REPETITION_CUTOFF})")
    note(
        f"most occurrences of a window's first value, window {PROPORTION_WINDOW}: "
        f"{proportion} (cutoff {PROPORTION_CUTOFF})"
    )
    if run >= REPETITION_CUTOFF or proportion >= PROPORTION_CUTOFF:
        raise DemoError("the capture reaches a health-test cutoff")


def capture_samples(port: str, kib: int) -> bytes:
    """Reads `kib` KiB of raw samples from the chip, with the CRC check; prints a summary."""
    print(f"$ python3 trng/trng_capture.py <port> <file> --kib {kib}", flush=True)
    started = time.monotonic()
    try:
        data = capture(port, kib, quiet=True)
    except (CaptureError, OSError) as error:
        raise DemoError(f"raw capture failed: {error}") from error
    elapsed = time.monotonic() - started
    note(
        f"{len(data)} samples in {elapsed:.1f} s, CRC-32 {zlib.crc32(data):08x} matches the chip's"
    )
    note(f"first 32 samples: {data[:32].hex()}")
    note(f"SHA-256 of the capture: {hashlib.sha256(data).hexdigest()[:16]}...")
    return data


def demo_trng(port: str) -> None:
    """The TRNG part: on-chip statistics, a short live capture, the recorded 90B results."""
    heading(
        f"TRNG 1/3: the chip computes health statistics over {HEALTH_KIB} KiB of its raw TRNG output"
    )
    print(f"$ trng health {HEALTH_KIB}        (typed into the chip's console)", flush=True)
    match = console_line(port, f"trng health {HEALTH_KIB}", HEALTH, 20)
    print(match.group(0), flush=True)
    note(f"longest run {match.group(2)} (cutoff {REPETITION_CUTOFF}),")
    note(f"adaptive proportion maximum {match.group(5)} (cutoff {PROPORTION_CUTOFF})")
    if int(match.group(2)) >= REPETITION_CUTOFF or int(match.group(5)) >= PROPORTION_CUTOFF:
        raise DemoError("the chip's health statistics reach a cutoff")

    heading(
        f"TRNG 2/3: raw TRNG samples are read from the chip ({CAPTURE_KIB} KiB live, CRC checked)"
    )
    check_health_statistics(capture_samples(port, CAPTURE_KIB))

    heading("TRNG 3/3: NIST SP 800-90B entropy assessment of this TRNG (RECORDED results)")
    print(RECORDED_90B.read_text(), end="", flush=True)


def demo_trng_assess(port: str, ea_non_iid: Path) -> None:
    """Captures 1 MiB live and runs NIST's `ea_non_iid` on it."""
    if not ea_non_iid.is_file():
        raise DemoError(f"{ea_non_iid} not found; build the NIST tool first (see README.md)")
    heading(f"TRNG live assessment 1/2: capture {ASSESS_KIB} KiB of raw samples (about 90 s)")
    data = capture_samples(port, ASSESS_KIB)
    check_health_statistics(data)
    heading("TRNG live assessment 2/2: NIST SP 800-90B non-IID estimators on this capture")
    with tempfile.TemporaryDirectory(prefix="holodi-demo-") as directory:
        samples = Path(directory) / "raw.bin"
        samples.write_bytes(data)
        output = run_command([str(ea_non_iid), "-v", str(samples), "8"], show=False)
    tail = output.strip().splitlines()[-4:]
    print("\n".join(tail), flush=True)
    if not (match := MIN_ENTROPY.search(output)):
        raise DemoError("ea_non_iid printed no min-entropy estimate")
    note(f"this capture: {match.group(1)} bits of min-entropy per 8-bit sample")
    note("recorded on 2026-12-05 for another capture: 6.655556")


def describe_bench(line: str) -> str:
    """Turns a `PQCBENCH set=...` result line into readable lines.

    For SLH-DSA on a firmware that reports it, a third line says where SHA-256 ran.

    Raises DemoError when the line has another shape or reports failed runs.
    """
    if not (match := BENCH.search(line)):
        raise DemoError(f"unexpected pqcbench output: {line}")
    fields = match.groupdict()
    if int(fields["failures"]) != 0:
        raise DemoError(f"{fields['failures']} of {fields['runs']} runs failed on the chip")
    sign_mean = int(fields["sign_mean_us"]) / 1000
    verify_mean = int(fields["verify_mean_us"]) / 1000
    engine = ""
    if fields["set"].startswith("SLH-DSA") and fields["sha256"] == "hardware":
        engine = (
            f"\n    SHA-256 ran on the chip's hardware hash engine: "
            f"{fields['sha256_blocks']} blocks"
        )
    elif fields["set"].startswith("SLH-DSA") and fields["sha256"] == "software":
        engine = "\n    SHA-256 ran in software (the hardware hash engine is not in use)"
    return (
        f"    {fields['set']}: {fields['runs']} sign+verify runs on the chip, 0 failures, "
        f"signature {fields['sig_bytes']} bytes, key generation {fields['keygen_ms']} ms\n"
        f"    sign mean {sign_mean:.1f} ms (min {fields['sign_min']}, max {fields['sign_max']}), "
        f"verify mean {verify_mean:.1f} ms (min {fields['verify_min']}, "
        f"max {fields['verify_max']}){engine}"
    )


def demo_pqc(port: str) -> None:
    """The PQC part: short timing runs of ML-DSA-65 and SLH-DSA-SHA2-128f on the chip."""
    for index, (parameter_set, name, runs) in enumerate(BENCH_RUNS, start=1):
        heading(
            f"PQC {index}/{len(BENCH_RUNS)}: the chip generates a key, then signs and verifies "
            f"{runs} random messages with {name}"
        )
        print(
            f"$ pqcbench {parameter_set} {runs}        (typed into the chip's console)", flush=True
        )
        try:
            line = pqcbench_run(port, parameter_set, runs, BENCH_TIMEOUT_S)
        except OSError as error:
            raise DemoError(f"console {port} failed during pqcbench: {error}") from error
        if line is None:
            raise DemoError(f"no pqcbench result within {BENCH_TIMEOUT_S:.0f} s")
        print(line, flush=True)
        print(describe_bench(line), flush=True)
    note("1000-run figures for all five parameter sets: docs/report.md")


def shorten(output: str) -> str:
    """Replaces all but the first line of each hex dump in `pkcs11-tool` output by a count."""
    kept: list[str] = []
    hidden = 0
    for line in output.splitlines():
        if HEX_DUMP_LINE.match(line) and "Value:" not in line:
            hidden += 1
            continue
        if hidden:
            kept.append(f"              ... ({hidden} more lines)")
            hidden = 0
        kept.append(line)
    if hidden:
        kept.append(f"              ... ({hidden} more lines)")
    return "\n".join(kept)


def run_command(
    command: list[str],
    expect_failure: bool = False,
    show: bool = True,
    display: str | None = None,
    cwd: Path | None = None,
) -> str:
    """Runs a host command, prints it and its output, and returns the output.

    Raises DemoError when the command fails, or succeeds although `expect_failure` is set, or the
    program is not installed.
    """
    print(f"$ {display or shlex.join(command)}", flush=True)
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
            cwd=cwd,
        )
    except OSError as error:
        raise DemoError(f"cannot run {command[0]}: {error}") from error
    output = result.stdout
    if show and output.strip():
        print(shorten(output.rstrip()), flush=True)
    if expect_failure and result.returncode == 0:
        raise DemoError(f"`{command[0]}` accepted what it had to reject")
    if not expect_failure and result.returncode != 0:
        if not show:
            print(output.rstrip(), flush=True)
        raise DemoError(f"`{command[0]}` exited with status {result.returncode}")
    return output


class Token:
    """Runs `pkcs11-tool` against the provider library."""

    def __init__(self, module: Path) -> None:
        self.module = module.resolve()
        self.cwd: Path | None = None

    def tool(self, *arguments: str, expect_failure: bool = False, show: bool = True) -> str:
        """One `pkcs11-tool` call; see `run_command` for the errors."""
        command = ["pkcs11-tool", "--module", str(self.module), *arguments]
        display = shlex.join(["pkcs11-tool", "--module", self.module.name, *arguments])
        return run_command(
            command, expect_failure=expect_failure, show=show, display=display, cwd=self.cwd
        )

    def remove_demo_keys(self) -> None:
        """Deletes the demo's key pairs if they exist; a missing key is not an error."""
        for key in KEY_DEMOS:
            subprocess.run(
                ["pkcs11-tool", "--module", str(self.module)]
                + ["--delete-object", "--type", "privkey", "--id", key.key_id],
                capture_output=True,
                check=False,
            )


def demo_token_basics(token: Token) -> None:
    """Library and token description, mechanisms and random bytes."""
    heading("PKCS #11 1/5: a standard tool loads the provider and finds the token (Cryptoki 3.2)")
    token.tool("--show-info", "--list-slots")
    heading("PKCS #11 2/5: the token offers the v3.2 interface with ML-DSA and SLH-DSA mechanisms")
    token.tool("--list-interfaces", "--list-mechanisms")
    heading("PKCS #11 3/5: C_GenerateRandom returns random bytes from the token")
    with tempfile.TemporaryDirectory(prefix="holodi-demo-") as directory:
        token.cwd = Path(directory)
        token.tool("--generate-random", "32", "--output-file", "random.bin")
        random_bytes = (token.cwd / "random.bin").read_bytes()
        token.cwd = None
    if len(random_bytes) != 32:
        raise DemoError(f"asked for 32 random bytes, got {len(random_bytes)}")
    note(f"32 bytes: {random_bytes.hex()}")


def demo_key(token: Token, key: KeyDemo, work: Path) -> None:
    """Generate, sign, verify on the token and with OpenSSL, reject a changed message."""
    message = "message.txt"
    changed = "message-changed.txt"
    signature = f"{key.label}.sig"
    public = f"{key.label}.pub.der"
    token.cwd = work
    select = ["--mechanism", key.mechanism, "--id", key.key_id]

    heading(f"{key.name} a: the key pair is generated on the chip; the private key stays there")
    token.tool("--keypairgen", "--key-type", key.key_type, "--label", key.label, "--id", key.key_id)

    heading(f"{key.name} b: the chip signs a file through C_Sign")
    started = time.monotonic()
    token.tool("--sign", *select, "-i", message, "-o", signature)
    elapsed = time.monotonic() - started
    size = (work / signature).stat().st_size
    note(f"signature: {size} bytes, {elapsed:.1f} s for the whole command (USB included)")
    if size != key.signature_bytes:
        raise DemoError(f"expected a {key.signature_bytes}-byte signature, got {size}")

    heading(f"{key.name} c: the chip verifies its signature through C_Verify")
    token.tool("--verify", *select, "-i", message, "--signature-file", signature)

    heading(f"{key.name} d: OpenSSL on the host, an independent implementation, verifies it")
    token.tool("--read-object", "--type", "pubkey", "--id", key.key_id, "-o", public)
    openssl = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", public]
    run_command([*openssl, "-in", message, "-sigfile", signature], cwd=work)

    heading(f"{key.name} e: a message with one byte changed is rejected by chip and OpenSSL")
    tampered = ["-i", changed, "--signature-file", signature]
    token.tool("--verify", *select, *tampered, expect_failure=True)
    run_command([*openssl, "-in", changed, "-sigfile", signature], expect_failure=True, cwd=work)
    note("both rejected the changed message, as they must")


def demo_keys(token: Token) -> None:
    """The key steps of the PKCS #11 part, with clean-up before and after."""
    token.remove_demo_keys()
    try:
        with tempfile.TemporaryDirectory(prefix="holodi-demo-") as directory:
            work = Path(directory)
            (work / "message.txt").write_text("Holodi demo message, signed on the Baochip-1x\n")
            (work / "message-changed.txt").write_text(
                "Holodi demo message, signed on the Baochip-1X\n"
            )
            for key in KEY_DEMOS:
                demo_key(token, key, work)
            token.cwd = None
        heading("PKCS #11 4/5: the token lists both key pairs")
        listing = token.tool("--list-objects")
        for key in KEY_DEMOS:
            if len(re.findall(rf"label:\s+{key.label}$", listing, re.MULTILINE)) != 2:
                raise DemoError(f"expected a private and a public object labelled {key.label}")
        heading("PKCS #11 5/5: C_DestroyObject removes the keys; the token is left as it was")
        for key in KEY_DEMOS:
            token.tool("--delete-object", "--type", "privkey", "--id", key.key_id)
        listing = token.tool("--list-objects")
        if any(key.label in listing for key in KEY_DEMOS):
            raise DemoError("a demo key is still on the token after deletion")
        note("no demo key left on the token")
    finally:
        token.remove_demo_keys()


def demo_p11(module: Path) -> None:
    """The PKCS #11 part."""
    if not module.is_file():
        raise DemoError(f"{module} not found; run `just build` first")
    token = Token(module)
    mock = os.environ.get(BACKEND_VARIABLE) == "soft"
    if mock:
        heading(f"SOFTWARE MOCK ({BACKEND_VARIABLE}=soft): no chip is used in the PKCS #11 part")
    demo_token_basics(token)
    if mock:
        heading("PKCS #11: key steps skipped with the software mock")
        note(f"{BACKEND_VARIABLE}=soft: the mock keeps keys in the memory of one process and")
        note("pkcs11-tool is a new process per step. No chip was used in this part.")
        return
    demo_keys(token)


def parse_arguments(argv: list[str]) -> argparse.Namespace:
    """Command line of the demo."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("part", choices=["trng", "pqc", "p11", "all", "trng-assess"])
    parser.add_argument("--port", default="", help="Xous console port (default: discover)")
    parser.add_argument("--module", type=Path, help="path of the PKCS #11 provider library")
    parser.add_argument("--ea-non-iid", type=Path, default=DEFAULT_EA_NON_IID)
    return parser.parse_args(argv)


def plan(options: argparse.Namespace) -> list[Callable[[], None]]:
    """The parts to run, in order; raises DemoError when a needed argument is missing."""
    part = options.part
    steps: list[Callable[[], None]] = []
    if part in ("trng", "pqc", "all", "trng-assess"):
        port = find_port(options.port)
        if part in ("trng", "all"):
            steps.append(lambda: demo_trng(port))
        if part in ("pqc", "all"):
            steps.append(lambda: demo_pqc(port))
        if part == "trng-assess":
            steps.append(lambda: demo_trng_assess(port, options.ea_non_iid))
    if part in ("p11", "all"):
        if options.module is None:
            raise DemoError("--module is required for the PKCS #11 part")
        steps.append(lambda: demo_p11(options.module))
    return steps


def main(argv: list[str] | None = None) -> int:
    """Runs the chosen part; returns the exit status."""
    options = parse_arguments(sys.argv[1:] if argv is None else argv)
    started = time.monotonic()
    try:
        for step in plan(options):
            step()
    except DemoError as error:
        print(f"\nDEMO STOPPED: {error}", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print("\nDEMO STOPPED: interrupted", file=sys.stderr, flush=True)
        return 1
    print(f"\n=== Demo part `{options.part}` finished without error in ", end="")
    print(f"{time.monotonic() - started:.0f} s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
