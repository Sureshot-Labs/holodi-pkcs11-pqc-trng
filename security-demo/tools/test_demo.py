"""Tests of the demo script's parsing, statistics and failure handling; no board needed."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import demo

BENCH_LINE = (
    "PQCBENCH set=ML-DSA-65 runs=20 failures=0 keygen_ms=44 sig_bytes=3309 "
    "sign: mean_us=138350 min_ms=55 max_ms=349 verify: mean_us=26250 min_ms=26 max_ms=27"
)


def test_port_given_wins() -> None:
    assert demo.find_port("/dev/x", candidates=[]) == "/dev/x"


def test_port_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(demo.PORT_VARIABLE, "/dev/env")
    assert demo.find_port("", candidates=["/dev/a", "/dev/b"]) == "/dev/env"


def test_single_board_is_discovered(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(demo.PORT_VARIABLE, raising=False)
    assert demo.find_port("", candidates=["/dev/a"]) == "/dev/a"


@pytest.mark.parametrize("candidates", [[], ["/dev/a", "/dev/b"]])
def test_no_board_or_several_is_an_error(
    monkeypatch: pytest.MonkeyPatch, candidates: list[str]
) -> None:
    monkeypatch.delenv(demo.PORT_VARIABLE, raising=False)
    with pytest.raises(demo.DemoError):
        demo.find_port("", candidates=candidates)


def test_console_port_that_cannot_be_opened(tmp_path: Path) -> None:
    with pytest.raises(demo.DemoError, match="cannot open"):
        demo.console_line(str(tmp_path / "missing"), "trng health 1", demo.HEALTH, 1)


def test_longest_run() -> None:
    assert demo.longest_run(b"") == 0
    assert demo.longest_run(b"abc") == 1
    assert demo.longest_run(b"abbbcbb") == 3


def test_proportion_max_counts_the_first_value_per_window() -> None:
    assert demo.proportion_max(b"abab" + b"cccd" + b"ee", window=4) == 3


def test_health_statistics_pass_for_varied_data(capsys: pytest.CaptureFixture[str]) -> None:
    demo.check_health_statistics(bytes(range(256)) * 4)
    assert "256 of 256" in capsys.readouterr().out


def test_stuck_source_reaches_the_cutoff() -> None:
    with pytest.raises(demo.DemoError, match="cutoff"):
        demo.check_health_statistics(bytes(1024))


def test_bench_line_is_described() -> None:
    text = demo.describe_bench("INFO:x: " + BENCH_LINE)
    assert "sign mean 138.3 ms (min 55, max 349)" in text
    assert "verify mean 26.2 ms" in text


SLH_LINE = (
    "PQCBENCH set=SLH-DSA-SHA2-128f runs=3 failures=0 keygen_ms=72 sig_bytes=17088 "
    "sign: mean_us=1670333 min_ms=1670 max_ms=1671 verify: mean_us=103000 min_ms=101 max_ms=106"
)


def test_hardware_hash_is_reported_for_slh_dsa() -> None:
    text = demo.describe_bench(SLH_LINE + " sha256=hardware sha256_blocks=343439")
    assert "hardware hash engine: 343439 blocks" in text


def test_software_fallback_is_reported_for_slh_dsa() -> None:
    assert "ran in software" in demo.describe_bench(SLH_LINE + " sha256=software sha256_blocks=0")


def test_hash_engine_is_not_mentioned_otherwise() -> None:
    assert "SHA-256" not in demo.describe_bench(SLH_LINE)
    assert "SHA-256" not in demo.describe_bench(BENCH_LINE + " sha256=hardware sha256_blocks=0")


def test_bench_failures_stop_the_demo() -> None:
    with pytest.raises(demo.DemoError, match="1 of 20 runs failed"):
        demo.describe_bench(BENCH_LINE.replace("failures=0", "failures=1"))


def test_unexpected_bench_line() -> None:
    with pytest.raises(demo.DemoError, match="unexpected"):
        demo.describe_bench("PQCBENCH set=ML-DSA-65 error")


def test_hex_dumps_are_shortened() -> None:
    output = "\n".join(
        ["  Value:      " + "ab" * 32, *["              " + "cd" * 32] * 3, "  ID: 1"]
    )
    assert demo.shorten(output).splitlines() == [
        "  Value:      " + "ab" * 32,
        "              ... (3 more lines)",
        "  ID: 1",
    ]


def test_command_output_is_returned(capsys: pytest.CaptureFixture[str]) -> None:
    assert demo.run_command(["sh", "-c", "echo out; echo err >&2"]) == "out\nerr\n"
    assert "$ sh -c" in capsys.readouterr().out


def test_failing_command_stops_the_demo() -> None:
    with pytest.raises(demo.DemoError, match="status 3"):
        demo.run_command(["sh", "-c", "exit 3"])


def test_expected_failure() -> None:
    demo.run_command(["false"], expect_failure=True)
    with pytest.raises(demo.DemoError, match="accepted"):
        demo.run_command(["true"], expect_failure=True)


def test_missing_program() -> None:
    with pytest.raises(demo.DemoError, match="cannot run"):
        demo.run_command(["holodi-no-such-program"])


def test_missing_module_and_missing_assessment_tool(tmp_path: Path) -> None:
    with pytest.raises(demo.DemoError, match="just build"):
        demo.demo_p11(tmp_path / "missing.so")
    with pytest.raises(demo.DemoError, match="not found"):
        demo.demo_trng_assess("/dev/null", tmp_path / "ea_non_iid")


def test_p11_part_needs_the_module(capsys: pytest.CaptureFixture[str]) -> None:
    assert demo.main(["p11"]) == 1
    assert "DEMO STOPPED: --module is required" in capsys.readouterr().err
