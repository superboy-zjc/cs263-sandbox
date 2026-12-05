"""Tests for benchmark planning and command-line validation."""

import argparse
from pathlib import Path
from unittest import mock

import pytest

from sandbox.evaluation import cli


def _case(identifier, category="benign"):
    return {
        "id": identifier,
        "category": category,
        "code": "1",
        "expected": {"status": "ok", "value": 1},
    }


def _run(tmp_path, cases, status, matches, *arguments):
    """Runs the command with a stubbed harness; returns (exit code, calls)."""

    def result(*args, **kwargs):
        return {
            "trial": {
                "index": kwargs["trial_index"],
                "count": kwargs["trial_count"],
            },
            "observed": {"status": status},
            "matches_expected": matches,
            "controller_errors": [],
        }

    output = Path(tmp_path) / "results.jsonl"
    with (
        mock.patch.object(cli.harness, "load_cases", return_value=(cases, "x")),
        mock.patch.object(cli.harness, "resolve_image", return_value="image"),
        mock.patch.object(
            cli.harness, "run_case", side_effect=result
        ) as run_case,
    ):
        exit_code = cli.main(
            [
                "benchmark",
                "--cases",
                "suite.json",
                "--output",
                str(output),
                *arguments,
            ]
        )
    return exit_code, run_case.call_args_list, output


@pytest.mark.parametrize("value", ["0", "101", "not-an-integer"])
def test_repetition_count_rejects_invalid_values(value):
    with pytest.raises(argparse.ArgumentTypeError):
        cli._repetition_count(value)


def test_cases_argument_is_required():
    with pytest.raises(SystemExit):
        cli.main(["benchmark"])


def test_repeated_benchmark_runs_every_case_in_each_trial(tmp_path):
    exit_code, calls, output = _run(
        tmp_path, [_case("first"), _case("second")], "ok", True,
        "--repetitions", "2",
    )  # fmt: skip

    assert exit_code == 0
    assert [
        (call.args[0]["id"], call.kwargs["trial_index"]) for call in calls
    ] == [("first", 1), ("second", 1), ("first", 2), ("second", 2)]
    assert all(call.args[1] == cli.harness.EXECUTOR for call in calls)
    assert len(output.read_text().splitlines()) == 4


def test_case_option_selects_cases_and_rejects_unknown_ones(tmp_path):
    cases = [_case("first"), _case("second")]
    exit_code, calls, _ = _run(tmp_path, cases, "ok", True, "--case", "second")
    assert exit_code == 0
    assert [call.args[0]["id"] for call in calls] == ["second"]

    exit_code, calls, _ = _run(tmp_path, cases, "ok", True, "--case", "third")
    assert exit_code == 2
    assert not calls


def test_unexpected_outcome_fails_the_run(tmp_path):
    exit_code, _, _ = _run(tmp_path, [_case("check", "policy")], "ok", False)
    assert exit_code == 1


def test_compatibility_mismatch_is_measurement_not_cli_failure(tmp_path):
    exit_code, calls, _ = _run(
        tmp_path, [_case("program", "compatibility")], "unsupported", False
    )
    assert exit_code == 0
    assert len(calls) == 1
