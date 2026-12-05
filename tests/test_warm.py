"""Tests for bounded persistent-worker evaluation."""

import json
from unittest import mock

import pytest

from sandbox.evaluation import harness, warm


def _case(category="benign"):
    return {
        "id": "value",
        "category": category,
        "description": "Return one.",
        "code": "1",
        "expected": {"status": "ok", "value": 1, "stdout": ""},
    }


def _response(index, elapsed):
    return {
        "status": "ok",
        "value": 1,
        "stdout": "",
        "steps": 1,
        "events": [],
        "error": None,
        "worker_elapsed_ms": elapsed,
        "process_peak_memory_kib": 100,
        "warm_request_index": index,
    }


def test_requests_mark_warmups_before_measured_trials():
    payload, descriptors = warm._requests(
        [_case()], "prototype", warmups=1, repetitions=2
    )

    requests = [json.loads(line) for line in payload.splitlines()]
    assert [request["request_id"] for request in requests] == [1, 2, 3]
    assert [descriptor["warmup"] for descriptor in descriptors] == [
        True,
        False,
        False,
    ]
    assert [descriptor["trial_index"] for descriptor in descriptors] == [
        1,
        1,
        2,
    ]


def test_parse_responses_requires_exact_order_and_count():
    payload = b"\n".join(
        json.dumps(_response(index, 1.0)).encode()
        for index in (1, 2)
    )
    assert len(warm._parse_responses(payload, 2)) == 2
    with pytest.raises(RuntimeError):
        warm._parse_responses(payload, 1)
    wrong_order = json.dumps(_response(2, 1.0)).encode()
    with pytest.raises(RuntimeError):
        warm._parse_responses(wrong_order, 1)


def test_run_batch_records_cleanup_and_fresh_process_measurements():
    output = b"\n".join(
        json.dumps(_response(index, float(index))).encode()
        for index in (1, 2)
    )
    process = mock.Mock()
    process.communicate.return_value = (output + b"\n", b"")
    process.returncode = 0
    with (
        mock.patch.object(warm.subprocess, "Popen", return_value=process),
        mock.patch.object(
            warm.harness,
            "_inspect_container_with_retries",
            return_value=(
                {"oom_killed": False, "exit_code": 0, "running": False},
                1,
                [],
            ),
        ),
        mock.patch.object(
            warm.harness,
            "_remove_container",
            return_value=(True, 1, []),
        ),
    ):
        records, batch = warm.run_batch(
            [_case()],
            "prototype",
            "sha256:image",
            harness.Settings(),
            "suite",
            warmups=1,
            repetitions=1,
        )

    assert len(records) == 2
    assert records[0]["warmup"] is True
    assert records[1]["warmup"] is False
    assert records[1]["matches_expected"] is True
    assert records[1]["cleanup_ok"] is True
    assert batch["controller_errors"] == []


def test_warm_mode_rejects_attack_cases():
    with pytest.raises(ValueError):
        warm.run_batch(
            [_case("attack")],
            "prototype",
            "sha256:image",
            harness.Settings(),
            "suite",
            warmups=0,
            repetitions=1,
        )
