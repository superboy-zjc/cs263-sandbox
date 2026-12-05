"""Run benign benchmark requests through one persistent container process."""

import json
import subprocess
import time
import uuid

from sandbox.evaluation import harness
from sandbox.evaluation.worker import MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES


MAX_BATCH_REQUESTS = 2_000
MAX_BATCH_SECONDS = 600.0
MAX_STDERR_BYTES = 16_384
SAFE_CATEGORIES = frozenset({"benign", "compatibility", "correctness"})


def _failure(error: str) -> dict:
    return {
        "status": "infrastructure_error",
        "value": None,
        "stdout": "",
        "steps": None,
        "events": [],
        "error": error[:2000],
    }


def _requests(
    cases: list[dict], executor: str, warmups: int, repetitions: int
) -> tuple[bytes, list[dict]]:
    descriptors = []
    lines = []
    request_index = 0
    for warmup in (True, False):
        count = warmups if warmup else repetitions
        for trial_index in range(1, count + 1):
            for case in cases:
                request_index += 1
                request = {
                    "request_id": request_index,
                    "executor": executor,
                    "code": case["code"],
                }
                line = json.dumps(request, allow_nan=False).encode("utf-8")
                if len(line) > MAX_REQUEST_BYTES:
                    raise ValueError("Warm request exceeds the protocol limit.")
                lines.append(line)
                descriptors.append(
                    {
                        "case": case,
                        "request_index": request_index,
                        "warmup": warmup,
                        "trial_index": trial_index,
                        "trial_count": count,
                    }
                )
    if not descriptors or len(descriptors) > MAX_BATCH_REQUESTS:
        raise ValueError("Warm batch has an invalid request count.")
    return b"\n".join(lines) + b"\n", descriptors


def _parse_responses(output: bytes, expected_count: int) -> list[dict]:
    maximum = expected_count * (MAX_RESPONSE_BYTES + 1)
    if len(output) > maximum:
        raise RuntimeError("Warm-worker output exceeds the batch limit.")
    lines = output.splitlines()
    if len(lines) != expected_count:
        raise RuntimeError(
            "Warm-worker response count does not match requests."
        )
    responses = []
    for index, line in enumerate(lines, start=1):
        if len(line) > MAX_RESPONSE_BYTES:
            raise RuntimeError("Warm-worker response exceeds the line limit.")
        try:
            response = json.loads(line)
        except (ValueError, UnicodeError, RecursionError) as error:
            raise RuntimeError("Warm worker returned invalid JSON.") from error
        if (
            type(response) is not dict
            or response.get("warm_request_index") != index
            or response.get("status") not in harness.EXECUTOR_STATUSES
        ):
            raise RuntimeError("Warm worker returned an invalid response.")
        responses.append(response)
    return responses


def run_batch(
    cases: list[dict],
    executor: str,
    image_id: str,
    settings: harness.Settings,
    suite_sha256: str,
    *,
    warmups: int,
    repetitions: int,
) -> tuple[list[dict], dict]:
    """Run a bounded benign batch and return records plus process evidence."""
    if executor != harness.EXECUTOR:
        raise ValueError("Unknown executor.")
    if any(case.get("category") not in SAFE_CATEGORIES for case in cases):
        raise ValueError(
            "Warm mode accepts benign or compatibility cases only."
        )
    if (
        type(warmups) is not int
        or type(repetitions) is not int
        or not 0 <= warmups <= 100
        or not 1 <= repetitions <= 100
    ):
        raise ValueError("Warmup and repetition counts are out of bounds.")

    payload, descriptors = _requests(
        cases, executor, warmups, repetitions
    )
    name = f"cs263-warm-{uuid.uuid4().hex}"
    command = harness.container_command(
        name,
        image_id,
        settings,
        "sandbox.evaluation.warm_worker",
    )
    timeout = min(
        MAX_BATCH_SECONDS,
        max(10.0, settings.wall_seconds * len(descriptors)),
    )
    started = time.monotonic()
    controller_errors = []
    output = b""
    stderr = b""
    exit_code = None
    timed_out = False
    process = None
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            output, stderr = process.communicate(payload, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            subprocess.run(
                ["docker", "kill", name],
                capture_output=True,
                timeout=10,
                check=False,
            )
            output, stderr = process.communicate(timeout=10)
        exit_code = process.returncode
    except (OSError, subprocess.TimeoutExpired) as error:
        controller_errors.append(f"exchange: {type(error).__name__}")
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)

    process_wall_ms = round((time.monotonic() - started) * 1000, 3)
    inspection, inspection_attempts, inspection_diagnostics = (
        harness._inspect_container_with_retries(name)
    )
    cleanup_ok, cleanup_attempts, cleanup_diagnostics = (
        harness._remove_container(name)
    )
    if not inspection:
        controller_errors.append("inspect: container state unavailable.")
    if not cleanup_ok:
        controller_errors.append("remove: container cleanup failed.")
    if len(stderr) > MAX_STDERR_BYTES:
        controller_errors.append("stderr: warm worker exceeded its limit.")
        stderr = stderr[:MAX_STDERR_BYTES]

    try:
        if timed_out:
            raise RuntimeError("Warm batch reached its outer deadline.")
        if exit_code:
            raise RuntimeError("Warm worker exited unsuccessfully.")
        responses = _parse_responses(output, len(descriptors))
    except RuntimeError as error:
        controller_errors.append(f"protocol: {error}")
        responses = [_failure(str(error)) for _ in descriptors]

    batch = {
        "container_name": name,
        "request_count": len(descriptors),
        "deadline_seconds": timeout,
        "process_wall_ms": process_wall_ms,
        "amortized_process_wall_ms": round(
            process_wall_ms / len(descriptors), 3
        ),
        "exit_code": exit_code,
        "timed_out": timed_out,
        "container": inspection,
        "inspection": {
            "ok": bool(inspection),
            "attempts": inspection_attempts,
            "diagnostics": inspection_diagnostics,
        },
        "cleanup": {
            "ok": cleanup_ok,
            "attempts": cleanup_attempts,
            "diagnostics": cleanup_diagnostics,
        },
        "controller_errors": controller_errors,
        "stderr": stderr.decode(errors="replace"),
    }
    records = []
    for descriptor, observed in zip(descriptors, responses):
        case = descriptor["case"]
        records.append(
            {
                "schema_version": 1,
                "mode": "warm",
                "case_id": case["id"],
                "category": case["category"],
                "description": case.get("description"),
                "executor": executor,
                "suite_sha256": suite_sha256,
                "image_id": image_id,
                "limits": {
                    "batch_wall_seconds": timeout,
                    "memory_mib": settings.memory_mib,
                    "cpus": settings.cpus,
                },
                "warmup": descriptor["warmup"],
                "request_index": descriptor["request_index"],
                "trial": {
                    "index": descriptor["trial_index"],
                    "count": descriptor["trial_count"],
                },
                "expected": case["expected"],
                "observed": observed,
                "matches_expected": harness.matches_expected(
                    observed, case["expected"]
                ),
                "container": batch["container"],
                "inspection": batch["inspection"],
                "cleanup_ok": batch["cleanup"]["ok"],
                "cleanup": batch["cleanup"],
                "controller_errors": batch["controller_errors"],
                "batch": batch,
            }
        )
    return records, batch
