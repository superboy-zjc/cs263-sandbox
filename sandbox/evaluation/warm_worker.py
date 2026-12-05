"""Process a bounded stream of benchmark requests in one isolated worker."""

import json
import resource
import sys
import time

from sandbox.evaluation.worker import (
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    execute_request,
)


MAX_REQUESTS = 10_000


def _failure(error: str) -> dict:
    return {
        "status": "infrastructure_error",
        "value": None,
        "stdout": "",
        "steps": None,
        "events": [],
        "error": error[:2000],
    }


def _encoded(result: dict) -> bytes:
    """Encode one bounded response without non-standard JSON constants."""
    try:
        payload = json.dumps(result, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as error:
        payload = json.dumps(
            _failure(f"Response encoding failed: {type(error).__name__}")
        ).encode("utf-8")
    if len(payload) > MAX_RESPONSE_BYTES:
        payload = json.dumps(
            _failure("Worker response exceeds the protocol limit.")
        ).encode("utf-8")
    return payload + b"\n"


def main() -> int:
    """Read newline-delimited requests while preserving fresh guest state."""
    process_started = time.monotonic()
    for index in range(1, MAX_REQUESTS + 1):
        line = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 2)
        if not line:
            return 0
        if len(line) > MAX_REQUEST_BYTES + 1 or not line.endswith(b"\n"):
            result = _failure("Warm-worker request exceeds the line limit.")
        else:
            try:
                request = json.loads(line)
                result = execute_request(
                    request, include_runtime=index == 1
                )
            except Exception as error:
                result = _failure(
                    f"{type(error).__name__}: {str(error)[:1800]}"
                )
        result["warm_request_index"] = index
        result["process_elapsed_ms"] = round(
            (time.monotonic() - process_started) * 1000, 3
        )
        result["process_peak_memory_kib"] = resource.getrusage(
            resource.RUSAGE_SELF
        ).ru_maxrss
        sys.stdout.buffer.write(_encoded(result))
        sys.stdout.buffer.flush()

    if sys.stdin.buffer.read(1):
        sys.stdout.buffer.write(
            _encoded(_failure("Warm-worker request count limit exceeded."))
        )
        sys.stdout.buffer.flush()
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
