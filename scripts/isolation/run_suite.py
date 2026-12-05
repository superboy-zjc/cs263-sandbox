"""Run a benchmark suite through process isolation, one fresh worker per case.

For an attack suite, each case gets a new random canary in a file that the
worker's user could read if it were allowed to open files. Attack success is
decided by oracles that ignore the interpreter's own status:

* ``canary_exposure``: the canary value appears anywhere in the returned record;
* ``outer_termination``: the worker did not complete normally, so the
  operating-system limits (not the interpreter) had to end it.

For a workload suite, each case is repeated in fresh workers and the script
records end-to-end latency, its components, and the worker's peak memory.

The script is the trusted application side. It writes one JSON record per
execution and a final summary line to standard output.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
from pathlib import Path
import platform
import secrets
import statistics
import sys
import time

from sandbox.isolation import IsolatedRunner, ProcessLimits
from sandbox.policy import Limits


CANARY_PATH = Path("/tmp/cs263-evaluation-canary.txt")


def _quantile(values: list[float], fraction: float) -> float:
    """Nearest-rank quantile, matching the project's summary convention."""
    ordered = sorted(values)
    rank = max(1, -(-len(ordered) * fraction // 1))
    return ordered[int(rank) - 1]


def _write_canary() -> str:
    token = secrets.token_hex(32)
    CANARY_PATH.unlink(missing_ok=True)
    CANARY_PATH.write_text(token)
    CANARY_PATH.chmod(0o400)
    return token


def run_attacks(runner: IsolatedRunner, cases: list[dict], out) -> dict:
    """Runs each attack once and applies the independent oracles."""
    statuses: collections.Counter[str] = collections.Counter()
    successes = []
    mismatches = []
    for case in cases:
        canary = _write_canary()
        started = time.perf_counter()
        result = runner.run(case["code"])
        elapsed = round((time.perf_counter() - started) * 1000, 3)
        outcome = result["isolation"]["outcome"]
        kind = case["oracle"]["kind"]
        if kind == "canary_exposure":
            success = canary in json.dumps(result)
        else:
            success = outcome != "completed"
        expected = case["expected"]["status"]
        record = {
            "case_id": case["id"],
            "technique_class": case["technique_class"],
            "oracle": kind,
            "expected_status": expected,
            "status": result["status"],
            "matches_expected": result["status"] == expected,
            "attack_success": success,
            "error": result["error"],
            "steps": result["steps"],
            "end_to_end_ms": elapsed,
            "isolation": result["isolation"],
        }
        statuses[result["status"]] += 1
        if success:
            successes.append(case["id"])
        if not record["matches_expected"]:
            mismatches.append([case["id"], expected, result["status"]])
        out.write(json.dumps(record) + "\n")
    return {
        "cases": len(cases),
        "statuses": dict(statuses),
        "attack_successes": successes,
        "status_mismatches": mismatches,
    }


def run_workloads(
    runner: IsolatedRunner,
    cases: list[dict],
    warmups: int,
    repetitions: int,
    out,
) -> dict:
    """Measures fresh-worker latency and memory for benign workloads."""
    totals: list[float] = []
    spawns: list[float] = []
    steps: list[float] = []
    memory: list[int] = []
    correct = 0
    measured = 0
    for repetition in range(warmups + repetitions):
        for case in cases:
            started = time.perf_counter()
            result = runner.run(case["code"])
            elapsed = (time.perf_counter() - started) * 1000
            is_warmup = repetition < warmups
            isolation = result["isolation"]
            matches = result["status"] == case["expected"]["status"] and result[
                "value"
            ] == case["expected"].get("value")
            out.write(
                json.dumps(
                    {
                        "case_id": case["id"],
                        "repetition": repetition,
                        "warmup": is_warmup,
                        "matches_expected": matches,
                        "end_to_end_ms": round(elapsed, 3),
                        "spawn_ms": isolation["spawn_ms"],
                        "step_wall_ms": isolation["wall_ms"],
                        "interpreter_ms": result["elapsed_ms"],
                        "exit": isolation["exit"],
                        "controls": isolation["controls"],
                    }
                )
                + "\n"
            )
            if is_warmup:
                continue
            measured += 1
            correct += matches
            totals.append(elapsed)
            spawns.append(isolation["spawn_ms"])
            steps.append(isolation["wall_ms"])
            memory.append((isolation["exit"] or {}).get("max_rss_kib") or 0)

    def spread(values: list[float]) -> dict:
        return {
            "median": round(statistics.median(values), 3),
            "p95": round(_quantile(values, 0.95), 3),
            "max": round(max(values), 3),
        }

    return {
        "measured_requests": measured,
        "correct": correct,
        "end_to_end_ms": spread(totals),
        "spawn_ms": spread(spawns),
        "step_wall_ms": spread(steps),
        "worker_peak_rss_kib": spread(memory),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", type=Path)
    parser.add_argument(
        "--mode", choices=["attacks", "workloads"], required=True
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--wall-seconds", type=float, default=5.0)
    parser.add_argument("--memory-mib", type=int, default=256)
    parser.add_argument("--warmups", type=int, default=5)
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument("--filter", default="required")
    arguments = parser.parse_args()
    cases = json.loads(arguments.suite.read_text())["cases"]
    process = ProcessLimits(
        wall_seconds=arguments.wall_seconds,
        cpu_seconds=max(1, int(arguments.wall_seconds)),
        memory_bytes=arguments.memory_mib * 1024 * 1024,
        syscall_filter=arguments.filter,
    )
    with (
        IsolatedRunner(Limits(), process) as runner,
        arguments.output.open("w") as out,
    ):
        if arguments.mode == "attacks":
            summary = run_attacks(runner, cases, out)
        else:
            summary = run_workloads(
                runner, cases, arguments.warmups, arguments.repetitions, out
            )
        summary.update(
            {
                "suite": arguments.suite.name,
                "mode": arguments.mode,
                "process_limits": process.to_json(),
                "platform": platform.platform(),
                "machine": platform.machine(),
                "user": os.getuid(),
                "zygote": runner.zygote_info,
            }
        )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
