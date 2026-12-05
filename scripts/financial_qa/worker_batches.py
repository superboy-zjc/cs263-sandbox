"""Run batches of benign programs in the evaluation worker container.

Shared by the financial-QA runners. ``worker_provenance`` checks that the
container image holds the same interpreter source as this checkout, and
``execute`` replays programs in worker batches and returns what each produced.
"""

import hashlib
import json
from pathlib import Path
import subprocess

from sandbox.evaluation import harness, warm


def digest(data):
    return hashlib.sha256(data).hexdigest()


def worker_provenance(image):
    root = Path(__file__).resolve().parents[2] / "sandbox"
    files = [
        "__init__.py",
        "interpreter.py",
        "environment.py",
        "errors.py",
        "policy.py",
        "evaluation/worker.py",
        "evaluation/warm_worker.py",
    ]
    expected = {name: digest((root / name).read_bytes()) for name in files}
    probe = (
        "import hashlib,json,pathlib,sandbox\n"
        "root=pathlib.Path(sandbox.__file__).parent\n"
        f"files={files!r}\n"
        "print(json.dumps({n:hashlib.sha256((root/n).read_bytes()).hexdigest()"
        " for n in files}))"
    )
    raw = subprocess.check_output(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--entrypoint",
            "python",
            image,
            "-c",
            probe,
        ],
        timeout=30,
    )
    if json.loads(raw) != expected:
        raise ValueError(
            "Worker code and local interpreter source do not match"
        )
    return expected


def execute(programs, image, batches, *, batch_size=50):
    """Replay benign programs with the normal worker and record cleanup."""
    if not 1 <= batch_size <= warm.MAX_BATCH_REQUESTS:
        raise ValueError("Invalid number of requests per worker batch")
    answers = {}
    entries = list(programs.items())
    for offset in range(0, len(entries), batch_size):
        part = entries[offset : offset + batch_size]
        cases = [
            {
                "id": key,
                "category": "compatibility",
                "code": code,
                "expected": {"status": "ok"},
            }
            for key, code in part
        ]
        batch_hash = digest(json.dumps(cases, sort_keys=True).encode())
        records, batch = warm.run_batch(
            cases,
            "prototype",
            image,
            harness.Settings(memory_mib=64, cpus=0.25),
            batch_hash,
            warmups=0,
            repetitions=1,
        )
        if batch["controller_errors"] or not batch["cleanup"]["ok"]:
            raise RuntimeError(
                f"Worker batch beginning at {part[0][0]} failed: "
                f"{batch['controller_errors']}, exit {batch['exit_code']}, "
                f"container {batch['container']}, stderr {batch['stderr']!r}"
            )
        batches.append(batch)
        for rec in records:
            result = rec["observed"]
            answers[rec["case_id"]] = {
                k: result.get(k)
                for k in (
                    "status",
                    "value",
                    "stdout",
                    "steps",
                    "error",
                    "worker_elapsed_ms",
                    "peak_memory_kib",
                )
            }
    return answers
