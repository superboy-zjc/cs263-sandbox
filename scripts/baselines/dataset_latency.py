"""Measure per-request time, CPU time and memory on the benchmark programs.

The financial-QA and DS-1000 programs run three ways, each request from a
clean state:

* ``native``: unrestricted CPython with no sandbox, the lower bound. With
  ``--launch fork`` (the default) a process that preloaded the libraries
  forks one child per request, the same launch model as the sandbox, so the
  difference to the sandbox is the cost of the sandbox itself. With
  ``--launch process`` every request starts a new ``python`` process.
* ``sandbox``: a fresh sealed worker of this sandbox per request, forked from
  a process that preloaded the libraries the benchmark needs.
* ``container``: a new hardened Docker container per request that runs the
  program in unrestricted CPython, the deployment that container-based code
  sandboxes use.

The wall time of a request covers start, execution, and exit. CPU time and
peak memory are those of the process that runs the program: the forked child,
the sealed worker, or the Python process inside the container. The container
runtime's own CPU and memory are outside all figures. A program is compared
only if it ends without an error in the sandbox and in the container.

The steps, each with its own subcommand (the last one,
``summarize RECORDS... --output FILE``, writes the medians per benchmark and
over all programs):

    # On the host: sample programs. Benchmark text is only parsed.
    python -I scripts/baselines/dataset_latency.py build \\
        --financial POT_CHECKOUT --tables BIZBENCH_TEST_PARQUET \\
        --ds1000 DS1000_JSONL_GZ --sample 0 --output programs.jsonl

    # Inside the sandbox image, locked down.
    python /b/dataset_latency.py sandbox /data/programs.jsonl \\
        --output /out/sandbox.jsonl
    python /b/dataset_latency.py native /data/programs.jsonl \\
        --output /out/native.jsonl

    # Inside the controller image with the Docker socket mounted.
    python -I /b/dataset_latency.py container /data/programs.jsonl \\
        --image IMAGE_WITH_THE_LIBRARIES --output /out/container.jsonl
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import gzip
import json
from pathlib import Path
import random
import re
import subprocess
import sys
import time


SEED = 263
SAMPLE = 12
DATA_LIBRARIES = ["pandas", "numpy", "matplotlib"]
# Runs one program read from standard input in unrestricted CPython.
RUNNER = (
    "import json, resource, sys\n"
    "exec(compile(sys.stdin.read(), '<request>', 'exec'),"
    " {'__name__': '__main__'})\n"
    "usage = resource.getrusage(resource.RUSAGE_SELF)\n"
    "sys.stdout.flush()\n"
    "print(json.dumps({'cpu_ms': round((usage.ru_utime + usage.ru_stime)"
    " * 1000, 3), 'max_rss_kib': usage.ru_maxrss}))\n"
)
# As RUNNER, for a process started by this script. Linux carries ``ru_maxrss``
# across ``exec``, so that value would also count the launching process; the
# peak of the new process image is read from the kernel instead.
FRESH_RUNNER = RUNNER.replace(
    "usage.ru_maxrss",
    "int(next(row for row in open('/proc/self/status')"
    " if row.startswith('VmHWM')).split()[1])",
)
if FRESH_RUNNER == RUNNER:
    raise RuntimeError("FRESH_RUNNER was not derived from RUNNER.")
# Seconds after which a program run by the native parent is ended, the wall
# time limit the sandbox mode gives its worker.
NATIVE_SECONDS = 20
# Runs inside the native parent process. It imports the modules named on its
# command line, reports that it is ready, and then runs every program it is
# sent in a forked child, in unrestricted CPython.
NATIVE_PARENT = """
import importlib
import json
import os
import signal
import sys

seconds = int(sys.argv[1])
for name in sys.argv[2:]:
    importlib.import_module(name)
print("ready", flush=True)
while True:
    line = sys.stdin.readline()
    if not line:
        break
    code = json.loads(line)
    pid = os.fork()
    if pid == 0:
        status = 1
        try:
            sink = os.open(os.devnull, os.O_RDWR)
            for descriptor in (0, 1, 2):
                os.dup2(sink, descriptor)
            signal.alarm(seconds)
            exec(compile(code, "<request>", "exec"), {"__name__": "__main__"})
            status = 0
        except SystemExit as stop:
            status = 0 if stop.code in (None, 0) else 1
        except BaseException:
            status = 1
        finally:
            os._exit(status)
    _, status, usage = os.wait4(pid, 0)
    if os.WIFEXITED(status):
        ended = f"exit {os.WEXITSTATUS(status)}"
    else:
        ended = f"signal {os.WTERMSIG(status)}"
    report = {
        "status": ended,
        "cpu_ms": round((usage.ru_utime + usage.ru_stime) * 1000, 3),
        "max_rss_kib": usage.ru_maxrss,
    }
    print(json.dumps(report), flush=True)
"""
# The compared programs are those that end without an error in these modes.
BASE_MODES = ("sandbox", "container")
MODES = ("native", "native-process", "sandbox", "sandbox-rerun", "container")
HARDENING = [
    "--network", "none",
    "--read-only",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--pids-limit", "64",
    "--memory", "512m",
    "--memory-swap", "512m",
    "--cpus", "1",
    "--user", "65534:65534",
    "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
    "-e", "MPLCONFIGDIR=/tmp/matplotlib",
    "-e", "MPLBACKEND=Agg",
    "-e", "HOME=/tmp",
]  # fmt: skip


def sample(items: list, count: int) -> list:
    """Returns ``count`` items chosen with a fixed seed, or all if 0."""
    if count <= 0 or count >= len(items):
        return list(items)
    return random.Random(SEED).sample(items, count)


def build(arguments: argparse.Namespace) -> int:
    """Writes the sampled programs of every benchmark as JSON lines."""
    # pylint: disable=import-outside-toplevel
    # Resolved here: inside a container the script sits in a flat folder.
    project = Path(__file__).resolve().parents[2]
    programs: list[dict] = []
    size = arguments.sample
    wanted = set(arguments.datasets.split(",")) if arguments.datasets else None

    def add(dataset: str, key: str, code: str, libraries: list[str]) -> None:
        if wanted is not None and dataset not in wanted:
            return
        programs.append(
            {
                "dataset": dataset,
                "key": key,
                "code": code,
                "libraries": libraries,
            }
        )

    if arguments.financial:
        sys.path.insert(0, str(project / "scripts" / "financial_qa"))
        from run_financial_qa import load_rows  # pylint: disable=import-error

        by_dataset = collections.defaultdict(list)
        for key, row in load_rows(arguments.financial).items():
            by_dataset[row[0]].append((key, row[2]))
        for dataset, rows in sorted(by_dataset.items()):
            for key, source in sample(rows, size):
                add(dataset, key, source, [])
    if arguments.tables:
        import pyarrow.parquet

        rows = [
            row
            for row in pyarrow.parquet.read_table(arguments.tables).to_pylist()
            if row["task"] == "CodeTAT-QA"
        ]
        for index, row in enumerate(sample(rows, size)):
            table = json.loads(row["context"])
            code = (
                "import pandas\ndf = pandas.DataFrame("
                + repr(table)
                + ")\n"
                + row["program"]
            )
            add("BizBench", f"codetatqa-{index}", code, ["pandas"])
    if arguments.ds1000:
        with gzip.open(arguments.ds1000, "rt", encoding="utf-8") as lines:
            problems = [json.loads(line) for line in lines]
        candidates = []
        for problem in problems:
            meta = problem["metadata"]
            if meta["library"] not in ("Pandas", "Numpy", "Matplotlib"):
                continue
            head = problem["prompt"].split("BEGIN SOLUTION")[0]
            blocks = re.findall(r"<code>\n(.*?)</code>", head, re.S)
            if not blocks or "load_data" in blocks[-1]:
                continue
            candidates.append(
                (
                    f"ds1000-{meta['problem_id']}",
                    blocks[-1] + "\n" + problem["reference_code"] + "\n",
                )
            )
        # More candidates than needed: only those that run in both modes count.
        for key, code in sample(candidates, 4 * size):
            add("DS-1000", key, code, DATA_LIBRARIES)
    with arguments.output.open("w", encoding="utf-8") as out:
        for program in programs:
            out.write(json.dumps(program) + "\n")
    counts = collections.Counter(p["dataset"] for p in programs)
    print(json.dumps(counts, indent=1))
    return 0


def read_programs(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines if line.strip()]


def sandbox(arguments: argparse.Namespace) -> int:
    """Runs every program in a fresh sealed worker, several times."""
    # pylint: disable=import-outside-toplevel
    from sandbox.grants import Grants
    from sandbox.host import Host
    from sandbox.isolation import IsolatedRunner, ProcessLimits
    from sandbox.policy import Limits

    programs = read_programs(arguments.programs)
    process = ProcessLimits(
        wall_seconds=20.0,
        cpu_seconds=20,
        memory_bytes=512 * 1024 * 1024,
        syscall_filter="required",
    )
    groups = collections.defaultdict(list)
    for program in programs:
        groups[tuple(program["libraries"])].append(program)
    with arguments.output.open("w", encoding="utf-8") as out:
        for libraries, members in groups.items():
            grants = Grants(libraries=libraries, max_library_cells=8_000_000)
            limits = Limits.for_data_work() if libraries else Limits()
            with IsolatedRunner(limits, process, preload=libraries) as runner:
                rounds = arguments.warmups + arguments.repetitions
                for repetition in range(rounds):
                    for program in members:
                        started = time.perf_counter()
                        result = runner.run(program["code"], grants, Host())
                        wall_ms = (time.perf_counter() - started) * 1000
                        usage = result["isolation"]["exit"] or {}
                        cpu_ms = round(
                            1000
                            * (
                                usage.get("user_seconds", 0)
                                + usage.get("system_seconds", 0)
                            ),
                            3,
                        )
                        out.write(
                            json.dumps(
                                {
                                    "mode": arguments.label,
                                    "dataset": program["dataset"],
                                    "key": program["key"],
                                    "warmup": repetition < arguments.warmups,
                                    "wall_ms": round(wall_ms, 3),
                                    "ok": result["status"] == "ok",
                                    "status": result["status"],
                                    "cpu_ms": cpu_ms,
                                    "max_rss_kib": usage.get("max_rss_kib"),
                                }
                            )
                            + "\n"
                        )
                        out.flush()
    return 0


def reported_usage(output: str) -> dict:
    """Returns the usage that ``RUNNER`` printed as its last line, if any."""
    try:
        usage = json.loads(output.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return {}
    return usage if isinstance(usage, dict) else {}


class NativeParent:
    """A CPython process that preloaded libraries and forks per request."""

    def __init__(self, libraries: tuple[str, ...]):
        modules = list(libraries)
        if "matplotlib" in modules:
            modules.append("matplotlib.pyplot")
        self._process = subprocess.Popen(
            [sys.executable, "-I", "-c", NATIVE_PARENT, str(NATIVE_SECONDS)]
            + modules,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        if self._process.stdout.readline().strip() != "ready":
            self.close()
            raise RuntimeError("The native parent process did not start.")

    def __enter__(self) -> "NativeParent":
        return self

    def __exit__(self, *unused) -> None:
        self.close()

    def run(self, code: str) -> dict:
        """Runs one program in a forked child; returns status and usage."""
        self._process.stdin.write(json.dumps(code) + "\n")
        self._process.stdin.flush()
        line = self._process.stdout.readline()
        if not line:
            raise RuntimeError("The native parent process ended early.")
        return json.loads(line)

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self._process.stdin.close()
        try:
            self._process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()


def fresh_process(code: str) -> dict:
    """Runs one program in a new CPython process; returns status and usage."""
    try:
        job = subprocess.run(
            [sys.executable, "-I", "-c", FRESH_RUNNER],
            input=code,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "cpu_ms": None, "max_rss_kib": None}
    usage = reported_usage(job.stdout)
    return {
        "status": f"exit {job.returncode}",
        "cpu_ms": usage.get("cpu_ms"),
        "max_rss_kib": usage.get("max_rss_kib"),
    }


def native(arguments: argparse.Namespace) -> int:
    """Runs every program in unrestricted CPython, without any sandbox.

    The programs are benchmark and model-written code, so this subcommand is
    meant to run inside a locked-down container, as the sandbox mode does.
    """
    programs = read_programs(arguments.programs)
    forked = arguments.launch == "fork"
    groups = collections.defaultdict(list)
    for program in programs:
        groups[tuple(program["libraries"])].append(program)
    rounds = arguments.warmups + arguments.repetitions
    with arguments.output.open("w", encoding="utf-8") as out:
        for libraries, members in groups.items():
            with contextlib.ExitStack() as stack:
                parent = (
                    stack.enter_context(NativeParent(libraries))
                    if forked
                    else None
                )
                for repetition in range(rounds):
                    for program in members:
                        started = time.perf_counter()
                        if parent is not None:
                            outcome = parent.run(program["code"])
                        else:
                            outcome = fresh_process(program["code"])
                        wall_ms = (time.perf_counter() - started) * 1000
                        record = {
                            "mode": "native" if forked else "native-process",
                            "dataset": program["dataset"],
                            "key": program["key"],
                            "warmup": repetition < arguments.warmups,
                            "wall_ms": round(wall_ms, 3),
                            "ok": outcome["status"] == "exit 0",
                            "status": outcome["status"],
                            "cpu_ms": outcome["cpu_ms"],
                            "max_rss_kib": outcome["max_rss_kib"],
                        }
                        out.write(json.dumps(record) + "\n")
                        out.flush()
    return 0


def container(arguments: argparse.Namespace) -> int:
    """Runs every program in a new hardened container, several times."""
    programs = read_programs(arguments.programs)
    argv = ["docker", "run", "--rm", "-i", *HARDENING, arguments.image,
            "python", "-I", "-c", RUNNER]  # fmt: skip
    with arguments.output.open("w", encoding="utf-8") as out:
        for repetition in range(arguments.warmups + arguments.repetitions):
            for program in programs:
                started = time.perf_counter()
                job = subprocess.run(
                    argv,
                    input=program["code"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                wall_ms = (time.perf_counter() - started) * 1000
                usage = reported_usage(job.stdout)
                out.write(
                    json.dumps(
                        {
                            "mode": "container",
                            "dataset": program["dataset"],
                            "key": program["key"],
                            "warmup": repetition < arguments.warmups,
                            "wall_ms": round(wall_ms, 3),
                            "ok": job.returncode == 0,
                            "status": f"exit {job.returncode}",
                            "cpu_ms": usage.get("cpu_ms"),
                            "max_rss_kib": usage.get("max_rss_kib"),
                        }
                    )
                    + "\n"
                )
                out.flush()
    return 0


def medians(rows: list[dict]) -> dict:
    """Returns the request count and the median time, CPU time and memory."""
    # pylint: disable=import-outside-toplevel
    import statistics

    return {
        "requests": len(rows),
        "wall_ms": round(statistics.median(row["wall_ms"] for row in rows), 2),
        "cpu_ms": round(statistics.median(row["cpu_ms"] for row in rows), 2),
        "peak_memory_mib": round(
            statistics.median(row["max_rss_kib"] for row in rows) / 1024, 1
        ),
    }


def summarize(arguments: argparse.Namespace) -> int:
    """Writes the medians of every mode, per benchmark and over all programs.

    The compared programs are those that end without an error in the sandbox
    and in the container. Any other mode is summarized over the compared
    programs that also end without an error in that mode.
    """
    rows = []
    for path in arguments.records:
        rows.extend(read_programs(path))
    measured = [row for row in rows if not row["warmup"]]
    failed = {
        (row["dataset"], row["key"])
        for row in measured
        if row["mode"] in BASE_MODES and not row["ok"]
    }
    present = [
        mode for mode in MODES if any(row["mode"] == mode for row in measured)
    ]
    datasets = list(dict.fromkeys(row["dataset"] for row in rows))

    def entry(chosen: list[str]) -> dict:
        keys = {
            (row["dataset"], row["key"])
            for row in rows
            if row["dataset"] in chosen
        }
        good = keys - failed
        result: dict = {"programs_sampled": len(keys), "programs": len(good)}
        for mode in present:
            result[mode] = medians(
                [
                    row
                    for row in measured
                    if row["mode"] == mode
                    and row["ok"]
                    and (row["dataset"], row["key"]) in good
                ]
            )
        return result

    report = {dataset: entry([dataset]) for dataset in datasets}
    report["All programs"] = entry(datasets)
    arguments.output.write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps(report, indent=1))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    builder = commands.add_parser("build")
    builder.add_argument("--financial", type=Path)
    builder.add_argument("--tables", type=Path)
    builder.add_argument("--ds1000", type=Path)
    builder.add_argument("--output", type=Path, required=True)
    builder.add_argument(
        "--sample",
        type=int,
        default=SAMPLE,
        help="Programs per benchmark; 0 takes every program.",
    )
    builder.add_argument(
        "--datasets", help="Comma-separated benchmark names to include."
    )
    for name in ("sandbox", "container"):
        runner = commands.add_parser(name)
        runner.add_argument("programs", type=Path)
        runner.add_argument("--output", type=Path, required=True)
        runner.add_argument("--warmups", type=int, default=1)
        runner.add_argument("--repetitions", type=int, default=3)
        if name == "container":
            runner.add_argument("--image", required=True)
        else:
            runner.add_argument(
                "--label",
                default="sandbox",
                choices=["sandbox", "sandbox-rerun"],
                help="Mode name written to the records.",
            )
    plain = commands.add_parser("native")
    plain.add_argument("programs", type=Path)
    plain.add_argument("--output", type=Path, required=True)
    plain.add_argument("--warmups", type=int, default=1)
    plain.add_argument("--repetitions", type=int, default=3)
    plain.add_argument(
        "--launch",
        choices=["fork", "process"],
        default="fork",
        help="Fork from a preloaded process, or start a new process.",
    )
    summary = commands.add_parser("summarize")
    summary.add_argument("records", type=Path, nargs="+")
    summary.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    handler = {
        "build": build,
        "native": native,
        "sandbox": sandbox,
        "container": container,
        "summarize": summarize,
    }
    return handler[arguments.command](arguments)


if __name__ == "__main__":
    sys.exit(main())
