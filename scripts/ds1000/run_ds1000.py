"""Run DS-1000 problems natively and in the sandbox with the official tests.

DS-1000 (https://github.com/xlang-ai/DS-1000, CC BY-SA 4.0) holds 1,000 data
science problems taken from StackOverflow. Each problem carries a test
program: it builds the inputs, computes the expected result, executes a
candidate solution with ``exec(code, test_env)``, and compares the result.

This script runs that test program unchanged in two ways.

``native``: as published. The solution is executed by CPython.

``sandbox``: the name ``exec`` is rebound for the test program, so the one
call that executes the solution goes to the sandbox interpreter. The inputs
the test built are handed to the sandbox as library handles, and the
variables the solution leaves behind are handed back as the real objects for
the unchanged checker. Everything else in the test program (input
generation, the expected result, the comparison) still runs natively.

``sandbox, unused imports removed``: as ``sandbox``, after deleting import
statements whose name the program never uses. Some DS-1000 contexts import a
library that the solution does not touch.

A problem counts as passed only if the official test passes. The native run
gives the ceiling for this installation: the library versions here are those
of the sandbox image, which differ from the ones DS-1000 was written for.

Each problem and mode runs in a forked child with a deadline. Run the script
inside the evaluation container: native mode executes model-written code
without restriction.

Usage (inside the container, in a writable working directory):
    python -I run_ds1000.py ds1000.jsonl.gz --answers reference \\
        --library Pandas --library Numpy --library Matplotlib > records.jsonl
    python -I run_ds1000.py ds1000.jsonl.gz --answers gpt-4o-answers.jsonl ...
"""

from __future__ import annotations

import argparse
import ast
import collections
import gzip
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any

from sandbox import policy
from sandbox.errors import _Stopped
from sandbox.grants import FileGrant, Grants
from sandbox.host import LocalHost
from sandbox.interpreter import Session
from sandbox.libraries import available_profiles, load_profile
from sandbox.libraries.runtime import Handle
from sandbox.policy import Limits


DEADLINE_SECONDS = 120.0
MAX_LIBRARY_CELLS = 8_000_000
MAX_REASON_CHARS = 300
OUTPUT_FILES = ("output.png",)
MODES = ("native", "sandbox", "sandbox, unused imports removed")
_SKIP = object()


class SandboxStop(Exception):
    """The sandbox ended the solution; the official test therefore fails."""


def postprocess(code: Any) -> str:
    """Extracts the solution from a model answer, as DS-1000's script does."""
    if isinstance(code, list):
        code = code[0]
    code = code.split("</code>")[0]
    code = code.replace("```python", "")
    code = code.split("```")[0]
    code = code.split("\nEND SOLUTION")[0]
    return code.replace("<code>", "")


def without_unused_imports(source: str) -> str:
    """Deletes top-level imports whose bound name is never read."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return source
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    kept = []
    for statement in tree.body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            statement.names = [
                alias
                for alias in statement.names
                if (alias.asname or alias.name.split(".")[0]) in used
            ]
            if not statement.names:
                continue
        kept.append(statement)
    tree.body = kept
    return ast.unparse(tree) + "\n"


def refused_names(source: str, result: dict, runtime: Any) -> list[str]:
    """Names the operation a refusal was about, from its recorded position.

    The sandbox reports where it refused, and deliberately says little about
    what. The harness reads the name back from the source so that refusals
    can be counted per operation.
    """
    rejected = [
        event
        for event in result.get("events", [])
        if event.get("decision") in ("rejected", "failed")
    ]
    if not rejected:
        return []
    line, column = rejected[-1].get("line"), rejected[-1].get("column")
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    names: list[str] = []
    for node in ast.walk(tree):
        if getattr(node, "lineno", None) != line:
            continue
        if getattr(node, "col_offset", None) != column:
            continue
        if isinstance(node, ast.Attribute):
            names.append(node.attr)
        elif isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.extend(f"{node.module}.{a.name}" for a in node.names)
    reviewed = (
        runtime.method_names
        | runtime.attribute_names
        | policy.SAFE_METHOD_NAMES
        | policy.SAFE_VALUE_ATTRIBUTES
    )
    unreviewed = [name for name in names if name not in reviewed]
    return sorted(set(unreviewed or names))


def to_real(runtime: Any, value: Any) -> Any:
    """Replaces handles in a guest value with the objects they name."""
    if type(value) is Handle:
        return runtime.target(value, None)[1]
    if type(value) in (list, tuple, set):
        items = [to_real(runtime, item) for item in value]
        if any(item is _SKIP for item in items):
            return _SKIP
        return type(value)(items)
    if type(value) is dict:
        pairs = [(key, to_real(runtime, item)) for key, item in value.items()]
        if any(item is _SKIP for _, item in pairs):
            return _SKIP
        return dict(pairs)
    if type(value) in (type(None), bool, int, float, str):
        return value
    if type(value).__name__ == "_Infinity":
        return float("inf") * value.sign
    # Interpreted functions and module tokens have no native counterpart.
    return _SKIP


def adopt_current_figure(runtime: Any) -> None:
    """Makes the sandbox's current figure the one ``pyplot`` reports.

    The chart profile keeps a run's figures out of pyplot's registry. The
    official checker inspects ``plt.gca()``, so the trusted harness registers
    the figure after the run has ended.
    """
    state = runtime.state.get("matplotlib")
    figure = getattr(state, "current", None)
    if figure is None:
        return
    from matplotlib import _pylab_helpers  # pylint: disable=import-outside-toplevel
    from matplotlib.backend_bases import (  # pylint: disable=import-outside-toplevel
        FigureManagerBase,
    )

    _pylab_helpers.Gcf.destroy_all()
    manager = FigureManagerBase(figure.canvas, 1)
    _pylab_helpers.Gcf._set_new_active_manager(manager)  # pylint: disable=protected-access


def sandbox_exec(profiles: tuple[str, ...], prune: bool, stops: list):
    """Returns the replacement for ``exec`` used by the test program."""

    def run_in_sandbox(code: Any, environment: Any = None, *extra: Any) -> None:
        if extra or not isinstance(code, str) or type(environment) is not dict:
            raise SandboxStop("The test program used exec in an unknown form")
        grants = Grants(
            libraries=profiles,
            files=tuple(FileGrant(n, mode="write") for n in OUTPUT_FILES),
            max_library_cells=MAX_LIBRARY_CELLS,
        )
        host = LocalHost(grants, files={})
        session = Session(Limits.for_data_work(), grants, host)
        interpreter = session.interpreter
        runtime = interpreter.capabilities.libraries
        first = next(iter(runtime.profiles.values()))
        try:
            for name, value in environment.items():
                if not name.startswith("__"):
                    interpreter.environment.set(
                        name, runtime.admit(first, value, None)
                    )
        except _Stopped as stop:
            stops.append(["input not admitted", stop.reason, []])
            raise SandboxStop(f"input not admitted: {stop.reason}") from None
        source = without_unused_imports(code) if prune else code
        result = session.run(source)
        if result["status"] != "ok":
            stops.append(
                [
                    result["status"],
                    result["error"],
                    refused_names(source, result, runtime),
                ]
            )
            raise SandboxStop(f"{result['status']}: {result['error']}")
        for name, data in host.written.items():
            if name in OUTPUT_FILES:
                Path(name).write_bytes(data)
        adopt_current_figure(runtime)
        for name, value in interpreter.environment.variables.items():
            real = to_real(runtime, value)
            if real is not _SKIP:
                environment[name] = real

    return run_in_sandbox


def _child(problem: dict, answer: str, mode: str, profiles, connection) -> None:
    """Child process: run one official test program in one mode."""
    stops: list = []
    context = problem["code_context"]
    program = (
        context
        + "\n"
        + f"code = {answer!r}\n"
        + "test_execution(code)\n"
        + ("test_string(code)\n" if "test_string(" in context else "\n")
    )
    # Solutions print; keep that out of the record stream of the parent.
    sink = os.open(os.devnull, os.O_WRONLY)
    os.dup2(sink, 1)
    os.dup2(sink, 2)
    scope: dict[str, Any] = {"__name__": "__ds1000__"}
    if mode != "native":
        scope["exec"] = sandbox_exec(profiles, mode != "sandbox", stops)
    passed, reason = True, None
    try:
        exec(compile(program, "<ds1000 test>", "exec"), scope)  # pylint: disable=exec-used
    except BaseException as error:  # pylint: disable=broad-except
        passed = False
        reason = f"{type(error).__name__}: {error}"[:MAX_REASON_CHARS]
    connection.send({"passed": passed, "reason": reason, "stops": stops})
    connection.close()


def observe(problem: dict, answer: str, mode: str, profiles) -> dict:
    """Runs one problem in one mode in a forked child with a deadline."""
    context = multiprocessing.get_context("fork")
    receiver, sender = context.Pipe(duplex=False)
    scratch = tempfile.mkdtemp(dir=".")
    home = os.getcwd()
    os.chdir(scratch)
    try:
        child = context.Process(
            target=_child, args=(problem, answer, mode, profiles, sender)
        )
        child.start()
    finally:
        os.chdir(home)
    sender.close()
    seen = {"passed": False, "reason": "deadline", "stops": []}
    if receiver.poll(DEADLINE_SECONDS):
        try:
            seen = receiver.recv()
        except EOFError:
            seen["reason"] = "worker died"
    if child.is_alive():
        child.kill()
    child.join()
    shutil.rmtree(scratch, ignore_errors=True)
    return seen


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("dataset", type=Path, help="ds1000.jsonl.gz")
    parser.add_argument(
        "--answers",
        default="reference",
        help="'reference', or a DS-1000 answers file of one model",
    )
    parser.add_argument("--library", action="append", required=True)
    parser.add_argument("--limit", type=int, help="Run only the first N")
    arguments = parser.parse_args()

    with gzip.open(arguments.dataset, "rt", encoding="utf-8") as lines:
        problems = [json.loads(line) for line in lines]
    if arguments.answers == "reference":
        answers = [problem["reference_code"] for problem in problems]
    else:
        with open(arguments.answers, encoding="utf-8") as lines:
            rows = [json.loads(line) for line in lines]
        answers = [postprocess(row["code"]) for row in rows]
    if len(answers) != len(problems):
        parser.error("The answers do not match the dataset")

    profiles = []
    for name in available_profiles():
        try:
            load_profile(name).warm_up()
        except ImportError:
            continue
        profiles.append(name)
    profiles = tuple(profiles)

    selected = [
        (problem, answer)
        for problem, answer in zip(problems, answers)
        if problem["metadata"]["library"] in arguments.library
    ][: arguments.limit]
    counts: dict[tuple[str, str], int] = collections.Counter()
    both: dict[str, int] = collections.Counter()
    totals: dict[str, int] = collections.Counter()
    for problem, answer in selected:
        metadata = problem["metadata"]
        library = metadata["library"]
        record = {
            "problem_id": metadata["problem_id"],
            "library": library,
            "perturbation_type": metadata["perturbation_type"],
            "answers": Path(arguments.answers).name,
            "modes": {},
        }
        for mode in MODES:
            seen = observe(problem, answer, mode, profiles)
            record["modes"][mode] = seen
            counts[library, mode] += seen["passed"]
        totals[library] += 1
        both[library] += (
            record["modes"]["native"]["passed"]
            and record["modes"]["sandbox"]["passed"]
        )
        print(json.dumps(record, sort_keys=True), flush=True)

    summary = {
        "answers": Path(arguments.answers).name,
        "profiles_granted": list(profiles),
        "limits": "Limits.for_data_work()",
        "max_library_cells": MAX_LIBRARY_CELLS,
        "libraries": {
            library: {
                "problems": totals[library],
                **{mode: counts[library, mode] for mode in MODES},
                "native and sandbox": both[library],
            }
            for library in totals
        },
    }
    print(json.dumps({"summary": summary}, sort_keys=True))
    print(json.dumps(summary, indent=2), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
