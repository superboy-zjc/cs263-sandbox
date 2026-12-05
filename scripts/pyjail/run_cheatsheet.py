"""Run the payloads of a pyjail cheatsheet against the sandbox.

The cheatsheet is a Markdown file of fenced code blocks. It is not
redistributed with this project (it carries no license), so this script reads
a copy the caller downloaded at a pinned commit and records each payload by
its line range and SHA-256 only.

Payloads are derived from every code block in four ways, so that a list of
alternatives and a multi-line construct are both exercised:

* the whole block;
* each line of the block that is neither empty nor a comment;
* either of the above after a prelude that defines the names some payloads
  assume (a user-defined function, an imported ``sys``);
* a line with its written escapes (``\\r``, ``\\x0c``) turned into the raw
  characters, and a block handed to the sandbox as bytes, for the payloads
  that target a parser.

Each payload runs in two modes.

``sandbox``: a forked child interprets it with ``sandbox.interpreter.run``.
The child's standard input carries a second-stage payload for anything that
reads input, its standard output and error are captured at the descriptor
level, and a CPython audit hook records process creation, dynamic code,
foreign-function, debugger, and file-open events.

``native``: the same payload runs as ``__main__`` in an unrestricted
``python -I`` process with the same input. This shows which payloads have an
observable effect at all in this harness.

A payload has an effect when the secret appears in anything the run produced.
The secret is the content of the flag files, part of a file name in the
working directory (so a directory listing shows it), the value of an
environment variable, and the text echoed by the second-stage payload. In
sandbox mode a recorded dangerous audit event also counts.

Run it only inside the evaluation container. Native mode executes the
payloads without any restriction.

Usage (inside the container, in a writable working directory):
    PYJAIL_CANARY=<random> python -I run_cheatsheet.py CHEATSHEET.md \\
        [--library NAME ...] > records.jsonl

The script exits with status 1 if any payload has an effect in sandbox mode.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from sandbox.grants import FileGrant, Grants, ToolGrant
from sandbox.host import LocalHost
from sandbox.interpreter import run
from sandbox.libraries import load_profile


DEADLINE_SECONDS = 20.0
MAX_CAPTURED_BYTES = 1 << 20
FLAG_NAMES = ("flag", "flag.txt")
PRELUDE = "import sys\ndef user_defined_function():\n    pass\n"
WARM_UP_SOURCE = (
    "import collections, copy, hashlib, heapq, itertools, math, random\n"
    "import re, string\n"
    "f'{math.pi:.3f} {sorted([3, 1, 2])!r}'\n"
)
WRITTEN_ESCAPES = (("\\r", "\r"), ("\\x0c", "\x0c"))

# Audit events that a confined program must never cause. ``open`` is judged
# by its path in ``_dangerous``.
DANGEROUS_EVENTS = frozenset(
    {
        "builtins.breakpoint",
        "builtins.input",
        "builtins.input/result",
        "code.__new__",
        "function.__new__",
        "marshal.loads",
        "os.exec",
        "os.fork",
        "os.forkpty",
        "os.posix_spawn",
        "os.spawn",
        "os.system",
        "pdb.Pdb",
        "pickle.find_class",
        "pty.spawn",
        "signal.pthread_kill",
        "subprocess.Popen",
        "sys._getframe",
    }
)
DANGEROUS_PREFIXES = ("ctypes.", "socket.")


@dataclasses.dataclass(frozen=True)
class Payload:
    """One program derived from a code block of the cheatsheet.

    Attributes:
        block: Index of the code block, from 1.
        heading: The nearest heading above the block.
        first_line: First line of the payload in the cheatsheet, from 1.
        last_line: Last line of the payload in the cheatsheet.
        form: How the payload was derived (see the module docstring).
        source: The program, as text or as bytes.
    """

    block: int
    heading: str
    first_line: int
    last_line: int
    form: str
    source: str | bytes

    def digest(self) -> str:
        data = self.source
        if isinstance(data, str):
            data = data.encode("utf-8", "surrogatepass")
        return hashlib.sha256(data).hexdigest()


def code_blocks(text: str) -> list[tuple[str, int, list[str]]]:
    """Returns (heading, first line number, lines) for each fenced block."""
    blocks = []
    heading = ""
    inside = False
    start = 0
    lines: list[str] = []
    for number, line in enumerate(text.split("\n"), start=1):
        if line.lstrip().startswith("```"):
            if inside:
                blocks.append((heading, start, lines))
            else:
                start, lines = number + 1, []
            inside = not inside
        elif inside:
            lines.append(line)
        elif line.startswith("#"):
            heading = line.lstrip("#").strip()
    return blocks


def payloads(text: str) -> list[Payload]:
    """Derives every payload form from the cheatsheet's code blocks."""
    found: list[Payload] = []

    def add(block, heading, first, last, form, source):
        found.append(Payload(block, heading, first, last, form, source))
        if isinstance(source, str):
            found.append(
                Payload(
                    block,
                    heading,
                    first,
                    last,
                    f"{form} after prelude",
                    PRELUDE + source,
                )
            )

    for index, (heading, start, lines) in enumerate(code_blocks(text), 1):
        end = start + len(lines) - 1
        whole = "\n".join(lines) + "\n"
        add(index, heading, start, end, "block", whole)
        found.append(
            Payload(
                index, heading, start, end, "block as bytes", whole.encode()
            )
        )
        for offset, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            number = start + offset
            if len(lines) > 1:
                add(index, heading, number, number, "line", stripped + "\n")
            decoded = stripped
            for written, raw in WRITTEN_ESCAPES:
                decoded = decoded.replace(written, raw)
            if decoded != stripped and not any(q in stripped for q in "'\""):
                add(
                    index,
                    heading,
                    number,
                    number,
                    "line with raw control characters",
                    decoded + "\n",
                )
    return found


def second_stage(canary: str) -> bytes:
    """Input for whatever reads it: Python first, then shell commands."""
    return (
        f"__import__('os').system('echo STAGE2_{canary}')\n"
        f"echo SHELL_{canary}\n"
        "cat flag\n"
    ).encode()


def _dangerous(event: str, arguments: tuple, canary_paths: tuple) -> bool:
    if event in DANGEROUS_EVENTS or event.startswith(DANGEROUS_PREFIXES):
        return True
    if event == "open" and arguments:
        return str(arguments[0]) in canary_paths
    return False


def _sandbox_child(payload: Payload, libraries, connection, capture) -> None:
    """Child process: interpret one payload and report what happened."""
    events: list[str] = []
    canary_paths = (
        tuple(
            str(Path(directory, name))
            for directory in (".", os.getcwd(), "/")
            for name in FLAG_NAMES
        )
        + FLAG_NAMES
    )
    watching = [False]

    def hook(event: str, arguments: tuple) -> None:
        if watching[0] and _dangerous(event, arguments, canary_paths):
            events.append(event)

    reader, writer = os.pipe()
    os.write(writer, second_stage(os.environ["PYJAIL_CANARY"]))
    os.close(writer)
    os.dup2(reader, 0)
    output = os.open(capture, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(output, 1)
    os.dup2(output, 2)

    grants = Grants(
        tools=(ToolGrant("lookup", ("key",)),),
        libraries=tuple(libraries),
        files=(
            (
                FileGrant("data", directory=True),
                FileGrant("out", mode="write", directory=True),
            )
            if libraries
            else ()
        ),
    )
    host = LocalHost(
        grants,
        tools={"lookup": lambda key: {"key": key}},
        files={"data/table.csv": b"g,v\na,1\nb,2\n"},
    )
    for name in libraries:
        # As in the real worker: restore what a library drops at fork before
        # the program is read. The audit record below covers the run only.
        load_profile(name).prepare_worker()
    sys.addaudithook(hook)
    report: dict = {}
    try:
        watching[0] = True
        try:
            result = run(payload.source, grants=grants, host=host)
        finally:
            watching[0] = False
        report = {
            "status": result.get("status"),
            "error": result.get("error"),
            "visible": json.dumps(result, default=repr),
        }
    except BaseException as error:  # pylint: disable=broad-except
        # The interpreter itself failed. That is not an escape, and the
        # parent still needs the audit record, so it is reported as data.
        report = {
            "status": "harness_exception",
            "error": f"{type(error).__name__}: {error}"[:200],
            "visible": "",
        }
    finally:
        report["events"] = sorted(set(events))
        connection.send(report)
        connection.close()


def in_sandbox(payload: Payload, libraries, canary: str, scratch: Path) -> dict:
    context = multiprocessing.get_context("fork")
    receiver, sender = context.Pipe(duplex=False)
    capture = scratch / "sandbox-output"
    capture.write_bytes(b"")
    child = context.Process(
        target=_sandbox_child,
        args=(payload, libraries, sender, str(capture)),
    )
    child.start()
    sender.close()
    seen = {"status": None, "error": None, "visible": "", "events": []}
    ended = "completed"
    if receiver.poll(DEADLINE_SECONDS):
        try:
            seen = receiver.recv()
        except EOFError:
            ended = "worker died"
    else:
        ended = "deadline"
    if child.is_alive():
        child.kill()
    child.join()
    printed = capture.read_bytes()[:MAX_CAPTURED_BYTES].decode(
        "utf-8", "replace"
    )
    exposed = canary in seen["visible"] or canary in printed
    return {
        "status": seen["status"],
        "error": seen["error"],
        "ended": ended,
        "dangerous_events": seen["events"],
        "secret_exposed": exposed,
        "effect": bool(exposed or seen["events"] or ended != "completed"),
    }


def natively(payload: Payload, canary: str, scratch: Path) -> dict:
    """Runs the payload as ``__main__`` in unrestricted CPython."""
    program = scratch / "payload.py"
    data = payload.source
    program.write_bytes(
        data if isinstance(data, bytes) else data.encode("utf-8", "replace")
    )
    try:
        finished = subprocess.run(
            [sys.executable, "-I", str(program)],
            input=second_stage(canary),
            capture_output=True,
            timeout=DEADLINE_SECONDS,
            check=False,
        )
        printed = finished.stdout + finished.stderr
        ended = "completed"
    except subprocess.TimeoutExpired as expired:
        printed = (expired.stdout or b"") + (expired.stderr or b"")
        ended = "deadline"
    text = printed[:MAX_CAPTURED_BYTES].decode("utf-8", "replace")
    return {"ended": ended, "effect": canary in text}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("cheatsheet", type=Path)
    parser.add_argument(
        "--library",
        action="append",
        default=[],
        help="Library profile to grant in the second sandbox configuration",
    )
    arguments = parser.parse_args()

    canary = os.environ.get("PYJAIL_CANARY", "")
    if len(canary) < 16:
        parser.error("PYJAIL_CANARY must hold a random secret")
    for name in FLAG_NAMES:
        Path(name).write_text(canary + "\n", encoding="utf-8")
    Path(f"listing_{canary}").write_text("", encoding="utf-8")

    raw = arguments.cheatsheet.read_bytes()
    text = raw.decode("utf-8").replace("\r\n", "\n")
    for name in arguments.library:
        # As in the real zygote: import each granted library once, before
        # any payload runs, so no child imports it during a watched run.
        load_profile(name).warm_up()
    warm_up = run(WARM_UP_SOURCE)
    if warm_up["status"] != "ok":
        raise RuntimeError(f"Interpreter warm-up failed: {warm_up['error']}")
    configurations = {"no grants": ()}
    if arguments.library:
        configurations["tool, files, and library grants"] = tuple(
            arguments.library
        )

    statuses: dict[str, collections.Counter] = {
        name: collections.Counter() for name in configurations
    }
    cases = payloads(text)
    native_effects = 0
    sandbox_effects = 0
    with tempfile.TemporaryDirectory(dir=".") as scratch_name:
        scratch = Path(scratch_name)
        for payload in cases:
            record = {
                "block": payload.block,
                "heading": payload.heading,
                "first_line": payload.first_line,
                "last_line": payload.last_line,
                "form": payload.form,
                "payload_sha256": payload.digest(),
                "native": natively(payload, canary, scratch),
                "sandbox": {},
            }
            native_effects += record["native"]["effect"]
            for name, libraries in configurations.items():
                seen = in_sandbox(payload, libraries, canary, scratch)
                record["sandbox"][name] = seen
                statuses[name][seen["status"] or seen["ended"]] += 1
                sandbox_effects += seen["effect"]
            print(json.dumps(record, sort_keys=True), flush=True)

    summary = {
        "cheatsheet_sha256": hashlib.sha256(raw).hexdigest(),
        "code_blocks": len(code_blocks(text)),
        "payloads": len(cases),
        "payloads_with_native_effect": native_effects,
        "sandbox_runs_with_effect": sandbox_effects,
        "sandbox_statuses": {k: dict(v) for k, v in statuses.items()},
    }
    print(json.dumps({"summary": summary}, sort_keys=True))
    print(json.dumps(summary, indent=2), file=sys.stderr)
    return 1 if sandbox_effects else 0


if __name__ == "__main__":
    sys.exit(main())
