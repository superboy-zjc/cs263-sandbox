"""Run one Python program in the sandbox from the command line.

    python -m sandbox.integrations.run_file PROGRAM [policy options]

``PROGRAM`` is a file, or ``-`` to read the program from standard input. The
policy options are those of the MCP server (``--library``, ``--read-dir``,
``--write-dir``, ``--limits``, ``--wall-seconds``, ``--memory-mib``,
``--syscall-filter``, ``--verbose`` and the others), so a policy tried here
can be given to the server unchanged. The program runs in a process-isolated
worker, exactly as a tool call of the server does.

The result is printed as text, or as JSON with ``--json``. The exit status
is 0 when the program ran to its end, 1 when the sandbox refused or stopped
it or the program raised an error, and 2 when the command line, the program
file, or the policy cannot be used.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from sandbox.integrations.mcp_server import (
    ConfigurationError,
    SandboxService,
    add_policy_arguments,
    config_from_arguments,
)
from sandbox.isolation import IsolationError


EXIT_COMPLETED = 0
EXIT_NOT_COMPLETED = 1
EXIT_UNUSABLE = 2

# Far above the interpreter's own source limit, which gives the precise
# refusal; this only keeps the command from reading an arbitrary file whole.
MAX_PROGRAM_BYTES = 4 * 1024 * 1024


class ProgramError(ValueError):
    """The program text cannot be read."""


def read_program(name: str) -> str:
    """Returns the program text from a file, or from standard input for "-"."""
    try:
        if name == "-":
            data = sys.stdin.buffer.read(MAX_PROGRAM_BYTES + 1)
        else:
            with Path(name).open("rb") as stream:
                data = stream.read(MAX_PROGRAM_BYTES + 1)
    except OSError as error:
        raise ProgramError(f"cannot read {name}: {error.strerror}") from error
    if len(data) > MAX_PROGRAM_BYTES:
        raise ProgramError(f"{name} is larger than {MAX_PROGRAM_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ProgramError(f"{name} is not UTF-8 text") from error


def _indented(text: str) -> list[str]:
    return ["  " + line for line in text.rstrip("\n").split("\n")]


def format_result(result: dict[str, Any]) -> str:
    """Returns the result of a run as text for a terminal."""
    lines = [f"status: {result['status']}"]
    if result.get("worker_outcome"):
        lines.append(f"worker: {result['worker_outcome']}")
    if result.get("stdout"):
        lines.append("stdout:")
        lines.extend(_indented(result["stdout"]))
    if result.get("value") is not None:
        lines.append(f"value: {result['value']!r}")
    if result.get("error"):
        lines.append(f"error: {result['error']}")
    if result.get("files_written"):
        lines.append("files written: " + ", ".join(result["files_written"]))
    explanation = result.get("explanation")
    if explanation:
        lines.append(f"decision: {explanation['decision']}")
        lines.append(f"rule: {explanation['rule']} ({explanation['rule_id']})")
        lines.append(f"stage: {explanation['stage']}")
        if explanation["caught"]:
            lines.append("caught:")
        for caught in explanation["caught"]:
            where = (
                f"line {caught['line']}" if caught["line"] else "the program"
            )
            code = f": {caught['code']}" if caught["code"] else ""
            lines.append(f"  {where}{code}")
            lines.append(f"    {caught['reason']}")
    if result.get("hint"):
        lines.append(f"hint: {result['hint']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Runs the program named on the command line and prints the result."""
    parser = argparse.ArgumentParser(
        prog="python -m sandbox.integrations.run_file",
        description=__doc__.split("\n\n")[0],
    )
    parser.add_argument(
        "program", help="the program file, or - for standard input"
    )
    parser.add_argument(
        "--json", action="store_true", help="print the result as JSON"
    )
    add_policy_arguments(parser)
    arguments = parser.parse_args(argv)
    if sys.platform == "win32":
        print("Process isolation needs a POSIX system.", file=sys.stderr)
        return EXIT_UNUSABLE
    try:
        code = read_program(arguments.program)
        service = SandboxService(config_from_arguments(arguments))
    except (ProgramError, ConfigurationError, IsolationError, ValueError) as e:
        print(f"Cannot run the program: {e}", file=sys.stderr)
        return EXIT_UNUSABLE
    try:
        result = service.run_python(code)
    finally:
        service.close()
    if arguments.json:
        print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    else:
        print(format_result(result))
    return EXIT_COMPLETED if result["status"] == "ok" else EXIT_NOT_COMPLETED


if __name__ == "__main__":
    sys.exit(main())
