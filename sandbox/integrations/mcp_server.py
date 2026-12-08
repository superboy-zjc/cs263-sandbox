"""A Model Context Protocol server that runs Python in this sandbox.

Any MCP client (an IDE assistant, a desktop assistant, an agent framework) can
use the sandbox through four tools:

* ``run_python`` executes code and returns its value, output, and status;
* ``sandbox_info`` describes the supported language and granted capabilities;
* ``reset_session`` discards the variables kept by ``keep_state`` runs;
* ``audit_log`` returns the full record of a recent run for an operator.

Every execution happens in a process-isolated worker (``sandbox.isolation``).
What a run may reach is fixed by the operator on the command line when the
server starts: reviewed library profiles and directories to read or write. A
tool call carries only source code, so a model cannot widen its own grants.

Start the server on standard input and output::

    python -m sandbox.integrations.mcp_server --library pandas \\
        --read-dir data=/srv/reports --write-dir output=/srv/out --verbose

With ``--verbose`` a refused run also says which rule refused it, at which
stage, and which piece of the code was caught (``sandbox.explain``).

The server process is the trusted side. It needs the ``mcp`` package (install
the ``mcp`` extra); the interpreter and workers keep no extra dependency.
"""

from __future__ import annotations

import argparse
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import threading
import time
from typing import Any

from sandbox.describe import describe_subset
from sandbox.explain import RULES, Explainer
from sandbox.grants import FileGrant, Grants
from sandbox.host import DirectoryHost
from sandbox.isolation import (
    MEBIBYTE,
    IsolatedRunner,
    IsolatedSession,
    IsolationError,
    ProcessLimits,
)
from sandbox.libraries import available_profiles
from sandbox.policy import Limits


SERVER_NAME = "python-sandbox"
DEFAULT_FILE_BYTES = 16 * MEBIBYTE
DEFAULT_LIBRARY_CELLS = 8_000_000
MAX_DIRECTORIES = 16
MAX_AUDIT_RUNS = 64
MAX_AUDIT_EVENTS = 300
MAX_AUDIT_TEXT = 100_000
MAX_CAUGHT = 5
_PROBE = "1 + 1"
_HINTS = {
    "policy_rejected": (
        "The code asked for something that is not granted or not reviewed. "
        "Call sandbox_info to see what is available, then rewrite the code."
    ),
    "unsupported": (
        "The code uses syntax outside the supported subset. Call sandbox_info "
        "for the supported language, then rewrite the code."
    ),
    "resource_limit": (
        "The run exceeded a limit. Reduce the amount of data or work per run."
    ),
    "wall_timeout": "The run exceeded its time limit and was stopped.",
}


class ConfigurationError(ValueError):
    """The operator supplied an invalid server configuration."""


@dataclass(frozen=True)
class ServerConfig:
    """Operator-chosen capabilities and limits for every tool call.

    Attributes:
        libraries: Reviewed library profiles made available to code.
        read_directories: Logical directory names mapped to readable paths.
        write_directories: Logical directory names mapped to writable paths.
        wall_seconds: Hard deadline for one run.
        memory_mib: Memory a worker may add above its baseline.
        syscall_filter: ``auto``, ``required``, or ``off``.
        max_file_bytes: Largest file a run may read or write.
        max_library_cells: Largest table, array, image, or figure a library
            object may hold, in units of eight bytes.
        limits: Interpreter limits for every run.
        verbose: Whether a refused run is explained: the rule, the stage, and
            the code that was caught.
    """

    libraries: tuple[str, ...] = ()
    read_directories: Mapping[str, Path] = field(default_factory=dict)
    write_directories: Mapping[str, Path] = field(default_factory=dict)
    wall_seconds: float = 10.0
    memory_mib: int = 256
    syscall_filter: str = "auto"
    max_file_bytes: int = DEFAULT_FILE_BYTES
    max_library_cells: int = DEFAULT_LIBRARY_CELLS
    limits: Limits = field(default_factory=Limits)
    verbose: bool = False

    def roots(self) -> dict[str, Path]:
        """Validates the directories and returns them by logical name."""
        roots: dict[str, Path] = {}
        groups = (self.read_directories, self.write_directories)
        if sum(len(group) for group in groups) > MAX_DIRECTORIES:
            raise ConfigurationError("Too many granted directories")
        for group in groups:
            for name, path in group.items():
                if not name.isidentifier() or name.startswith("_"):
                    raise ConfigurationError(
                        f"Directory name must be a plain identifier: {name!r}"
                    )
                resolved = Path(path).resolve()
                if not resolved.is_dir():
                    raise ConfigurationError(
                        f"Granted directory does not exist: {path}"
                    )
                if roots.setdefault(name, resolved) != resolved:
                    raise ConfigurationError(
                        f"Directory name {name!r} maps to two different paths"
                    )
        return roots

    def grants(self) -> Grants:
        """Builds the grants that every run of this server receives."""
        unknown = sorted(set(self.libraries) - set(available_profiles()))
        if unknown:
            raise ConfigurationError(
                f"No reviewed library profile is named {unknown[0]!r}; "
                f"available: {', '.join(available_profiles())}"
            )
        files = [
            FileGrant(name, "read", self.max_file_bytes, directory=True)
            for name in self.read_directories
        ]
        files += [
            FileGrant(name, "write", self.max_file_bytes, directory=True)
            for name in self.write_directories
        ]
        return Grants(
            libraries=tuple(self.libraries),
            files=tuple(files),
            max_library_cells=self.max_library_cells,
        )


class SandboxService:
    """Runs code for tool calls; independent of the MCP library.

    One-shot runs each get a fresh worker. Runs with ``keep_state`` share one
    session worker until ``reset_session`` is called or the worker is killed.
    Calls are serialized, because a client may issue tool calls concurrently.
    """

    def __init__(self, config: ServerConfig):
        """Starts the service and verifies that isolation works.

        Raises:
            ConfigurationError: A directory or library grant is invalid.
            IsolationError: A process-isolated worker could not be started.
        """
        self.config = config
        self._roots = config.roots()
        self.grants = config.grants()
        self._process = ProcessLimits(
            wall_seconds=config.wall_seconds,
            cpu_seconds=max(1, int(config.wall_seconds)),
            memory_bytes=config.memory_mib * MEBIBYTE,
            # A file crosses the worker pipe base64-encoded in one frame.
            max_frame_bytes=min(
                256 * MEBIBYTE, max(16 * MEBIBYTE, 2 * config.max_file_bytes)
            ),
            syscall_filter=config.syscall_filter,
        )
        self._explainer = Explainer(self.grants, config.limits)
        self._lock = threading.Lock()
        self._records: deque[dict[str, Any]] = deque(maxlen=MAX_AUDIT_RUNS)
        self._run_count = 0
        self._runner = self._new_runner()
        self._session_runner: IsolatedRunner | None = None
        self._session: IsolatedSession | None = None
        self._session_host: DirectoryHost | None = None
        try:
            probe = self._runner.run(_PROBE, self.grants, self._host())
        except BaseException:
            self.close()
            raise
        if probe["status"] != "ok" or probe["value"] != 2:
            self.close()
            raise IsolationError(
                f"Isolation self-check failed: {probe['error']}"
            )
        self.controls: dict[str, Any] = probe["isolation"]["controls"]

    def _new_runner(self) -> IsolatedRunner:
        return IsolatedRunner(
            self.config.limits, self._process, preload=self.config.libraries
        )

    def _host(self) -> DirectoryHost:
        return DirectoryHost(self.grants, self._roots)

    def run_python(self, code: str, keep_state: bool = False) -> dict[str, Any]:
        """Runs one program and returns a compact, bounded result record."""
        if type(code) is not str:
            return _shape(
                {"status": "program_error", "error": "code must be text"}
            )
        with self._lock:
            started = time.monotonic()
            audit_start = 0
            host: DirectoryHost | None = None
            try:
                if keep_state:
                    if self._session_host is not None:
                        audit_start = len(self._session_host.audit)
                    result, host = self._run_in_session(code)
                else:
                    host = self._host()
                    result = self._runner.run(code, self.grants, host)
            except IsolationError as error:
                result = {
                    "status": "infrastructure_error",
                    "error": str(error)[:300],
                }
            elapsed_ms = round((time.monotonic() - started) * 1000, 1)
            audit = [] if host is None else host.audit[audit_start:]
            written = sorted(
                {
                    entry["name"]
                    for entry in audit
                    if entry["kind"] == "write"
                    and entry["decision"] == "allowed"
                }
            )
            verdict = self._explainer.explain(code, result)
            self._run_count += 1
            self._records.append(
                _audit_record(
                    self._run_count,
                    code,
                    keep_state,
                    result,
                    verdict,
                    audit,
                    elapsed_ms,
                )
            )
            shaped = _shape(result, written, self._run_count)
            if self.config.verbose and verdict["outcome"] != "allowed":
                shaped["explanation"] = _explanation(verdict)
                if verdict["hint"]:
                    shaped["hint"] = verdict["hint"]
            return shaped

    def _run_in_session(
        self, code: str
    ) -> tuple[dict[str, Any], DirectoryHost]:
        if self._session is None or self._session.exit is not None:
            if self._session_runner is None:
                self._session_runner = self._new_runner()
            self._session_host = self._host()
            self._session = self._session_runner.session(
                self.grants, self._session_host
            )
        return self._session.run(code), self._session_host

    def reset_session(self) -> dict[str, Any]:
        """Ends the session worker; the next ``keep_state`` run starts fresh."""
        with self._lock:
            had_session = (
                self._session is not None and self._session.exit is None
            )
            if had_session:
                self._session.close()
            self._session = None
            return {"status": "ok", "session_discarded": had_session}

    def audit_log(self, run_id: int = 0) -> dict[str, Any]:
        """Returns the full record of one recent run.

        Args:
            run_id: The ``run_id`` of a ``run_python`` result; 0 means the
                most recent run.

        Returns:
            The submitted code, the outcome, the verbose explanation, the
            interpreter's decision trace, the host's file audit, and the
            worker's isolation report; or an ``error`` if the run is unknown.
        """
        with self._lock:
            if type(run_id) is not int or run_id < 0:
                return {"error": "run_id must be a non-negative integer"}
            if not self._records:
                return {"error": "No run has been recorded yet"}
            if run_id == 0:
                return self._records[-1]
            for record in self._records:
                if record["run_id"] == run_id:
                    return record
            return {
                "error": f"Run {run_id} is not among the last "
                f"{MAX_AUDIT_RUNS} runs"
            }

    def info(self) -> dict[str, Any]:
        """Describes what code may use and which controls are active."""
        return {
            "description": describe_subset(self.grants, self.config.limits),
            "readable_directories": sorted(self.config.read_directories),
            "writable_directories": sorted(self.config.write_directories),
            "libraries": list(self.config.libraries),
            "wall_seconds": self.config.wall_seconds,
            "memory_mib": self.config.memory_mib,
            "max_steps": self.config.limits.max_steps,
            "active_controls": self.controls,
            "verbose": self.config.verbose,
            "rules": [rule.to_json() for rule in RULES],
            "state": "Pass keep_state=true to keep variables between runs.",
        }

    def close(self) -> None:
        """Stops every worker and zygote owned by the service."""
        for runner in (
            getattr(self, "_runner", None),
            getattr(self, "_session_runner", None),
        ):
            if runner is not None:
                runner.close()


def _shape(
    result: dict[str, Any],
    files_written: list[str] | None = None,
    run_id: int | None = None,
) -> dict[str, Any]:
    """Reduces a run record to what a model needs, plus a rewrite hint."""
    status = result.get("status")
    shaped = {
        "status": status,
        "value": result.get("value"),
        "stdout": result.get("stdout", ""),
        "error": result.get("error"),
    }
    if run_id is not None:
        shaped["run_id"] = run_id
    if files_written:
        shaped["files_written"] = files_written
    hint = _HINTS.get(status)
    if hint is not None:
        shaped["hint"] = hint
    isolation = result.get("isolation")
    if isolation is not None and isolation.get("outcome") != "completed":
        shaped["worker_outcome"] = isolation.get("outcome")
    return shaped


def _explanation(verdict: dict[str, Any]) -> dict[str, Any]:
    """Returns the part of a verbose explanation that a model can act on."""
    return {
        "decision": verdict["outcome"],
        "rule": verdict["rule"]["title"],
        "rule_id": verdict["rule"]["id"],
        "stage": verdict["stage_title"],
        "summary": verdict["summary"],
        "caught": [
            {
                "line": finding["line"],
                "code": finding["source"],
                "reason": finding["reason"],
            }
            for finding in verdict["findings"][:MAX_CAUGHT]
        ],
    }


def _clip(text: str) -> str:
    if len(text) <= MAX_AUDIT_TEXT:
        return text
    omitted = len(text) - MAX_AUDIT_TEXT
    return text[:MAX_AUDIT_TEXT] + f"\n[{omitted} more characters]"


def _audit_record(
    run_id: int,
    code: str,
    keep_state: bool,
    result: dict[str, Any],
    verdict: dict[str, Any],
    audit: list[dict[str, Any]],
    elapsed_ms: float,
) -> dict[str, Any]:
    """Builds the bounded record that ``audit_log`` returns for one run."""
    events = result.get("events") or []
    isolation = result.get("isolation") or {}
    exit_report = isolation.get("exit") or {}
    value = result.get("value")
    return {
        "run_id": run_id,
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "keep_state": keep_state,
        "code": _clip(code),
        "status": result.get("status"),
        "value": None if value is None else _clip(repr(value)),
        "stdout": _clip(str(result.get("stdout") or "")),
        "error": result.get("error"),
        "steps": result.get("steps"),
        "interpreter_ms": result.get("elapsed_ms"),
        "total_ms": elapsed_ms,
        "verdict": verdict,
        "events": events[-MAX_AUDIT_EVENTS:],
        "events_omitted": max(0, len(events) - MAX_AUDIT_EVENTS),
        "host_audit": [
            {
                "kind": entry["kind"],
                "name": entry["name"],
                "decision": entry["decision"],
                "reason": entry["reason"],
                "detail": entry.get("detail"),
            }
            for entry in audit
        ],
        "isolation": {
            "mode": isolation.get("mode"),
            "outcome": isolation.get("outcome"),
            "controls": isolation.get("controls") or {},
            "spawn_ms": isolation.get("spawn_ms"),
            "wall_ms": isolation.get("wall_ms"),
            "max_rss_kib": exit_report.get("max_rss_kib"),
            "signal": exit_report.get("signal"),
        },
    }


def tool_description(config: ServerConfig) -> str:
    """Returns the short description shown to the model for ``run_python``."""
    parts = [
        "Run Python in a restricted, process-isolated sandbox and return JSON "
        "with status, value (the last expression), stdout, and error.",
        "Supported: ordinary functions, loops, comprehensions, f-strings, "
        "exceptions, and reviewed members of math, re, collections, "
        "itertools, heapq, functools, random, hashlib, and typing.",
        "Not supported: classes, network access, subprocesses, and any "
        "import that was not granted.",
    ]
    if config.libraries:
        parts.append(
            "Granted libraries (reviewed subset): "
            + ", ".join(config.libraries)
            + "."
        )
    if config.read_directories:
        parts.append(
            "Readable files: use relative names under "
            + ", ".join(f"{name}/" for name in sorted(config.read_directories))
            + "."
        )
    if config.write_directories:
        parts.append(
            "Writable files: use relative names under "
            + ", ".join(f"{name}/" for name in sorted(config.write_directories))
            + "."
        )
    parts.append(
        "Set keep_state=true to keep variables between calls. If a run is "
        "rejected, read the reason, call sandbox_info if needed, and rewrite "
        "the code."
    )
    return " ".join(parts)


def build_server(service: SandboxService) -> Any:
    """Creates the MCP server object and registers the tools."""
    try:
        from mcp.server.mcpserver import MCPServer as Server
    except ImportError:  # The 1.x SDK names the same class FastMCP.
        from mcp.server.fastmcp import FastMCP as Server
    import anyio

    server = Server(
        SERVER_NAME,
        instructions=(
            "Runs Python in a least-privilege sandbox. Capabilities are fixed "
            "by the operator. Call sandbox_info before writing longer code."
        ),
    )

    async def run_python(code: str, keep_state: bool = False) -> str:
        result = await anyio.to_thread.run_sync(
            service.run_python, code, keep_state
        )
        return json.dumps(result, ensure_ascii=False)

    async def sandbox_info() -> str:
        return json.dumps(service.info(), ensure_ascii=False)

    async def reset_session() -> str:
        result = await anyio.to_thread.run_sync(service.reset_session)
        return json.dumps(result)

    async def audit_log(run_id: int = 0) -> str:
        return json.dumps(service.audit_log(run_id), ensure_ascii=False)

    server.add_tool(
        run_python,
        name="run_python",
        description=tool_description(service.config),
    )
    server.add_tool(
        sandbox_info,
        name="sandbox_info",
        description=(
            "Describe the sandbox: supported language, builtins, modules, "
            "granted libraries and directories, limits, and active controls."
        ),
    )
    server.add_tool(
        reset_session,
        name="reset_session",
        description="Discard variables kept by run_python(keep_state=true).",
    )
    server.add_tool(
        audit_log,
        name="audit_log",
        description=(
            "For operators: return the full record of a recent run by its "
            "run_id (0 means the latest): the code, the rule and stage that "
            "decided the outcome, the decision trace, file access, and the "
            "isolation controls. Not needed to write or fix code."
        ),
    )
    return server


def _directory(argument: str) -> tuple[str, Path]:
    name, separator, path = argument.partition("=")
    if not separator or not name or not path:
        raise argparse.ArgumentTypeError("expected NAME=PATH")
    return name, Path(path)


def add_policy_arguments(parser: argparse.ArgumentParser) -> None:
    """Adds the options that fix what a run may reach and how much it may use.

    Every command that runs programs under an operator's policy takes the
    same options, so a policy written for one works for the others.
    """
    parser.add_argument("--library", action="append", default=[])
    parser.add_argument(
        "--read-dir", action="append", type=_directory, default=[]
    )
    parser.add_argument(
        "--write-dir", action="append", type=_directory, default=[]
    )
    parser.add_argument("--wall-seconds", type=float, default=10.0)
    parser.add_argument("--memory-mib", type=int, default=256)
    parser.add_argument(
        "--syscall-filter", choices=["auto", "required", "off"], default="auto"
    )
    parser.add_argument("--max-file-mib", type=int, default=16)
    parser.add_argument("--max-output-chars", type=int, default=16_384)
    parser.add_argument(
        "--max-library-cells", type=int, default=DEFAULT_LIBRARY_CELLS
    )
    parser.add_argument(
        "--limits",
        choices=["strict", "data"],
        default="strict",
        help="'data' raises the string, collection, and step bounds for "
        "programs that process documents and tables",
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        help="interpreter steps for one run; overrides the --limits value",
    )
    parser.add_argument(
        "--max-collection-items",
        type=int,
        help="largest list, dictionary, or set; overrides the --limits value",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="explain a refused run: the rule, the stage, and the code that "
        "was caught",
    )


def config_from_arguments(arguments: argparse.Namespace) -> ServerConfig:
    """Builds the configuration from parsed policy options."""
    limits = Limits(max_output_chars=arguments.max_output_chars)
    if arguments.limits == "data":
        limits = replace(
            Limits.for_data_work(),
            max_output_chars=max(arguments.max_output_chars, 16_384),
        )
    overrides = {
        name: value
        for name, value in (
            ("max_steps", arguments.max_steps),
            ("max_collection_items", arguments.max_collection_items),
        )
        if value is not None
    }
    if overrides:
        limits = replace(limits, **overrides)
    return ServerConfig(
        libraries=tuple(arguments.library),
        read_directories=dict(arguments.read_dir),
        write_directories=dict(arguments.write_dir),
        wall_seconds=arguments.wall_seconds,
        memory_mib=arguments.memory_mib,
        syscall_filter=arguments.syscall_filter,
        max_file_bytes=arguments.max_file_mib * MEBIBYTE,
        max_library_cells=arguments.max_library_cells,
        limits=limits,
        verbose=arguments.verbose,
    )


def parse_config(argv: list[str] | None = None) -> ServerConfig:
    """Builds the server configuration from command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    add_policy_arguments(parser)
    return config_from_arguments(parser.parse_args(argv))


def main(argv: list[str] | None = None) -> int:
    """Starts the server on standard input and output."""
    if sys.platform == "win32":
        print("Process isolation needs a POSIX system.", file=sys.stderr)
        return 2
    try:
        service = SandboxService(parse_config(argv))
    except (ConfigurationError, IsolationError, ValueError) as error:
        # Standard output carries the protocol, so diagnostics go to stderr.
        print(f"Cannot start the sandbox server: {error}", file=sys.stderr)
        return 2
    try:
        build_server(service).run(transport="stdio")
    finally:
        service.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
