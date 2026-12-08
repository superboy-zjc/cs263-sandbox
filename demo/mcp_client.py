"""The demo's connection to the sandbox: an MCP client.

The demo never imports the sandbox runtime to run code. It starts the
project's MCP server (``python -m sandbox.integrations.mcp_server``) as a
child process and talks to it over the Model Context Protocol on standard
input and output, exactly as any other MCP client would.

The sandbox policy is the server's command line. The server keeps its
arguments for its whole life, so applying a new policy means starting a new
server; a tool call cannot change what the server grants.
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
import itertools
import json
import os
from pathlib import Path
import shlex
import sys
import tempfile
from typing import Any

from mcp import ClientSession, StdioServerParameters, stdio_client

from demo.settings import PolicySettings
from demo.workspace import Workspace, file_kind


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SERVER_MODULE = "sandbox.integrations.mcp_server"
START_TIMEOUT_SECONDS = 90.0
CALL_MARGIN_SECONDS = 30.0
STOP_TIMEOUT_SECONDS = 10.0
MAX_HISTORY = 200
MAX_LOG_CHARS = 600
# The only variables the server process inherits. Model keys and every other
# secret of the demo's environment stay out of the sandbox side.
_PASSED_ENVIRONMENT = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TZ")
# Tools of the server that the operator uses and the model is not offered.
OPERATOR_TOOLS = frozenset({"audit_log"})


class SandboxUnavailable(Exception):
    """The MCP server could not be started or stopped answering.

    The message is safe to show.
    """


class SandboxToolError(Exception):
    """The MCP server rejected one tool call, for example its arguments.

    The server is still healthy. The message is safe to show.
    """


@dataclass(frozen=True)
class SandboxTool:
    """One tool the MCP server offers.

    Attributes:
        name: The tool name.
        description: The server's description, written for a model.
        input_schema: The JSON Schema of the arguments.
    """

    name: str
    description: str
    input_schema: dict[str, Any]


class _Connection:
    """One running MCP server and the task that owns its session."""

    def __init__(
        self, policy: PolicySettings, arguments: list[str], revision: int
    ):
        self.policy = policy
        self.arguments = arguments
        self.revision = revision
        self.requests: asyncio.Queue = asyncio.Queue()
        self.task: asyncio.Task | None = None
        self.alive = False
        self.tools: tuple[SandboxTool, ...] = ()
        self.info: dict[str, Any] = {}
        self.server: dict[str, Any] = {}


def _field(value: Any, *names: str) -> Any:
    """Reads an attribute whose name differs between SDK versions."""
    for name in names:
        if hasattr(value, name):
            return getattr(value, name)
    return None


def _payload(result: Any) -> dict[str, Any]:
    """Returns the JSON object a tool of the server answered with."""
    text = ""
    for block in _field(result, "content") or ():
        if getattr(block, "type", None) == "text":
            text += block.text
    if _field(result, "is_error", "isError"):
        raise SandboxToolError(text.splitlines()[0][:300] if text else "error")
    try:
        data = json.loads(text)
    except ValueError:
        raise SandboxUnavailable(
            "The sandbox server returned a malformed result"
        ) from None
    if not isinstance(data, dict):
        raise SandboxUnavailable(
            "The sandbox server returned a malformed result"
        )
    return data


def _startup_failure(log: str) -> str:
    """Picks the server's own explanation out of its error output."""
    lines = [line.strip() for line in log.splitlines() if line.strip()]
    for line in lines:
        if line.startswith("Cannot start the sandbox server"):
            return line[:MAX_LOG_CHARS]
    return " ".join(lines)[-MAX_LOG_CHARS:]


class McpSandbox:
    """Runs code through the sandbox's MCP server and keeps a run history.

    Tool calls are served one at a time, in order. ``apply`` starts a server
    for the new policy before it stops the old one, so a policy that cannot
    be started leaves the old policy in force.
    """

    def __init__(
        self,
        workspace: Workspace,
        policy: PolicySettings,
        python: str = sys.executable,
    ):
        """Creates the client. Call ``start`` before any other method.

        Args:
            workspace: The files that the policy's folders refer to.
            policy: The policy to start with.
            python: The interpreter that runs the server.
        """
        self._workspace = workspace
        self._python = python
        self._initial_policy = policy
        self._connection: _Connection | None = None
        self._switch = asyncio.Lock()
        self._revisions = itertools.count(1)
        self._run_ids = itertools.count(1)
        self.history: deque[dict[str, Any]] = deque(maxlen=MAX_HISTORY)

    # ------------------------------------------------------------------
    # Server lifecycle
    # ------------------------------------------------------------------

    def _environment(self) -> dict[str, str]:
        environment = {
            name: os.environ[name]
            for name in _PASSED_ENVIRONMENT
            if name in os.environ
        }
        environment["PYTHONPATH"] = str(PROJECT_ROOT)
        # Matplotlib needs a writable place for its font cache.
        environment["MPLCONFIGDIR"] = str(
            Path(tempfile.gettempdir()) / "sandbox-demo-matplotlib"
        )
        return environment

    async def _serve(
        self, connection: _Connection, ready: asyncio.Future
    ) -> None:
        """Owns one server process from start to stop.

        The MCP session is entered and left inside this one task, which the
        SDK's transport requires.
        """
        parameters = StdioServerParameters(
            command=self._python,
            args=["-m", SERVER_MODULE, *connection.arguments],
            env=self._environment(),
            cwd=str(PROJECT_ROOT),
        )
        with tempfile.TemporaryFile("w+", encoding="utf-8") as log:
            try:
                async with stdio_client(parameters, errlog=log) as streams:
                    async with ClientSession(*streams) as session:
                        initialized = await session.initialize()
                        listed = await session.list_tools()
                        connection.tools = tuple(
                            SandboxTool(
                                tool.name,
                                tool.description or "",
                                dict(
                                    _field(tool, "input_schema", "inputSchema")
                                    or {"type": "object", "properties": {}}
                                ),
                            )
                            for tool in listed.tools
                        )
                        connection.info = _payload(
                            await session.call_tool("sandbox_info", {})
                        )
                        identity = _field(
                            initialized, "server_info", "serverInfo"
                        )
                        connection.server = {
                            "name": getattr(identity, "name", None),
                            "version": getattr(identity, "version", None),
                            "protocol": str(
                                _field(
                                    initialized,
                                    "protocol_version",
                                    "protocolVersion",
                                )
                            ),
                            "transport": "stdio",
                        }
                        connection.alive = True
                        ready.set_result(None)
                        await self._answer_requests(connection, session)
            except asyncio.CancelledError:
                raise
            except Exception as error:  # The transport or the server failed.
                if not ready.done():
                    log.seek(0)
                    ready.set_exception(
                        SandboxUnavailable(
                            _startup_failure(log.read())
                            or f"The sandbox server did not start "
                            f"({type(error).__name__})"
                        )
                    )
            finally:
                connection.alive = False
                if not ready.done():
                    ready.set_exception(
                        SandboxUnavailable(
                            "The sandbox server stopped at start"
                        )
                    )
                while not connection.requests.empty():
                    pending = connection.requests.get_nowait()
                    if pending is not None and not pending[2].done():
                        pending[2].set_exception(
                            SandboxUnavailable("The sandbox server stopped")
                        )

    async def _answer_requests(
        self, connection: _Connection, session: ClientSession
    ) -> None:
        timeout = connection.policy.wall_seconds + CALL_MARGIN_SECONDS
        while True:
            request = await connection.requests.get()
            if request is None:
                return
            name, arguments, answer = request
            if answer.done():
                continue
            try:
                result = await asyncio.wait_for(
                    session.call_tool(name, arguments), timeout
                )
                answer.set_result(_payload(result))
            except (SandboxToolError, SandboxUnavailable) as error:
                answer.set_exception(error)
            except Exception as error:
                # A lost or silent server cannot be trusted with later calls.
                if not answer.done():
                    answer.set_exception(
                        SandboxUnavailable(
                            "The sandbox server did not answer "
                            f"({type(error).__name__})"
                        )
                    )
                raise

    async def _launch(self, policy: PolicySettings) -> _Connection:
        connection = _Connection(
            policy,
            policy.server_arguments(self._workspace.roots()),
            next(self._revisions),
        )
        ready: asyncio.Future = asyncio.get_running_loop().create_future()
        connection.task = asyncio.create_task(self._serve(connection, ready))
        try:
            await asyncio.wait_for(asyncio.shield(ready), START_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            connection.task.cancel()
            raise SandboxUnavailable(
                "The sandbox server did not start in time"
            ) from None
        return connection

    @staticmethod
    async def _retire(connection: _Connection | None) -> None:
        """Lets a server finish its queued calls and stops it."""
        if connection is None or connection.task is None:
            return
        connection.requests.put_nowait(None)
        try:
            await asyncio.wait_for(connection.task, STOP_TIMEOUT_SECONDS)
        except (asyncio.TimeoutError, asyncio.CancelledError, Exception):
            connection.task.cancel()

    async def start(self) -> None:
        """Starts the server with the initial policy.

        Raises:
            SandboxUnavailable: The server could not be started.
        """
        async with self._switch:
            if self._connection is None:
                self._connection = await self._launch(self._initial_policy)

    async def apply(self, policy: PolicySettings) -> int:
        """Puts a new policy in force by starting a server for it.

        Returns:
            The revision number of the new policy.

        Raises:
            SandboxUnavailable: The server refused the policy. The previous
                policy stays in force.
        """
        async with self._switch:
            replacement = await self._launch(policy)
            previous, self._connection = self._connection, replacement
            await self._retire(previous)
            return replacement.revision

    async def close(self) -> None:
        """Stops the server."""
        async with self._switch:
            connection, self._connection = self._connection, None
            await self._retire(connection)

    async def _current(self) -> _Connection:
        """Returns a live connection, restarting a server that died."""
        connection = self._connection
        if connection is None:
            raise SandboxUnavailable("The sandbox server is not running")
        if connection.alive:
            return connection
        async with self._switch:
            if self._connection is connection:
                self._connection = await self._launch(connection.policy)
            return self._connection

    # ------------------------------------------------------------------
    # What the server reports about itself
    # ------------------------------------------------------------------

    def _require(self) -> _Connection:
        if self._connection is None:
            raise SandboxUnavailable("The sandbox server is not running")
        return self._connection

    @property
    def policy(self) -> PolicySettings:
        """The policy the running server was started with."""
        return self._require().policy

    @property
    def revision(self) -> int:
        """A number that grows each time a server is started."""
        return self._require().revision

    @property
    def tools(self) -> tuple[SandboxTool, ...]:
        """The tools the server offers to a model."""
        return tuple(
            tool
            for tool in self._require().tools
            if tool.name not in OPERATOR_TOOLS
        )

    @property
    def info(self) -> dict[str, Any]:
        """The server's ``sandbox_info`` answer at start."""
        return self._require().info

    def status(self) -> dict[str, Any]:
        """Describes the connection and counts the recorded runs."""
        connection = self._require()
        outcomes: dict[str, int] = {}
        for run in self.history:
            outcome = run["verdict"]["outcome"]
            outcomes[outcome] = outcomes.get(outcome, 0) + 1
        return {
            "connected": connection.alive,
            "server": connection.server,
            "tools": [tool.name for tool in connection.tools],
            "command": shlex.join(
                ["python", "-m", SERVER_MODULE, *connection.arguments]
            ),
            "revision": connection.revision,
            "controls": connection.info.get("active_controls", {}),
            "platform": sys.platform,
            "runs": len(self.history),
            "outcomes": outcomes,
        }

    # ------------------------------------------------------------------
    # Tool calls
    # ------------------------------------------------------------------

    async def call(
        self, name: str, arguments: dict[str, Any]
    ) -> dict[str, Any]:
        """Calls one tool of the server and returns its JSON answer.

        Raises:
            SandboxToolError: The server rejected this call.
            SandboxUnavailable: The server did not answer.
        """
        connection = await self._current()
        answer: asyncio.Future = asyncio.get_running_loop().create_future()
        connection.requests.put_nowait((name, arguments, answer))
        return await answer

    async def run_python(
        self, arguments: dict[str, Any], origin: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Runs code through the server's ``run_python`` tool.

        Args:
            arguments: The tool arguments as the caller gave them. They are
                not trusted; the server validates them.
            origin: Who asked for the run: ``assistant`` or ``console``.

        Returns:
            The tool's answer, and the record of the run for display: the
            server's audit record plus the answer's explanation.
        """
        connection = await self._current()
        try:
            result = await self.call("run_python", arguments)
        except SandboxToolError as error:
            result = {"status": "program_error", "error": str(error)}
        record: dict[str, Any] = {}
        if isinstance(result.get("run_id"), int):
            try:
                record = await self.call(
                    "audit_log", {"run_id": result["run_id"]}
                )
            except (SandboxToolError, SandboxUnavailable):
                record = {}
        if "verdict" not in record:
            # No audit record: the server refused the arguments themselves.
            record = {
                "code": str(arguments.get("code", ""))[:2000],
                "status": result.get("status"),
                "error": result.get("error"),
                "stdout": "",
                "verdict": {
                    "outcome": "failed",
                    "stage_title": "Tool call",
                    "rule": {"id": "program-error", "title": "Tool call"},
                    "reason": str(result.get("error") or ""),
                    "summary": str(result.get("error") or "The call failed."),
                    "findings": [],
                    "hint": "",
                },
                "events": [],
                "host_audit": [],
                "isolation": {},
            }
        record = dict(record)
        record["id"] = next(self._run_ids)
        record["origin"] = origin
        record["policy_revision"] = connection.revision
        record["verbose"] = connection.policy.verbose
        record["files_written"] = [
            {"name": name, "kind": file_kind(name)}
            for name in result.get("files_written") or ()
        ]
        self.history.append(record)
        return result, record
