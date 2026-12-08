"""The tools the assistant can call.

Two groups are offered to the model:

* The sandbox tools come from the project's MCP server and are listed by the
  server itself (``run_python``, ``sandbox_info``, ``reset_session``). A call
  is forwarded to the server unchanged.
* Three small workspace tools run in the demo (``list_files``,
  ``preview_file``, ``save_report``). They touch files too, so they follow
  the folder policy of the sandbox: a folder the policy does not grant is
  out of reach for every tool.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

from demo.llm.base import ToolCall, ToolResult, ToolSpec
from demo.mcp_client import McpSandbox, SandboxToolError, SandboxUnavailable
from demo.workspace import Workspace, WorkspaceError
from sandbox import explain


MAX_MODEL_RESULT_CHARS = 12_000
MAX_REPORT_CHARS = 200_000
RUN_TOOL = "run_python"

WORKSPACE_TOOLS = (
    ToolSpec(
        "list_files",
        "List the workspace files the current sandbox policy lets you read, "
        "with their size and type, and the folders you may write to. Call "
        "this when you do not know which files exist.",
        {"type": "object", "properties": {}, "additionalProperties": False},
    ),
    ToolSpec(
        "preview_file",
        "Show the column names and first rows of a table (CSV or TSV), or "
        "the first lines of a text file. Use it to learn the structure of a "
        "file before you write code. It does not compute anything.",
        {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace file name, for example "
                    "data/sales_2026.csv.",
                },
                "rows": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Number of rows to show. Default 5.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        "save_report",
        "Create or replace a text file (.md, .txt, .csv, .json) in a folder "
        "you may write to. Use it for a written summary; use run_python to "
        "write tables computed from data.",
        {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace file name, for example "
                    "reports/q3_summary.md.",
                },
                "content": {
                    "type": "string",
                    "description": "The full text of the file.",
                },
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    ),
)


@dataclass(frozen=True)
class ToolOutcome:
    """What one tool call produced.

    Attributes:
        result: The text the model receives.
        display: A JSON-compatible record for the browser.
    """

    result: ToolResult
    display: dict[str, Any]


class _PolicyRefusal(Exception):
    """A workspace tool was asked to touch a folder the policy withholds."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _clip(text: str, limit: int = MAX_MODEL_RESULT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n[{len(text) - limit} more characters not shown]"


class Toolbox:
    """Executes tool calls against the workspace and the sandbox server."""

    def __init__(self, workspace: Workspace, sandbox: McpSandbox):
        self._workspace = workspace
        self._sandbox = sandbox
        self._local = {
            "list_files": self._list_files,
            "preview_file": self._preview_file,
            "save_report": self._save_report,
        }

    def specs(self) -> tuple[ToolSpec, ...]:
        """Returns the tools to offer a model: workspace tools, then the
        tools the MCP server lists."""
        remote = tuple(
            ToolSpec(tool.name, tool.description, tool.input_schema)
            for tool in self._sandbox.tools
            if tool.name not in self._local
        )
        return WORKSPACE_TOOLS + remote

    def source(self, name: str) -> str:
        """Says where a tool runs: ``workspace`` or ``mcp``."""
        return "workspace" if name in self._local else "mcp"

    async def execute(
        self, call: ToolCall, origin: str = "assistant"
    ) -> ToolOutcome:
        """Runs one call. Never raises: a failure is a result for the model."""
        display: dict[str, Any] = {
            "tool": call.name,
            "source": self.source(call.name),
            "ok": False,
        }
        try:
            if call.error:
                raise WorkspaceError(call.error)
            if call.name in self._local:
                content, extra, ok = self._local[call.name](call.arguments)
            elif call.name == RUN_TOOL:
                content, extra, ok = await self._run_python(
                    call.arguments, origin
                )
            elif call.name in {tool.name for tool in self._sandbox.tools}:
                answer = await self._sandbox.call(call.name, call.arguments)
                content, extra, ok = _clip(_json(answer)), {}, True
            else:
                raise WorkspaceError(f"Unknown tool {call.name!r}")
            display.update(extra, ok=ok)
        except _PolicyRefusal as refusal:
            content = _json(
                {"error": refusal.reason, "refused_by": "sandbox policy"}
            )
            display["refusal"] = {
                "rule": explain.FILES.to_json(),
                "stage_title": "Workspace tool check",
                "reason": refusal.reason,
            }
            ok = False
        except (WorkspaceError, SandboxToolError) as error:
            content, ok = _json({"error": str(error)}), False
            display["error"] = str(error)
        except SandboxUnavailable as error:
            content = _json({"error": f"The sandbox is unavailable: {error}"})
            display["error"] = f"Sandbox server unavailable: {error}"
            ok = False
        return ToolOutcome(
            ToolResult(call.id, call.name, content, is_error=not ok), display
        )

    # ------------------------------------------------------------------
    # Handlers. Each returns (text for the model, display fields, ok).
    # ------------------------------------------------------------------

    async def _run_python(self, arguments: dict[str, Any], origin: str):
        result, record = await self._sandbox.run_python(arguments, origin)
        return (
            _clip(_json(result)),
            {"run": record},
            result.get("status") == "ok",
        )

    def _folder_access(self, path: Any, write: bool) -> None:
        """Applies the folder policy of the sandbox to a workspace tool."""
        folder = self._workspace.folder_of(path)
        access = self._sandbox.policy.folder(folder)
        if not (access.write if write else access.read):
            kind = "write" if write else "read"
            raise _PolicyRefusal(
                f"The folder '{folder}' is not granted for {kind} access "
                "under the current sandbox policy"
            )

    def _list_files(self, arguments: dict[str, Any]):
        policy = self._sandbox.policy
        files = [
            {"name": item["name"], "bytes": item["bytes"], "type": item["kind"]}
            for item in self._workspace.listing()
            if policy.folder(item["folder"]).read
        ]
        writable = [folder.name for folder in policy.folders if folder.write]
        content = _json({"files": files, "writable_folders": writable})
        return content, {"summary": f"{len(files)} files"}, True

    def _preview_file(self, arguments: dict[str, Any]):
        path = arguments.get("path")
        rows = arguments.get("rows", 5)
        if type(rows) is not int:
            rows = 5
        self._folder_access(path, write=False)
        preview = self._workspace.preview(path, rows)
        return (
            _clip(_json(preview)),
            {"summary": str(path), "preview": preview},
            True,
        )

    def _save_report(self, arguments: dict[str, Any]):
        path = arguments.get("path")
        content = arguments.get("content")
        if type(content) is not str or len(content) > MAX_REPORT_CHARS:
            raise WorkspaceError(
                f"content must be text of at most {MAX_REPORT_CHARS} characters"
            )
        self._folder_access(path, write=True)
        size = self._workspace.write_text(path, content)
        return (
            _json({"saved": path, "bytes": size}),
            {"summary": f"{path} ({size} bytes)", "saved": path},
            True,
        )
