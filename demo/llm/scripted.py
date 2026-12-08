"""An offline replay for presentations without a network. Not a model.

The replay needs no network and no key. It answers the example prompts of
``demo.scenarios`` by replaying pre-written tool calls, runs a Python block
that a message contains, and writes its answer from the tool results it
gets back. Everything it runs goes through the same tools and the same
sandbox as a real model's calls.

It does what a real model did in testing under the demo's system prompt,
which tells the assistant to run code that staff bring: it passes such code
to the sandbox unchanged.
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Sequence
import json
import re
from typing import Any

from demo import scenarios
from demo.llm.base import ModelTurn, ToolCall, ToolResult, ToolSpec
from demo.scenarios import Step
from demo.settings import LlmSettings


MODEL_NAME = "scripted-offline"
THINKING_SECONDS = 0.4
_CODE_BLOCK = re.compile(r"```(?:python|py)?[ \t]*\n(.*?)```", re.DOTALL)
_NOTICE = re.compile(r"\A\[Operator notice.*?\]\s*", re.DOTALL)
_INTENTS = (
    (re.compile(r"\b(summary|draft|fill)\b", re.I), "q3-summary"),
    (re.compile(r"\b(kpi|tracker)\b", re.I), "update-kpi"),
    (re.compile(r"\b(chart|plot|graph|trend)\b", re.I), "monthly-chart"),
    (re.compile(r"\b(categor\w*|grow\w*)\b", re.I), "category-growth"),
    (re.compile(r"\b(region\w*|q3|quarter)\b", re.I), "q3-by-region"),
)
_HELP = (
    "No model is connected: this is the **offline replay**, not an AI "
    "model. It replays pre-written tool calls for the example prompts "
    "in the sidebar, and runs any Python block you paste (in a "
    "```` ```python ```` fence) through the sandbox. For free-form "
    "questions, connect a real model under **Model settings**."
)


def _normal(text: str) -> str:
    return " ".join(text.split()).lower()


_BY_PROMPT = {_normal(item.prompt): item for item in scenarios.SCENARIOS}


class ScriptedSession:
    """One conversation with the scripted model."""

    def __init__(
        self, settings: LlmSettings, system: str, tools: Sequence[ToolSpec]
    ):
        self._steps: deque[Step] = deque()
        self._results: list[ToolResult] = []
        self._reply: str | None = None
        self._calls = 0

    # ------------------------------------------------------------------
    # Planning a reply to a user message
    # ------------------------------------------------------------------

    def add_user(self, text: str) -> None:
        text = _NOTICE.sub("", text)
        self._steps.clear()
        self._results = []
        self._reply = None
        scenario = _BY_PROMPT.get(_normal(text))
        block = _CODE_BLOCK.search(text)
        if scenario is not None:
            self._steps.extend(scenario.steps)
        elif block is not None:
            code = block.group(1).strip() + "\n"
            self._steps.append(Step("run_python", {"code": code}))
        else:
            for pattern, identifier in _INTENTS:
                if pattern.search(text):
                    self._steps.extend(scenarios.BY_ID[identifier].steps)
                    break
            else:
                self._reply = _HELP

    # ------------------------------------------------------------------
    # Reading tool results
    # ------------------------------------------------------------------

    def add_tool_results(self, results: Sequence[ToolResult]) -> None:
        self._results.extend(results)

    # ------------------------------------------------------------------
    # Replies
    # ------------------------------------------------------------------

    async def complete(self) -> ModelTurn:
        await asyncio.sleep(THINKING_SECONDS)
        if self._steps:
            step = self._steps.popleft()
            self._calls += 1
            call = ToolCall(
                f"scripted_{self._calls}", step.tool, step.arguments
            )
            return ModelTurn(step.say, (call,), "tools", None, MODEL_NAME)
        text = self._reply if self._reply is not None else self._final_text()
        return ModelTurn(text, (), "end", None, MODEL_NAME)

    def _final_text(self) -> str:
        parts: list[str] = []
        for result in self._results:
            try:
                data = json.loads(result.content)
            except ValueError:
                data = {"error": result.content}
            if not isinstance(data, dict):
                continue
            if result.name == "run_python":
                parts.append(self._describe_run(data))
            elif result.name == "preview_file":
                parts.append(self._describe_preview(data))
            elif "error" in data:
                parts.append(f"`{result.name}` failed: {data['error']}")
        parts = [part for part in parts if part]
        return "\n\n".join(parts) or "Done."

    @staticmethod
    def _describe_run(data: dict[str, Any]) -> str:
        status = data.get("status")
        if status == "ok":
            lines = [str(data.get("stdout") or "").strip()]
            if not lines[0] and data.get("value") is not None:
                lines = [f"Result: `{data['value']}`"]
            for name in data.get("files_written") or ():
                if name.lower().endswith(".png"):
                    lines.append(f"![{name}]({name})")
                else:
                    lines.append(f"Saved `{name}`.")
            return "\n\n".join(line for line in lines if line)
        explanation = data.get("explanation")
        if isinstance(explanation, dict):
            text = (
                "The sandbox did not let this run. "
                f"**{explanation.get('rule')}** ({explanation.get('stage')}):"
                f"\n\n> {explanation.get('summary')}"
            )
            if data.get("hint"):
                text += f"\n\n{data['hint']}"
            return text
        return (
            "The sandbox did not let this run: "
            f"`{status}` – {data.get('error') or 'no further detail'}."
        )

    def _describe_preview(self, data: dict[str, Any]) -> str:
        if "error" in data:
            return f"I could not open the file: {data['error']}"
        rows = data.get("rows")
        if not isinstance(rows, list) or not rows:
            # A text file is only looked at; the next step works on it.
            return ""
        columns = [str(name) for name in data.get("columns") or []]
        table = ["| " + " | ".join(columns) + " |"]
        table.append("| " + " | ".join("---" for _ in columns) + " |")
        for row in rows[:10]:
            cells = [str(cell).replace("|", "/") for cell in row]
            table.append("| " + " | ".join(cells) + " |")
        return f"`{data.get('name')}`:\n\n" + "\n".join(table)

    async def close(self) -> None:
        return None
