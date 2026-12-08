"""Provider-neutral types for one model conversation.

A provider keeps the conversation in its own wire format, because each API
requires its replies (tool calls, thinking blocks) to be sent back unchanged.
The agent loop sees only the types defined here.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class ToolSpec:
    """One tool the model may call.

    Attributes:
        name: The identifier the model uses.
        description: What the tool does and when to call it.
        parameters: A JSON Schema object for the arguments.
    """

    name: str
    description: str
    parameters: dict[str, Any]


@dataclass(frozen=True)
class ToolCall:
    """One call the model asked for.

    Attributes:
        id: The provider's identifier; a result must quote it.
        name: The requested tool.
        arguments: The parsed arguments.
        error: Why the arguments could not be parsed, if they could not.
    """

    id: str
    name: str
    arguments: dict[str, Any]
    error: str | None = None


@dataclass(frozen=True)
class ToolResult:
    """The answer to one tool call, as text for the model."""

    call_id: str
    name: str
    content: str
    is_error: bool = False


@dataclass(frozen=True)
class ModelTurn:
    """One reply of the model.

    Attributes:
        text: The visible text of the reply.
        tool_calls: The calls to run before asking the model again.
        stop: ``end``, ``tools``, ``length`` (the output cap cut the reply
            short), or ``refusal`` (the model or its provider declined).
        refusal: The provider's explanation of a refusal, if any.
        model: The model that produced the reply.
        usage: Token counts as the provider reports them.
    """

    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    stop: str = "end"
    refusal: str | None = None
    model: str = ""
    usage: dict[str, int] = field(default_factory=dict)


class ProviderError(Exception):
    """A model request failed.

    Attributes:
        kind: ``config``, ``auth``, ``not_found``, ``rate_limit``,
            ``bad_request``, ``timeout``, ``connection``, ``server``, or
            ``busy``.
        message: An explanation that is safe to show. It never contains a
            key.
    """

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind
        self.message = message[:600]


class ChatSession(Protocol):
    """One conversation with a model. History is append-only."""

    def add_user(self, text: str) -> None:
        """Appends a user message."""

    def add_tool_results(self, results: Sequence[ToolResult]) -> None:
        """Appends the results of every call of the last reply."""

    async def complete(self) -> ModelTurn:
        """Asks the model for its next reply and appends it."""

    async def close(self) -> None:
        """Releases the connection."""
