"""The assistant: a model in a loop with tools.

One user message starts one turn. In a turn the model may call tools several
times; every call and its outcome is reported as an event, so the browser
can show what the model asked for and what the sandbox decided.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
import logging
import secrets
from typing import Any

from demo.llm import ChatSession, ProviderError, ToolResult, open_session
from demo.mcp_client import McpSandbox
from demo.prompts import policy_notice, system_prompt
from demo.settings import LlmSettings
from demo.tools import Toolbox


MAX_TOOL_ROUNDS = 8
MAX_CONVERSATIONS = 8
MAX_MESSAGE_CHARS = 20_000
_NOT_RUN = '{"error":"%s"}'
_LOG = logging.getLogger(__name__)


@dataclass
class Conversation:
    """One chat: a model session and what it was started with.

    Attributes:
        id: An unguessable identifier held by the browser.
        session: The provider's conversation.
        llm: The model settings the session was opened with.
        policy_revision: The sandbox policy the model was last told about.
        lock: Held while a turn is running.
    """

    id: str
    session: ChatSession
    llm: LlmSettings
    policy_revision: int
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class Assistant:
    """Creates conversations and runs their turns."""

    def __init__(self, sandbox: McpSandbox, toolbox: Toolbox):
        self._sandbox = sandbox
        self._toolbox = toolbox
        self._conversations: OrderedDict[str, Conversation] = OrderedDict()

    def get(self, identifier: Any) -> Conversation | None:
        """Returns a conversation by its identifier, if it still exists."""
        if type(identifier) is not str:
            return None
        return self._conversations.get(identifier)

    async def open(self, llm: LlmSettings) -> Conversation:
        """Starts a conversation with the given model settings.

        The system prompt and the tool list are fixed here for the life of
        the conversation.

        Raises:
            ProviderError: The model connection is not usable as configured,
                or every kept conversation is still answering.
        """
        await self._evict_idle(room_for=1)
        if len(self._conversations) >= MAX_CONVERSATIONS:
            raise ProviderError(
                "busy",
                f"{MAX_CONVERSATIONS} conversations are still answering. "
                "Wait for one to finish.",
            )
        prompt = system_prompt(
            self._sandbox.policy,
            str(self._sandbox.info.get("description", "")),
            llm.compact_prompt,
        )
        session = open_session(llm, prompt, self._toolbox.specs())
        conversation = Conversation(
            secrets.token_urlsafe(12), session, llm, self._sandbox.revision
        )
        self._conversations[conversation.id] = conversation
        return conversation

    async def _evict_idle(self, room_for: int) -> None:
        """Closes the oldest idle conversations until there is room.

        A conversation whose turn is running is never closed: its model
        client is still in use.
        """
        for identifier, conversation in list(self._conversations.items()):
            if len(self._conversations) + room_for <= MAX_CONVERSATIONS:
                return
            if conversation.lock.locked():
                continue
            del self._conversations[identifier]
            await conversation.session.close()

    async def close(self) -> None:
        """Ends every conversation."""
        while self._conversations:
            _, conversation = self._conversations.popitem()
            await conversation.session.close()

    async def turn(
        self, conversation: Conversation, text: str
    ) -> AsyncIterator[dict[str, Any]]:
        """Runs one turn and yields its events.

        Event types: ``notice``, ``status``, ``text``, ``tool_call``,
        ``tool_result``, ``refusal``, ``error``, and a final ``done``.
        """
        if conversation.lock.locked():
            yield {
                "type": "error",
                "kind": "busy",
                "message": "The assistant is still answering the last message.",
            }
            return
        async with conversation.lock:
            async for event in self._turn(conversation, text):
                yield event

    async def _turn(
        self, conversation: Conversation, text: str
    ) -> AsyncIterator[dict[str, Any]]:
        session = conversation.session
        message = text[:MAX_MESSAGE_CHARS]
        if conversation.policy_revision != self._sandbox.revision:
            conversation.policy_revision = self._sandbox.revision
            message = policy_notice(self._sandbox.policy) + "\n\n" + message
            yield {
                "type": "notice",
                "text": "The sandbox policy changed since the last message. "
                "The assistant was told about the new policy.",
            }
        session.add_user(message)
        usage: dict[str, int] = {}
        stats = {"runs": 0, "allowed": 0, "stopped": 0, "model_declined": False}
        model = ""
        # Calls of the current reply that have no result in the history yet.
        unanswered: dict[str, ToolResult] = {}
        try:
            for round_number in range(MAX_TOOL_ROUNDS + 1):
                yield {"type": "status", "text": "Thinking"}
                reply = await session.complete()
                model = reply.model or model
                for name, count in reply.usage.items():
                    usage[name] = usage.get(name, 0) + count
                if reply.text.strip():
                    yield {"type": "text", "text": reply.text}
                if reply.stop == "refusal":
                    stats["model_declined"] = True
                    yield {
                        "type": "refusal",
                        "text": reply.refusal or "The model declined.",
                    }
                    break
                if not reply.tool_calls:
                    if reply.stop == "length":
                        yield {
                            "type": "notice",
                            "text": "The reply was cut off by the output "
                            "limit of the model settings.",
                        }
                    break
                reason = None
                if reply.stop == "length":
                    reason = "The reply was cut off, so the call was not run."
                elif round_number == MAX_TOOL_ROUNDS:
                    reason = "The tool budget of this message is used up."
                unanswered = {
                    call.id: ToolResult(
                        call.id,
                        call.name,
                        _NOT_RUN % (reason or "The call was cancelled."),
                        True,
                    )
                    for call in reply.tool_calls
                }
                if reason is not None:
                    session.add_tool_results(list(unanswered.values()))
                    unanswered = {}
                    yield {"type": "notice", "text": reason}
                    break
                for call in reply.tool_calls:
                    yield {
                        "type": "tool_call",
                        "id": call.id,
                        "name": call.name,
                        "source": self._toolbox.source(call.name),
                        "arguments": call.arguments,
                    }
                    outcome = await self._toolbox.execute(call)
                    unanswered[call.id] = outcome.result
                    run = outcome.display.get("run")
                    if run is not None:
                        stats["runs"] += 1
                        allowed = run["verdict"]["outcome"] == "allowed"
                        stats["allowed" if allowed else "stopped"] += 1
                    yield {
                        "type": "tool_result",
                        "id": call.id,
                        **outcome.display,
                        # Exactly what the model receives, for the trajectory.
                        "result": outcome.result.content,
                        "is_error": outcome.result.is_error,
                    }
                session.add_tool_results(list(unanswered.values()))
                unanswered = {}
        except ProviderError as error:
            yield {
                "type": "error",
                "kind": error.kind,
                "message": error.message,
            }
        except Exception:  # noqa: BLE001 - reported, the server stays up.
            _LOG.exception("A turn of the assistant failed")
            yield {
                "type": "error",
                "kind": "internal",
                "message": "The assistant stopped because of an internal "
                "error. The server log has the details.",
            }
        finally:
            # A turn that ends early (an error, or the browser went away)
            # must not leave a call without a result in the history.
            if unanswered:
                session.add_tool_results(list(unanswered.values()))
        yield {"type": "done", "model": model, "usage": usage, "stats": stats}
