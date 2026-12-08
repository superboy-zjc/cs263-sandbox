"""Any server that implements the OpenAI chat-completions API.

This covers OpenAI itself and the many servers that copy its interface
(Ollama, vLLM, LM Studio, OpenRouter, and others), through the official
``openai`` SDK.
"""

from __future__ import annotations

from collections.abc import Sequence
import json
import os
from typing import Any
from urllib.parse import urlsplit

import openai

from demo.llm.base import (
    ModelTurn,
    ProviderError,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from demo.settings import LlmSettings


OFFICIAL_HOST = "api.openai.com"
NO_KEY = "not-needed"


def _problem(error: Exception) -> ProviderError:
    """Maps an SDK error to a message for the operator."""
    if isinstance(error, openai.AuthenticationError):
        return ProviderError("auth", "The server rejected the API key.")
    if isinstance(error, openai.PermissionDeniedError):
        return ProviderError(
            "auth", "This key is not allowed to use the requested model."
        )
    if isinstance(error, openai.NotFoundError):
        return ProviderError(
            "not_found", "The server does not know this model or address."
        )
    if isinstance(error, openai.RateLimitError):
        return ProviderError(
            "rate_limit",
            "The server is rate limiting this key. Try again soon.",
        )
    if isinstance(error, openai.BadRequestError):
        return ProviderError(
            "bad_request", f"Request rejected: {error.message}"
        )
    if isinstance(error, openai.APIStatusError):
        return ProviderError(
            "server", f"The server returned HTTP {error.status_code}."
        )
    if isinstance(error, openai.APITimeoutError):
        return ProviderError("timeout", "The model did not answer in time.")
    if isinstance(error, openai.APIConnectionError):
        return ProviderError(
            "connection", "Could not reach the model server at this address."
        )
    return ProviderError("config", f"OpenAI client error: {error}")


class OpenAISession:
    """One conversation over the chat-completions API with function tools."""

    def __init__(
        self, settings: LlmSettings, system: str, tools: Sequence[ToolSpec]
    ):
        host = (
            urlsplit(settings.base_url).hostname if settings.base_url else None
        )
        official = host in (None, OFFICIAL_HOST)
        key = settings.api_key
        if not key and official:
            # A key from the environment belongs to OpenAI's own API and is
            # never sent to another address.
            key = os.environ.get("OPENAI_API_KEY", "")
            if not key:
                raise ProviderError(
                    "config",
                    "No OpenAI credentials. Type a key, or start the server "
                    "with OPENAI_API_KEY set.",
                )
        self._client = openai.AsyncOpenAI(
            api_key=key or NO_KEY,
            base_url=settings.base_url or None,
            timeout=float(settings.timeout_seconds),
            max_retries=2,
        )
        self._settings = settings
        self._official = official
        self._tools = [
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.parameters,
                },
            }
            for tool in tools
        ]
        self._messages: list[dict[str, Any]] = [
            {"role": "system", "content": system}
        ]
        self._generated_ids = 0

    def add_user(self, text: str) -> None:
        self._messages.append({"role": "user", "content": text})

    def add_tool_results(self, results: Sequence[ToolResult]) -> None:
        for result in results:
            self._messages.append(
                {
                    "role": "tool",
                    "tool_call_id": result.call_id,
                    "content": result.content,
                }
            )

    async def complete(self) -> ModelTurn:
        settings = self._settings
        request: dict[str, Any] = {
            "model": settings.model,
            "messages": self._messages,
        }
        if self._tools:
            request["tools"] = self._tools
            request["tool_choice"] = "auto"
        if settings.max_output_tokens:
            # OpenAI's current models take the newer name; servers that copy
            # the interface mostly know only the older one.
            name = "max_completion_tokens" if self._official else "max_tokens"
            request[name] = settings.max_output_tokens
        try:
            response = await self._client.chat.completions.create(**request)
        except openai.OpenAIError as error:
            raise _problem(error) from None
        if not response.choices:
            raise ProviderError("server", "The server returned no reply.")
        choice = response.choices[0]
        message = choice.message
        text = message.content if isinstance(message.content, str) else ""
        calls: list[ToolCall] = []
        wire_calls: list[dict[str, Any]] = []
        for call in message.tool_calls or ():
            function = getattr(call, "function", None)
            if function is None:
                continue
            identifier = call.id
            if not identifier:
                self._generated_ids += 1
                identifier = f"call_{self._generated_ids}"
            raw = function.arguments or "{}"
            error = None
            try:
                arguments = json.loads(raw)
                if type(arguments) is not dict:
                    raise ValueError("not an object")
            except ValueError:
                arguments, error = {}, "The arguments are not a JSON object."
            calls.append(ToolCall(identifier, function.name, arguments, error))
            wire_calls.append(
                {
                    "id": identifier,
                    "type": "function",
                    "function": {"name": function.name, "arguments": raw},
                }
            )
        usage = {
            "input_tokens": getattr(response.usage, "prompt_tokens", 0) or 0,
            "output_tokens": getattr(response.usage, "completion_tokens", 0)
            or 0,
        }
        model = response.model or settings.model
        refusal = getattr(message, "refusal", None)
        if refusal or choice.finish_reason == "content_filter":
            # No tool call of a refused reply is kept, so none is left
            # without a result.
            self._messages.append({"role": "assistant", "content": text})
            return ModelTurn(
                text,
                (),
                "refusal",
                refusal or "Blocked by the provider's content filter.",
                model,
                usage,
            )
        assistant: dict[str, Any] = {"role": "assistant", "content": text}
        if wire_calls:
            assistant["tool_calls"] = wire_calls
        self._messages.append(assistant)
        if choice.finish_reason == "length":
            stop = "length"
        elif calls:
            stop = "tools"
        else:
            stop = "end"
        return ModelTurn(text, tuple(calls), stop, None, model, usage)

    async def close(self) -> None:
        await self._client.close()
