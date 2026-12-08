"""Claude through the Anthropic Messages API (official SDK)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import anthropic

from demo.llm.base import (
    ModelTurn,
    ProviderError,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from demo.settings import LlmSettings


FALLBACK_BETA = "server-side-fallback-2026-07-01"
DECLINED_NOTE = "(The model declined this request.)"
# Models that take ``thinking: {"type": "adaptive"}`` and an effort level.
_ADAPTIVE_MODELS = (
    "claude-fable-5",
    "claude-mythos-5",
    "claude-opus-5",
    "claude-opus-4-8",
    "claude-opus-4-7",
    "claude-opus-4-6",
    "claude-sonnet-5",
    "claude-sonnet-4-6",
    "claude-haiku-5-5",
)
# Models whose declined requests the API can retry on a recommended model.
_FALLBACK_MODELS = (
    "claude-fable-5",
    "claude-mythos-5",
    "claude-opus-5",
    "claude-sonnet-5-5",
)


def _problem(error: Exception) -> ProviderError:
    """Maps an SDK error to a message for the operator."""
    if isinstance(error, anthropic.AuthenticationError):
        return ProviderError("auth", "Anthropic rejected the API key.")
    if isinstance(error, anthropic.PermissionDeniedError):
        return ProviderError(
            "auth", "This key is not allowed to use the requested model."
        )
    if isinstance(error, anthropic.NotFoundError):
        return ProviderError(
            "not_found", "Anthropic does not know this model or address."
        )
    if isinstance(error, anthropic.RateLimitError):
        return ProviderError(
            "rate_limit", "Anthropic is rate limiting this key. Try again soon."
        )
    if isinstance(error, anthropic.BadRequestError):
        return ProviderError(
            "bad_request", f"Request rejected: {error.message}"
        )
    if isinstance(error, anthropic.APIStatusError):
        return ProviderError(
            "server", f"Anthropic returned HTTP {error.status_code}."
        )
    if isinstance(error, anthropic.APITimeoutError):
        return ProviderError("timeout", "The model did not answer in time.")
    if isinstance(error, anthropic.APIConnectionError):
        return ProviderError("connection", "Could not reach the Anthropic API.")
    return ProviderError("config", f"Anthropic client error: {error}")


class AnthropicSession:
    """One conversation with a Claude model.

    The system prompt and the tool list are fixed for the life of the
    session and replies are appended exactly as received, so thinking blocks
    stay valid and the prompt cache stays warm.
    """

    def __init__(
        self, settings: LlmSettings, system: str, tools: Sequence[ToolSpec]
    ):
        options: dict[str, Any] = {
            "timeout": float(settings.timeout_seconds),
            "max_retries": 2,
        }
        if settings.base_url:
            # A key from the environment belongs to Anthropic's own API and
            # is never sent to another address.
            if not settings.api_key:
                raise ProviderError(
                    "config", "Enter an API key for this custom address."
                )
            options["base_url"] = settings.base_url
        if settings.api_key:
            options["api_key"] = settings.api_key
        try:
            # Without a typed key the SDK resolves ANTHROPIC_API_KEY or an
            # ``ant auth login`` profile from the server's environment.
            self._client = anthropic.AsyncAnthropic(**options)
        except anthropic.AnthropicError as error:
            raise ProviderError(
                "config",
                "No Anthropic credentials. Type a key, or start the server "
                f"with ANTHROPIC_API_KEY set. ({type(error).__name__})",
            ) from None
        self._settings = settings
        self._system = [{"type": "text", "text": system}]
        self._tools = [
            {
                "name": tool.name,
                "description": tool.description,
                "input_schema": tool.parameters,
            }
            for tool in tools
        ]
        self._messages: list[dict[str, Any]] = []

    def add_user(self, text: str) -> None:
        self._messages.append({"role": "user", "content": text})

    def add_tool_results(self, results: Sequence[ToolResult]) -> None:
        # Every result of one reply goes back in a single user message.
        self._messages.append(
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": result.call_id,
                        "content": result.content,
                        "is_error": result.is_error,
                    }
                    for result in results
                ],
            }
        )

    async def complete(self) -> ModelTurn:
        settings = self._settings
        model = settings.model
        request: dict[str, Any] = {
            "model": model,
            "max_tokens": settings.max_output_tokens or 16_000,
            "system": self._system,
            "messages": self._messages,
            # Caches the stable prefix: tools, system prompt, earlier turns.
            "cache_control": {"type": "ephemeral"},
        }
        if self._tools:
            request["tools"] = self._tools
        if model.startswith(_ADAPTIVE_MODELS):
            request["thinking"] = {"type": "adaptive"}
            request["output_config"] = {"effort": settings.effort}
        try:
            if settings.refusal_fallback and model.startswith(_FALLBACK_MODELS):
                response = await self._client.beta.messages.create(
                    **request, betas=[FALLBACK_BETA], fallbacks="default"
                )
            else:
                response = await self._client.messages.create(**request)
        except anthropic.AnthropicError as error:
            raise _problem(error) from None

        usage = {
            "input_tokens": getattr(response.usage, "input_tokens", 0) or 0,
            "output_tokens": getattr(response.usage, "output_tokens", 0) or 0,
            "cached_tokens": getattr(
                response.usage, "cache_read_input_tokens", 0
            )
            or 0,
        }
        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None)
            explanation = getattr(details, "explanation", None)
            # Keep the history well formed without replaying a refused turn.
            self._messages.append(
                {
                    "role": "assistant",
                    "content": [{"type": "text", "text": DECLINED_NOTE}],
                }
            )
            return ModelTurn(
                stop="refusal",
                refusal=explanation
                or (
                    f"Declined by a safety classifier ({category})."
                    if category
                    else "Declined by the model's safety system."
                ),
                model=response.model,
                usage=usage,
            )

        text = "".join(
            block.text for block in response.content if block.type == "text"
        )
        calls = tuple(
            ToolCall(
                block.id,
                block.name,
                block.input if isinstance(block.input, dict) else {},
            )
            for block in response.content
            if block.type == "tool_use"
        )
        # The reply goes back unchanged, thinking blocks included.
        self._messages.append(
            {"role": "assistant", "content": response.content}
        )
        if response.stop_reason == "max_tokens":
            stop = "length"
        elif calls:
            stop = "tools"
        else:
            stop = "end"
        return ModelTurn(text, calls, stop, None, response.model, usage)

    async def close(self) -> None:
        await self._client.close()
