"""Model connections of the demo."""

from __future__ import annotations

from collections.abc import Sequence

from demo.llm.base import (
    ChatSession,
    ModelTurn,
    ProviderError,
    ToolCall,
    ToolResult,
    ToolSpec,
)
from demo.settings import LlmSettings


__all__ = [
    "ChatSession",
    "ModelTurn",
    "ProviderError",
    "ToolCall",
    "ToolResult",
    "ToolSpec",
    "open_session",
]


def open_session(
    settings: LlmSettings, system: str, tools: Sequence[ToolSpec]
) -> ChatSession:
    """Starts a conversation with the configured model.

    The SDK of a provider is imported only when that provider is chosen, so
    the offline model works without either SDK installed.

    Raises:
        ProviderError: The provider cannot be used as configured.
    """
    try:
        if settings.provider == "anthropic":
            from demo.llm.anthropic_provider import AnthropicSession

            return AnthropicSession(settings, system, tools)
        if settings.provider == "openai":
            from demo.llm.openai_provider import OpenAISession

            return OpenAISession(settings, system, tools)
    except ImportError as error:
        raise ProviderError(
            "config",
            f"The Python package for this provider is not installed "
            f"({error.name}). Install demo/requirements.txt.",
        ) from None
    from demo.llm.scripted import ScriptedSession

    return ScriptedSession(settings, system, tools)
