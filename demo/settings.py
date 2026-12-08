"""Operator settings of the demo: the model connection and the sandbox policy.

Both kinds of settings arrive from the browser as JSON. They are validated
here, field by field, before anything acts on them. The sandbox policy is
translated into the command line of the sandbox's MCP server
(``sandbox.integrations.mcp_server``); this module adds no rule of its own
to what a program may do.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

from sandbox.libraries import available_profiles


LIBRARY_NAMES = available_profiles()
FOLDER_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
MAX_FILE_MIB = 8
MAX_FILE_BYTES = MAX_FILE_MIB * 1024 * 1024
_FILTER_MODES = ("auto", "required", "off")
PROVIDERS = ("scripted", "anthropic", "openai")
EFFORT_LEVELS = ("low", "medium", "high", "xhigh", "max")
DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-5"
MAX_KEY_CHARS = 512


class SettingsError(ValueError):
    """Submitted settings are malformed. The message is safe to show."""


def _object(data: Any, what: str, known: Sequence[str]) -> dict[str, Any]:
    if type(data) is not dict:
        raise SettingsError(f"{what} must be a JSON object")
    unknown = sorted(set(data) - set(known))
    if unknown:
        raise SettingsError(f"{what} has an unknown field: {unknown[0]}")
    return data


def _integer(data: Mapping[str, Any], name: str, low: int, high: int) -> int:
    value = data.get(name)
    if type(value) is not int or not low <= value <= high:
        raise SettingsError(f"{name} must be an integer in [{low}, {high}]")
    return value


def _boolean(data: Mapping[str, Any], name: str) -> bool:
    value = data.get(name)
    if type(value) is not bool:
        raise SettingsError(f"{name} must be true or false")
    return value


def _text(data: Mapping[str, Any], name: str, limit: int) -> str:
    value = data.get(name, "")
    if type(value) is not str or len(value) > limit:
        raise SettingsError(
            f"{name} must be text of at most {limit} characters"
        )
    if any(ord(character) < 32 for character in value):
        raise SettingsError(f"{name} contains a control character")
    return value.strip()


@dataclass(frozen=True)
class FolderAccess:
    """What sandboxed code may do with one workspace folder.

    Attributes:
        name: The top-level folder of the workspace.
        read: Whether files below it may be read.
        write: Whether files below it may be created or replaced.
    """

    name: str
    read: bool = False
    write: bool = False

    def to_json(self) -> dict[str, Any]:
        """Returns a JSON-compatible description."""
        return {"name": self.name, "read": self.read, "write": self.write}


@dataclass(frozen=True)
class PolicySettings:
    """The sandbox policy an operator edits in the browser.

    Attributes:
        libraries: Library profiles a program may import.
        folders: Access to each workspace folder.
        max_steps: Interpreter steps for one run.
        max_output_chars: Captured output for one run.
        max_collection_items: Largest list, dictionary, or set.
        wall_seconds: Wall-clock deadline for one run.
        memory_mib: Memory one worker may add above its starting size.
        syscall_filter: ``auto``, ``required``, or ``off``.
        verbose: Whether a refusal is explained: the rule, the stage, and
            the code that was caught.
    """

    libraries: tuple[str, ...] = ("datetime", "matplotlib", "numpy", "pandas")
    folders: tuple[FolderAccess, ...] = ()
    max_steps: int = 2_000_000
    max_output_chars: int = 20_000
    max_collection_items: int = 100_000
    wall_seconds: int = 10
    memory_mib: int = 512
    syscall_filter: str = "auto"
    verbose: bool = True

    def to_json(self) -> dict[str, Any]:
        """Returns the JSON form the browser edits and sends back."""
        return {
            "libraries": list(self.libraries),
            "folders": [folder.to_json() for folder in self.folders],
            "max_steps": self.max_steps,
            "max_output_chars": self.max_output_chars,
            "max_collection_items": self.max_collection_items,
            "wall_seconds": self.wall_seconds,
            "memory_mib": self.memory_mib,
            "syscall_filter": self.syscall_filter,
            "verbose": self.verbose,
        }

    @classmethod
    def from_json(
        cls, data: Any, folder_names: Sequence[str]
    ) -> PolicySettings:
        """Builds a policy from untrusted JSON.

        Args:
            data: The submitted object.
            folder_names: The folders that exist in the workspace. A folder
                the object does not mention gets no access.

        Raises:
            SettingsError: A field is missing, unknown, or out of range.
        """
        data = _object(data, "The policy", cls().to_json().keys())
        libraries = data.get("libraries")
        if type(libraries) is not list or any(
            name not in LIBRARY_NAMES for name in libraries
        ):
            raise SettingsError(
                "libraries must be a list of: " + ", ".join(LIBRARY_NAMES)
            )
        submitted = data.get("folders")
        if type(submitted) is not list:
            raise SettingsError("folders must be a list")
        access: dict[str, FolderAccess] = {}
        for item in submitted:
            item = _object(item, "A folder", ("name", "read", "write"))
            name = item.get("name")
            if name not in folder_names:
                raise SettingsError(f"Unknown workspace folder: {name!r}")
            access[name] = FolderAccess(
                name, _boolean(item, "read"), _boolean(item, "write")
            )
        if data.get("syscall_filter") not in _FILTER_MODES:
            raise SettingsError("syscall_filter must be auto, required, or off")
        return cls(
            libraries=tuple(
                name for name in LIBRARY_NAMES if name in libraries
            ),
            folders=tuple(
                access.get(name, FolderAccess(name)) for name in folder_names
            ),
            max_steps=_integer(data, "max_steps", 1_000, 50_000_000),
            max_output_chars=_integer(
                data, "max_output_chars", 16_384, 1_000_000
            ),
            max_collection_items=_integer(
                data, "max_collection_items", 10, 1_000_000
            ),
            wall_seconds=_integer(data, "wall_seconds", 1, 60),
            memory_mib=_integer(data, "memory_mib", 64, 4096),
            syscall_filter=data["syscall_filter"],
            verbose=_boolean(data, "verbose"),
        )

    def folder(self, name: str) -> FolderAccess:
        """Returns the access to one folder; no access if it is not listed."""
        for folder in self.folders:
            if folder.name == name:
                return folder
        return FolderAccess(name)

    def server_arguments(self, roots: Mapping[str, Path]) -> list[str]:
        """Returns the command-line arguments of the sandbox's MCP server.

        The policy takes effect only through these arguments: the server is
        started with them and keeps them for its whole life.

        Args:
            roots: The real directory behind each workspace folder.
        """
        arguments: list[str] = []
        for name in self.libraries:
            arguments += ["--library", name]
        for folder in self.folders:
            if folder.name not in roots:
                continue
            target = f"{folder.name}={roots[folder.name]}"
            if folder.read:
                arguments += ["--read-dir", target]
            if folder.write:
                arguments += ["--write-dir", target]
        arguments += [
            "--limits",
            "data",
            "--max-steps",
            str(self.max_steps),
            "--max-collection-items",
            str(self.max_collection_items),
            "--max-output-chars",
            str(self.max_output_chars),
            "--wall-seconds",
            str(self.wall_seconds),
            "--memory-mib",
            str(self.memory_mib),
            "--max-file-mib",
            str(MAX_FILE_MIB),
            "--syscall-filter",
            self.syscall_filter,
        ]
        if self.verbose:
            arguments.append("--verbose")
        return arguments


def policy_presets(folder_names: Sequence[str]) -> dict[str, PolicySettings]:
    """Returns the named starting points offered in the browser.

    ``analyst`` is the default: the data folder is read-only, the reports
    folder is writable, and every other folder is out of reach.
    """

    def folders(readable: Sequence[str], writable: Sequence[str]):
        return tuple(
            FolderAccess(name, name in readable, name in writable)
            for name in folder_names
        )

    return {
        "analyst": PolicySettings(
            folders=folders(("data", "reports"), ("reports",)),
        ),
        "locked": PolicySettings(
            libraries=(),
            folders=folders((), ()),
            max_steps=200_000,
            max_collection_items=1_000,
            wall_seconds=5,
            memory_mib=128,
        ),
        "open": PolicySettings(
            libraries=LIBRARY_NAMES,
            folders=folders(folder_names, folder_names),
            max_steps=5_000_000,
        ),
    }


@dataclass(frozen=True)
class LlmSettings:
    """How the assistant reaches a model.

    Attributes:
        provider: ``scripted`` (offline), ``anthropic``, or ``openai`` (any
            server that implements the OpenAI chat-completions API).
        model: The model identifier sent to the provider.
        base_url: The API address; empty means the provider's own.
        api_key: The key typed in the browser. It stays in server memory and
            is never sent back.
        effort: Thinking effort for a Claude model.
        refusal_fallback: Whether a Claude request declined by a safety
            classifier is retried on the model Anthropic recommends.
        max_output_tokens: Output cap for one model reply; 0 leaves an
            OpenAI-compatible server on its default.
        timeout_seconds: Deadline for one model request.
        compact_prompt: Whether to leave the long capability description
            out of the system prompt, for a model with a small context.
    """

    provider: str = "scripted"
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    effort: str = "medium"
    refusal_fallback: bool = True
    max_output_tokens: int = 16_000
    timeout_seconds: int = 120
    compact_prompt: bool = False

    def public_json(self) -> dict[str, Any]:
        """Returns the settings without the key."""
        return {
            "provider": self.provider,
            "model": self.model,
            "base_url": self.base_url,
            "api_key_set": bool(self.api_key),
            "effort": self.effort,
            "refusal_fallback": self.refusal_fallback,
            "max_output_tokens": self.max_output_tokens,
            "timeout_seconds": self.timeout_seconds,
            "compact_prompt": self.compact_prompt,
        }

    @classmethod
    def from_json(cls, data: Any, current: LlmSettings) -> LlmSettings:
        """Builds settings from untrusted JSON.

        Args:
            data: The submitted object. ``api_key`` may be absent or ``null``
                to keep the current key, empty to forget it, or a new key.
            current: The settings in force, which supply the kept key.

        Raises:
            SettingsError: A field is unknown or out of range.
        """
        known = (*cls().public_json().keys(), "api_key")
        data = _object(data, "The model settings", known)
        provider = data.get("provider")
        if provider not in PROVIDERS:
            raise SettingsError(
                "provider must be one of: " + ", ".join(PROVIDERS)
            )
        base_url = _text(data, "base_url", 300)
        if base_url:
            parts = urlsplit(base_url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise SettingsError("base_url must be an http or https URL")
            if parts.username or parts.password or parts.query:
                raise SettingsError(
                    "base_url must not contain credentials or a query"
                )
        key = data.get("api_key")
        if key is None:
            # A key is tied to the provider and address it was typed for.
            same = (provider, base_url) == (current.provider, current.base_url)
            key = current.api_key if same else ""
        elif (
            type(key) is not str
            or len(key) > MAX_KEY_CHARS
            or any(
                character.isspace() or ord(character) < 32 for character in key
            )
        ):
            raise SettingsError("api_key is not a valid key")
        if data.get("effort") not in EFFORT_LEVELS:
            raise SettingsError(
                "effort must be one of: " + ", ".join(EFFORT_LEVELS)
            )
        model = _text(data, "model", 120)
        if provider == "anthropic" and not model:
            model = DEFAULT_ANTHROPIC_MODEL
        if provider == "openai" and not model:
            raise SettingsError("Enter the model name the server expects")
        return cls(
            provider=provider,
            model=model,
            base_url=base_url,
            api_key=key,
            effort=data["effort"],
            refusal_fallback=_boolean(data, "refusal_fallback"),
            max_output_tokens=_integer(data, "max_output_tokens", 0, 64_000),
            timeout_seconds=_integer(data, "timeout_seconds", 5, 600),
            compact_prompt=_boolean(data, "compact_prompt"),
        )
