"""Declarative per-run capability grants.

A grant states everything one execution may reach beyond pure computation:
which host tools it may call (and how often, with which argument values), which
reviewed library profiles are visible, and which logical files it may read or
write. The default grant is empty, so an ungranted run behaves exactly like the
pure-computation interpreter.

Grants are plain immutable data. They can cross the worker pipe as JSON and are
checked twice: by the interpreter before a request leaves the guest side, and
again by the trusted host side, which is authoritative.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import posixpath
from typing import Any


MAX_GRANTED_TOOLS = 128
MAX_GRANTED_FILES = 256
MAX_TOOL_PARAMETERS = 32
MAX_CALLS_PER_TOOL = 10_000
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_NAME_CHARS = 255
_PLAIN_SCALARS = (type(None), bool, int, float, str)
_FILE_MODES = frozenset({"read", "write"})


class GrantError(ValueError):
    """A grant is malformed. Raised on the trusted side before any run."""


class GrantViolation(Exception):
    """A request falls outside the granted capabilities.

    Attributes:
        reason: A bounded, guest-safe explanation of the refusal.
    """

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _check_identifier(name: Any, what: str) -> None:
    if (
        type(name) is not str
        or not name.isidentifier()
        or name.startswith("_")
        or len(name) > MAX_NAME_CHARS
    ):
        raise GrantError(f"{what} must be a public identifier: {name!r}")


def _check_count(value: Any, what: str, maximum: int) -> None:
    if type(value) is not int or not 1 <= value <= maximum:
        raise GrantError(f"{what} must be an integer in [1, {maximum}]")


def normalize_file_name(name: Any) -> str:
    """Returns the canonical logical file name, or raises ``GrantViolation``.

    Logical names are relative POSIX-style names. They are never passed to the
    operating system by the guest side; the host maps a granted name to bytes.
    The name is normalised, so ``data/../hr/x`` means ``hr/x`` and is then
    subject to the grants like any other name. Absolute paths, names that
    climb above the root of the logical names, and control characters are
    refused so a guest string can only ever select one of the explicitly
    granted names.
    """
    if type(name) is not str or not name or len(name) > MAX_NAME_CHARS:
        raise GrantViolation("File name must be a short non-empty string")
    if any(ord(character) < 32 for character in name) or "\\" in name:
        raise GrantViolation("File name contains a prohibited character")
    normalized = posixpath.normpath(name)
    if (
        normalized.startswith("/")
        or normalized == ".."
        or normalized.startswith("../")
        or normalized == "."
    ):
        raise GrantViolation("File name is outside the granted names")
    return normalized


@dataclass(frozen=True)
class ToolGrant:
    """Permission to call one host tool.

    Attributes:
        name: The identifier interpreted code uses to call the tool.
        parameters: Ordered parameter names. Positional arguments bind to them
            in order, and every keyword must be one of them.
        max_calls: The number of calls one run (or session) may make.
        allowed_values: Optional per-parameter allowlists of plain scalars. A
            listed parameter must be passed one of its allowed values.
        terminal: Whether a successful call ends the run with its argument as
            the result (for example a ``final_answer`` tool).
    """

    name: str
    parameters: tuple[str, ...] = ()
    max_calls: int = 16
    allowed_values: Mapping[str, tuple[Any, ...]] = field(default_factory=dict)
    terminal: bool = False

    def __post_init__(self) -> None:
        _check_identifier(self.name, "Tool name")
        if (
            type(self.parameters) is not tuple
            or len(self.parameters) > MAX_TOOL_PARAMETERS
            or len(set(self.parameters)) != len(self.parameters)
        ):
            raise GrantError("Tool parameters must be a short unique tuple")
        for parameter in self.parameters:
            _check_identifier(parameter, "Tool parameter")
        _check_count(self.max_calls, "max_calls", MAX_CALLS_PER_TOOL)
        if type(self.terminal) is not bool:
            raise GrantError("terminal must be a boolean")
        for parameter, values in self.allowed_values.items():
            if parameter not in self.parameters:
                raise GrantError(
                    f"allowed_values names an unknown parameter: {parameter!r}"
                )
            if type(values) is not tuple or any(
                type(value) not in _PLAIN_SCALARS for value in values
            ):
                raise GrantError("allowed_values must be tuples of scalars")

    def to_json(self) -> dict[str, Any]:
        """Returns a JSON-compatible description of this grant."""
        return {
            "name": self.name,
            "parameters": list(self.parameters),
            "max_calls": self.max_calls,
            "allowed_values": {
                key: list(values) for key, values in self.allowed_values.items()
            },
            "terminal": self.terminal,
        }


@dataclass(frozen=True)
class FileGrant:
    """Permission to read or write one logical file.

    Attributes:
        name: The normalized logical name interpreted code may open.
        mode: ``"read"`` or ``"write"``.
        max_bytes: The largest content the grant covers.
        directory: Whether ``name`` is a directory whose files are all
            covered. A directory grant never reaches outside that directory:
            names are normalized first, so ``..`` cannot escape it.
    """

    name: str
    mode: str = "read"
    max_bytes: int = 1_048_576
    directory: bool = False

    def __post_init__(self) -> None:
        try:
            normalized = normalize_file_name(self.name)
        except GrantViolation as error:
            raise GrantError(error.reason) from None
        if normalized != self.name:
            raise GrantError(
                f"File grant name is not normalized: {self.name!r}"
            )
        if self.mode not in _FILE_MODES:
            raise GrantError("File grant mode must be 'read' or 'write'")
        if type(self.directory) is not bool:
            raise GrantError("directory must be a boolean")
        _check_count(self.max_bytes, "max_bytes", MAX_FILE_BYTES)

    def covers(self, name: str) -> bool:
        """Whether this grant covers a normalized logical file name."""
        if self.directory:
            return name.startswith(self.name + "/")
        return name == self.name

    def to_json(self) -> dict[str, Any]:
        """Returns a JSON-compatible description of this grant."""
        return {
            "name": self.name,
            "mode": self.mode,
            "max_bytes": self.max_bytes,
            "directory": self.directory,
        }


@dataclass(frozen=True)
class Grants:
    """Everything one run may reach beyond pure computation.

    Attributes:
        tools: Host tools the run may call.
        libraries: Names of reviewed library profiles made visible.
        files: Logical files the run may read or write.
        max_tool_calls: Total tool calls across all tools.
        max_tool_result_items: Total values admitted from one tool result.
        max_library_cells: Largest table or array a library object may hold.
        max_library_objects: Live library objects one run may hold.
    """

    tools: tuple[ToolGrant, ...] = ()
    libraries: tuple[str, ...] = ()
    files: tuple[FileGrant, ...] = ()
    max_tool_calls: int = 64
    max_tool_result_items: int = 10_000
    max_library_cells: int = 2_000_000
    max_library_objects: int = 4096

    def __post_init__(self) -> None:
        if type(self.tools) is not tuple or len(self.tools) > MAX_GRANTED_TOOLS:
            raise GrantError("tools must be a short tuple of ToolGrant")
        if any(type(tool) is not ToolGrant for tool in self.tools):
            raise GrantError("tools must contain ToolGrant values")
        names = [tool.name for tool in self.tools]
        if len(set(names)) != len(names):
            raise GrantError("Tool grants must have unique names")
        if type(self.libraries) is not tuple or any(
            type(name) is not str for name in self.libraries
        ):
            raise GrantError("libraries must be a tuple of profile names")
        if len(set(self.libraries)) != len(self.libraries):
            raise GrantError("Library grants must be unique")
        if type(self.files) is not tuple or len(self.files) > MAX_GRANTED_FILES:
            raise GrantError("files must be a short tuple of FileGrant")
        if any(type(item) is not FileGrant for item in self.files):
            raise GrantError("files must contain FileGrant values")
        keys = [(item.name, item.mode) for item in self.files]
        if len(set(keys)) != len(keys):
            raise GrantError("File grants must be unique per name and mode")
        _check_count(self.max_tool_calls, "max_tool_calls", 1_000_000)
        _check_count(
            self.max_tool_result_items, "max_tool_result_items", 10_000_000
        )
        _check_count(self.max_library_cells, "max_library_cells", 10**9)
        _check_count(self.max_library_objects, "max_library_objects", 10**6)

    @property
    def is_empty(self) -> bool:
        """Whether the run is pure computation with no granted capability."""
        return not (self.tools or self.libraries or self.files)

    def tool(self, name: str) -> ToolGrant | None:
        """Returns the grant for a tool name, if any."""
        for tool in self.tools:
            if tool.name == name:
                return tool
        return None

    def file(self, name: str, mode: str) -> FileGrant | None:
        """Returns the grant for a normalized file name and mode, if any."""
        for item in self.files:
            if item.mode == mode and item.covers(name):
                return item
        return None

    def directory(self, name: str, mode: str | None = None) -> FileGrant | None:
        """Returns a directory grant that is, or contains, a normalized name.

        Args:
            name: A normalized logical name of a directory.
            mode: Restricts the search to one mode; any mode when ``None``.
        """
        for item in self.files:
            if (
                item.directory
                and (mode is None or item.mode == mode)
                and (item.name == name or item.covers(name))
            ):
                return item
        return None

    def to_json(self) -> dict[str, Any]:
        """Returns a JSON-compatible description of all grants."""
        return {
            "tools": [tool.to_json() for tool in self.tools],
            "libraries": list(self.libraries),
            "files": [item.to_json() for item in self.files],
            "max_tool_calls": self.max_tool_calls,
            "max_tool_result_items": self.max_tool_result_items,
            "max_library_cells": self.max_library_cells,
            "max_library_objects": self.max_library_objects,
        }

    @classmethod
    def from_json(cls, data: Any) -> Grants:
        """Builds grants from untrusted JSON, validating every field."""
        if type(data) is not dict:
            raise GrantError("Grants must be a JSON object")
        known = {
            "tools",
            "libraries",
            "files",
            "max_tool_calls",
            "max_tool_result_items",
            "max_library_cells",
            "max_library_objects",
        }
        if set(data) - known:
            raise GrantError("Grants contain an unknown field")
        try:
            tools = tuple(
                ToolGrant(
                    name=item["name"],
                    parameters=tuple(item.get("parameters", ())),
                    max_calls=item.get("max_calls", 16),
                    allowed_values={
                        key: tuple(values)
                        for key, values in item.get(
                            "allowed_values", {}
                        ).items()
                    },
                    terminal=item.get("terminal", False),
                )
                for item in data.get("tools", ())
            )
            files = tuple(
                FileGrant(
                    name=item["name"],
                    mode=item.get("mode", "read"),
                    max_bytes=item.get("max_bytes", 1_048_576),
                    directory=item.get("directory", False),
                )
                for item in data.get("files", ())
            )
            limits = {
                key: data[key]
                for key in known - {"tools", "libraries", "files"}
                if key in data
            }
            return cls(
                tools=tools,
                libraries=tuple(data.get("libraries", ())),
                files=files,
                **limits,
            )
        except (KeyError, TypeError, AttributeError) as error:
            raise GrantError(
                f"Malformed grants: {type(error).__name__}"
            ) from None


def bind_tool_arguments(
    grant: ToolGrant, args: list[Any], kwargs: dict[str, Any]
) -> dict[str, Any]:
    """Binds positional and keyword arguments to the granted parameter names.

    Raises:
        TypeError: The call does not match the tool's parameters. This is an
            ordinary program error that interpreted code may catch and that a
            model can correct.
    """
    if len(args) > len(grant.parameters):
        raise TypeError(
            f"{grant.name}() takes at most {len(grant.parameters)} positional "
            f"argument(s)"
        )
    bound = dict(zip(grant.parameters, args))
    for key, value in kwargs.items():
        if key not in grant.parameters:
            raise TypeError(
                f"{grant.name}() got an unexpected keyword argument '{key}'"
            )
        if key in bound:
            raise TypeError(
                f"{grant.name}() got multiple values for argument '{key}'"
            )
        bound[key] = value
    return bound


def check_tool_call(
    grants: Grants,
    counts: dict[str, int],
    name: str,
    arguments: dict[str, Any],
) -> ToolGrant:
    """Checks one tool call against the grants and charges its budget.

    The same function runs on the guest side (early, clear refusal) and on the
    trusted host side (authoritative), each with its own ``counts``.

    Args:
        grants: The capabilities granted to the run.
        counts: Mutable per-tool call counts; ``""`` holds the overall total.
        name: The requested tool name.
        arguments: Plain-data arguments bound to parameter names.

    Returns:
        The matching tool grant.

    Raises:
        GrantViolation: The call is not covered by the grants.
    """
    grant = grants.tool(name) if type(name) is str else None
    if grant is None:
        raise GrantViolation("Tool is not granted for this run")
    if type(arguments) is not dict or any(
        key not in grant.parameters for key in arguments
    ):
        raise GrantViolation("Tool arguments do not match the granted names")
    if counts.get("", 0) >= grants.max_tool_calls:
        raise GrantViolation("Tool call budget for this run is exhausted")
    if counts.get(name, 0) >= grant.max_calls:
        raise GrantViolation(f"Call budget for tool '{name}' is exhausted")
    for parameter, allowed in grant.allowed_values.items():
        value = arguments.get(parameter)
        if not any(
            type(value) is type(candidate) and value == candidate
            for candidate in allowed
        ):
            raise GrantViolation(
                f"Argument '{parameter}' of tool '{name}' is outside its "
                "granted values"
            )
    counts[""] = counts.get("", 0) + 1
    counts[name] = counts.get(name, 0) + 1
    return grant
