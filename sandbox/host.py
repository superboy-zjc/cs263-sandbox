"""The trusted side of the capability boundary.

Interpreted code never performs an effect itself. A granted tool call, file
read, or file write becomes a request to a ``Host``. The host re-checks the
request against the grants (this check is authoritative: it also holds when the
interpreter process is compromised and reached over a pipe) and only then acts.

``LocalHost`` is the in-process implementation used by embedders and tests. The
process-isolated runner uses the same class on the supervisor side of the pipe.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from sandbox.grants import Grants, GrantViolation, check_tool_call


MAX_AUDIT_RECORDS = 4096
MAX_AUDIT_ARGUMENT_CHARS = 2048
MAX_FAILURE_CHARS = 200
MAX_LISTED_ENTRIES = 4096
MAX_CREATED_DIRECTORIES = 256


class HostRefused(Exception):
    """The trusted host refused a request by policy.

    Attributes:
        reason: A bounded explanation that is safe to show interpreted code.
    """

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason[:MAX_FAILURE_CHARS]


class ToolFailed(Exception):
    """A permitted operation ran and failed (an ordinary runtime failure)."""

    def __init__(self, message: str):
        super().__init__(message[:MAX_FAILURE_CHARS])
        self.message = message[:MAX_FAILURE_CHARS]


class Host:
    """Trusted services for one run. The base class refuses every request."""

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        """Calls a granted tool with plain-data keyword arguments."""
        raise HostRefused("No host tools are available")

    def read_file(self, name: str) -> bytes:
        """Returns the content of a granted logical file."""
        raise HostRefused("No host files are available")

    def write_file(self, name: str, data: bytes) -> None:
        """Stores content under a granted logical file name."""
        raise HostRefused("No host files are available")

    def list_files(self, name: str) -> list[str]:
        """Returns the entry names directly inside a granted directory.

        A subdirectory is reported with a trailing ``/``.
        """
        raise HostRefused("No host files are available")

    def make_directory(self, name: str) -> None:
        """Creates a directory inside a granted writable directory."""
        raise HostRefused("No host files are available")


def _digest(arguments: Any) -> tuple[str, str]:
    """Returns a bounded preview and a SHA-256 of JSON-compatible data."""
    try:
        encoded = json.dumps(
            arguments, sort_keys=True, allow_nan=False, ensure_ascii=True
        )
    except (TypeError, ValueError):
        encoded = repr(type(arguments).__name__)
    return (
        encoded[:MAX_AUDIT_ARGUMENT_CHARS],
        hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
    )


class LocalHost(Host):
    """An in-process host that enforces grants before every effect.

    Attributes:
        grants: The capabilities this host will honor.
        written: Content written to granted files, by logical name.
        audit: One bounded record per request, including refusals.
    """

    def __init__(
        self,
        grants: Grants,
        tools: Mapping[str, Callable[..., Any]] | None = None,
        files: Mapping[str, bytes] | None = None,
        validators: Mapping[str, Callable[[dict[str, Any]], str | None]]
        | None = None,
    ):
        """Creates a host.

        Args:
            grants: The capabilities to enforce.
            tools: Host implementations keyed by granted tool name.
            files: Readable content keyed by granted logical file name.
            validators: Optional per-tool checks. A validator receives the
                bound arguments and returns a refusal reason, or ``None`` to
                permit the call. Use these for rules that cannot be expressed
                as a fixed set of allowed values.
        """
        self.grants = grants
        self._tools = dict(tools or {})
        self._files = {
            name: bytes(data) for name, data in (files or {}).items()
        }
        self._validators = dict(validators or {})
        self._counts: dict[str, int] = {}
        self.written: dict[str, bytes] = {}
        self.directories: set[str] = set()
        self.audit: list[dict[str, Any]] = []

    def _record(
        self, kind: str, name: str, decision: str, reason: str, detail: Any
    ) -> None:
        if len(self.audit) >= MAX_AUDIT_RECORDS:
            return
        preview, digest = _digest(detail)
        self.audit.append(
            {
                "kind": kind,
                "name": name if type(name) is str else repr(name)[:64],
                "decision": decision,
                "reason": reason[:MAX_FAILURE_CHARS],
                "detail": preview,
                "detail_sha256": digest,
            }
        )

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        try:
            check_tool_call(self.grants, self._counts, name, arguments)
        except GrantViolation as violation:
            self._record("tool", name, "refused", violation.reason, arguments)
            raise HostRefused(violation.reason) from None
        validator = self._validators.get(name)
        if validator is not None:
            reason = validator(dict(arguments))
            if reason:
                self._record("tool", name, "refused", str(reason), arguments)
                raise HostRefused(str(reason))
        function = self._tools.get(name)
        if function is None:
            self._record(
                "tool", name, "refused", "No implementation", arguments
            )
            raise HostRefused("Tool has no host implementation")
        try:
            result = function(**arguments)
        except ToolFailed as failure:
            self._record("tool", name, "failed", failure.message, arguments)
            raise
        except Exception as error:  # A tool bug must not reach the guest raw.
            message = f"{type(error).__name__}: {error}"
            self._record("tool", name, "failed", message, arguments)
            raise ToolFailed(message) from None
        self._record("tool", name, "allowed", "Granted host tool", arguments)
        return result

    def read_file(self, name: str) -> bytes:
        grant = self.grants.file(name, "read") if type(name) is str else None
        if grant is None:
            self._record("read", name, "refused", "File is not granted", None)
            raise HostRefused("File is not granted for reading")
        data = self._load(name)
        if data is None:
            self._record("read", name, "failed", "No such file", None)
            raise ToolFailed(f"Granted file '{name}' does not exist")
        if len(data) > grant.max_bytes:
            self._record(
                "read", name, "refused", "File exceeds its grant", None
            )
            raise HostRefused("File is larger than its grant allows")
        self._record("read", name, "allowed", "Granted file", len(data))
        return data

    def write_file(self, name: str, data: bytes) -> None:
        grant = self.grants.file(name, "write") if type(name) is str else None
        if grant is None:
            self._record("write", name, "refused", "File is not granted", None)
            raise HostRefused("File is not granted for writing")
        if type(data) is not bytes or len(data) > grant.max_bytes:
            self._record(
                "write", name, "refused", "Content exceeds grant", None
            )
            raise HostRefused("Content is larger than the file grant allows")
        self._store(name, data)
        self._record("write", name, "allowed", "Granted file", len(data))

    def list_files(self, name: str) -> list[str]:
        grant = self.grants.directory(name) if type(name) is str else None
        if grant is None:
            self._record("list", name, "refused", "Directory not granted", None)
            raise HostRefused("Directory is not granted")
        entries = self._entries(name)
        if entries is None:
            self._record("list", name, "failed", "No such directory", None)
            raise ToolFailed(f"Granted directory '{name}' does not exist")
        entries = sorted(entries)[:MAX_LISTED_ENTRIES]
        self._record("list", name, "allowed", "Granted directory", len(entries))
        return entries

    def make_directory(self, name: str) -> None:
        grant = (
            self.grants.directory(name, "write") if type(name) is str else None
        )
        if grant is None:
            self._record("mkdir", name, "refused", "Not granted", None)
            raise HostRefused("Directory is not granted for writing")
        if len(self.directories) >= MAX_CREATED_DIRECTORIES:
            self._record("mkdir", name, "refused", "Too many", None)
            raise HostRefused("Too many directories were created")
        if name != grant.name:
            self._create(name)
            self.directories.add(name)
        self._record("mkdir", name, "allowed", "Granted directory", None)

    def _create(self, name: str) -> None:
        """Makes a directory under a granted name; a no-op in memory."""

    def _entries(self, name: str) -> set[str] | None:
        """Returns the names inside a granted directory, or ``None``."""
        prefix = name + "/"
        entries = {
            created[len(prefix) :].partition("/")[0] + "/"
            for created in self.directories
            if created.startswith(prefix)
        }
        for stored in (*self._files, *self.written):
            if stored.startswith(prefix):
                head, slash, _ = stored[len(prefix) :].partition("/")
                entries.add(head + slash)
        return entries

    def _load(self, name: str) -> bytes | None:
        """Returns stored content for a granted name, or ``None``."""
        return self._files.get(name)

    def _store(self, name: str, data: bytes) -> None:
        """Keeps content written under a granted name."""
        self.written[name] = data


class DirectoryHost(LocalHost):
    """A host whose granted directories are backed by real directories.

    The guest never sees a real path. A granted logical name such as
    ``data/report.csv`` is resolved here, on the trusted side, beneath the
    directory registered for ``data``. A name that resolves outside its
    directory (for example through a symbolic link) is treated as missing.
    """

    def __init__(
        self,
        grants: Grants,
        roots: Mapping[str, Path],
        tools: Mapping[str, Callable[..., Any]] | None = None,
        validators: Mapping[str, Callable[[dict[str, Any]], str | None]]
        | None = None,
    ):
        """Creates a host.

        Args:
            grants: The capabilities to enforce.
            roots: Real directories keyed by granted directory name.
            tools: Host implementations keyed by granted tool name.
            validators: Optional per-tool checks, as for ``LocalHost``.
        """
        super().__init__(grants, tools=tools, validators=validators)
        self._roots = {
            name: Path(root).resolve() for name, root in roots.items()
        }

    def _path(self, name: str) -> Path | None:
        directory, _, relative = name.partition("/")
        root = self._roots.get(directory)
        if root is None or not relative:
            return None
        path = (root / relative).resolve()
        return path if path.is_relative_to(root) else None

    def _create(self, name: str) -> None:
        path = self._path(name)
        if path is None:
            raise HostRefused("Directory is outside the granted directory")
        path.mkdir(parents=True, exist_ok=True)

    def _entries(self, name: str) -> set[str] | None:
        path = self._roots.get(name) or self._path(name)
        if path is None or not path.is_dir():
            return None
        entries = set()
        with os.scandir(path) as listing:
            for entry in listing:
                if len(entries) >= MAX_LISTED_ENTRIES:
                    break
                # Names only: a link is reported as an entry, and reading it
                # still resolves and checks the real path.
                is_directory = entry.is_dir(follow_symlinks=False)
                entries.add(entry.name + ("/" if is_directory else ""))
        return entries

    def _load(self, name: str) -> bytes | None:
        path = self._path(name)
        if path is None or not path.is_file():
            return None
        return path.read_bytes()

    def _store(self, name: str, data: bytes) -> None:
        path = self._path(name)
        if path is None:
            raise HostRefused("File is outside the granted directory")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.written[name] = b""
