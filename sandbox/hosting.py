"""Guest-side capability runtime: host tools, mediated files, and libraries.

This module owns every value that stands for something outside the pure
interpreter. Interpreted code holds only inert tokens:

* ``HostTool`` names a granted tool. Calling it sends plain data to the host.
* ``GuestFile`` is a buffered view of a granted logical file.
* ``Handle`` names a library object kept in a private table. Interpreted code
  cannot reach the real object; each operation on a handle is dispatched to a
  reviewed library profile by the object's kind.

Nothing here executes guest code or hands a host object to the guest. The
interpreter passes itself as ``interp`` and this module uses only its public
helpers, so it does not import the interpreter.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import posixpath
from typing import Any

from sandbox.errors import GuestFileNotFoundError, GuestOSError
from sandbox.grants import (
    Grants,
    GrantViolation,
    bind_tool_arguments,
    check_tool_call,
    normalize_file_name,
)
from sandbox.host import Host, HostRefused, ToolFailed
from sandbox.libraries.runtime import Handle, LibraryRuntime
from sandbox.policy import MAX_NESTING_DEPTH


MAX_AUDIT_RECORDS = 1024
FILE_METHODS = frozenset({"close", "read", "readline", "readlines", "write"})
_READ_MODES = frozenset({"r", "rt"})
_WRITE_MODES = frozenset({"w", "wt"})
_ENCODINGS = frozenset({"utf-8", "utf8", "UTF-8"})
MAX_LISTED_ENTRIES = 4096
# Visible only to a run that was granted files. ``os`` here is a virtual
# module with exactly these names; nothing in it reaches the real ``os``.
FILE_MODULES = {
    "os": frozenset({"listdir", "makedirs"}),
    "os.path": frozenset(
        {"basename", "dirname", "exists", "isdir", "isfile", "join", "splitext"}
    ),
}
_PURE_PATH_FUNCTIONS = {
    "basename": posixpath.basename,
    "dirname": posixpath.dirname,
    "join": posixpath.join,
    "splitext": posixpath.splitext,
}


@dataclass(frozen=True)
class HostTool:
    """An interpreter-owned name for one granted host tool."""

    name: str


@dataclass(eq=False)
class GuestFile:
    """A buffered, bounded view of one granted logical file.

    Attributes:
        name: The normalized logical name.
        writable: Whether this is a write buffer.
        text: Decoded content for a readable file.
        position: Read offset into ``text``.
        chunks: Pending text for a writable file.
        size: Characters buffered for writing.
        closed: Whether the file was closed (and, if writable, delivered).
    """

    name: str
    writable: bool
    text: str = ""
    position: int = 0
    chunks: list[str] = field(default_factory=list)
    size: int = 0
    closed: bool = False


class Finished(Exception):
    """A terminal tool ended the run; interpreted code cannot catch this."""

    def __init__(self, value: Any):
        super().__init__()
        self.value = value


class Capabilities:
    """Mediates every granted capability for one interpreter.

    Attributes:
        grants: The capabilities granted to this run or session.
        host: The trusted host that performs effects.
        audit: Bounded guest-side records of capability decisions.
        libraries: The library runtime, present only when a profile is granted.
    """

    def __init__(self, interp: Any, grants: Grants, host: Host):
        self.interp = interp
        self.grants = grants
        self.host = host
        self.audit: list[dict[str, Any]] = []
        self._counts: dict[str, int] = {}
        self._tools = {tool.name: HostTool(tool.name) for tool in grants.tools}
        self._open = HostTool("open") if grants.files else None
        self._files: list[GuestFile] = []
        self.libraries = (
            LibraryRuntime(interp, self, grants) if grants.libraries else None
        )

    # ------------------------------------------------------------------
    # Static policy and name resolution
    # ------------------------------------------------------------------

    def policy_extensions(self) -> dict[str, Any]:
        """Returns the static allowlist additions implied by the grants."""
        methods: frozenset[str] = frozenset()
        attributes: frozenset[str] = frozenset()
        modules: dict[str, frozenset[str]] = {}
        if self.libraries is not None:
            methods |= self.libraries.method_names
            attributes |= self.libraries.attribute_names
            modules = dict(self.libraries.module_members)
        if self._open is not None:
            methods |= FILE_METHODS
            for module, members in FILE_MODULES.items():
                modules[module] = members
                methods |= members
            attributes |= frozenset({"path"})
        return {
            "extra_modules": modules,
            "extra_methods": methods,
            "extra_attributes": attributes,
            "allow_open": self._open is not None,
        }

    def is_module(self, module: str) -> bool:
        """Whether a module name is visible because of this run's grants."""
        if self._open is not None and module in FILE_MODULES:
            return True
        return self.libraries is not None and self.libraries.is_module(module)

    def has_member(self, module: str, member: str) -> bool:
        """Whether a module member is visible because of this run's grants."""
        if self._open is not None and member in FILE_MODULES.get(module, ()):
            return True
        return self.libraries is not None and self.libraries.has_member(
            module, member
        )

    def module_call(
        self,
        module: str,
        member: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        """Calls a member of a module made visible by the grants."""
        if self._open is not None and member in FILE_MODULES.get(module, ()):
            return self.path_call(member, args, kwargs, node)
        return self.libraries.call(module, member, args, kwargs, node)

    def resolve(self, name: str) -> Any:
        """Returns the token bound to a granted global name, or ``None``."""
        if name == "open" and self._open is not None:
            return self._open
        return self._tools.get(name)

    def record(
        self, kind: str, name: str, decision: str, reason: str, size: int = 0
    ) -> None:
        """Appends one bounded capability decision to the audit trail."""
        if len(self.audit) < MAX_AUDIT_RECORDS:
            self.audit.append(
                {
                    "kind": kind,
                    "name": name,
                    "decision": decision,
                    "reason": reason[:200],
                    "size": size,
                }
            )

    def refuse(
        self, kind: str, name: str, reason: str, node: ast.AST | None
    ) -> None:
        """Records a refusal and stops the run; never returns."""
        self.record(kind, name, "refused", reason)
        self.interp.event(node, f"{kind}:{name}"[:96], "rejected", reason)
        self.interp.stop("policy_rejected", reason, node)

    # ------------------------------------------------------------------
    # Host tools
    # ------------------------------------------------------------------

    def call(
        self,
        token: HostTool,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        """Calls a granted tool with plain data and admits a plain result."""
        interp = self.interp
        if token is self._open:
            return self.open(args, kwargs, node)
        if self._tools.get(token.name) is not token:
            interp.stop(
                "policy_rejected",
                "Call target is not an approved function",
                node,
            )
        name = token.name
        grant = self.grants.tool(name)
        bound = bind_tool_arguments(grant, args, kwargs)
        # Arguments leave as bounded plain data: no function, module, method,
        # or library object can cross to the host.
        arguments = {key: interp.plain(value) for key, value in bound.items()}
        try:
            check_tool_call(self.grants, self._counts, name, arguments)
        except GrantViolation as violation:
            self.refuse("tool", name, violation.reason, node)
        try:
            result = self.host.call_tool(name, arguments)
        except HostRefused as refusal:
            self.refuse("tool", name, f"Host refused: {refusal.reason}", node)
        except ToolFailed as failure:
            self.record("tool", name, "failed", failure.message)
            interp.event(node, f"tool:{name}", "failed", failure.message)
            raise RuntimeError(
                f"Tool '{name}' failed: {failure.message}"
            ) from None
        value = self.admit(result, node)
        self.record("tool", name, "allowed", "Granted host tool")
        interp.event(node, f"tool:{name}", "allowed", "Granted host tool")
        if grant.terminal:
            raise Finished(value)
        return value

    def admit(self, value: Any, node: ast.AST | None) -> Any:
        """Copies a host result into bounded interpreter plain data.

        Only exact plain types are admitted. Anything else is refused, so a
        host adapter bug cannot hand a live host object to interpreted code.
        """
        interp = self.interp
        remaining = self.grants.max_tool_result_items

        def convert(item: Any, depth: int) -> Any:
            nonlocal remaining
            remaining -= 1
            if remaining < 0 or depth > MAX_NESTING_DEPTH:
                interp.stop(
                    "resource_limit",
                    "Host result size or nesting limit exceeded",
                    node,
                )
            item_type = type(item)
            if item_type in (type(None), bool, int, float, str):
                return interp.checked(item, node)
            if item_type not in (list, tuple, dict):
                interp.stop(
                    "policy_rejected",
                    "Host returned a value that is not plain data",
                    node,
                )
            if len(item) > interp.limits.max_collection_items:
                interp.stop(
                    "resource_limit", "Collection size limit exceeded", node
                )
            if item_type is dict:
                result = {}
                for key, child in item.items():
                    if type(key) not in (bool, int, float, str, type(None)):
                        interp.stop(
                            "policy_rejected",
                            "Host returned a non-plain dictionary key",
                            node,
                        )
                    result[interp.checked(key, node)] = convert(
                        child, depth + 1
                    )
                return result
            return [convert(child, depth + 1) for child in item]

        return convert(value, 0)

    # ------------------------------------------------------------------
    # Mediated files
    # ------------------------------------------------------------------

    def granted_name(
        self, name: Any, mode: str, node: ast.AST | None
    ) -> tuple[str, int]:
        """Returns the normalized granted name and its byte limit, or stops."""
        try:
            normalized = normalize_file_name(name)
        except GrantViolation as violation:
            self.refuse("file", str(name)[:64], violation.reason, node)
        grant = self.grants.file(normalized, mode)
        if grant is None:
            self.refuse(
                "file",
                normalized[:64],
                f"File is not granted for {mode} access in this run",
                node,
            )
        return normalized, grant.max_bytes

    def read_bytes(self, name: Any, node: ast.AST | None) -> bytes:
        """Reads a granted file through the host, within its byte limit."""
        normalized, max_bytes = self.granted_name(name, "read", node)
        try:
            data = self.host.read_file(normalized)
        except HostRefused as refusal:
            self.refuse("file", normalized[:64], refusal.reason, node)
        except ToolFailed as failure:
            self.record("file", normalized[:64], "failed", failure.message)
            raise GuestFileNotFoundError(failure.message) from None
        if type(data) is not bytes or len(data) > max_bytes:
            self.interp.stop(
                "resource_limit", "File exceeds its granted size", node
            )
        self.record("file", normalized[:64], "allowed", "read", len(data))
        return data

    def write_bytes(self, name: Any, data: bytes, node: ast.AST | None) -> None:
        """Delivers content for a granted file to the host."""
        normalized, max_bytes = self.granted_name(name, "write", node)
        if len(data) > max_bytes:
            self.interp.stop(
                "resource_limit", "File exceeds its granted size", node
            )
        try:
            self.host.write_file(normalized, data)
        except HostRefused as refusal:
            self.refuse("file", normalized[:64], refusal.reason, node)
        except ToolFailed as failure:
            self.record("file", normalized[:64], "failed", failure.message)
            raise GuestOSError(failure.message) from None
        self.record("file", normalized[:64], "allowed", "write", len(data))

    def list_directory(self, name: Any, node: ast.AST | None) -> list[str]:
        """Lists a granted directory through the host.

        Returns entry names; a subdirectory carries a trailing ``/``.
        """
        try:
            normalized = normalize_file_name(name)
        except GrantViolation as violation:
            self.refuse("file", str(name)[:64], violation.reason, node)
        if self.grants.directory(normalized) is None:
            self.refuse(
                "file",
                normalized[:64],
                "Directory is not granted in this run",
                node,
            )
        try:
            entries = self.host.list_files(normalized)
        except HostRefused as refusal:
            self.refuse("file", normalized[:64], refusal.reason, node)
        except ToolFailed as failure:
            self.record("file", normalized[:64], "failed", failure.message)
            raise GuestFileNotFoundError(failure.message) from None
        if (
            type(entries) is not list
            or len(entries) > MAX_LISTED_ENTRIES
            or any(
                type(entry) is not str
                or not entry
                or "/" in entry.rstrip("/")
                or len(entry) > 256
                for entry in entries
            )
        ):
            self.interp.stop(
                "policy_rejected", "Host returned a malformed listing", node
            )
        self.record("file", normalized[:64], "allowed", "list", len(entries))
        return entries

    def _entry_kind(self, name: Any, node: ast.AST | None) -> str:
        """Returns ``"file"``, ``"directory"``, or ``"missing"`` for a name.

        A name outside the grants is reported as missing, which reveals
        nothing about the host: the guest could not open it either.
        """
        try:
            normalized = normalize_file_name(name)
        except GrantViolation:
            return "missing"
        for item in self.grants.files:
            if item.name == normalized:
                return "directory" if item.directory else "file"
        parent, _, tail = normalized.rpartition("/")
        if not parent or self.grants.directory(parent) is None:
            return "missing"
        try:
            entries = self.list_directory(parent, node)
        except GuestFileNotFoundError:
            return "missing"
        if tail in entries:
            return "file"
        return "directory" if tail + "/" in entries else "missing"

    def path_call(
        self,
        member: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        """Implements the virtual ``os`` and ``os.path`` members."""
        interp = self.interp
        if member == "makedirs":
            if len(args) != 1 or set(kwargs) - {"exist_ok"}:
                raise TypeError("makedirs expects a directory name")
            try:
                normalized = normalize_file_name(args[0])
            except GrantViolation as violation:
                self.refuse("file", str(args[0])[:64], violation.reason, node)
            if self.grants.directory(normalized, "write") is None:
                self.refuse(
                    "file",
                    normalized[:64],
                    "Directory is not granted for writing in this run",
                    node,
                )
            try:
                self.host.make_directory(normalized)
            except HostRefused as refusal:
                self.refuse("file", normalized[:64], refusal.reason, node)
            except ToolFailed as failure:
                raise GuestOSError(failure.message) from None
            self.record("file", normalized[:64], "allowed", "mkdir")
            return None
        if kwargs or any(type(item) is not str for item in args):
            raise TypeError(f"{member} expects file name strings")
        if member == "join":
            if not args:
                raise TypeError("join expects at least one name")
            return interp.checked(posixpath.join(*args), node)
        if len(args) != 1:
            raise TypeError(f"{member} expects one file name")
        if member in _PURE_PATH_FUNCTIONS:
            result = _PURE_PATH_FUNCTIONS[member](args[0])
            return interp.checked(
                tuple(result) if type(result) is tuple else result, node
            )
        if member == "listdir":
            return [
                interp.checked(entry.rstrip("/"), node)
                for entry in self.list_directory(args[0], node)
            ]
        kind = self._entry_kind(args[0], node)
        if member == "exists":
            return kind != "missing"
        return kind == ("file" if member == "isfile" else "directory")

    def open(
        self, args: list[Any], kwargs: dict[str, Any], node: ast.AST | None
    ) -> GuestFile:
        """Implements the mediated ``open`` for granted text files."""
        if not 1 <= len(args) <= 2 or set(kwargs) - {"mode", "encoding"}:
            raise TypeError("open expects a file name, a mode, and an encoding")
        mode = args[1] if len(args) == 2 else kwargs.get("mode", "r")
        encoding = kwargs.get("encoding")
        if encoding is not None and encoding not in _ENCODINGS:
            raise ValueError("Only UTF-8 text files are supported")
        if mode in _READ_MODES:
            data = self.read_bytes(args[0], node)
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError("File is not valid UTF-8 text") from None
            name, _ = self.granted_name(args[0], "read", node)
            handle = GuestFile(name, writable=False, text=text)
        elif mode in _WRITE_MODES:
            name, _ = self.granted_name(args[0], "write", node)
            handle = GuestFile(name, writable=True)
        else:
            raise ValueError("Only text modes 'r' and 'w' are supported")
        self._files.append(handle)
        return handle

    def file_method(
        self,
        handle: GuestFile,
        name: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        """Applies one reviewed method to a mediated file."""
        interp = self.interp
        if kwargs or name not in FILE_METHODS:
            raise TypeError("Reviewed file method received bad arguments")
        if name == "close":
            self.close(handle, node)
            return None
        if handle.closed:
            raise ValueError("I/O operation on closed file")
        if name == "write":
            if not handle.writable:
                raise ValueError("File is not open for writing")
            if len(args) != 1 or type(args[0]) is not str:
                raise TypeError("write expects one string")
            _, max_bytes = self.granted_name(handle.name, "write", node)
            if handle.size + len(args[0]) > max_bytes:
                interp.stop(
                    "resource_limit", "File exceeds its granted size", node
                )
            handle.chunks.append(args[0])
            handle.size += len(args[0])
            return len(args[0])
        if handle.writable:
            raise ValueError("File is not open for reading")
        if name == "read":
            if len(args) > 1 or (args and type(args[0]) not in (bool, int)):
                raise TypeError("read expects at most one integer size")
            stop = len(handle.text)
            if args and args[0] >= 0:
                stop = min(stop, handle.position + args[0])
            result = handle.text[handle.position : stop]
            handle.position = stop
            return interp.checked(result, node)
        if args:
            raise TypeError(f"{name} expects no arguments")
        if name == "readline":
            return interp.checked(self._next_line(handle), node)
        return self.lines(handle, node)

    @staticmethod
    def _next_line(handle: GuestFile) -> str:
        end = handle.text.find("\n", handle.position)
        end = len(handle.text) if end < 0 else end + 1
        line = handle.text[handle.position : end]
        handle.position = end
        return line

    def lines(self, handle: GuestFile, node: ast.AST | None) -> list[str]:
        """Returns the remaining lines of a readable file, bounded."""
        interp = self.interp
        if handle.closed or handle.writable:
            raise ValueError("File is not open for reading")
        result = []
        while handle.position < len(handle.text):
            interp.tick(node)
            if len(result) >= interp.limits.max_collection_items:
                interp.stop(
                    "resource_limit", "Collection size limit exceeded", node
                )
            result.append(interp.checked(self._next_line(handle), node))
        return result

    def close(self, handle: GuestFile, node: ast.AST | None) -> None:
        """Closes a file; a write buffer is delivered to the host once."""
        if handle.closed:
            return
        handle.closed = True
        if handle.writable:
            self.write_bytes(
                handle.name, "".join(handle.chunks).encode("utf-8"), node
            )
            handle.chunks.clear()

    def close_all(self) -> None:
        """Delivers files left open when a run completes normally."""
        for handle in self._files:
            self.close(handle, None)
        self._files.clear()

    # ------------------------------------------------------------------
    # Dispatch helpers used by the interpreter
    # ------------------------------------------------------------------

    def has_method(self, owner: Any, name: str) -> bool:
        """Whether ``name`` is a reviewed method for this capability value."""
        if type(owner) is GuestFile:
            return name in FILE_METHODS
        return self.libraries is not None and self.libraries.has_method(
            owner, name
        )

    def attribute(self, owner: Any, name: str, node: ast.AST | None) -> Any:
        """Reads a reviewed non-method attribute of a capability value."""
        if type(owner) is Handle and self.libraries is not None:
            return self.libraries.attribute(owner, name, node)
        self.interp.stop(
            "policy_rejected",
            "Method is not approved for this value type",
            node,
        )

    def method(
        self,
        owner: Any,
        name: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        """Applies a reviewed method to a capability value."""
        if type(owner) is GuestFile:
            return self.file_method(owner, name, args, kwargs, node)
        if self.libraries is None:
            self.interp.stop(
                "policy_rejected", "No library is granted for this run", node
            )
        return self.libraries.method(owner, name, args, kwargs, node)
