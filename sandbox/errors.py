"""Public interpreter errors and private execution-control signals."""

import ast
from typing import Any


class InterpreterError(Exception):
    """Base exception for interpreter errors."""


class UndefinedVariableError(InterpreterError, NameError):
    """Raised when a variable does not exist."""


class UnsupportedOperationError(InterpreterError):
    """Raised when an operation is not supported."""


class SecurityViolationError(InterpreterError):
    """Raised when a security policy is violated."""


class ResourceLimitError(InterpreterError):
    """Raised when execution exceeds a configured resource bound."""


class _Stopped(Exception):
    """An interpreter decision, distinct from a guest program exception."""

    def __init__(self, status: str, reason: str, node: ast.AST | None):
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.node = node


class _Return(Exception):
    """Carries a return value to the current interpreted function call."""

    def __init__(self, value: Any):
        super().__init__()
        self.value = value


class _Break(Exception):
    """Stops the nearest interpreted loop."""

    pass


class _Continue(Exception):
    """Advances the nearest interpreted loop to its next iteration."""

    pass


class GuestError(Exception):
    """A guest-visible error with no counterpart inside the interpreter.

    Interpreted code can raise and catch familiar names such as ``OSError``
    through these classes. A real host exception of the same name is never an
    instance of one of them, so a guest handler cannot swallow a failure of
    the interpreter or of its connection to the host.

    Attributes:
        guest_name: The exception name interpreted code sees.
    """

    guest_name = "Exception"


class GuestOSError(GuestError):
    guest_name = "OSError"


class GuestFileNotFoundError(GuestOSError):
    guest_name = "FileNotFoundError"


class GuestPermissionError(GuestOSError):
    guest_name = "PermissionError"


class GuestAttributeError(GuestError):
    guest_name = "AttributeError"


class GuestImportError(GuestError):
    guest_name = "ImportError"


class GuestModuleNotFoundError(GuestImportError):
    guest_name = "ModuleNotFoundError"


class GuestStopIteration(GuestError):
    guest_name = "StopIteration"


class GuestEOFError(GuestError):
    guest_name = "EOFError"


class GuestUnicodeError(ValueError):
    """Text could not be decoded or encoded; also caught as ``ValueError``."""

    guest_name = "UnicodeError"


class GuestUnicodeDecodeError(GuestUnicodeError):
    guest_name = "UnicodeDecodeError"


class GuestUnicodeEncodeError(GuestUnicodeError):
    guest_name = "UnicodeEncodeError"


GUEST_EXCEPTIONS = {
    cls.guest_name: cls
    for cls in (
        GuestOSError,
        GuestFileNotFoundError,
        GuestPermissionError,
        GuestAttributeError,
        GuestImportError,
        GuestModuleNotFoundError,
        GuestStopIteration,
        GuestEOFError,
        GuestUnicodeError,
        GuestUnicodeDecodeError,
        GuestUnicodeEncodeError,
    )
}
# ``IOError`` has been an alias of ``OSError`` since Python 3.3.
GUEST_EXCEPTIONS["IOError"] = GuestOSError


def guest_error(error: BaseException, message: str) -> BaseException | None:
    """Returns the guest counterpart of a host I/O or text-coding error."""
    if isinstance(error, FileNotFoundError):
        return GuestFileNotFoundError(message)
    if isinstance(error, PermissionError):
        return GuestPermissionError(message)
    if isinstance(error, OSError):
        return GuestOSError(message)
    if isinstance(error, UnicodeDecodeError):
        return GuestUnicodeDecodeError(message)
    if isinstance(error, UnicodeEncodeError):
        return GuestUnicodeEncodeError(message)
    return None
