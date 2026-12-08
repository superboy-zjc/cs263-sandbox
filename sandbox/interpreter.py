"""A deliberately small Python AST interpreter with bounded runtime checks.

This module supplies language-level restrictions. A separate disposable worker
must supply hard wall-time and operating-system memory limits.
"""

from __future__ import annotations

import ast
import cmath
from dataclasses import dataclass
import hashlib
import heapq
import itertools
import math
import operator
import random
import sys
import time
from typing import Any

from sandbox.environment import Environment
from sandbox.errors import (
    GUEST_EXCEPTIONS,
    GuestError,
    ResourceLimitError,
    SecurityViolationError,
    UndefinedVariableError,
    UnsupportedOperationError,
    _Break,
    _Continue,
    _Return,
    _Stopped,
)
from sandbox.grants import Grants
from sandbox.host import Host
from sandbox.hosting import Capabilities, Finished, GuestFile, HostTool
from sandbox.libraries.runtime import Handle
from sandbox.methods import EXTRA_METHODS_BY_TYPE, NOT_HANDLED, extra_method
from sandbox.policy import (
    ALLOWED_EXCEPTION_NAMES,
    MAX_NESTING_DEPTH,
    SAFE_MODULE_MEMBERS,
    Limits,
    Policy,
    check_primitive,
    is_reviewed_format_spec,
)


@dataclass(frozen=True)
class _Builtin:
    name: str


@dataclass
class _Function:
    definition: ast.FunctionDef | ast.Lambda
    scope: Environment
    names: list[str]
    positional_only: int
    defaults: list[Any]
    local_names: set[str]


@dataclass(frozen=True)
class _Method:
    owner: Any
    name: str


@dataclass(frozen=True)
class _Module:
    name: str


@dataclass(frozen=True)
class _ModuleMember:
    module: str
    name: str


@dataclass
class _RandomState:
    generator: random.Random


@dataclass(frozen=True)
class _Bytes:
    value: bytes


@dataclass(frozen=True)
class _HashDigest:
    hexadecimal: str


@dataclass
class _DefaultDict:
    values: dict[Any, Any]
    factory: Any


@dataclass(frozen=True)
class _Infinity:
    sign: int


@dataclass(frozen=True)
class _ItemGetter:
    index: Any


@dataclass(frozen=True)
class _Match:
    text: str
    match_start: int
    match_end: int
    groups: tuple[str, ...] = ()


@dataclass(frozen=True)
class _TypeTag:
    value_type: type


@dataclass(frozen=True)
class _TypingForm:
    """An inert stand-in for a typing name; annotations never execute."""

    name: str


@dataclass(frozen=True)
class _ExceptionValue:
    """The interpreter-owned view of a caught exception.

    Interpreted code never receives the host exception object, whose traceback
    would expose interpreter frames.
    """

    kind: str
    message: str


class _CleanExit(Exception):
    """The guest asked to exit with a success code; not catchable by it."""


class _GuestException(Exception):
    """A guest ``raise Exception``; only ``except Exception`` catches it."""


_BUILTINS = {
    name: _Builtin(name)
    for name in (
        "abs",
        "all",
        "any",
        "bin",
        "bool",
        "chr",
        "complex",
        "dict",
        "divmod",
        "enumerate",
        "eval",
        "exit",
        "filter",
        "float",
        "int",
        "isinstance",
        "len",
        "list",
        "map",
        "max",
        "min",
        "print",
        "range",
        "reversed",
        "round",
        "ord",
        "set",
        "sorted",
        "str",
        "sum",
        "tuple",
        "type",
        "zip",
    )
}
_METHODS_BY_TYPE = {
    dict: frozenset({"items", "keys", "most_common", "values"}),
    _DefaultDict: frozenset({"items", "keys", "values"}),
    list: frozenset(
        {
            "append",
            "clear",
            "count",
            "extend",
            "index",
            "pop",
            "remove",
            "reverse",
            "sort",
        }
    ),
    _HashDigest: frozenset({"hexdigest"}),
    _Match: frozenset({"end", "group", "groups", "start"}),
    _RandomState: frozenset({"choice", "randint"}),
    set: frozenset({"add", "intersection"}),
    str: frozenset(
        {
            "count",
            "capitalize",
            "encode",
            "index",
            "isalpha",
            "isdigit",
            "islower",
            "isupper",
            "isspace",
            "join",
            "lower",
            "format",
            "replace",
            "split",
            "startswith",
            "strip",
            "swapcase",
        }
    ),
    tuple: frozenset({"index"}),
}
for _owner_type, _method_names in EXTRA_METHODS_BY_TYPE.items():
    _METHODS_BY_TYPE[_owner_type] = (
        _METHODS_BY_TYPE.get(_owner_type, frozenset()) | _method_names
    )
_METHODS_BY_TYPE[_DefaultDict] = (
    _METHODS_BY_TYPE[_DefaultDict] | EXTRA_METHODS_BY_TYPE[dict]
)
_MODULES = {
    name: _Module(name)
    for name in (
        "array",
        "cmath",
        "collections",
        "copy",
        "functools",
        "hashlib",
        "heapq",
        "itertools",
        "math",
        "operator",
        "random",
        "re",
        "string",
        "sys",
        "typing",
    )
}
_MODULE_CONSTANTS = {
    ("math", "e"): math.e,
    ("math", "pi"): math.pi,
    ("math", "tau"): math.tau,
    ("sys", "maxsize"): sys.maxsize,
    ("string", "ascii_lowercase"): "abcdefghijklmnopqrstuvwxyz",
    ("string", "ascii_uppercase"): "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    ("string", "digits"): "0123456789",
}
_NUMERIC = (bool, int, float, complex)
_MAX_EVENTS = 128
_MAX_ERROR_CHARS = 256
_PROGRAM_EXCEPTIONS = (
    AssertionError,
    ArithmeticError,
    LookupError,
    TypeError,
    ValueError,
    NameError,
    RuntimeError,
    _GuestException,
    GuestError,
)
_RAISED_BY_NAME = {
    **GUEST_EXCEPTIONS,
    "ArithmeticError": ArithmeticError,
    "AssertionError": AssertionError,
    "Exception": _GuestException,
    "IndexError": IndexError,
    "KeyError": KeyError,
    "LookupError": LookupError,
    "NameError": NameError,
    "NotImplementedError": NotImplementedError,
    "OverflowError": OverflowError,
    "RuntimeError": RuntimeError,
    "TypeError": TypeError,
    "ValueError": ValueError,
    "ZeroDivisionError": ZeroDivisionError,
}
# ``except Exception`` catches guest program errors only. Interpreter stop and
# control-flow signals are deliberately absent from this tuple.
_EXCEPTIONS_BY_NAME = {
    name: _PROGRAM_EXCEPTIONS if name == "Exception" else exception
    for name, exception in _RAISED_BY_NAME.items()
    if name in ALLOWED_EXCEPTION_NAMES
}


def _error_kind(error: BaseException) -> str:
    """Returns the guest-visible exception name."""
    if type(error) is _GuestException:
        return "Exception"
    return getattr(type(error), "guest_name", type(error).__name__)


class Interpreter:
    """Owns trusted bookkeeping separately from the interpreted environment."""

    def __init__(
        self,
        limits: Limits | None = None,
        grants: Grants | None = None,
        host: Host | None = None,
    ):
        """Creates an interpreter with fresh state.

        Args:
            limits: Bounds for interpreted work; defaults to ``Limits()``.
            grants: Capabilities beyond pure computation. The default grants
                nothing, which preserves the pure-computation behavior.
            host: The trusted host that performs granted effects. The default
                host refuses every request.
        """
        self.limits = limits if limits is not None else Limits()
        self.capabilities = Capabilities(
            self,
            grants if grants is not None else Grants(),
            host if host is not None else Host(),
        )
        self.policy = Policy(
            self.limits, **self.capabilities.policy_extensions()
        )
        self.environment = Environment()
        self.steps = 0
        self.output_parts: list[str] = []
        self.output_chars = 0
        self.events: list[dict[str, Any]] = []
        self.call_depth = 0
        self.current_node: ast.AST | None = None
        self.module_random = random.Random(0)
        self.active_exception: BaseException | None = None

    def event(
        self, node: ast.AST | None, operation: str, decision: str, reason: str
    ) -> None:
        event = {
            "line": getattr(node, "lineno", None),
            "column": getattr(node, "col_offset", None),
            # The end of the node lets a report quote the exact expression.
            "end_line": getattr(node, "end_lineno", None),
            "end_column": getattr(node, "end_col_offset", None),
            "operation": operation,
            "decision": decision,
            "reason": reason,
        }
        if len(self.events) < _MAX_EVENTS:
            self.events.append(event)
        elif decision != "allowed":
            # Keep the terminal failure even after a long sequence of calls.
            self.events[-1] = event

    def stop(
        self, status: str, reason: str, node: ast.AST | None = None
    ) -> None:
        raise _Stopped(status, reason, node or self.current_node)

    def tick(self, node: ast.AST | None = None) -> None:
        if node is not None:
            self.current_node = node
        if self.steps >= self.limits.max_steps:
            self.stop("resource_limit", "Execution step limit exceeded", node)
        self.steps += 1

    def validate(self, tree: ast.Module) -> None:
        """Applies the shared policy before evaluating any nodes."""
        self.policy.validate(tree)

    def _execute_module(self, tree: ast.Module) -> Any:
        """Executes validated statements in this interpreter's environment."""
        last = None
        for statement in tree.body:
            result = self.execute(statement, self.environment)
            last = result if isinstance(statement, ast.Expr) else None
        return last

    def eval_node(self, node: ast.AST) -> Any:
        """Evaluates an AST using the original stateful Interpreter interface.

        A module updates environment.variables and returns None, preserving the
        original interface. Use run() for fresh state and structured results.
        All input trees pass the same syntax policy as run().
        """
        if not isinstance(node, ast.AST):
            raise TypeError("Expected a Python AST node")
        if isinstance(node, ast.Module):
            tree = node
        elif isinstance(node, ast.expr):
            tree = ast.Module(body=[ast.Expr(value=node)], type_ignores=[])
        elif isinstance(node, ast.stmt):
            tree = ast.Module(body=[node], type_ignores=[])
        else:
            raise UnsupportedOperationError(
                "Expected a module, statement, or expression"
            )
        try:
            self.validate(tree)
            if isinstance(node, ast.Module):
                self._execute_module(tree)
                return None
            if isinstance(node, ast.expr):
                return self.evaluate(node, self.environment)
            self.execute(node, self.environment)
            return None
        except _CleanExit:
            return None
        except _Stopped as stopped:
            self.event(stopped.node, "execution", "rejected", stopped.reason)
            error_type = {
                "unsupported": UnsupportedOperationError,
                "policy_rejected": SecurityViolationError,
                "resource_limit": ResourceLimitError,
            }.get(stopped.status, UnsupportedOperationError)
            raise error_type(stopped.reason) from None
        except _PROGRAM_EXCEPTIONS as error:
            self.event(
                self.current_node,
                "program",
                "failed",
                f"{_error_kind(error)}: {error}"[:256],
            )
            raise

    def checked(self, value: Any, node: ast.AST | None = None) -> Any:
        value_type = type(value)
        if check_primitive(value, self.limits, node or self.current_node):
            return value
        if (
            value_type in (list, tuple, dict, set, range)
            and len(value) > self.limits.max_collection_items
        ):
            self.stop("resource_limit", "Collection size limit exceeded", node)
        if value_type not in (
            type(None),
            bool,
            int,
            float,
            str,
            list,
            tuple,
            dict,
            set,
            range,
            _Builtin,
            _Bytes,
            _DefaultDict,
            _Function,
            _HashDigest,
            _Infinity,
            _ItemGetter,
            _Match,
            _Module,
            _ModuleMember,
            _RandomState,
            _TypeTag,
            _TypingForm,
            _ExceptionValue,
            HostTool,
            GuestFile,
            Handle,
        ):
            self.stop("unsupported", "Value type is not supported", node)
        return value

    def lookup(self, name: str, scope: Environment) -> Any:
        try:
            return scope.get(name)
        except UndefinedVariableError:
            if name == "__name__":
                # Supports the ``if __name__ == "__main__":`` idiom only.
                return "__main__"
            granted = self.capabilities.resolve(name)
            if granted is not None:
                return granted
            if name in _BUILTINS:
                return _BUILTINS[name]
            raise

    def read_slice(self, node: ast.Slice, scope: Environment) -> slice:
        self.tick(node)

        parts = []
        for part in (node.lower, node.upper, node.step):
            value = (
                self.evaluate(part, scope)
                if part is not None
                else None
            )
            parts.append(value)

        if any(
            value is not None and type(value) not in (int, bool)
            for value in parts
        ):
            raise TypeError("Slice bounds must be integers or None")

        return slice(*parts)
    def read_subscript(self, node: ast.Subscript, scope: Environment) -> Any:
        container = self.evaluate(node.value, scope)
        if type(container) is _TypingForm:
            # A runtime type alias such as ``Pair = Tuple[int, int]`` is inert.
            return container
        if type(container) is Handle:
            return self.capabilities.libraries.getitem(
                container, self.library_index(node.slice, scope), node
            )

        if isinstance(node.slice, ast.Slice):
            index = self.read_slice(node.slice, scope)

            if type(container) not in (list, tuple, str):
                raise TypeError(
                    "Slice reads support only lists and strings"
                )

            # Calculate result length before allocating the slice.
            start, stop, step = index.indices(len(container))
            size = len(range(start, stop, step))

            maximum = (
                self.limits.max_collection_items
                if type(container) in (list, tuple)
                else self.limits.max_source_bytes
            )
            if size > maximum:
                self.stop(
                    "resource_limit",
                    "Slice result size limit exceeded",
                    node,
                )

            return self.checked(container[index])

        # Preserve ordinary indexing.
        index = self.evaluate(node.slice, scope)
        if type(container) not in (
            list,
            tuple,
            dict,
            _DefaultDict,
            str,
            range,
        ):
            raise TypeError("Value does not support indexing")
        if type(container) in (dict, _DefaultDict):
            self.check_key(index)
            if type(container) is _DefaultDict:
                if index not in container.values:
                    if (
                        len(container.values)
                        >= self.limits.max_collection_items
                    ):
                        self.stop(
                            "resource_limit",
                            "Collection size limit exceeded",
                            node,
                        )
                    container.values[index] = self.invoke(
                        container.factory, [], {}, node
                    )
                container = container.values
        elif type(index) not in (int, bool):
            raise TypeError("Sequence index must be an integer")
        return self.checked(container[index])

    def library_index(self, node: ast.AST, scope: Environment) -> Any:
        """Evaluates an index for a library object, allowing nested slices."""
        if isinstance(node, ast.Slice):
            self.tick(node)
            return slice(
                *(
                    self.evaluate(part, scope) if part is not None else None
                    for part in (node.lower, node.upper, node.step)
                )
            )
        if isinstance(node, ast.Tuple):
            self.tick(node)
            return tuple(
                self.library_index(item, scope) for item in node.elts
            )
        return self.evaluate(node, scope)

    def check_key(self, key: Any) -> None:
        if type(key) in (type(None), bool, int, float, complex, str):
            return
        if type(key) is tuple:
            if len(key) > self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            for item in key:
                self.check_key(item)
            return
        raise TypeError("Dictionary keys must be immutable plain values")

    def library_constant(self, module: str, name: str) -> Any:
        """Returns a profile's plain module constant as a guest value."""
        value = self.capabilities.libraries.constant(module, name)
        if type(value) is float and value in (math.inf, -math.inf):
            # The interpreter keeps infinities as its own inert token.
            return _Infinity(1 if value > 0 else -1)
        return value

    def is_program_function(self, value: Any) -> bool:
        """Whether a value is a function this interpreter can invoke."""
        value_type = type(value)
        if value_type is _Function:
            return True
        return value_type is _Builtin and _BUILTINS.get(value.name) is value

    def library_token(self, value: Any) -> tuple[str, ...] | None:
        """Describes an interpreter token that a library call may receive.

        The library runtime turns the description into a real object only if
        a granted profile reviewed it; the token itself never leaves here.
        """
        value_type = type(value)
        if value_type is _Builtin and _BUILTINS.get(value.name) is value:
            return ("type", value.name)
        if value_type is _ModuleMember:
            return ("member", value.module, value.name)
        if value_type is _Infinity:
            return ("infinity", "-" if value.sign < 0 else "+")
        return None

    def store(self, node: ast.AST, value: Any, scope: Environment) -> None:
        self.checked(value)
        if isinstance(node, ast.Name):
            scope.set(node.id, value)
            return
        if isinstance(node, ast.Attribute):
            owner = self.evaluate(node.value, scope)
            if type(owner) is not Handle:
                self.stop(
                    "policy_rejected",
                    "Attribute assignment is limited to library objects",
                    node,
                )
            self.capabilities.libraries.set_attribute(
                owner, node.attr, value, node
            )
            return
        if isinstance(node, ast.Tuple):
            if type(value) not in (list, tuple):
                raise TypeError("Unpacking requires a list or tuple")
            if len(node.elts) != len(value):
                raise ValueError("Incorrect number of values to unpack")
            for target, item in zip(node.elts, value):
                self.store(target, item, scope)
            return
        container = self.evaluate(node.value, scope)
        if type(container) is Handle:
            self.capabilities.libraries.setitem(
                container, self.library_index(node.slice, scope), value, node
            )
            return
        if isinstance(node.slice, ast.Slice):
            if type(container) is not list:
                raise TypeError("Slice assignment requires a list")
            index = self.read_slice(node.slice, scope)
            replacement = self.collect(value, node)
            start, stop, step = index.indices(len(container))
            replaced = len(range(start, stop, step))
            if step != 1 and len(replacement) != replaced:
                raise ValueError(
                    "Extended slice and replacement sizes must match"
                )
            final_size = len(container) - replaced + len(replacement)
            if final_size > self.limits.max_collection_items:
                self.stop(
                    "resource_limit", "Collection size limit exceeded", node
                )
            container[index] = replacement
            return
        index = self.evaluate(node.slice, scope)
        if type(container) is list:
            if type(index) not in (int, bool):
                raise TypeError("List index must be an integer")
        elif type(container) in (dict, _DefaultDict):
            self.check_key(index)
            values = (
                container.values
                if type(container) is _DefaultDict
                else container
            )
            if (
                index not in values
                and len(values) >= self.limits.max_collection_items
            ):
                self.stop(
                    "resource_limit", "Collection size limit exceeded", node
                )
        else:
            raise TypeError(
                "Only lists and dictionaries support item assignment"
            )
        if type(container) is _DefaultDict:
            container.values[index] = value
        else:
            container[index] = value

    def binary(self, op: ast.operator, left: Any, right: Any) -> Any:
        lt, rt = type(left), type(right)
        if lt is Handle or rt is Handle:
            return self.capabilities.libraries.binary(
                op, left, right, self.current_node
            )
        if isinstance(op, ast.BitAnd) and lt is set and rt is set:
            if len(left) + len(right) > 2 * self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            return left & right
        if isinstance(op, ast.Add) and lt is rt and lt in (list, tuple, str):
            maximum = (
                self.limits.max_collection_items
                if lt in (list, tuple)
                else self.limits.max_source_bytes
            )
            if len(left) + len(right) > maximum:
                self.stop("resource_limit", "Sequence size limit exceeded")
            return left + right
        if isinstance(op, ast.Mult) and (
            (lt in (list, tuple, str) and rt in (int, bool))
            or (rt in (list, tuple, str) and lt in (int, bool))
        ):
            sequence, repeat = (
                (left, right) if lt in (list, str) else (right, left)
            )
            maximum = (
                self.limits.max_collection_items
                if type(sequence) in (list, tuple)
                else self.limits.max_source_bytes
            )
            if len(sequence) * max(0, repeat) > maximum:
                self.stop("resource_limit", "Sequence size limit exceeded")
            return sequence * repeat
        if lt not in _NUMERIC or rt not in _NUMERIC:
            raise TypeError(
                "Arithmetic requires numbers or supported sequence operations"
            )
        if isinstance(
            op, (ast.LShift, ast.RShift, ast.BitAnd, ast.BitOr, ast.BitXor)
        ):
            if lt not in (int, bool) or rt not in (int, bool):
                raise TypeError("Bit operations require integers")
        if (
            isinstance(op, ast.Pow)
            and lt in (int, bool)
            and rt in (int, bool)
            and right >= 0
        ):
            lower_bits = max(0, abs(left).bit_length() - 1) * right + 1
            if lower_bits > self.limits.max_int_bits:
                self.stop("resource_limit", "Integer size limit exceeded")
        if isinstance(op, ast.LShift) and rt in (int, bool) and right >= 0:
            if (
                left != 0
                and abs(left).bit_length() + right > self.limits.max_int_bits
            ):
                self.stop("resource_limit", "Integer size limit exceeded")
            if left == 0:
                return 0
        operations = {
            ast.Add: operator.add,
            ast.Sub: operator.sub,
            ast.Mult: operator.mul,
            ast.Div: operator.truediv,
            ast.FloorDiv: operator.floordiv,
            ast.Mod: operator.mod,
            ast.Pow: operator.pow,
            ast.LShift: operator.lshift,
            ast.RShift: operator.rshift,
            ast.BitAnd: operator.and_,
            ast.BitOr: operator.or_,
            ast.BitXor: operator.xor,
        }
        return self.checked(operations[type(op)](left, right))

    def compare(self, op: ast.cmpop, left: Any, right: Any) -> bool:
        if isinstance(op, ast.Is):
            return left is right
        if isinstance(op, ast.IsNot):
            return left is not right
        if type(left) is Handle or type(right) is Handle:
            # An element-wise comparison yields a library object, not a bool.
            return self.capabilities.libraries.compare(
                op, left, right, self.current_node
            )
        if type(left) is set and type(right) is set and isinstance(
            op, (ast.Eq, ast.NotEq)
        ):
            result = left == right
            return not result if isinstance(op, ast.NotEq) else result
        if type(left) is _TypeTag or type(right) is _TypeTag:
            if not isinstance(op, (ast.Eq, ast.NotEq)):
                raise TypeError("Type tags support equality comparisons only")
            result = (
                type(left) is _TypeTag
                and type(right) is _TypeTag
                and left.value_type is right.value_type
            )
            return not result if isinstance(op, ast.NotEq) else result
        if type(left) is complex or type(right) is complex:
            if not isinstance(op, (ast.Eq, ast.NotEq)):
                raise TypeError("Complex numbers do not support ordering")
            result = left == right
            return not result if isinstance(op, ast.NotEq) else result
        if isinstance(op, (ast.In, ast.NotIn)):
            if type(right) in (dict, _DefaultDict):
                self.check_key(left)
                values = right.values if type(right) is _DefaultDict else right
                result = left in values
            elif type(right) in (str, range):
                if type(left) not in (bool, int, float, str, type(None)):
                    raise TypeError("Unsupported membership value")
                result = left in right
            elif type(right) in (list, tuple, set):
                result = any(
                    self.compare(ast.Eq(), left, item) for item in right
                )
            else:
                raise TypeError("Unsupported membership container")
            return not result if isinstance(op, ast.NotIn) else result
        if type(left) is _Infinity or type(right) is _Infinity:
            def order(value: Any) -> tuple[int, Any]:
                if type(value) is _Infinity:
                    return (0 if value.sign < 0 else 2, 0)
                if type(value) in _NUMERIC:
                    return (1, value)
                raise TypeError("Infinity can be compared only with numbers")

            left_order, right_order = order(left), order(right)
            operations = {
                ast.Eq: operator.eq,
                ast.NotEq: operator.ne,
                ast.Lt: operator.lt,
                ast.LtE: operator.le,
                ast.Gt: operator.gt,
                ast.GtE: operator.ge,
            }
            return operations[type(op)](left_order, right_order)
        # Conversion bounds recursive comparisons and rejects cyclic graphs.
        plain_left = self.plain(left, for_comparison=True)
        plain_right = self.plain(right, for_comparison=True)
        operations = {
            ast.Eq: operator.eq,
            ast.NotEq: operator.ne,
            ast.Lt: operator.lt,
            ast.LtE: operator.le,
            ast.Gt: operator.gt,
            ast.GtE: operator.ge,
        }
        return operations[type(op)](plain_left, plain_right)

    def comprehension(
        self,
        element: ast.expr,
        generators: list[ast.comprehension],
        scope: Environment,
    ) -> list[Any]:
        """Evaluate a bounded synchronous comprehension into a plain list."""
        result = []
        comprehension_scope = Environment(parent=scope)

        def visit_generator(index: int) -> None:
            generator = generators[index]
            values = self.iterable(
                self.evaluate(generator.iter, comprehension_scope)
            )
            for value in values:
                self.tick(generator)
                self.store(generator.target, value, comprehension_scope)
                if not all(
                    self.evaluate(condition, comprehension_scope)
                    for condition in generator.ifs
                ):
                    continue
                if index + 1 < len(generators):
                    visit_generator(index + 1)
                    continue
                if len(result) >= self.limits.max_collection_items:
                    self.stop(
                        "resource_limit",
                        "Collection size limit exceeded",
                        element,
                    )
                result.append(
                    self.checked(
                        self.evaluate(element, comprehension_scope)
                    )
                )

        visit_generator(0)
        return result

    def dict_comprehension(
        self,
        key_node: ast.expr,
        value_node: ast.expr,
        generators: list[ast.comprehension],
        scope: Environment,
    ) -> dict[Any, Any]:
        """Evaluate a bounded synchronous dictionary comprehension."""
        result: dict[Any, Any] = {}
        comprehension_scope = Environment(parent=scope)

        def visit_generator(index: int) -> None:
            generator = generators[index]
            values = self.iterable(
                self.evaluate(generator.iter, comprehension_scope)
            )
            for value in values:
                self.tick(generator)
                self.store(generator.target, value, comprehension_scope)
                if not all(
                    self.evaluate(condition, comprehension_scope)
                    for condition in generator.ifs
                ):
                    continue
                if index + 1 < len(generators):
                    visit_generator(index + 1)
                    continue
                key = self.evaluate(key_node, comprehension_scope)
                self.check_key(key)
                if (
                    key not in result
                    and len(result) >= self.limits.max_collection_items
                ):
                    self.stop(
                        "resource_limit",
                        "Collection size limit exceeded",
                        key_node,
                    )
                result[key] = self.checked(
                    self.evaluate(value_node, comprehension_scope)
                )

        visit_generator(0)
        return result

    def evaluate(self, node: ast.AST, scope: Environment) -> Any:
        self.tick(node)
        if isinstance(node, ast.Constant):
            return self.checked(node.value)
        if isinstance(node, ast.Name):
            return self.lookup(node.id, scope)
        if isinstance(node, ast.List):
            if len(node.elts) > self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            return [self.evaluate(item, scope) for item in node.elts]
        if isinstance(node, ast.Set):
            if len(node.elts) > self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            result = set()
            for item in node.elts:
                value = self.evaluate(item, scope)
                self.check_key(value)
                result.add(value)
            return result
        if isinstance(node, ast.Tuple):
            if len(node.elts) > self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            return tuple(self.evaluate(item, scope) for item in node.elts)
        if isinstance(node, ast.Dict):
            result = {}
            for key_node, value_node in zip(node.keys, node.values):
                key = self.evaluate(key_node, scope)
                self.check_key(key)
                value = self.evaluate(value_node, scope)
                if (
                    key not in result
                    and len(result) >= self.limits.max_collection_items
                ):
                    self.stop(
                        "resource_limit", "Collection size limit exceeded"
                    )
                result[key] = value
            return result
        if isinstance(node, ast.Subscript):
            return self.read_subscript(node, scope)
        if isinstance(node, ast.JoinedStr):
            return self.joined_string(node, scope)
        if isinstance(node, ast.Attribute):
            owner = self.evaluate(node.value, scope)
            if type(owner) is _Module:
                constant = _MODULE_CONSTANTS.get((owner.name, node.attr))
                if constant is not None:
                    return self.checked(constant)
                libraries = self.capabilities.libraries
                if libraries is not None and libraries.is_constant(
                    owner.name, node.attr
                ):
                    return self.library_constant(owner.name, node.attr)
                if libraries is not None and libraries.is_dynamic(
                    owner.name, node.attr
                ):
                    return libraries.module_attribute(
                        owner.name, node.attr, node
                    )
                if self.capabilities.is_module(f"{owner.name}.{node.attr}"):
                    return _Module(f"{owner.name}.{node.attr}")
                member = _ModuleMember(owner.name, node.attr)
                if self.module_member_is_approved(member):
                    if owner.name == "typing":
                        return _TypingForm(node.attr)
                    return member
                self.stop(
                    "policy_rejected",
                    "Module member is not approved",
                    node,
                )
            if type(owner) in (Handle, GuestFile):
                if self.capabilities.has_method(owner, node.attr):
                    return _Method(owner, node.attr)
                return self.capabilities.attribute(owner, node.attr, node)
            if type(owner) is _Method and type(owner.owner) is Handle:
                # A reviewed accessor form such as ``table.plot.bar``.
                name = f"{owner.name}.{node.attr}"
                if self.capabilities.has_method(owner.owner, name):
                    return _Method(owner.owner, name)
            if owner is _BUILTINS["set"] and node.attr == "intersection":
                return _Method(owner, node.attr)
            methods = _METHODS_BY_TYPE.get(type(owner), frozenset())
            if node.attr not in methods:
                self.stop(
                    "policy_rejected",
                    "Method is not approved for this value type",
                    node,
                )
            return _Method(owner, node.attr)
        if isinstance(node, (ast.ListComp, ast.GeneratorExp)):
            return self.comprehension(node.elt, node.generators, scope)
        if isinstance(node, ast.DictComp):
            return self.dict_comprehension(
                node.key, node.value, node.generators, scope
            )
        if isinstance(node, ast.Lambda):
            defaults = [
                self.evaluate(value, scope) for value in node.args.defaults
            ]
            names = [
                arg.arg
                for arg in node.args.posonlyargs + node.args.args
            ]
            return _Function(
                node,
                scope,
                names,
                len(node.args.posonlyargs),
                defaults,
                set(names),
            )
        if isinstance(node, ast.BinOp):
            left = self.evaluate(node.left, scope)
            right = self.evaluate(node.right, scope)
            # A refusal of the operation is reported at the whole
            # expression, not at the operand that was evaluated last.
            self.current_node = node
            return self.binary(node.op, left, right)
        if isinstance(node, ast.UnaryOp):
            value = self.evaluate(node.operand, scope)
            if isinstance(node.op, ast.Not):
                return not value
            if type(value) is Handle:
                return self.capabilities.libraries.unary(node.op, value, node)
            if type(value) is _Infinity and isinstance(
                node.op, (ast.UAdd, ast.USub)
            ):
                negate = isinstance(node.op, ast.USub)
                return _Infinity(-value.sign if negate else value.sign)
            if type(value) not in _NUMERIC:
                raise TypeError("Unary arithmetic requires a number")
            operations = {
                ast.UAdd: operator.pos,
                ast.USub: operator.neg,
                ast.Invert: operator.invert,
            }
            return self.checked(operations[type(node.op)](value))
        if isinstance(node, ast.BoolOp):
            for child in node.values:
                value = self.evaluate(child, scope)
                if isinstance(node.op, ast.And) and not value:
                    return value
                if isinstance(node.op, ast.Or) and value:
                    return value
            return value
        if isinstance(node, ast.Compare):
            left = self.evaluate(node.left, scope)
            for op, child in zip(node.ops, node.comparators):
                right = self.evaluate(child, scope)
                self.current_node = node
                if type(left) is Handle or type(right) is Handle:
                    if len(node.ops) != 1:
                        raise TypeError(
                            "Chained comparisons are not supported for "
                            "library objects"
                        )
                    return self.compare(op, left, right)
                if not self.compare(op, left, right):
                    return False
                left = right
            return True
        if isinstance(node, ast.IfExp):
            branch = (
                node.body if self.evaluate(node.test, scope) else node.orelse
            )
            return self.evaluate(branch, scope)
        if isinstance(node, ast.Call):
            function = self.evaluate(node.func, scope)
            args = []
            for argument in node.args:
                if isinstance(argument, ast.Starred):
                    for value in self.iterable(
                        self.evaluate(argument.value, scope)
                    ):
                        if len(args) >= self.limits.max_collection_items:
                            self.stop(
                                "resource_limit",
                                "Expanded argument limit exceeded",
                                argument,
                            )
                        args.append(value)
                else:
                    args.append(self.evaluate(argument, scope))
            kwargs = {
                keyword.arg: self.evaluate(keyword.value, scope)
                for keyword in node.keywords
                if keyword.arg is not None
            }
            return self.invoke(function, args, kwargs, node)
        self.stop("internal_error", "Unexpected expression node", node)

    def invoke(
        self,
        function: Any,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        """Invoke only canonical builtins, interpreted functions, or methods."""
        if type(function) is HostTool:
            return self.capabilities.call(function, args, kwargs, node)
        if (
            type(function) is _Builtin
            and _BUILTINS.get(function.name) is function
        ):
            if (
                function.name == "len"
                and len(args) == 1
                and not kwargs
                and type(args[0]) is Handle
            ):
                return self.capabilities.libraries.length(args[0], node)
            self.event(
                node, f"call:{function.name}", "allowed", "Reviewed builtin"
            )
            return self.builtin(function.name, args, kwargs)
        if type(function) is _Function:
            self.event(
                node, "call:function", "allowed", "Interpreted function"
            )
            return self.call(function, args, kwargs)
        if type(function) is _ItemGetter:
            if kwargs or len(args) != 1:
                raise TypeError("itemgetter expects one value")
            owner = args[0]
            index = function.index
            if type(owner) in (list, tuple, str, range):
                if type(index) not in (bool, int):
                    raise TypeError("Sequence index must be an integer")
            elif type(owner) in (dict, _DefaultDict):
                self.check_key(index)
                if type(owner) is _DefaultDict:
                    owner = owner.values
            else:
                raise TypeError("itemgetter value does not support indexing")
            return self.checked(owner[index])
        if type(function) is _Module and "." in function.name:
            # A class used as a namespace (``datetime.datetime``) is called
            # as the member of that name in its parent module.
            parent, _, tail = function.name.rpartition(".")
            function = _ModuleMember(parent, tail)
        if type(function) is _ModuleMember and self.module_member_is_approved(
            function
        ):
            self.event(
                node,
                f"call:module:{function.module}.{function.name}",
                "allowed",
                "Reviewed virtual module function",
            )
            return self.module_call(function, args, kwargs, node)
        if type(function) is _Method:
            self.event(
                node,
                f"call:method:{function.name}",
                "allowed",
                "Reviewed exact-type method",
            )
            return self.method(function, args, kwargs, node)
        self.stop(
            "policy_rejected", "Call target is not an approved function", node
        )

    def module_member_is_approved(self, member: _ModuleMember) -> bool:
        """Return whether a module member is reviewed or granted for the run."""
        if member.name in SAFE_MODULE_MEMBERS.get(member.module, ()):
            return True
        return self.capabilities.has_member(member.module, member.name)

    def local_names(self, definition: ast.FunctionDef) -> set[str]:
        names = {
            arg.arg
            for arg in definition.args.posonlyargs + definition.args.args
        }
        pending = list(definition.body)
        while pending:
            child = pending.pop()
            if isinstance(child, ast.FunctionDef):
                names.add(child.name)
                continue
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                for alias in child.names:
                    names.add(
                        alias.asname
                        or (
                            alias.name.split(".", maxsplit=1)[0]
                            if isinstance(child, ast.Import)
                            else alias.name
                        )
                    )
                continue
            if isinstance(
                child, (ast.ListComp, ast.DictComp, ast.GeneratorExp)
            ):
                # Comprehension targets live in their own scope in Python 3.
                # Named expressions are unsupported, so no function-local
                # binding can be hidden inside these subtrees.
                continue
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                names.add(child.id)
            pending.extend(ast.iter_child_nodes(child))
        return names

    def execute_block(
        self, statements: list[ast.stmt], scope: Environment
    ) -> None:
        for statement in statements:
            self.execute(statement, scope)

    def execute(self, node: ast.stmt, scope: Environment) -> Any:
        self.tick(node)
        if isinstance(node, ast.Expr):
            return self.evaluate(node.value, scope)
        if isinstance(node, ast.Assign):
            value = self.evaluate(node.value, scope)
            for target in node.targets:
                self.store(target, value, scope)
        elif isinstance(node, ast.AugAssign):
            # Evaluate a subscript target exactly once, before the RHS.
            if isinstance(node.target, ast.Name):
                old = self.lookup(node.target.id, scope)
                operand = self.evaluate(node.value, scope)
                self.current_node = node
                value = self.binary(node.op, old, operand)
                if type(old) is list and isinstance(
                    node.op, (ast.Add, ast.Mult)
                ):
                    old[:] = value
                    value = old
                self.store(node.target, value, scope)
            else:
                target = node.target
                container = self.evaluate(target.value, scope)
                index = self.evaluate(target.slice, scope)
                if type(container) not in (list, dict, _DefaultDict):
                    raise TypeError(
                        "Augmented assignment requires a list or dictionary"
                    )
                if type(container) in (dict, _DefaultDict):
                    self.check_key(index)
                    values = (
                        container.values
                        if type(container) is _DefaultDict
                        else container
                    )
                    if type(container) is _DefaultDict and index not in values:
                        if len(values) >= self.limits.max_collection_items:
                            self.stop(
                                "resource_limit",
                                "Collection size limit exceeded",
                                node,
                            )
                        values[index] = self.invoke(
                            container.factory, [], {}, node
                        )
                elif type(index) not in (int, bool):
                    raise TypeError("List index must be an integer")
                old = (
                    container.values[index]
                    if type(container) is _DefaultDict
                    else container[index]
                )
                operand = self.evaluate(node.value, scope)
                self.current_node = node
                value = self.binary(node.op, old, operand)
                if type(old) is list and isinstance(
                    node.op, (ast.Add, ast.Mult)
                ):
                    old[:] = value
                    value = old
                if type(container) is _DefaultDict:
                    container.values[index] = value
                else:
                    container[index] = value
        elif isinstance(node, ast.Assert):
            if not self.evaluate(node.test, scope):
                raise AssertionError("Assertion failed")
        elif isinstance(node, ast.If):
            branch = (
                node.body if self.evaluate(node.test, scope) else node.orelse
            )
            self.execute_block(branch, scope)
        elif isinstance(node, (ast.For, ast.While)):
            broke = False
            if isinstance(node, ast.For):
                iterable = self.iterable(self.evaluate(node.iter, scope))
            else:
                iterable = None
            while True:
                self.tick(node)
                if isinstance(node, ast.While):
                    if not self.evaluate(node.test, scope):
                        break
                else:
                    try:
                        item = next(iterable)
                    except StopIteration:
                        break
                    self.store(node.target, item, scope)
                try:
                    self.execute_block(node.body, scope)
                except _Break:
                    broke = True
                    break
                except _Continue:
                    continue
            if not broke:
                self.execute_block(node.orelse, scope)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                # The policy already admitted this name as a virtual module or
                # a module of a granted library profile. As in Python,
                # ``import a.b`` binds ``a`` and ``import a.b as c`` binds the
                # submodule.
                name = alias.name if alias.asname else alias.name.split(".")[0]
                scope.set(
                    alias.asname or name,
                    _MODULES.get(name) or _Module(name),
                )
        elif isinstance(node, ast.ImportFrom):
            module = node.module
            if module is None:
                self.stop("internal_error", "Validated import has no module")
            for alias in node.names:
                value = _MODULE_CONSTANTS.get((module, alias.name))
                libraries = self.capabilities.libraries
                if value is None and module == "typing":
                    value = _TypingForm(alias.name)
                if (
                    value is None
                    and libraries is not None
                    and libraries.is_constant(module, alias.name)
                ):
                    value = self.library_constant(module, alias.name)
                elif value is None and self.capabilities.is_module(
                    f"{module}.{alias.name}"
                ):
                    value = _Module(f"{module}.{alias.name}")
                elif value is None:
                    value = _ModuleMember(module, alias.name)
                scope.set(alias.asname or alias.name, value)
        elif isinstance(node, ast.FunctionDef):
            defaults = [
                self.evaluate(value, scope) for value in node.args.defaults
            ]
            names = [arg.arg for arg in node.args.posonlyargs + node.args.args]
            scope.variables[node.name] = _Function(
                node,
                scope,
                names,
                len(node.args.posonlyargs),
                defaults,
                self.local_names(node),
            )
        elif isinstance(node, ast.Try):
            self.execute_try(node, scope)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self.store(
                    node.target, self.evaluate(node.value, scope), scope
                )
        elif isinstance(node, ast.Raise):
            self.raise_exception(node, scope)
        elif isinstance(node, ast.With):
            self.execute_with(node, scope)
        elif isinstance(node, ast.Return):
            raise _Return(
                self.evaluate(node.value, scope) if node.value else None
            )
        elif isinstance(node, ast.Break):
            raise _Break()
        elif isinstance(node, ast.Continue):
            raise _Continue()
        elif not isinstance(node, ast.Pass):
            self.stop("internal_error", "Unexpected statement node", node)
        return None

    def matching_handler(
        self, node: ast.Try, error: BaseException
    ) -> ast.ExceptHandler | None:
        """Returns the first handler whose reviewed names match the error."""
        for handler in node.handlers:
            if handler.type is None:
                return handler
            names = (
                handler.type.elts
                if isinstance(handler.type, ast.Tuple)
                else [handler.type]
            )
            if any(
                isinstance(error, _EXCEPTIONS_BY_NAME[name.id])
                for name in names
            ):
                return handler
        return None

    def execute_try(self, node: ast.Try, scope: Environment) -> None:
        """Executes try/except/else/finally over guest program errors only.

        An interpreter stop (policy, resource, or unsupported) is never caught
        and never runs a guest ``finally`` block, so interpreted code cannot
        continue after the interpreter decided to end the run.
        """
        try:
            try:
                self.execute_block(node.body, scope)
            except _PROGRAM_EXCEPTIONS as error:
                handler = self.matching_handler(node, error)
                if handler is None:
                    raise
                if handler.name is not None:
                    scope.set(
                        handler.name,
                        _ExceptionValue(
                            _error_kind(error), str(error)[:_MAX_ERROR_CHARS]
                        ),
                    )
                previous = self.active_exception
                self.active_exception = error
                try:
                    self.execute_block(handler.body, scope)
                finally:
                    self.active_exception = previous
            else:
                self.execute_block(node.orelse, scope)
        except _Stopped:
            raise
        except (_Return, _Break, _Continue, *_PROGRAM_EXCEPTIONS):
            self.execute_block(node.finalbody, scope)
            raise
        else:
            self.execute_block(node.finalbody, scope)

    def execute_with(self, node: ast.With, scope: Environment) -> None:
        """Executes ``with open(...) as name`` over mediated files only."""
        opened = []
        try:
            for item in node.items:
                handle = self.evaluate(item.context_expr, scope)
                if type(handle) is not GuestFile:
                    self.stop(
                        "unsupported",
                        "Only granted files can be used in a with statement",
                        node,
                    )
                opened.append(handle)
                if item.optional_vars is not None:
                    self.store(item.optional_vars, handle, scope)
            self.execute_block(node.body, scope)
        except _Stopped:
            raise
        except (_Return, _Break, _Continue, *_PROGRAM_EXCEPTIONS):
            for handle in reversed(opened):
                self.capabilities.close(handle, node)
            raise
        else:
            for handle in reversed(opened):
                self.capabilities.close(handle, node)

    def request_exit(self, code: Any, node: ast.AST | None = None) -> None:
        """Ends the guest run as ``sys.exit`` would, without leaving the worker.

        A missing or zero code is a normal completion. Any other code is
        reported as a program error, as a non-zero process exit would be.
        """
        if code is None or (type(code) in (bool, int) and code == 0):
            raise _CleanExit()
        self.stop("program_error", "Program requested exit", node)

    def raise_exception(self, node: ast.Raise, scope: Environment) -> None:
        """Raises a reviewed exception by its statically validated name."""
        target = node.exc
        if target is None:
            if self.active_exception is None:
                raise RuntimeError("No active exception to reraise")
            raise self.active_exception
        message = None
        argument = None
        if isinstance(target, ast.Call):
            if target.args:
                argument = self.evaluate(target.args[0], scope)
            target = target.func
        if target.id == "SystemExit":
            self.request_exit(argument, node)
        if argument is not None:
            message = self.value_string(argument)[:_MAX_ERROR_CHARS]
        exception = _RAISED_BY_NAME[target.id]
        raise exception() if message is None else exception(message)

    def call(
        self,
        function: _Function,
        args: list[Any],
        kwargs: dict[str, Any],
    ) -> Any:
        minimum = len(function.names) - len(function.defaults)
        if len(args) > len(function.names):
            raise TypeError("Too many positional arguments")
        if self.call_depth >= self.limits.max_call_depth:
            self.stop("resource_limit", "Function call depth limit exceeded")

        values_by_name = dict(zip(function.names, args))
        for name, value in kwargs.items():
            if name not in function.names:
                raise TypeError(f"Unexpected keyword argument '{name}'")
            if function.names.index(name) < function.positional_only:
                raise TypeError(
                    f"Positional-only argument '{name}' passed by keyword"
                )
            if name in values_by_name:
                raise TypeError(f"Multiple values for argument '{name}'")
            values_by_name[name] = value

        default_names = function.names[minimum:]
        for name, value in zip(default_names, function.defaults):
            values_by_name.setdefault(name, value)
        missing = [
            name for name in function.names if name not in values_by_name
        ]
        if missing:
            raise TypeError("Missing required function arguments")
        values = [values_by_name[name] for name in function.names]
        scope = Environment(
            dict(zip(function.names, values)),
            function.scope,
            function.local_names,
        )
        self.call_depth += 1
        try:
            if isinstance(function.definition, ast.Lambda):
                return self.evaluate(function.definition.body, scope)
            self.execute_block(function.definition.body, scope)
        except _Return as result:
            return result.value
        finally:
            self.call_depth -= 1
        return None

    def iterable(self, value: Any):
        if type(value) is _DefaultDict:
            return iter(value.values)
        if type(value) is Handle:
            return iter(
                self.capabilities.libraries.iterate(value, self.current_node)
            )
        if type(value) is GuestFile:
            return iter(self.capabilities.lines(value, self.current_node))
        if type(value) not in (list, tuple, dict, set, str, range):
            raise TypeError(
                "Only lists, tuples, dictionaries, sets, strings, and ranges "
                "are iterable"
            )
        return iter(value)

    def collect(self, value: Any, node: ast.AST | None = None) -> list[Any]:
        """Collect an iterable incrementally under the collection limit."""
        result = []
        for item in self.iterable(value):
            self.tick(node)
            if len(result) >= self.limits.max_collection_items:
                self.stop(
                    "resource_limit", "Collection size limit exceeded", node
                )
            result.append(self.checked(item, node))
        return result

    def random_call(
        self,
        generator: random.Random,
        name: str,
        args: list[Any],
    ) -> Any:
        """Apply the bounded deterministic subset of random operations."""
        if name == "randint":
            if len(args) != 2 or any(
                type(value) not in (bool, int) for value in args
            ):
                raise TypeError("randint expects two integers")
            return self.checked(generator.randint(args[0], args[1]))
        if name == "choice":
            if len(args) != 1:
                raise TypeError("choice expects one iterable")
            values = self.collect(args[0])
            if not values:
                raise IndexError("choice requires a non-empty sequence")
            return self.checked(generator.choice(values))
        self.stop("internal_error", "Unexpected random operation")

    def module_call(
        self,
        member: _ModuleMember,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        """Apply one reviewed virtual-module operation."""
        module, name = member.module, member.name
        if self.capabilities.has_member(module, name):
            return self.capabilities.module_call(
                module, name, args, kwargs, node
            )
        if module == "sys" and name == "exit":
            if kwargs or len(args) > 1:
                raise TypeError("sys.exit expects at most one value")
            self.request_exit(args[0] if args else None, node)
        if module == "functools" and name == "reduce":
            if kwargs or not 2 <= len(args) <= 3:
                raise TypeError(
                    "reduce expects a function, an iterable, and an optional "
                    "initial value"
                )
            values = self.collect(args[1], node)
            if len(args) == 3:
                accumulator = args[2]
            elif not values:
                raise TypeError(
                    "reduce() of empty iterable with no initial value"
                )
            else:
                accumulator, values = values[0], values[1:]
            for value in values:
                self.tick(node)
                accumulator = self.checked(
                    self.invoke(args[0], [accumulator, value], {}, node), node
                )
            return accumulator
        if module == "array" and name == "array":
            if kwargs or not 1 <= len(args) <= 2 or type(args[0]) is not str:
                raise TypeError("array.array expects a type code and iterable")
            if len(args) == 1:
                return []
            values = self.collect(args[1], node)
            if len(values) > self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            if any(type(value) not in _NUMERIC for value in values):
                raise TypeError("Reviewed arrays contain numbers only")
            return [self.checked(value) for value in values]
        if module == "collections":
            if kwargs:
                raise TypeError("Reviewed collections use positional arguments")
            if name == "Counter":
                if len(args) != 1:
                    raise TypeError("Counter expects one iterable")
                result: dict[Any, int] = {}
                if type(args[0]) is dict:
                    for key, value in args[0].items():
                        self.check_key(key)
                        if type(value) not in (bool, int):
                            raise TypeError(
                                "Counter mapping values must be integers"
                            )
                        result[key] = value
                    return result
                for value in self.iterable(args[0]):
                    self.tick(node)
                    self.check_key(value)
                    if (
                        value not in result
                        and len(result) >= self.limits.max_collection_items
                    ):
                        self.stop(
                            "resource_limit", "Collection size limit exceeded"
                        )
                    result[value] = result.get(value, 0) + 1
                return result
            if name == "defaultdict":
                if len(args) != 1:
                    raise TypeError("defaultdict expects one factory")
                factory = args[0]
                if not (
                    type(factory) is _Function
                    or factory is _BUILTINS["int"]
                    or factory is _BUILTINS["list"]
                    or factory is _BUILTINS["dict"]
                    or factory is _BUILTINS["set"]
                ):
                    raise TypeError("defaultdict factory is not reviewed")
                return _DefaultDict({}, factory)
            if name == "ChainMap":
                if not args or any(type(value) is not dict for value in args):
                    raise TypeError("ChainMap expects dictionaries")
                result: dict[Any, Any] = {}
                for mapping in reversed(args):
                    for key, value in mapping.items():
                        self.tick(node)
                        self.check_key(key)
                        if (
                            key not in result
                            and len(result) >= self.limits.max_collection_items
                        ):
                            self.stop(
                                "resource_limit",
                                "Collection size limit exceeded",
                            )
                        result[key] = self.checked(value)
                return result
        if module == "itertools" and name == "combinations_with_replacement":
            if kwargs or len(args) != 2 or type(args[1]) not in (bool, int):
                raise TypeError(
                    "combinations_with_replacement expects an iterable and "
                    "integer"
                )
            values = self.collect(args[0], node)
            repeat = args[1]
            if repeat < 0:
                raise ValueError("r must be non-negative")
            count = (
                math.comb(len(values) + repeat - 1, repeat)
                if values or repeat == 0
                else 0
            )
            if count > self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            result = []
            for combination in itertools.combinations_with_replacement(
                values, repeat
            ):
                self.tick(node)
                result.append(tuple(combination))
            return result
        if module == "heapq":
            if kwargs:
                raise TypeError(
                    "Reviewed heap functions use positional arguments"
                )
            if name == "merge":
                combined = []
                for value in args:
                    additions = self.collect(value, node)
                    if (
                        len(combined) + len(additions)
                        > self.limits.max_collection_items
                    ):
                        self.stop(
                            "resource_limit", "Collection size limit exceeded"
                        )
                    combined.extend(additions)
                return self.builtin("sorted", [combined], {})
            if name == "heappush":
                if len(args) != 2 or type(args[0]) is not list:
                    raise TypeError("heapq.heappush expects a list and value")
                if len(args[0]) >= self.limits.max_collection_items:
                    self.stop(
                        "resource_limit", "Collection size limit exceeded"
                    )
                self.checked(args[1], node)
                heapq.heappush(args[0], args[1])
                return None
            if name == "heappop":
                if len(args) != 1 or type(args[0]) is not list:
                    raise TypeError("heapq.heappop expects one list")
                return self.checked(heapq.heappop(args[0]), node)
            if name == "nlargest":
                if len(args) != 2 or type(args[0]) not in (bool, int):
                    raise TypeError(
                        "heapq.nlargest expects an integer and iterable"
                    )
                values = self.collect(args[1], node)
                count = args[0]
                if count < 0:
                    count = 0
                return self.builtin(
                    "sorted", [values], {"reverse": True}
                )[:count]
        if module == "operator" and name == "itemgetter":
            if kwargs or len(args) != 1:
                raise TypeError("itemgetter expects one index")
            self.check_key(args[0])
            return _ItemGetter(args[0])
        if module == "hashlib" and name == "md5":
            if kwargs or len(args) != 1 or type(args[0]) is not _Bytes:
                raise TypeError("hashlib.md5 expects one encoded string")
            hexadecimal = hashlib.md5(
                args[0].value, usedforsecurity=False
            ).hexdigest()
            return _HashDigest(hexadecimal)
        if module == "cmath":
            if kwargs or len(args) != 1 or type(args[0]) not in _NUMERIC:
                raise TypeError(f"cmath.{name} expects one number")
            if name == "phase":
                return self.checked(cmath.phase(args[0]))
            if name == "polar":
                magnitude, angle = cmath.polar(args[0])
                return (self.checked(magnitude), self.checked(angle))
        if module == "math":
            if name == "isclose":
                unknown = set(kwargs) - {"rel_tol", "abs_tol"}
                if unknown or len(args) != 2:
                    raise TypeError("math.isclose received invalid arguments")
                if any(type(value) not in _NUMERIC for value in args):
                    raise TypeError("math.isclose expects numbers")
                if any(
                    type(value) not in _NUMERIC
                    for value in kwargs.values()
                ):
                    raise TypeError("math.isclose tolerances must be numbers")
                return math.isclose(*args, **kwargs)
            if kwargs:
                raise TypeError(
                    "Reviewed math functions use positional arguments"
                )
            if name in ("gcd", "lcm"):
                if not args or any(
                    type(value) not in (bool, int) for value in args
                ):
                    raise TypeError(f"math.{name} expects integers")
                return self.checked(getattr(math, name)(*args))
            arity = {
                "ceil": (1, 1),
                "cos": (1, 1),
                "exp": (1, 1),
                "fabs": (1, 1),
                "floor": (1, 1),
                "isfinite": (1, 1),
                "log": (1, 2),
                "log10": (1, 1),
                "log2": (1, 1),
                "pow": (2, 2),
                "sin": (1, 1),
                "sqrt": (1, 1),
                "tan": (1, 1),
                "trunc": (1, 1),
            }.get(name)
            if arity is None:
                self.stop("internal_error", "Unexpected math operation", node)
            if not arity[0] <= len(args) <= arity[1] or any(
                type(value) not in _NUMERIC for value in args
            ):
                raise TypeError(f"math.{name} received invalid arguments")
            return self.checked(getattr(math, name)(*args))
        if module == "random":
            if kwargs:
                raise TypeError(
                    "Reviewed random functions use positional arguments"
                )
            if name == "Random":
                if len(args) > 1 or (
                    args
                    and type(args[0]) not in (type(None), bool, int, float, str)
                ):
                    raise TypeError("Random expects at most one scalar seed")
                seed = args[0] if args else 0
                return _RandomState(random.Random(seed))
            return self.random_call(self.module_random, name, args)
        if module == "copy" and name == "deepcopy":
            if kwargs or len(args) != 1:
                raise TypeError("copy.deepcopy expects one argument")
            return self.plain(args[0], for_comparison=True)
        if module == "re":
            if kwargs:
                raise TypeError(
                    "Reviewed regular expressions use positional arguments"
                )
            if name == "split":
                if len(args) != 2 or any(
                    type(value) is not str for value in args
                ):
                    raise TypeError("re.split expects a pattern and a string")
                return self.safe_pattern_split(args[0], args[1], node)
            if name == "sub":
                if len(args) != 3 or any(
                    type(value) is not str for value in args
                ):
                    raise TypeError(
                        "re.sub expects a pattern, replacement, and string"
                    )
                return self.safe_pattern_sub(*args, node)
            if name in ("match", "search"):
                if len(args) != 2 or any(
                    type(value) is not str for value in args
                ):
                    raise TypeError(f"re.{name} expects a pattern and a string")
                matches = self.safe_pattern_matches(args[0], args[1], node)
                if name == "match":
                    if matches and matches[0].match_start == 0:
                        return matches[0]
                    return None
                return matches[0] if matches else None
            if name == "finditer":
                if len(args) != 2 or any(
                    type(value) is not str for value in args
                ):
                    raise TypeError(
                        "re.finditer expects a pattern and a string"
                    )
                return self.safe_pattern_matches(args[0], args[1], node)
        self.stop("internal_error", "Unexpected virtual module operation", node)

    def safe_pattern_split(
        self, pattern: str, text: str, node: ast.AST | None
    ) -> list[str]:
        """Split on a small linear-time character-class pattern subset."""
        closing = pattern.find("]")
        if (
            not pattern.startswith("[")
            or closing < 2
            or closing > 33
            or pattern[closing + 1 :] not in ("", r"\s*")
        ):
            self.stop(
                "unsupported",
                "Only a bounded character class with optional whitespace is "
                "supported",
                node,
            )
        delimiters = set(pattern[1:closing])
        skip_whitespace = pattern[closing + 1 :] == r"\s*"
        result = []
        start = 0
        index = 0
        while index < len(text):
            self.tick(node)
            if text[index] not in delimiters:
                index += 1
                continue
            if len(result) >= self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            result.append(text[start:index])
            index += 1
            if skip_whitespace:
                while index < len(text) and text[index].isspace():
                    self.tick(node)
                    index += 1
            start = index
        if len(result) >= self.limits.max_collection_items:
            self.stop("resource_limit", "Collection size limit exceeded")
        result.append(text[start:])
        return result

    def safe_pattern_sub(
        self,
        pattern: str,
        replacement: str,
        text: str,
        node: ast.AST | None,
    ) -> str:
        """Substitute one of the reviewed linear-time pattern forms."""
        if pattern in ("[a-z]", "[A-Z]"):
            lower = pattern == "[a-z]"
            parts = []
            for character in text:
                self.tick(node)
                matched = (
                    "a" <= character <= "z"
                    if lower
                    else "A" <= character <= "Z"
                )
                parts.append(replacement if matched else character)
            return self.checked("".join(parts), node)
        if pattern == r"\s+":
            parts = []
            index = 0
            while index < len(text):
                self.tick(node)
                if not text[index].isspace():
                    parts.append(text[index])
                    index += 1
                    continue
                parts.append(replacement)
                while index < len(text) and text[index].isspace():
                    self.tick(node)
                    index += 1
            return self.checked("".join(parts), node)
        if pattern == r"(\d{4})-(\d{1,2})-(\d{1,2})":
            if replacement != r"\3-\2-\1":
                self.stop(
                    "unsupported",
                    "Reviewed date substitution requires numeric "
                    "backreferences",
                    node,
                )
            result = []
            index = 0
            while index < len(text):
                self.tick(node)
                match = self.date_match_at(text, index)
                if match is None:
                    result.append(text[index])
                    index += 1
                    continue
                end, groups = match
                result.append(f"{groups[2]}-{groups[1]}-{groups[0]}")
                index = end
            return self.checked("".join(result), node)
        self.stop(
            "unsupported",
            "Regular-expression substitution pattern is not reviewed",
            node,
        )

    def date_match_at(
        self, text: str, start: int
    ) -> tuple[int, tuple[str, str, str]] | None:
        """Match YYYY-M-D at start without invoking a regex engine."""
        if start + 8 > len(text) or not text[start : start + 4].isdigit():
            return None
        if text[start + 4] != "-":
            return None
        month_start = start + 5
        month_end = month_start
        while month_end < len(text) and text[month_end].isdigit():
            month_end += 1
            if month_end - month_start > 2:
                return None
        if month_end == month_start or month_end >= len(text):
            return None
        if text[month_end] != "-":
            return None
        day_start = month_end + 1
        day_end = day_start
        while day_end < len(text) and text[day_end].isdigit():
            day_end += 1
            if day_end - day_start > 2:
                return None
        if day_end == day_start:
            return None
        return (
            day_end,
            (
                text[start : start + 4],
                text[month_start:month_end],
                text[day_start:day_end],
            ),
        )

    def safe_pattern_matches(
        self, pattern: str, text: str, node: ast.AST | None
    ) -> list[_Match]:
        """Return matches for a small, audited linear-time pattern grammar."""
        matches: list[_Match] = []
        if pattern == r"^[a-z]+_[a-z]+$":
            left, separator, right = text.partition("_")
            valid = (
                separator == "_"
                and "_" not in right
                and bool(left)
                and bool(right)
                and all("a" <= char <= "z" for char in left + right)
            )
            for _ in text:
                self.tick(node)
            return [_Match(text, 0, len(text))] if valid else []
        if pattern == r"ab{2,3}":
            for index in range(max(0, len(text) - 2)):
                self.tick(node)
                if text.startswith("abb", index):
                    end = index + (4 if text.startswith("abbb", index) else 3)
                    return [_Match(text, index, end)]
            return []
        if pattern == r"ab+?":
            for index in range(max(0, len(text) - 1)):
                self.tick(node)
                if text.startswith("ab", index):
                    return [_Match(text, index, index + 2)]
            return []
        if pattern == r"(P\w+)\W(P\w+)":
            if not text.startswith("P"):
                return []
            index = 1
            while index < len(text) and self.is_word_character(text[index]):
                self.tick(node)
                index += 1
            if index <= 1 or index >= len(text):
                return []
            if self.is_word_character(text[index]) or index + 2 >= len(text):
                return []
            second_start = index + 1
            if text[second_start] != "P":
                return []
            end = second_start + 1
            while end < len(text) and self.is_word_character(text[end]):
                self.tick(node)
                end += 1
            if end <= second_start + 1:
                return []
            return [
                _Match(
                    text,
                    0,
                    end,
                    (text[:index], text[second_start:end]),
                )
            ]
        if pattern == r"^[a-z]$|^([a-z]).*\1$":
            for _ in text:
                self.tick(node)
            valid = (
                len(text) == 1 and "a" <= text <= "z"
            ) or (
                len(text) >= 2
                and "a" <= text[0] <= "z"
                and text[0] == text[-1]
            )
            return (
                [_Match(text, 0, len(text), (text[0],))] if valid else []
            )
        if pattern == r"\w*z.\w*":
            for index, character in enumerate(text[:-1]):
                self.tick(node)
                if character == "z":
                    start = index
                    while start > 0 and self.is_word_character(text[start - 1]):
                        self.tick(node)
                        start -= 1
                    end = index + 2
                    while end < len(text) and self.is_word_character(text[end]):
                        self.tick(node)
                        end += 1
                    return [_Match(text, start, end)]
            return []
        if pattern == r"\w+ly":
            index = 0
            while index < len(text):
                self.tick(node)
                if not self.is_word_character(text[index]):
                    index += 1
                    continue
                start = index
                while index < len(text) and self.is_word_character(text[index]):
                    self.tick(node)
                    index += 1
                word = text[start:index]
                end_offset = word.rfind("ly")
                if end_offset > 0:
                    end = start + end_offset + 2
                    matches.append(_Match(text, start, end))
                    if len(matches) >= self.limits.max_collection_items:
                        self.stop(
                            "resource_limit", "Collection size limit exceeded"
                        )
            return matches
        self.stop(
            "unsupported",
            "Regular-expression search pattern is not reviewed",
            node,
        )

    @staticmethod
    def is_word_character(character: str) -> bool:
        return character == "_" or character.isalnum()

    def method(
        self,
        method: _Method,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        """Apply an allowlisted operation without exposing a bound method."""
        owner = method.owner
        name = method.name
        if type(owner) in (Handle, GuestFile):
            return self.capabilities.method(owner, name, args, kwargs, node)
        if type(owner) is _HashDigest and name == "hexdigest":
            if args or kwargs:
                raise TypeError("hash hexdigest expects no arguments")
            return owner.hexadecimal
        if type(owner) is _Match:
            if kwargs:
                raise TypeError("Match methods use positional arguments")
            if name in ("start", "end"):
                if args:
                    raise TypeError(f"match.{name} expects no arguments")
                return owner.match_start if name == "start" else owner.match_end
            if name == "group":
                if len(args) > 1:
                    raise TypeError("match.group expects at most one index")
                index = args[0] if args else 0
                if type(index) not in (bool, int):
                    raise TypeError("match.group index must be an integer")
                if index == 0:
                    return owner.text[owner.match_start : owner.match_end]
                if 1 <= index <= len(owner.groups):
                    return owner.groups[index - 1]
                raise IndexError("no such group")
            if name == "groups":
                if args:
                    raise TypeError("match.groups expects no arguments")
                return owner.groups
        if type(owner) is _RandomState:
            if kwargs:
                raise TypeError("Random methods use positional arguments")
            return self.random_call(owner.generator, name, args)
        if name != "split" and kwargs and not (
            type(owner) is list and name == "sort"
        ):
            raise TypeError("Reviewed method received an unexpected keyword")
        if type(owner) in (dict, _DefaultDict) and name in (
            "items",
            "keys",
            "values",
        ):
            if args:
                raise TypeError(f"dict.{name} expects no arguments")
            values = owner.values if type(owner) is _DefaultDict else owner
            if name == "keys":
                return list(values)
            if name == "values":
                return list(values.values())
            return list(values.items())
        if type(owner) is dict and name == "most_common":
            if len(args) > 1 or (
                args and type(args[0]) not in (bool, int, type(None))
            ):
                raise TypeError("most_common expects an optional integer")
            items = list(owner.items())
            items.sort(key=lambda item: item[1], reverse=True)
            count = args[0] if args else None
            return items if count is None else items[: max(0, count)]
        if owner is _BUILTINS["set"] and name == "intersection":
            if not args or any(type(value) is not set for value in args):
                raise TypeError("set.intersection expects one or more sets")
            result = set(args[0])
            for value in args[1:]:
                self.tick(node)
                result &= value
            return result
        if type(owner) is set and name == "add":
            if len(args) != 1:
                raise TypeError("set.add expects one argument")
            self.check_key(args[0])
            if (
                args[0] not in owner
                and len(owner) >= self.limits.max_collection_items
            ):
                self.stop("resource_limit", "Collection size limit exceeded")
            owner.add(args[0])
            return None
        if type(owner) is set and name == "intersection":
            if any(type(value) is not set for value in args):
                raise TypeError("set.intersection expects sets")
            result = set(owner)
            for value in args:
                self.tick(node)
                result &= value
            return result
        if type(owner) is list and name == "append":
            if len(args) != 1:
                raise TypeError("list.append expects one argument")
            if len(owner) >= self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            owner.append(self.checked(args[0]))
            return None
        if type(owner) is list and name == "clear":
            if args:
                raise TypeError("list.clear expects no arguments")
            owner.clear()
            return None
        if type(owner) is list and name == "extend":
            if len(args) != 1:
                raise TypeError("list.extend expects one iterable")
            additions = self.collect(args[0], node)
            if len(owner) + len(additions) > self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            owner.extend(self.checked(item) for item in additions)
            return None
        if type(owner) is list and name == "pop":
            if len(args) > 1:
                raise TypeError("list.pop expects at most one argument")
            index = args[0] if args else -1
            if type(index) not in (bool, int):
                raise TypeError("list.pop index must be an integer")
            return self.checked(owner.pop(index))
        if type(owner) is list and name == "sort":
            if args:
                raise TypeError("list.sort accepts only keyword options")
            result = self.builtin("sorted", [owner], kwargs)
            owner[:] = result
            return None
        if type(owner) is list and name == "reverse":
            if args:
                raise TypeError("list.reverse expects no arguments")
            owner.reverse()
            return None
        if type(owner) is list and name == "remove":
            if len(args) != 1:
                raise TypeError("list.remove expects one argument")
            for index, item in enumerate(owner):
                self.tick(node)
                if self.compare(ast.Eq(), item, args[0]):
                    del owner[index]
                    return None
            raise ValueError("list.remove value is absent")
        if type(owner) in (list, tuple, str) and name == "index":
            if len(args) != 1:
                raise TypeError("index expects one argument")
            if type(owner) is str:
                if type(args[0]) is not str:
                    raise TypeError("str.index expects a string")
                return self.checked(owner.index(args[0]))
            for index, item in enumerate(owner):
                self.tick(node)
                if self.compare(ast.Eq(), item, args[0]):
                    return self.checked(index)
            raise ValueError("index value is absent")
        if type(owner) in (list, str) and name == "count":
            if len(args) != 1:
                raise TypeError("count expects one argument")
            if type(owner) is str:
                if type(args[0]) is not str:
                    raise TypeError("str.count expects one string")
                return self.checked(owner.count(args[0]))
            count = 0
            for item in owner:
                self.tick(node)
                if self.compare(ast.Eq(), item, args[0]):
                    count += 1
            return self.checked(count)
        if type(owner) is str and name == "lower":
            if args:
                raise TypeError("str.lower expects no arguments")
            return self.checked(owner.lower())
        if type(owner) is str and name == "capitalize":
            if args:
                raise TypeError("str.capitalize expects no arguments")
            return self.checked(owner.capitalize())
        if type(owner) is str and name == "swapcase":
            if args:
                raise TypeError("str.swapcase expects no arguments")
            return self.checked(owner.swapcase())
        if type(owner) is str and name == "encode":
            if len(args) > 1 or (
                args and args[0] not in ("ascii", "utf-8", "utf8")
            ):
                raise TypeError("str.encode supports ASCII or UTF-8 only")
            encoding = args[0] if args else "utf-8"
            return _Bytes(owner.encode(encoding))
        if type(owner) is str and name == "startswith":
            if len(args) != 1 or type(args[0]) is not str:
                raise TypeError("str.startswith expects one string")
            return owner.startswith(args[0])
        if type(owner) is str and name in (
            "isalpha",
            "isdigit",
            "islower",
            "isspace",
            "isupper",
        ):
            if args:
                raise TypeError(f"str.{name} expects no arguments")
            return getattr(owner, name)()
        if type(owner) is str and name == "format":
            if kwargs or len(args) != 1:
                raise TypeError("str.format supports one positional value")
            remainder = owner.replace("{0}", "")
            if (
                owner.count("{0}") != 1
                or "{" in remainder
                or "}" in remainder
            ):
                self.stop(
                    "policy_rejected",
                    "Unreviewed format fields are prohibited",
                    node,
                )
            return self.checked(
                owner.replace("{0}", self.value_string(args[0]))
            )
        if type(owner) is str and name == "strip":
            if len(args) > 1 or (args and type(args[0]) is not str):
                raise TypeError("str.strip expects at most one string")
            return self.checked(owner.strip(*args))
        if type(owner) is str and name == "replace":
            if len(args) != 2 or any(type(arg) is not str for arg in args):
                raise TypeError("str.replace expects two strings")
            old, new = args
            occurrences = len(owner) + 1 if not old else owner.count(old)
            result_size = len(owner) + occurrences * (len(new) - len(old))
            if result_size > self.limits.max_source_bytes:
                self.stop("resource_limit", "String size limit exceeded")
            return self.checked(owner.replace(old, new))
        if type(owner) is str and name == "split":
            unknown = set(kwargs) - {"sep"}
            if unknown:
                raise TypeError("str.split received an unexpected keyword")
            if "sep" in kwargs:
                if args:
                    raise TypeError("str.split received multiple separators")
                args = [kwargs["sep"]]
            if len(args) > 1 or (
                args and type(args[0]) is not str
            ):
                raise TypeError("str.split expects at most one string")
            if args and not args[0]:
                raise ValueError("empty separator")
            upper_bound = (
                sum(
                    1
                    for index, character in enumerate(owner)
                    if not character.isspace()
                    and (index == 0 or owner[index - 1].isspace())
                )
                if not args
                else owner.count(args[0]) + 1
            )
            if upper_bound > self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            result = owner.split(*args)
            return [self.checked(value) for value in result]
        if type(owner) is str and name == "join":
            if len(args) != 1:
                raise TypeError("str.join expects one iterable")
            values = self.collect(args[0], node)
            if any(type(value) is not str for value in values):
                raise TypeError("str.join items must be strings")
            size = sum(len(value) for value in values)
            size += len(owner) * max(0, len(values) - 1)
            if size > self.limits.max_source_bytes:
                self.stop("resource_limit", "String size limit exceeded")
            return self.checked(owner.join(values))
        result = extra_method(
            self,
            owner.values if type(owner) is _DefaultDict else owner,
            name,
            args,
            kwargs,
            node,
        )
        if result is not NOT_HANDLED:
            return result
        self.stop("internal_error", "Unexpected reviewed method", node)

    def arithmetic_expression(
        self, source: str, node: ast.AST | None
    ) -> Any:
        """Evaluate a numeric expression without Python eval or compilation."""
        if len(source.encode("utf-8")) > self.limits.max_source_bytes:
            self.stop("resource_limit", "Expression source is too large", node)
        tree = ast.parse(source, mode="eval")
        pending = [(tree.body, 0)]
        count = 0
        while pending:
            current, depth = pending.pop()
            count += 1
            if count > self.limits.max_ast_nodes or depth > MAX_NESTING_DEPTH:
                self.stop(
                    "resource_limit", "Expression AST is too large", node
                )
            if isinstance(current, ast.Constant):
                if type(current.value) not in _NUMERIC:
                    self.stop(
                        "policy_rejected",
                        "Arithmetic expressions require numeric literals",
                        node,
                    )
                continue
            if isinstance(current, ast.BinOp) and type(current.op) in {
                ast.Add,
                ast.Sub,
                ast.Mult,
                ast.Div,
                ast.FloorDiv,
                ast.Mod,
                ast.Pow,
            }:
                pending.extend(
                    ((current.left, depth + 1), (current.right, depth + 1))
                )
                continue
            if isinstance(current, ast.UnaryOp) and type(current.op) in {
                ast.UAdd,
                ast.USub,
            }:
                pending.append((current.operand, depth + 1))
                continue
            self.stop(
                "policy_rejected",
                "Expression contains a non-arithmetic operation",
                node,
            )

        def evaluate_expression(current: ast.expr) -> Any:
            self.tick(node)
            if isinstance(current, ast.Constant):
                return self.checked(current.value, node)
            if isinstance(current, ast.BinOp):
                return self.binary(
                    current.op,
                    evaluate_expression(current.left),
                    evaluate_expression(current.right),
                )
            value = evaluate_expression(current.operand)
            return self.checked(
                value if isinstance(current.op, ast.UAdd) else -value,
                node,
            )

        return evaluate_expression(tree.body)

    def builtin(
        self, name: str, args: list[Any], kwargs: dict[str, Any]
    ) -> Any:
        if (
            name in ("abs", "round")
            and args
            and type(args[0]) is Handle
            and not kwargs
        ):
            return self.capabilities.libraries.number_builtin(
                name, args, self.current_node
            )
        if name == "print":
            unknown = set(kwargs) - {"sep", "end"}
            if unknown:
                raise TypeError("print received an unexpected keyword")
            separator = kwargs.get("sep", " ")
            ending = kwargs.get("end", "\n")
            if type(separator) is not str or type(ending) is not str:
                raise TypeError("print sep and end must be strings")
            # Format incrementally without constructing an unbounded repr.
            for index, value in enumerate(args):
                if index:
                    self.write(separator)
                self.print_value(value, nested=False, seen=set(), depth=0)
            self.write(ending)
            return None
        if kwargs and name not in ("max", "min", "sorted"):
            raise TypeError(f"{name} does not accept keyword arguments")
        if name == "eval":
            if len(args) != 1 or type(args[0]) is not str:
                raise TypeError("eval expects one arithmetic expression string")
            return self.arithmetic_expression(args[0], self.current_node)
        if name == "exit":
            if len(args) > 1:
                raise TypeError("exit expects at most one value")
            self.request_exit(args[0] if args else None)
        if name == "divmod":
            if len(args) != 2:
                raise TypeError("divmod expects two numbers")
            return (
                self.binary(ast.FloorDiv(), args[0], args[1]),
                self.binary(ast.Mod(), args[0], args[1]),
            )
        if name == "type":
            if len(args) != 1:
                raise TypeError("type expects one value")
            value_type = type(args[0])
            if value_type is _DefaultDict:
                value_type = dict
            return _TypeTag(value_type)
        if name == "complex":
            if len(args) > 2:
                raise TypeError("complex expects at most two numbers")
            if not args:
                return 0j
            if len(args) == 1:
                if type(args[0]) not in _NUMERIC:
                    raise TypeError("complex expects a number")
                return self.checked(complex(args[0]))
            if any(type(value) not in (bool, int, float) for value in args):
                raise TypeError("complex real and imaginary parts must be real")
            return self.checked(complex(*args))
        if name in ("float", "int", "str"):
            if len(args) > 1:
                raise TypeError(f"{name} expects at most one argument")
            if not args:
                return {"float": 0.0, "int": 0, "str": ""}[name]
            value = args[0]
            if name == "str":
                return self.value_string(value)
            if name == "float":
                if type(value) is str and value.lower() in (
                    "+inf",
                    "+infinity",
                    "inf",
                    "infinity",
                    "-inf",
                    "-infinity",
                ):
                    return _Infinity(-1 if value.startswith("-") else 1)
                if type(value) not in (bool, int, float, str):
                    raise TypeError("float conversion requires a scalar")
                return self.checked(float(value))
            if type(value) not in (bool, int, float, str):
                raise TypeError("int conversion requires a scalar")
            if type(value) is str and len(value) > self.limits.max_int_bits:
                self.stop(
                    "resource_limit", "Integer conversion input is too large"
                )
            return self.checked(int(value))
        if name == "bin":
            if len(args) != 1 or type(args[0]) not in (bool, int):
                raise TypeError("bin expects one integer")
            return self.checked(bin(args[0]))
        if name == "ord":
            if len(args) != 1 or type(args[0]) is not str or len(args[0]) != 1:
                raise TypeError("ord expects one single-character string")
            return self.checked(ord(args[0]))
        if name == "chr":
            if len(args) != 1 or type(args[0]) not in (bool, int):
                raise TypeError("chr expects one integer")
            return self.checked(chr(args[0]))
        if name == "round":
            if not 1 <= len(args) <= 2 or type(args[0]) not in _NUMERIC:
                raise TypeError("round expects a number and optional digits")
            if len(args) == 2 and type(args[1]) not in (bool, int):
                raise TypeError("round digits must be an integer")
            return self.checked(round(*args))
        if name == "bool":
            if kwargs or len(args) > 1:
                raise TypeError("bool expects at most one argument")
            # A table or array has no single truth value and raises here.
            return bool(args[0]) if args else False
        if name == "isinstance":
            if len(args) != 2:
                raise TypeError("isinstance expects two arguments")
            expected_types = (
                args[1] if type(args[1]) is tuple else (args[1],)
            )
            reviewed = {
                _BUILTINS["dict"]: (dict, _DefaultDict),
                _BUILTINS["float"]: (float,),
                _BUILTINS["int"]: (bool, int),
                _BUILTINS["list"]: (list,),
                _BUILTINS["set"]: (set,),
                _BUILTINS["str"]: (str,),
                _BUILTINS["tuple"]: (tuple,),
            }
            dynamic_types = {
                expected.value_type
                for expected in expected_types
                if type(expected) is _TypeTag
            }
            if not expected_types or any(
                not (
                    type(expected) is _TypeTag
                    or (
                        type(expected) is _Builtin
                        and expected in reviewed
                    )
                )
                for expected in expected_types
            ):
                raise TypeError("isinstance type is not reviewed")
            return any(
                (
                    type(expected) is _TypeTag
                    and type(args[0]) in dynamic_types
                )
                or (
                    type(expected) is _Builtin
                    and type(args[0]) in reviewed[expected]
                )
                for expected in expected_types
            )
        if name in ("list", "tuple"):
            if len(args) > 1:
                raise TypeError(f"{name} expects at most one iterable")
            result = self.collect(args[0]) if args else []
            if len(result) > self.limits.max_collection_items:
                self.stop("resource_limit", "Collection size limit exceeded")
            return tuple(result) if name == "tuple" else result
        if name == "dict":
            if len(args) > 1:
                raise TypeError("dict expects at most one iterable")
            if args and type(args[0]) in (dict, _DefaultDict):
                source = (
                    args[0].values
                    if type(args[0]) is _DefaultDict
                    else args[0]
                )
                return {
                    key: self.checked(value) for key, value in source.items()
                }
            result = {}
            values = self.iterable(args[0]) if args else iter(())
            for item in values:
                self.tick()
                if type(item) not in (list, tuple) or len(item) != 2:
                    raise TypeError("dict items must be key-value pairs")
                key, value = item
                self.check_key(key)
                if (
                    key not in result
                    and len(result) >= self.limits.max_collection_items
                ):
                    self.stop(
                        "resource_limit", "Collection size limit exceeded"
                    )
                result[key] = self.checked(value)
            return result
        if name == "set":
            if len(args) > 1:
                raise TypeError("set expects at most one iterable")
            result = set()
            values = self.iterable(args[0]) if args else iter(())
            for value in values:
                self.tick()
                self.check_key(value)
                if (
                    value not in result
                    and len(result) >= self.limits.max_collection_items
                ):
                    self.stop(
                        "resource_limit", "Collection size limit exceeded"
                    )
                result.add(value)
            return result
        if name == "enumerate":
            if not 1 <= len(args) <= 2:
                raise TypeError("enumerate expects one or two arguments")
            start = args[1] if len(args) == 2 else 0
            if type(start) not in (bool, int):
                raise TypeError("enumerate start must be an integer")
            result = []
            for offset, value in enumerate(self.iterable(args[0])):
                self.tick()
                if len(result) >= self.limits.max_collection_items:
                    self.stop(
                        "resource_limit", "Collection size limit exceeded"
                    )
                result.append((self.checked(start + offset), value))
            return result
        if name == "reversed":
            if len(args) != 1:
                raise TypeError("reversed expects one iterable")
            values = self.collect(args[0])
            values.reverse()
            return values
        if name == "zip":
            if not args:
                return []
            iterators = [self.iterable(value) for value in args]
            result = []
            while len(result) < self.limits.max_collection_items:
                items = []
                for iterator in iterators:
                    try:
                        items.append(next(iterator))
                    except StopIteration:
                        return result
                self.tick()
                result.append(tuple(items))
            for iterator in iterators:
                try:
                    next(iterator)
                except StopIteration:
                    return result
            self.stop("resource_limit", "Collection size limit exceeded")
        if name == "map":
            if len(args) < 2:
                raise TypeError("map expects a function and iterables")
            function = args[0]
            iterators = [self.iterable(value) for value in args[1:]]
            result = []
            while True:
                values = []
                for iterator in iterators:
                    try:
                        values.append(next(iterator))
                    except StopIteration:
                        return result
                self.tick()
                if len(result) >= self.limits.max_collection_items:
                    self.stop(
                        "resource_limit", "Collection size limit exceeded"
                    )
                result.append(
                    self.checked(
                        self.invoke(
                            function, values, {}, self.current_node
                        )
                    )
                )
        if name == "filter":
            if len(args) != 2:
                raise TypeError("filter expects a function and one iterable")
            function, values = args
            result = []
            for value in self.iterable(values):
                self.tick()
                keep = (
                    bool(value)
                    if function is None
                    else bool(
                        self.invoke(
                            function, [value], {}, self.current_node
                        )
                    )
                )
                if keep:
                    if len(result) >= self.limits.max_collection_items:
                        self.stop(
                            "resource_limit",
                            "Collection size limit exceeded",
                        )
                    result.append(value)
            return result
        if name in ("all", "any"):
            if len(args) != 1:
                raise TypeError(f"{name} expects one iterable")
            for value in self.iterable(args[0]):
                self.tick()
                if name == "all" and not value:
                    return False
                if name == "any" and value:
                    return True
            return name == "all"
        if name == "sorted":
            if len(args) != 1:
                raise TypeError("sorted expects one iterable")
            unknown = set(kwargs) - {"key", "reverse"}
            if unknown:
                raise TypeError("sorted received an unexpected keyword")
            key_function = kwargs.get("key")
            reverse = kwargs.get("reverse", False)
            if type(reverse) is not bool:
                raise TypeError("sorted reverse must be a Boolean")
            result: list[tuple[Any, Any]] = []
            for value in self.iterable(args[0]):
                self.tick()
                if len(result) >= self.limits.max_collection_items:
                    self.stop(
                        "resource_limit", "Collection size limit exceeded"
                    )
                key = (
                    value
                    if key_function is None
                    else self.invoke(
                        key_function, [value], {}, self.current_node
                    )
                )
                insert_at = len(result)
                for index, (existing_key, _) in enumerate(result):
                    self.tick()
                    operation = ast.Gt() if reverse else ast.Lt()
                    if self.compare(operation, key, existing_key):
                        insert_at = index
                        break
                result.insert(insert_at, (key, value))
            return [value for _, value in result]
        if name == "range":
            if not 1 <= len(args) <= 3 or any(
                type(arg) not in (int, bool) for arg in args
            ):
                raise TypeError("range expects one to three integer arguments")
            start, stop, step = (
                (0, args[0], 1)
                if len(args) == 1
                else (args[0], args[1], args[2] if len(args) == 3 else 1)
            )
            if step == 0:
                raise ValueError("range step cannot be zero")
            count = (
                max(0, (stop - start + step - 1) // step)
                if step > 0
                else max(0, (start - stop - step - 1) // -step)
            )
            if count > self.limits.max_range_items:
                self.stop("resource_limit", "Range size limit exceeded")
            return range(start, stop, step)
        if name in ("len", "abs"):
            if len(args) != 1:
                raise TypeError(f"{name} expects one argument")
            if name == "len":
                self.iterable(args[0])
                return self.checked(len(args[0]))
            if type(args[0]) not in _NUMERIC:
                raise TypeError("abs expects a number")
            return self.checked(abs(args[0]))
        if name == "sum":
            if not 1 <= len(args) <= 2:
                raise TypeError(
                    "sum expects an iterable and optional starting number"
                )
            total = args[1] if len(args) == 2 else 0
            if type(total) not in _NUMERIC:
                raise TypeError("sum start must be a number")
            for item in self.iterable(args[0]):
                self.tick()
                if type(item) not in _NUMERIC:
                    raise TypeError("sum items must be numbers")
                total = self.binary(ast.Add(), total, item)
            return total
        if name in ("min", "max"):
            if not args:
                raise TypeError(f"{name} expects at least one argument")
            unknown = set(kwargs) - {"key"}
            if unknown:
                raise TypeError(f"{name} received an unexpected keyword")
            key_function = kwargs.get("key")
            values = self.iterable(args[0]) if len(args) == 1 else iter(args)
            try:
                result = next(values)
            except StopIteration:
                raise ValueError(f"{name} argument is empty") from None
            result_key = (
                result
                if key_function is None
                else self.invoke(key_function, [result], {}, self.current_node)
            )
            for value in values:
                self.tick()
                op = ast.Lt() if name == "min" else ast.Gt()
                value_key = (
                    value
                    if key_function is None
                    else self.invoke(
                        key_function, [value], {}, self.current_node
                    )
                )
                if self.compare(op, value_key, result_key):
                    result = value
                    result_key = value_key
            return result
        self.stop("internal_error", "Unexpected builtin")

    def joined_string(self, node: ast.JoinedStr, scope: Environment) -> str:
        """Evaluate an f-string without calling the host string formatter.

        Literal parts are validated constants. Each replacement field is an
        ordinary validated expression whose value is rendered by the same
        bounded plain-data renderer used by ``str``.
        """
        parts: list[str] = []
        size = 0
        for part in node.values:
            if isinstance(part, ast.Constant):
                text = part.value
            elif isinstance(part, ast.FormattedValue):
                text = self.formatted_value(part, scope)
            else:
                self.stop("internal_error", "Unexpected f-string part", node)
            size += len(text)
            if size > self.limits.max_source_bytes:
                self.stop("resource_limit", "String size limit exceeded", node)
            parts.append(text)
        return self.checked("".join(parts), node)

    def formatted_value(
        self, node: ast.FormattedValue, scope: Environment
    ) -> str:
        """Render one validated f-string replacement field."""
        self.tick(node)
        value = self.evaluate(node.value, scope)
        spec = ""
        if node.format_spec is not None:
            # The policy accepts only constant specification parts.
            spec = "".join(part.value for part in node.format_spec.values)
        if node.conversion == ord("r"):
            value = self.value_string(value, quoted=True)
        elif node.conversion == ord("s"):
            value = self.value_string(value)
        if not spec:
            return self.value_string(value)
        if type(value) not in (bool, int, float, str):
            raise TypeError(
                "Format specifications apply only to numbers and strings"
            )
        if not is_reviewed_format_spec(spec):
            self.stop(
                "unsupported", "Format specification is not supported", node
            )
        if type(value) in (bool, int) and value.bit_length() > 12_000:
            self.stop(
                "resource_limit", "Formatted integer size limit exceeded", node
            )
        # The value has an exact primitive type and the specification is in
        # the bounded reviewed subset, so no guest-controlled hook can run.
        return self.checked(format(value, spec), node)

    def value_string(self, value: Any, *, quoted: bool = False) -> str:
        """Render a bounded value using Python-compatible container text.

        Args:
            value: The plain-data value to render.
            quoted: Render a top-level string with quotes, as ``repr`` does.
        """
        parts: list[str] = []
        size = 0
        seen: set[int] = set()

        def append(text: str) -> None:
            nonlocal size
            size += len(text)
            if size > self.limits.max_source_bytes:
                self.stop("resource_limit", "String size limit exceeded")
            parts.append(text)

        def render(item: Any, nested: bool, depth: int) -> None:
            self.tick()
            if depth > MAX_NESTING_DEPTH:
                self.stop("resource_limit", "Value nesting limit exceeded")
            if type(item) is str:
                append(repr(item) if nested else item)
                return
            if type(item) in (type(None), bool, int, float):
                append(repr(item))
                return
            if type(item) is range:
                append(f"range({item.start}, {item.stop}, {item.step})")
                return
            if type(item) is _ExceptionValue:
                append(item.message)
                return
            if type(item) is Handle:
                append(self.capabilities.libraries.render(item))
                return
            if type(item) not in (list, tuple, dict, set):
                self.stop(
                    "policy_rejected",
                    "Only plain data values may be converted to text",
                )
            if id(item) in seen:
                append("{...}" if type(item) is dict else "(...)")
                return
            seen.add(id(item))
            if type(item) is dict:
                append("{")
                entries = item.items()
            else:
                opening = {list: "[", tuple: "(", set: "{"}[type(item)]
                append(opening)
                entries = enumerate(item)
            for index, (key, child) in enumerate(entries):
                if index:
                    append(", ")
                if type(item) is dict:
                    render(key, True, depth + 1)
                    append(": ")
                render(child, True, depth + 1)
            if type(item) is tuple and len(item) == 1:
                append(",")
            if type(item) is set and not item:
                parts[-1] = "set("
                append(")")
            else:
                append({list: "]", tuple: ")", dict: "}", set: "}"}[type(item)])
            seen.remove(id(item))

        render(value, quoted, 0)
        return self.checked("".join(parts))

    def write(self, text: str) -> None:
        remaining = self.limits.max_output_chars - self.output_chars
        if len(text) > remaining:
            if remaining:
                self.output_parts.append(text[:remaining])
                self.output_chars += remaining
            self.stop("resource_limit", "Output character limit exceeded")
        self.output_parts.append(text)
        self.output_chars += len(text)

    def print_value(
        self, value: Any, *, nested: bool, seen: set[int], depth: int
    ) -> None:
        self.tick()
        if depth > MAX_NESTING_DEPTH:
            self.stop("resource_limit", "Value nesting limit exceeded")
        if type(value) in (type(None), bool, int, float, str):
            if type(value) is str and not nested:
                self.write(value)
            elif type(value) is int:
                # CPython's configurable decimal conversion limit must not turn
                # an otherwise bounded value into an interpreter failure.
                if value.bit_length() > 12_000:
                    self.stop(
                        "resource_limit", "Printed integer size limit exceeded"
                    )
                self.write(str(value))
            else:
                self.write(repr(value))
            return
        if type(value) is range:
            if (
                max(
                    value.start.bit_length(),
                    value.stop.bit_length(),
                    value.step.bit_length(),
                )
                > 12_000
            ):
                self.stop(
                    "resource_limit", "Printed integer size limit exceeded"
                )
            self.write(f"range({value.start}, {value.stop}, {value.step})")
            return
        if type(value) is _ExceptionValue:
            self.write(value.message)
            return
        if type(value) is Handle:
            self.write(self.capabilities.libraries.render(value))
            return
        if type(value) not in (list, tuple, dict):
            self.stop("policy_rejected", "Only data values may be printed")
        if id(value) in seen:
            if type(value) is dict:
                self.write("{...}")
            elif type(value) is tuple:
                self.write("(...)")
            else:
                self.write("[...]")
            return
        seen.add(id(value))
        if type(value) is dict:
            opening, closing = "{", "}"
        elif type(value) is tuple:
            opening, closing = "(", ")"
        else:
            opening, closing = "[", "]"
        self.write(opening)
        entries = value.items() if type(value) is dict else enumerate(value)
        for index, (key, item) in enumerate(entries):
            if index:
                self.write(", ")
            if type(value) is dict:
                self.print_value(key, nested=True, seen=seen, depth=depth + 1)
                self.write(": ")
            self.print_value(item, nested=True, seen=seen, depth=depth + 1)
        if type(value) is tuple and len(value) == 1:
            self.write(",")
        self.write(closing)
        seen.remove(id(value))

    def plain(self, value: Any, *, for_comparison: bool = False) -> Any:
        """Copies bounded acyclic data into JSON-compatible return values."""
        seen: set[int] = set()
        count = 0

        def convert(item: Any, depth: int) -> Any:
            nonlocal count
            self.tick()
            count += depth > 0
            if (
                count > self.limits.max_collection_items
                or depth > MAX_NESTING_DEPTH
            ):
                self.stop(
                    "resource_limit",
                    "Returned data size or nesting limit exceeded",
                )
            if type(item) in (type(None), bool, int, float, str):
                return self.checked(item)
            if type(item) is _DefaultDict:
                item = item.values
            if type(item) is Handle and for_comparison:
                return self.capabilities.libraries.comparison_key(
                    item, self.current_node
                )
            if type(item) is Handle and not for_comparison:
                # A library object leaves the interpreter only as bounded text.
                return self.capabilities.libraries.render(item)
            if for_comparison and type(item) is range:
                return item
            if type(item) not in (list, tuple, dict, range):
                self.stop("policy_rejected", "Only plain data may be returned")
            if id(item) in seen:
                self.stop("policy_rejected", "Cyclic data cannot be returned")
            seen.add(id(item))
            if type(item) is dict:
                # JSON object keys are strings; rejecting other keys avoids
                # silently merging distinct Python keys during serialization.
                if not for_comparison and any(
                    type(key) is not str for key in item
                ):
                    self.stop(
                        "unsupported",
                        "Returned dictionary keys must be strings",
                    )
                result = {
                    key: convert(child, depth + 1)
                    for key, child in item.items()
                }
            else:
                result = [convert(child, depth + 1) for child in item]
            seen.remove(id(item))
            return result

        return convert(value, 0)


def _run_source(interpreter: Interpreter, code: str) -> dict[str, Any]:
    """Runs one source text on an interpreter and builds the result record."""
    started = time.monotonic()
    value = None
    error = None
    status = "ok"
    final = False
    capabilities = interpreter.capabilities
    try:
        if type(code) is not str:
            interpreter.stop("program_error", "Source must be a string")
        if len(code.encode("utf-8")) > interpreter.limits.max_source_bytes:
            interpreter.stop("resource_limit", "Source byte limit exceeded")
        tree = ast.parse(code)
        interpreter.validate(tree)
        try:
            value = interpreter._execute_module(tree)
        except Finished as finished:
            # A terminal host tool ended the run with an admitted plain value.
            value = finished.value
            final = True
        except _CleanExit:
            value = None
        capabilities.close_all()
        value = interpreter.plain(value)
    except _Stopped as stopped:
        status = stopped.status
        error = stopped.reason
        interpreter.event(
            stopped.node,
            type(stopped.node).__name__ if stopped.node else "execution",
            "rejected",
            stopped.reason,
        )
    except (SyntaxError, UnicodeError) as exception:
        status = "program_error"
        error = f"{type(exception).__name__}: Invalid Python source"
        interpreter.event(None, "parse", "rejected", error)
    except RecursionError:
        status = "resource_limit"
        error = "Interpreter recursion limit exceeded"
        interpreter.event(
            interpreter.current_node, "execution", "rejected", error
        )
    except MemoryError:
        # Raised when the worker's operating-system memory limit is reached.
        status = "resource_limit"
        error = "Process memory limit exceeded"
        interpreter.event(
            interpreter.current_node, "execution", "rejected", error
        )
    except _PROGRAM_EXCEPTIONS as exception:
        status = "program_error"
        error = f"{_error_kind(exception)}: {exception}"[:1024]
        interpreter.event(
            interpreter.current_node, "program", "failed", error[:256]
        )
    except Exception as exception:  # A bug must not expose host tracebacks.
        status = "internal_error"
        error = f"Internal interpreter error: {type(exception).__name__}"
        interpreter.event(
            interpreter.current_node, "execution", "failed", error
        )
    result = {
        "status": status,
        "value": value if status == "ok" else None,
        "stdout": "".join(interpreter.output_parts),
        "steps": interpreter.steps,
        "events": interpreter.events,
        "error": error,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
    }
    if not capabilities.grants.is_empty:
        # Reported only for granted runs so ungranted records keep their shape.
        result["final"] = final
        result["capabilities"] = list(capabilities.audit)
    return result


def run(
    code: str,
    *,
    limits: Limits | None = None,
    grants: Grants | None = None,
    host: Host | None = None,
) -> dict[str, Any]:
    """Interprets a supported program in a fresh environment.

    The last top-level expression is returned as plain data. Output, traversal,
    collection growth, numeric size, and function depth are bounded internally;
    hard process time and memory limits belong to the external worker harness.

    Args:
        code: The guest source text.
        limits: Bounds for interpreted work.
        grants: Capabilities beyond pure computation; none by default.
        host: The trusted host that performs granted effects.
    """
    return _run_source(Interpreter(limits, grants, host), code)


class Session:
    """Runs several steps that share variables, as an agent or notebook does.

    Each step gets fresh step, output, and event budgets. Variables, library
    objects, and tool-call budgets persist until the session is discarded.
    A failed step leaves the assignments it completed, as a notebook cell does.
    Isolation between tasks comes from using one session per task.
    """

    def __init__(
        self,
        limits: Limits | None = None,
        grants: Grants | None = None,
        host: Host | None = None,
    ):
        self.interpreter = Interpreter(limits, grants, host)
        self.steps_run = 0

    def run(self, code: str) -> dict[str, Any]:
        """Runs one step and returns the same record shape as ``run``."""
        interpreter = self.interpreter
        interpreter.steps = 0
        interpreter.output_parts = []
        interpreter.output_chars = 0
        interpreter.events = []
        interpreter.call_depth = 0
        interpreter.current_node = None
        interpreter.active_exception = None
        interpreter.capabilities.audit = []
        self.steps_run += 1
        return _run_source(interpreter, code)
