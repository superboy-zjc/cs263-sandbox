"""Static syntax policy and shared primitive-value limits.

This module validates structure and configuration. Execution and checks on
resolved call targets remain in sandbox.interpreter.
"""

import ast
from collections.abc import Mapping
from dataclasses import dataclass, field
import math
import re
from typing import Any

from sandbox.errors import _Stopped


@dataclass(frozen=True)
class Limits:
    """Bounds for one fresh execution; counters are never guest variables."""

    max_steps: int = 1_000_000
    max_output_chars: int = 4096
    max_collection_items: int = 1000
    max_range_items: int = 9_223_372_036_854_775_807
    max_int_bits: int = 4096
    max_source_bytes: int = 32_768
    max_ast_nodes: int = 4096
    max_call_depth: int = 32

    def __post_init__(self) -> None:
        for name, value in vars(self).items():
            minimum = 0 if name == "max_output_chars" else 1
            if type(value) is not int or value < minimum:
                raise ValueError(f"{name} must be an integer >= {minimum}")

    @classmethod
    def for_data_work(cls) -> "Limits":
        """Returns larger bounds for programs that process files and tables.

        The defaults suit short computations. A program that reads a document
        or loops over a few thousand records needs longer strings and larger
        collections; these bounds still keep one run to a few megabytes of
        interpreter data and a few seconds of interpreted steps.
        """
        return cls(
            max_steps=5_000_000,
            max_output_chars=65_536,
            max_collection_items=100_000,
            max_source_bytes=1_048_576,
            max_ast_nodes=16_384,
        )


_FORBIDDEN_NAMES = frozenset(
    {
        "exec",
        "compile",
        "open",
        "input",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "dir",
        "object",
        "super",
        "help",
        "breakpoint",
        "quit",
        "memoryview",
    }
)

_ALLOWED_NODES = frozenset(
    {
        ast.Module,
        ast.Expr,
        ast.Constant,
        ast.Name,
        ast.Load,
        ast.Store,
        ast.List,
        ast.Set,
        ast.Tuple,
        ast.Dict,
        ast.Assign,
        ast.AugAssign,
        ast.Assert,
        ast.Import,
        ast.ImportFrom,
        ast.alias,
        ast.Subscript,
        ast.Slice,
        ast.BinOp,
        ast.UnaryOp,
        ast.BoolOp,
        ast.Compare,
        ast.IfExp,
        ast.If,
        ast.For,
        ast.While,
        ast.Break,
        ast.Continue,
        ast.Pass,
        ast.FunctionDef,
        ast.Lambda,
        ast.arguments,
        ast.arg,
        ast.Return,
        ast.Call,
        ast.keyword,
        ast.Attribute,
        ast.Try,
        ast.ExceptHandler,
        ast.ListComp,
        ast.DictComp,
        ast.GeneratorExp,
        ast.comprehension,
        ast.Starred,
        ast.JoinedStr,
        ast.FormattedValue,
        ast.Raise,
        ast.AnnAssign,
        ast.With,
        ast.withitem,
        ast.Add,
        ast.Sub,
        ast.Mult,
        ast.Div,
        ast.FloorDiv,
        ast.Mod,
        ast.Pow,
        ast.LShift,
        ast.RShift,
        ast.BitAnd,
        ast.BitOr,
        ast.BitXor,
        ast.UAdd,
        ast.USub,
        ast.Invert,
        ast.Not,
        ast.And,
        ast.Or,
        ast.Eq,
        ast.NotEq,
        ast.Lt,
        ast.LtE,
        ast.Gt,
        ast.GtE,
        ast.Is,
        ast.IsNot,
        ast.In,
        ast.NotIn,
    }
)

SAFE_METHOD_NAMES = frozenset(
    {
        "append",
        "add",
        "clear",
        "capitalize",
        "count",
        "encode",
        "extend",
        "hexdigest",
        "heappop",
        "heappush",
        "isdigit",
        "index",
        "intersection",
        "isalpha",
        "islower",
        "isspace",
        "isupper",
        "items",
        "join",
        "keys",
        "lower",
        "pop",
        "remove",
        "replace",
        "reverse",
        "sort",
        "split",
        "startswith",
        "start",
        "end",
        "group",
        "strip",
        "swapcase",
        "values",
        "format",
        "array",
        "ChainMap",
        "Counter",
        "defaultdict",
        "finditer",
        "merge",
        "most_common",
        "nlargest",
        "itemgetter",
        "search",
        "match",
        "sub",
        "groups",
        "combinations_with_replacement",
        "Random",
        "ceil",
        "choice",
        "cos",
        "deepcopy",
        "exp",
        "fabs",
        "floor",
        "gcd",
        "isclose",
        "isfinite",
        "lcm",
        "log",
        "log10",
        "log2",
        "pow",
        "phase",
        "polar",
        "md5",
        "randint",
        "sin",
        "sqrt",
        "tan",
        "trunc",
        # Additional exact-type methods (see sandbox/methods.py).
        "center",
        "close",
        "copy",
        "difference",
        "discard",
        "endswith",
        "exit",
        "find",
        "get",
        "insert",
        "isalnum",
        "isnumeric",
        "issubset",
        "issuperset",
        "ljust",
        "lstrip",
        "read",
        "readline",
        "readlines",
        "reduce",
        "rfind",
        "rjust",
        "rsplit",
        "rstrip",
        "setdefault",
        "splitlines",
        "title",
        "union",
        "update",
        "upper",
        "write",
        "zfill",
    }
)

SAFE_MODULE_MEMBERS = {
    "array": frozenset({"array"}),
    "cmath": frozenset({"phase", "polar"}),
    "collections": frozenset({"ChainMap", "Counter", "defaultdict"}),
    "copy": frozenset({"deepcopy"}),
    "functools": frozenset({"reduce"}),
    "hashlib": frozenset({"md5"}),
    "heapq": frozenset({"heappop", "heappush", "merge", "nlargest"}),
    "itertools": frozenset({"combinations_with_replacement"}),
    "math": frozenset(
        {
            "ceil",
            "cos",
            "e",
            "exp",
            "fabs",
            "floor",
            "gcd",
            "isclose",
            "isfinite",
            "lcm",
            "log",
            "log10",
            "log2",
            "pi",
            "pow",
            "sin",
            "sqrt",
            "tan",
            "tau",
            "trunc",
        }
    ),
    "operator": frozenset({"itemgetter"}),
    "random": frozenset({"Random", "choice", "randint"}),
    "re": frozenset({"finditer", "match", "search", "split", "sub"}),
    "string": frozenset({"ascii_lowercase", "ascii_uppercase", "digits"}),
    "sys": frozenset({"exit", "maxsize"}),
    # Typing names are inert tokens: annotations are never evaluated.
    "typing": frozenset(
        {
            "Any",
            "Callable",
            "Dict",
            "FrozenSet",
            "Iterable",
            "Iterator",
            "List",
            "Mapping",
            "Optional",
            "Sequence",
            "Set",
            "Tuple",
            "Union",
        }
    ),
}

SAFE_VALUE_ATTRIBUTES = frozenset(
    {
        "ascii_lowercase",
        "ascii_uppercase",
        "digits",
        "e",
        "maxsize",
        "pi",
        "tau",
    }
)

MAX_NESTING_DEPTH = 64
MAX_FORMAT_WIDTH = 512
MAX_FORMAT_PRECISION = 64
# The reviewed subset of the format mini-language. Locale-dependent ("n"),
# character ("c"), and nested replacement fields are deliberately excluded.
_FORMAT_SPEC = re.compile(
    r"(?:(?P<fill>.)?(?P<align>[<>=^]))?"
    r"(?P<sign>[-+ ])?(?P<alternate>#)?(?P<zero>0)?"
    r"(?P<width>[0-9]{1,4})?(?P<grouping>[,_])?"
    r"(?:\.(?P<precision>[0-9]{1,3}))?"
    r"(?P<kind>[bdoxXeEfFgGs%])?"
)
_FORMAT_CONVERSIONS = frozenset({-1, ord("r"), ord("s")})
ALLOWED_EXCEPTION_NAMES = frozenset(
    {
        "ArithmeticError",
        "AssertionError",
        "AttributeError",
        "EOFError",
        "Exception",
        "FileNotFoundError",
        "IOError",
        "ImportError",
        "IndexError",
        "KeyError",
        "LookupError",
        "ModuleNotFoundError",
        "NameError",
        "NotImplementedError",
        "OSError",
        "OverflowError",
        "PermissionError",
        "RuntimeError",
        "StopIteration",
        "TypeError",
        "UnicodeDecodeError",
        "UnicodeEncodeError",
        "UnicodeError",
        "ValueError",
        "ZeroDivisionError",
    }
)
# ``raise SystemExit`` ends the guest run exactly as the ``exit`` builtin does.
RAISABLE_EXCEPTION_NAMES = ALLOWED_EXCEPTION_NAMES | {"SystemExit"}
# Annotations are validated structurally and never evaluated.
_ANNOTATION_NODES = (
    ast.Name,
    ast.Attribute,
    ast.Subscript,
    ast.Tuple,
    ast.List,
    ast.Constant,
    ast.BinOp,
    ast.BitOr,
    ast.BoolOp,
    ast.Or,
    ast.And,
    ast.Load,
)


def is_reviewed_format_spec(spec: str) -> bool:
    """Returns whether a format specification is in the bounded subset.

    Width and precision are bounded here because the host formatter allocates
    the padded text before any interpreter size check can run.
    """
    if type(spec) is not str:
        return False
    match = _FORMAT_SPEC.fullmatch(spec)
    if match is None:
        return False
    width = match.group("width")
    precision = match.group("precision")
    return (width is None or int(width) <= MAX_FORMAT_WIDTH) and (
        precision is None or int(precision) <= MAX_FORMAT_PRECISION
    )


def check_primitive(
    value: Any, limits: Limits, node: ast.AST | None = None
) -> bool:
    """Checks scalar bounds, returning False for non-primitive values."""
    value_type = type(value)
    if value_type not in (type(None), bool, int, float, complex, str):
        return False
    if value_type is int and value.bit_length() > limits.max_int_bits:
        raise _Stopped("resource_limit", "Integer size limit exceeded", node)
    if value_type is float and not math.isfinite(value):
        raise _Stopped("resource_limit", "Non-finite numeric result", node)
    if value_type is complex and not (
        math.isfinite(value.real) and math.isfinite(value.imag)
    ):
        raise _Stopped("resource_limit", "Non-finite numeric result", node)
    if value_type is str and len(value) > limits.max_source_bytes:
        raise _Stopped("resource_limit", "String size limit exceeded", node)
    return True


@dataclass(frozen=True)
class Policy:
    """Validates the complete AST before any submitted operation executes.

    The optional fields widen the static allowlists only for one run that was
    explicitly granted a reviewed library profile or file access. They never
    authorize an operation by themselves: the interpreter still resolves every
    call by the exact owner type and the granted capability.

    Attributes:
        limits: Bounds applied to source, constants, and the AST.
        extra_modules: Granted library modules and their reviewed members.
        extra_methods: Method names reviewed for a granted library.
        extra_attributes: Value attributes reviewed for a granted library.
        allow_open: Whether the mediated ``open`` builtin is visible.
    """

    limits: Limits
    extra_modules: Mapping[str, frozenset[str]] = field(default_factory=dict)
    extra_methods: frozenset[str] = frozenset()
    extra_attributes: frozenset[str] = frozenset()
    allow_open: bool = False

    @staticmethod
    def stop(status: str, reason: str, node: ast.AST) -> None:
        raise _Stopped(status, reason, node)

    def validate(self, tree: ast.Module) -> None:
        """Checks the complete AST, including branches that will not execute."""
        direct_method_attributes = {
            id(node.func)
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
        }
        direct_starred_args = {
            id(argument)
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            for argument in node.args
            if isinstance(argument, ast.Starred)
        }
        pending = [(tree, 0, 0, 0)]
        count = 0
        while pending:
            node, depth, function_depth, loop_depth = pending.pop()
            count += 1
            if count > self.limits.max_ast_nodes or depth > MAX_NESTING_DEPTH:
                self.stop(
                    "resource_limit", "AST size or nesting limit exceeded", node
                )
            if isinstance(
                node,
                (
                    ast.Global,
                    ast.Nonlocal,
                ),
            ):
                self.stop(
                    "policy_rejected",
                    f"{type(node).__name__} is prohibited",
                    node,
                )
            if isinstance(node, ast.Attribute) and (
                id(node) not in direct_method_attributes
                or (
                    node.attr not in SAFE_METHOD_NAMES
                    and node.attr not in self.extra_methods
                )
            ):
                if (
                    node.attr not in SAFE_VALUE_ATTRIBUTES
                    and node.attr not in self.extra_attributes
                ):
                    self.stop(
                        "policy_rejected",
                        "Attribute access is limited to reviewed operations",
                        node,
                    )
            if type(node) not in _ALLOWED_NODES:
                self.stop(
                    "unsupported",
                    f"{type(node).__name__} is not supported",
                    node,
                )
            if (
                isinstance(node, ast.Starred)
                and id(node) not in direct_starred_args
            ):
                self.stop(
                    "unsupported",
                    "Starred values are supported only in call arguments",
                    node,
                )
            if isinstance(node, (ast.Name, ast.arg, ast.FunctionDef)):
                name = (
                    node.id
                    if isinstance(node, ast.Name)
                    else node.arg
                    if isinstance(node, ast.arg)
                    else node.name
                )
                reads_module_name = (
                    name == "__name__"
                    and isinstance(node, ast.Name)
                    and isinstance(node.ctx, ast.Load)
                )
                opens_granted_file = (
                    name == "open"
                    and self.allow_open
                    and isinstance(node, ast.Name)
                    and isinstance(node.ctx, ast.Load)
                )
                if (
                    (name != "_" and name.startswith("_"))
                    or name in _FORBIDDEN_NAMES
                ) and not (reads_module_name or opens_granted_file):
                    self.stop(
                        "policy_rejected", "Reserved or prohibited name", node
                    )
            if isinstance(node, ast.arg):
                # The annotation is checked structurally and never evaluated.
                count += self.validate_annotation(node.annotation)
                continue
            if isinstance(node, ast.AnnAssign):
                count += self.validate_annotation(node.annotation)
                if not isinstance(node.target, ast.Name):
                    self.stop(
                        "unsupported",
                        "Only names support annotated assignment",
                        node,
                    )
                pending.append(
                    (node.target, depth + 1, function_depth, loop_depth)
                )
                if node.value is not None:
                    pending.append(
                        (node.value, depth + 1, function_depth, loop_depth)
                    )
                continue
            if isinstance(node, ast.Raise):
                self.validate_raise(node)
            if isinstance(node, ast.With):
                self.validate_with(node)
            if isinstance(node, ast.Constant):
                if not check_primitive(node.value, self.limits, node):
                    self.stop(
                        "unsupported", "Value type is not supported", node
                    )
            if isinstance(node, ast.FormattedValue):
                self.validate_formatted_value(node)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    # A dotted name is importable only as a granted library
                    # submodule; ``import a.b`` binds ``a``, which the profile
                    # must also declare.
                    root = alias.name.partition(".")[0]
                    if not (
                        alias.name in self.extra_modules
                        and (alias.asname or root in self.extra_modules)
                    ) and (
                        alias.name not in SAFE_MODULE_MEMBERS
                        or "." in alias.name
                    ):
                        self.stop(
                            "policy_rejected",
                            "Module is not approved",
                            node,
                        )
                    self.validate_import_name(alias.asname or root, node)
            if isinstance(node, ast.ImportFrom):
                members = SAFE_MODULE_MEMBERS.get(
                    node.module, frozenset()
                ) | self.extra_modules.get(node.module, frozenset())
                if (
                    node.level
                    or node.module is None
                    or (
                        node.module not in SAFE_MODULE_MEMBERS
                        and node.module not in self.extra_modules
                    )
                    or any(
                        alias.name not in members
                        and f"{node.module}.{alias.name}"
                        not in self.extra_modules
                        for alias in node.names
                    )
                ):
                    self.stop(
                        "policy_rejected",
                        "Module member is not approved",
                        node,
                    )
                for alias in node.names:
                    self.validate_import_name(alias.asname or alias.name, node)
            if isinstance(node, ast.Call) and node.keywords:
                names = [keyword.arg for keyword in node.keywords]
                if any(name is None for name in names):
                    self.stop(
                        "unsupported",
                        "Keyword unpacking is not supported",
                        node,
                    )
                if any(
                    name.startswith("_") or name in _FORBIDDEN_NAMES
                    for name in names
                    if name is not None
                ):
                    self.stop(
                        "policy_rejected",
                        "Reserved or prohibited keyword name",
                        node,
                    )
            if isinstance(node, ast.Try):
                self.validate_try(node)
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self.validate_target(target, allow_attribute=True)
            if isinstance(node, ast.Assert) and node.msg is not None:
                self.stop(
                    "unsupported", "Assertion messages are not supported", node
                )
            if isinstance(node, (ast.AugAssign, ast.For)):
                self.validate_target(node.target)
            if isinstance(node, ast.AugAssign) and isinstance(
                node.target, ast.Subscript
            ) and isinstance(node.target.slice, ast.Slice):
                self.stop(
                    "unsupported",
                    "Augmented slice assignment is not supported",
                    node,
                )
            if isinstance(node, ast.comprehension):
                if node.is_async:
                    self.stop(
                        "unsupported",
                        "Asynchronous comprehensions are not supported",
                        node,
                    )
                self.validate_target(node.target)
            if isinstance(node, ast.Dict) and any(
                key is None for key in node.keys
            ):
                self.stop(
                    "unsupported", "Dictionary unpacking is not supported", node
                )
            if isinstance(node, ast.Return) and not function_depth:
                self.stop("unsupported", "Return outside a function", node)
            if isinstance(node, (ast.Break, ast.Continue)) and not loop_depth:
                self.stop("unsupported", "Loop control outside a loop", node)
            if isinstance(node, (ast.FunctionDef, ast.Lambda)):
                args = node.args
                if (
                    (
                        isinstance(node, ast.FunctionDef)
                        and (
                            node.decorator_list
                            or getattr(node, "type_params", [])
                        )
                    )
                    or args.vararg
                    or args.kwarg
                    or args.kwonlyargs
                ):
                    self.stop(
                        "unsupported",
                        "Only basic positional-or-keyword functions are "
                        "supported",
                        node,
                    )
                names = [arg.arg for arg in args.posonlyargs + args.args]
                if len(names) != len(set(names)):
                    self.stop(
                        "unsupported", "Duplicate function argument", node
                    )
                if isinstance(node, ast.FunctionDef):
                    count += self.validate_annotation(node.returns)
                    # Defaults execute in the enclosing scope; the function
                    # body has its own loop and return context.
                    pending.append(
                        (args, depth + 1, function_depth, loop_depth)
                    )
                    pending.extend(
                        (child, depth + 1, function_depth + 1, 0)
                        for child in reversed(node.body)
                    )
                    continue
            if isinstance(node, (ast.For, ast.While)):
                pending.extend(
                    (child, depth + 1, function_depth, loop_depth + 1)
                    for child in reversed(node.body)
                )
                pending.extend(
                    (child, depth + 1, function_depth, loop_depth)
                    for child in reversed(node.orelse)
                )
                headers = (
                    [node.iter, node.target]
                    if isinstance(node, ast.For)
                    else [node.test]
                )
                pending.extend(
                    (child, depth + 1, function_depth, loop_depth)
                    for child in headers
                )
                continue
            pending.extend(
                (child, depth + 1, function_depth, loop_depth)
                for child in reversed(list(ast.iter_child_nodes(node)))
            )

    def validate_target(
        self, node: ast.AST, allow_attribute: bool = False
    ) -> None:
        """Checks an assignment target.

        Attribute targets are accepted only in a plain assignment and only for
        a name a granted library profile lists; the interpreter then requires
        the owner to be a library object whose kind allows that assignment.
        """
        if isinstance(node, ast.Tuple):
            if not node.elts:
                self.stop(
                    "unsupported", "Empty assignment target", node
                )
            for child in node.elts:
                self.validate_target(child, allow_attribute)
            return
        if (
            allow_attribute
            and isinstance(node, ast.Attribute)
            and node.attr in self.extra_attributes
        ):
            return
        if not isinstance(node, (ast.Name, ast.Subscript)):
            self.stop(
                "unsupported",
                "Only name and subscript assignment are supported",
                node,
            )

    def validate_annotation(self, annotation: ast.AST | None) -> int:
        """Checks an unevaluated annotation and returns its node count.

        Annotations never execute, so they need no capability check. They are
        still restricted to type-expression shapes and reserved-name rules so
        that every accepted source has a fully reviewed AST.
        """
        if annotation is None:
            return 0
        count = 0
        pending = [annotation]
        while pending:
            node = pending.pop()
            count += 1
            if count > self.limits.max_ast_nodes:
                self.stop(
                    "resource_limit", "AST size or nesting limit exceeded", node
                )
            if not isinstance(node, _ANNOTATION_NODES):
                self.stop(
                    "unsupported", "Annotation form is not supported", node
                )
            if isinstance(node, ast.Name) and (
                node.id.startswith("_") or node.id in _FORBIDDEN_NAMES
            ):
                self.stop(
                    "policy_rejected", "Reserved or prohibited name", node
                )
            if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
                self.stop(
                    "policy_rejected", "Reserved or prohibited name", node
                )
            if (
                isinstance(node, ast.Constant)
                and node.value is not Ellipsis
                and not check_primitive(node.value, self.limits, node)
            ):
                self.stop("unsupported", "Value type is not supported", node)
            pending.extend(ast.iter_child_nodes(node))
        return count

    def validate_raise(self, node: ast.Raise) -> None:
        """Allow raising only reviewed exception names with one message."""
        if node.cause is not None:
            self.stop(
                "unsupported", "Exception chaining is not supported", node
            )
        target = node.exc
        if target is None:
            return
        if isinstance(target, ast.Call):
            if target.keywords or len(target.args) > 1:
                self.stop(
                    "unsupported",
                    "Raised exceptions accept at most one message",
                    node,
                )
            target = target.func
        if not (
            isinstance(target, ast.Name)
            and target.id in RAISABLE_EXCEPTION_NAMES
        ):
            self.stop(
                "unsupported",
                "Only reviewed exception names can be raised",
                node,
            )

    def validate_try(self, node: ast.Try) -> None:
        """Allow handlers that name only reviewed exception types."""
        if not node.handlers and not node.finalbody:
            self.stop("unsupported", "Try needs a handler or finally", node)
        for handler in node.handlers:
            names = (
                handler.type.elts
                if isinstance(handler.type, ast.Tuple)
                else [handler.type]
                if handler.type is not None
                else []
            )
            if any(
                not (
                    isinstance(name, ast.Name)
                    and name.id in ALLOWED_EXCEPTION_NAMES
                )
                for name in names
            ):
                self.stop(
                    "unsupported",
                    "Only reviewed exception names can be handled",
                    node,
                )
            if handler.name is not None:
                self.validate_import_name(handler.name, handler)

    def validate_with(self, node: ast.With) -> None:
        """Allow only ``with open(...) as name`` over a mediated file."""
        for item in node.items:
            call = item.context_expr
            target = item.optional_vars
            if not (
                self.allow_open
                and isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id == "open"
                and (target is None or isinstance(target, ast.Name))
            ):
                self.stop(
                    "unsupported",
                    "Only 'with open(...) as name' over a granted file is "
                    "supported",
                    node,
                )

    def validate_formatted_value(self, node: ast.FormattedValue) -> None:
        """Restrict f-string fields to reviewed conversions and specifications.

        The embedded expression is an ordinary AST node and is validated by the
        main traversal, so an f-string cannot reach an attribute or name that a
        plain expression could not. This check runs before the field's children
        are visited, so a nested replacement field is reported as unsupported.
        """
        if node.conversion not in _FORMAT_CONVERSIONS:
            self.stop(
                "unsupported", "Format conversion is not supported", node
            )
        if node.format_spec is None:
            return
        parts = getattr(node.format_spec, "values", None)
        if type(node.format_spec) is not ast.JoinedStr or any(
            type(part) is not ast.Constant or type(part.value) is not str
            for part in parts
        ):
            self.stop(
                "unsupported", "Nested format fields are not supported", node
            )
        if not is_reviewed_format_spec("".join(part.value for part in parts)):
            self.stop(
                "unsupported", "Format specification is not supported", node
            )

    def validate_import_name(self, name: str, node: ast.AST) -> None:
        """Reject private or prohibited bindings introduced by imports."""
        if (
            not name.isidentifier()
            or (name != "_" and name.startswith("_"))
            or name in _FORBIDDEN_NAMES
        ):
            self.stop(
                "policy_rejected", "Reserved or prohibited import name", node
            )
