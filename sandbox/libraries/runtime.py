"""Mediation between interpreted code and real library objects.

Interpreted code never holds a library object. It holds a ``Handle``: an inert
token naming an entry in this runtime's private object table. Every operation
on a handle is checked against the granted profile's allowlist for that exact
object kind, executed on the real object here, and its result is admitted back
as either bounded plain data or a new handle. An object of a type the profile
does not name is refused, so the boundary fails closed.

Two properties do not hold for library calls and are stated here on purpose:
native library code is not counted by the interpreter's step budget, and its
memory is not bounded by the collection limit. A granted library therefore
requires the operating-system limits of the worker (see ``sandbox.isolation``).
The profile bounds the size of every object it admits, after the fact.

Several profiles can be granted to one run. A result is classified by every
granted profile, so an array returned by a table method is owned by the array
profile when that profile is granted. Arguments cross as plain data, as real
objects named by handles, or as one of a profile's reviewed argument values
(for example an element type or a named image filter).
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
import operator
import re
from typing import Any
import weakref

from sandbox.errors import GuestError, _Stopped, guest_error
from sandbox.grants import GrantError, Grants
from sandbox.libraries import load_profile
from sandbox.policy import MAX_NESTING_DEPTH


MAX_ERROR_CHARS = 256
# The only callables that cross on their own: pure scalar constructors that
# libraries accept as element types (``astype(int)``).
_SCALAR_TYPES = {"bool": bool, "float": float, "int": int, "str": str}
_MISSING = object()
# A library message may quote an object's default text, which holds a memory
# address of the worker; addresses are removed before a message crosses.
_ADDRESS = re.compile(r"\s+at 0x[0-9a-fA-F]+")
_BINARY = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
}
_COMPARE = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
}
_UNARY = {
    ast.Invert: operator.invert,
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}
# Library failures are reported to interpreted code as one of these reviewed
# exception types, with a bounded message and no host traceback object.
_PASSED_ERRORS = (
    KeyError,
    IndexError,
    LookupError,
    ZeroDivisionError,
    OverflowError,
    ArithmeticError,
    TypeError,
    ValueError,
    NotImplementedError,
)


@dataclass(frozen=True, eq=False)
class Handle:
    """An inert name for one library object held outside the guest.

    Attributes:
        library: The granted profile that owns the object.
        kind: The reviewed object kind used for every dispatch.
        ident: The key into the runtime's private object table.
        ambiguous: Whether the object has no single truth value (a table or
            an array). Other objects are true, as their real objects are.
    """

    library: str
    kind: str
    ident: int
    ambiguous: bool = True

    def __bool__(self) -> bool:
        if not self.ambiguous:
            return True
        raise ValueError(
            "The truth value of a library object is ambiguous; use a reviewed "
            "method such as .any(), .all(), .empty, or len()"
        )


class _CallbackError(Exception):
    """Carries a guest program error out of an element-wise callback."""

    def __init__(self, error: BaseException):
        super().__init__()
        self.error = error


class LibraryRefusal(Exception):
    """A profile refused an operation that is outside its reviewed surface."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Profile:
    """Base class for a reviewed library profile.

    A subclass declares the importable modules, the method and attribute names
    reviewed for each object kind, and implements the operations. Every hook
    receives real (already lowered) arguments and returns a raw result that the
    runtime admits.

    Attributes:
        name: The grant name of the profile.
        modules: Importable module names and their reviewed member names. A
            dotted name is a submodule or a class used as a namespace; when
            its last component is also a member of the parent, calling the
            namespace calls that member (``datetime.datetime(2024, 1, 1)``).
        constants: Plain values exposed as module attributes.
        argument_values: Real objects that interpreted code can name as a
            module attribute and pass to a library call, but never use itself.
        dynamic_attributes: Module attributes whose value is a library
            object produced for the run by ``module_attribute``.
        methods: Reviewed method names per object kind.
        attributes: Reviewed non-method attribute names per object kind.
        settable: Attribute names that can be assigned, per object kind.
        ambiguous_kinds: Kinds with no single truth value; using one in a
            condition is an error, as it is for the real object.
        notes: One sentence for the generated description of the subset.
        callback_methods: Methods, per kind, that apply a function of the
            interpreted program to each element. The profile runs the loop
            itself (``call_with_callback``); the library is never handed a
            callable, so a stop inside the function cannot be intercepted by
            library code.
        precedence: Profiles with a higher value classify a result first.
    """

    name = ""
    modules: dict[str, frozenset[str]] = {}
    constants: dict[tuple[str, str], Any] = {}
    argument_values: dict[tuple[str, str], Any] = {}
    dynamic_attributes: frozenset[tuple[str, str]] = frozenset()
    methods: dict[str, frozenset[str]] = {}
    attributes: dict[str, frozenset[str]] = {}
    settable: dict[str, frozenset[str]] = {}
    ambiguous_kinds: frozenset[str] = frozenset()
    callback_methods: dict[str, frozenset[str]] = {}
    notes = ""
    precedence = 0

    def warm_up(self) -> None:
        """Imports every lazily loaded module the profile may need.

        A process-isolated worker cannot open files once its system-call
        filter is installed, so lazy imports must happen before that point.
        """

    def prepare_worker(self) -> None:
        """Re-acquires resources that do not survive a fork.

        Called in each isolated worker after it is forked and before it is
        sealed, while it may still open files. Nothing guest-controlled has
        run at that point.
        """

    def sealed_paths(self) -> list[str]:
        """Returns files whose existence the library checks while it works.

        A sealed worker cannot ask the operating system about a path. The
        worker records the metadata of these files before it is sealed and
        answers the library's own existence checks from that record.
        """
        return []

    def begin(self, runtime: LibraryRuntime) -> None:
        """Creates the profile's per-run state in ``runtime.state``."""

    def module_attribute(
        self, runtime: LibraryRuntime, module: str, name: str
    ) -> Any:
        """Returns the object for a name in ``dynamic_attributes``."""
        raise NotImplementedError

    def kind_of(self, value: Any) -> str | None:
        """Returns the reviewed kind of a library object, or ``None``."""
        raise NotImplementedError

    def cells(self, kind: str, value: Any) -> int:
        """Returns the number of stored cells, for the size bound."""
        raise NotImplementedError

    def normalize(self, value: Any, limit: int) -> Any:
        """Converts a library scalar or array into plain Python data."""
        return value

    def call_member(
        self,
        runtime: LibraryRuntime,
        module: str,
        member: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        raise NotImplementedError

    def call_method(
        self,
        runtime: LibraryRuntime,
        kind: str,
        value: Any,
        name: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        raise NotImplementedError

    def call_with_callback(
        self,
        runtime: LibraryRuntime,
        kind: str,
        value: Any,
        name: str,
        call: Any,
        args: list[Any],
        kwargs: dict[str, Any],
    ) -> Any:
        """Applies ``call`` to each element; see ``callback_methods``."""
        raise NotImplementedError

    def get_attribute(self, kind: str, value: Any, name: str) -> Any:
        raise NotImplementedError

    def set_attribute(
        self, kind: str, value: Any, name: str, item: Any
    ) -> None:
        """Assigns a name listed in ``settable`` for this kind."""
        raise LibraryRefusal("Attribute assignment is not reviewed")

    def comparison_key(self, kind: str, value: Any) -> Any:
        """Returns plain data that orders this object inside a container."""
        raise TypeError(
            "Library objects inside a list or tuple cannot be compared"
        )

    def getitem(self, kind: str, value: Any, index: Any) -> Any:
        raise LibraryRefusal("Indexing is not reviewed for this object")

    def setitem(self, kind: str, value: Any, index: Any, item: Any) -> None:
        raise LibraryRefusal("Item assignment is not reviewed for this object")

    def supports_operators(self, kind: str) -> bool:
        return False

    def iterate(self, kind: str, value: Any, limit: int) -> list[Any]:
        raise LibraryRefusal("Iteration is not reviewed for this object")

    def length(self, kind: str, value: Any) -> int:
        raise LibraryRefusal("len() is not reviewed for this object")

    def contains(self, kind: str, value: Any, item: Any) -> bool:
        raise LibraryRefusal("Membership is not reviewed for this object")

    def render(self, kind: str, value: Any) -> str:
        return f"<{self.name} {kind}>"


class LibraryRuntime:
    """Owns library objects and dispatches reviewed operations on handles."""

    def __init__(self, interp: Any, capabilities: Any, grants: Grants):
        self.interp = interp
        self.capabilities = capabilities
        self.grants = grants
        self.profiles: dict[str, Profile] = {}
        self.module_members: dict[str, frozenset[str]] = {}
        self.state: dict[str, Any] = {}
        self._module_profile: dict[str, Profile] = {}
        self._objects: dict[int, Any] = {}
        self._next_ident = 1
        method_names: set[str] = set()
        attribute_names: set[str] = set()
        for name in grants.libraries:
            profile = load_profile(name)
            self.profiles[name] = profile
            named = (
                set(profile.constants)
                | set(profile.argument_values)
                | set(profile.dynamic_attributes)
            )
            for module, members in profile.modules.items():
                if module in self._module_profile:
                    raise GrantError(
                        f"Module {module!r} is claimed by two granted profiles"
                    )
                self.module_members[module] = members | frozenset(
                    key[1] for key in named if key[0] == module
                )
                self._module_profile[module] = profile
                # ``a.b`` is reached as attribute ``b`` of module ``a``.
                attribute_names.add(module.rpartition(".")[2])
            for names in profile.methods.values():
                # ``plot.bar`` is reached as attribute ``bar`` of ``plot``.
                method_names |= {name.rpartition(".")[2] for name in names}
                heads = {name.partition(".")[0] for name in names}
                method_names |= heads
                attribute_names |= {
                    name.partition(".")[0] for name in names if "." in name
                }
            for names in profile.attributes.values():
                attribute_names |= names
            for names in profile.settable.values():
                attribute_names |= names
            for members in profile.modules.values():
                method_names |= members
            attribute_names |= {key[1] for key in named}
        self.method_names = frozenset(method_names)
        self.attribute_names = frozenset(attribute_names)
        self._ordered = sorted(
            self.profiles.values(), key=lambda item: -item.precedence
        )
        for profile in self._ordered:
            profile.begin(self)

    # ------------------------------------------------------------------
    # Object table
    # ------------------------------------------------------------------

    def wrap(
        self, profile: Profile, kind: str, value: Any, node: ast.AST | None
    ) -> Handle:
        """Stores a library object and returns the handle that names it."""
        interp = self.interp
        if profile.cells(kind, value) > self.grants.max_library_cells:
            interp.stop(
                "resource_limit", "Library object size limit exceeded", node
            )
        if len(self._objects) >= self.grants.max_library_objects:
            interp.stop(
                "resource_limit", "Library object count limit exceeded", node
            )
        ident = self._next_ident
        self._next_ident += 1
        handle = Handle(
            profile.name, kind, ident, kind in profile.ambiguous_kinds
        )
        self._objects[ident] = value
        # The real object is released when interpreted code drops the handle.
        weakref.finalize(handle, self._objects.pop, ident, None)
        return handle

    def target(
        self, handle: Handle, node: ast.AST | None
    ) -> tuple[Profile, Any]:
        """Returns the profile and real object named by a handle."""
        profile = self.profiles.get(handle.library)
        if profile is None or handle.ident not in self._objects:
            self.interp.stop("internal_error", "Unknown library handle", node)
        return profile, self._objects[handle.ident]

    def lower(self, value: Any, node: ast.AST | None, depth: int = 0) -> Any:
        """Converts a guest value into a real argument for a library call.

        Only plain data and this runtime's handles can cross. A function,
        module, tool, or any other interpreter token is refused, so library
        code is never given a callable that re-enters interpreted code.
        """
        if depth > MAX_NESTING_DEPTH:
            self.interp.stop(
                "resource_limit", "Value nesting limit exceeded", node
            )
        value_type = type(value)
        if value_type in (type(None), bool, int, float, str):
            return value
        if value_type is Handle:
            return self.target(value, node)[1]
        token = self.interp.library_token(value)
        if token is not None:
            return self._argument_value(token)
        if value_type is slice:
            return slice(
                self.lower(value.start, node, depth + 1),
                self.lower(value.stop, node, depth + 1),
                self.lower(value.step, node, depth + 1),
            )
        if value_type in (list, tuple):
            return value_type(
                self.lower(item, node, depth + 1) for item in value
            )
        if value_type is set:
            return {self.lower(item, node, depth + 1) for item in value}
        if value_type is dict:
            return {
                self.lower(key, node, depth + 1): self.lower(
                    item, node, depth + 1
                )
                for key, item in value.items()
            }
        raise TypeError(
            "Library calls accept only plain data and library objects"
        )

    def _argument_value(self, token: tuple[str, ...]) -> Any:
        """Returns the real object for an interpreter token, or refuses."""
        if token[0] == "type" and token[1] in _SCALAR_TYPES:
            return _SCALAR_TYPES[token[1]]
        if token[0] == "infinity":
            return float("-inf") if token[1] == "-" else float("inf")
        if token[0] == "member":
            profile = self._module_profile.get(token[1])
            value = (
                _MISSING
                if profile is None
                else profile.argument_values.get((token[1], token[2]), _MISSING)
            )
            if value is not _MISSING:
                return value
        raise TypeError(
            "Library calls accept only plain data and library objects"
        )

    def classify(self, value: Any) -> tuple[Profile, str] | None:
        """Returns the granted profile and kind that own a real object."""
        for profile in self._ordered:
            kind = profile.kind_of(value)
            if kind is not None:
                return profile, kind
        return None

    def admit(self, profile: Profile, value: Any, node: ast.AST | None) -> Any:
        """Converts a raw library result into a guest value, failing closed."""
        interp = self.interp
        limit = self.grants.max_tool_result_items
        remaining = limit
        plain_types = (type(None), bool, int, float, str, list, tuple, dict)

        def convert(item: Any, depth: int) -> Any:
            nonlocal remaining
            remaining -= 1
            if remaining < 0 or depth > MAX_NESTING_DEPTH:
                interp.stop(
                    "resource_limit",
                    "Library result size or nesting limit exceeded",
                    node,
                )
            owner = self.classify(item)
            if owner is not None:
                return self.wrap(owner[0], owner[1], item, node)
            item = profile.normalize(item, limit)
            if type(item) not in plain_types:
                # A value of another granted library (an array scalar from a
                # table method) is converted by the profile that knows it.
                for other in self._ordered:
                    item = other.normalize(item, limit)
            item_type = type(item)
            if item_type in (type(None), bool, int, str):
                return interp.checked(item, node)
            if item_type is float:
                # Missing numeric values cross as None; the interpreter has no
                # NaN, and infinities are refused by its scalar check.
                return None if item != item else interp.checked(item, node)
            if item_type not in (list, tuple, dict, set, frozenset):
                interp.stop(
                    "policy_rejected",
                    "Library returned an unreviewed object type",
                    node,
                )
            if len(item) > interp.limits.max_collection_items:
                interp.stop(
                    "resource_limit", "Collection size limit exceeded", node
                )
            if item_type is dict:
                result = {}
                for key, child in item.items():
                    key = convert(key, depth + 1)
                    interp.check_key(key)
                    result[key] = convert(child, depth + 1)
                return result
            converted = [convert(child, depth + 1) for child in item]
            if item_type is tuple:
                return tuple(converted)
            if item_type in (set, frozenset):
                for child in converted:
                    interp.check_key(child)
                return set(converted)
            return converted

        return convert(value, 0)

    def run(
        self, profile: Profile, node: ast.AST | None, function: Any, *args: Any
    ) -> Any:
        """Runs one reviewed library operation and admits its result."""
        interp = self.interp
        interp.tick(node)
        try:
            raw = function(*args)
        except _Stopped:
            raise
        except LibraryRefusal as refusal:
            self.capabilities.refuse(
                "library", profile.name, refusal.reason, node
            )
        except MemoryError:
            interp.stop(
                "resource_limit", "Library operation exhausted memory", node
            )
        except RecursionError:
            interp.stop(
                "resource_limit", "Library operation nested too deeply", node
            )
        except GuestError:
            raise
        except _CallbackError as wrapped:
            # A program error raised by the guest's own function.
            raise wrapped.error from None
        except Exception as error:
            message = _ADDRESS.sub("", str(error))[:MAX_ERROR_CHARS]
            translated = guest_error(error, message)
            if translated is not None:
                raise translated from None
            for reviewed in _PASSED_ERRORS:
                if isinstance(error, reviewed):
                    raise reviewed(message) from None
            raise RuntimeError(f"{type(error).__name__}: {message}") from None
        return self.admit(profile, raw, node)

    # ------------------------------------------------------------------
    # Modules
    # ------------------------------------------------------------------

    def has_member(self, module: str, member: str) -> bool:
        """Whether a module member is reviewed for a granted profile."""
        return member in self.module_members.get(module, frozenset())

    def is_module(self, module: str) -> bool:
        """Whether a (possibly dotted) module name belongs to a profile."""
        return module in self._module_profile

    def is_dynamic(self, module: str, member: str) -> bool:
        profile = self._module_profile.get(module)
        return (
            profile is not None
            and (module, member) in profile.dynamic_attributes
        )

    def module_attribute(
        self, module: str, member: str, node: ast.AST | None
    ) -> Any:
        """Returns the per-run library object behind a module attribute."""
        profile = self._module_profile[module]
        return self.run(
            profile,
            node,
            lambda: profile.module_attribute(self, module, member),
        )

    def is_constant(self, module: str, member: str) -> bool:
        profile = self._module_profile.get(module)
        return profile is not None and (module, member) in profile.constants

    def constant(self, module: str, member: str) -> Any:
        return self._module_profile[module].constants[(module, member)]

    def call(
        self,
        module: str,
        member: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        """Calls a reviewed module function or constructor."""
        profile = self._module_profile.get(module)
        if profile is None or member not in profile.modules.get(module, ()):
            self.interp.stop(
                "policy_rejected", "Module member is not approved", node
            )
        real_args = [self.lower(value, node) for value in args]
        real_kwargs = {
            key: self.lower(value, node) for key, value in kwargs.items()
        }
        self.interp.event(
            node,
            f"library:{module}.{member}"[:96],
            "allowed",
            "Reviewed member",
        )
        return self.run(
            profile,
            node,
            lambda: profile.call_member(
                self, module, member, real_args, real_kwargs, node
            ),
        )

    # ------------------------------------------------------------------
    # Handles
    # ------------------------------------------------------------------

    def has_method(self, owner: Any, name: str) -> bool:
        if type(owner) is not Handle:
            return False
        profile = self.profiles.get(owner.library)
        return profile is not None and name in profile.methods.get(
            owner.kind, frozenset()
        )

    def attribute(self, handle: Handle, name: str, node: ast.AST | None) -> Any:
        profile, value = self.target(handle, node)
        if name not in profile.attributes.get(handle.kind, frozenset()):
            self.interp.stop(
                "policy_rejected",
                "Method is not approved for this value type",
                node,
            )
        return self.run(
            profile,
            node,
            lambda: profile.get_attribute(handle.kind, value, name),
        )

    def method(
        self,
        handle: Handle,
        name: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        profile, value = self.target(handle, node)
        if name not in profile.methods.get(handle.kind, frozenset()):
            self.interp.stop(
                "policy_rejected",
                "Method is not approved for this value type",
                node,
            )
        callback = None
        if (
            name in profile.callback_methods.get(handle.kind, frozenset())
            and args
            and self.interp.is_program_function(args[0])
        ):
            callback, args = self._callback(profile, args[0], node), args[1:]
        real_args = [self.lower(item, node) for item in args]
        real_kwargs = {
            key: self.lower(item, node) for key, item in kwargs.items()
        }
        if callback is not None:
            return self.run(
                profile,
                node,
                lambda: profile.call_with_callback(
                    self,
                    handle.kind,
                    value,
                    name,
                    callback,
                    real_args,
                    real_kwargs,
                ),
            )
        return self.run(
            profile,
            node,
            lambda: profile.call_method(
                self, handle.kind, value, name, real_args, real_kwargs, node
            ),
        )

    def _callback(
        self, profile: Profile, function: Any, node: ast.AST | None
    ) -> Any:
        """Returns a host function that runs one guest function call.

        Each argument is admitted like any library result and the return
        value is lowered like any argument, so the guest function sees only
        plain data and handles.
        """

        def call(*items: Any) -> Any:
            guest = [self.admit(profile, item, node) for item in items]
            try:
                result = self.interp.invoke(function, guest, {}, node)
            except _Stopped:
                raise
            except Exception as error:
                raise _CallbackError(error) from None
            return self.lower(result, node)

        return call

    def set_attribute(
        self, handle: Handle, name: str, item: Any, node: ast.AST | None
    ) -> None:
        """Assigns a reviewed settable attribute of a library object."""
        profile, value = self.target(handle, node)
        if name not in profile.settable.get(handle.kind, frozenset()):
            self.interp.stop(
                "policy_rejected",
                "Attribute assignment is not approved for this value type",
                node,
            )
        real_item = self.lower(item, node)
        self.run(
            profile,
            node,
            lambda: profile.set_attribute(handle.kind, value, name, real_item),
        )

    def comparison_key(self, handle: Handle, node: ast.AST | None) -> Any:
        """Returns plain data that orders a handle inside a container."""
        profile, value = self.target(handle, node)
        key = profile.comparison_key(handle.kind, value)
        return (handle.library, handle.kind, key)

    def getitem(self, handle: Handle, index: Any, node: ast.AST | None) -> Any:
        profile, value = self.target(handle, node)
        real_index = self.lower(index, node)
        return self.run(
            profile,
            node,
            lambda: profile.getitem(handle.kind, value, real_index),
        )

    def setitem(
        self, handle: Handle, index: Any, item: Any, node: ast.AST | None
    ) -> None:
        profile, value = self.target(handle, node)
        real_index = self.lower(index, node)
        real_item = self.lower(item, node)
        self.run(
            profile,
            node,
            lambda: profile.setitem(handle.kind, value, real_index, real_item),
        )

    def _operands(
        self, left: Any, right: Any, node: ast.AST | None
    ) -> tuple[Profile, Any, Any]:
        handle = left if type(left) is Handle else right
        profile, _ = self.target(handle, node)
        for operand in (left, right):
            # Operands may belong to different granted profiles (a table
            # column times an array); each must allow operators for its kind.
            if type(operand) is Handle and not self.target(operand, node)[
                0
            ].supports_operators(operand.kind):
                raise TypeError(
                    "Operator is not reviewed for this library object"
                )
        return profile, self.lower(left, node), self.lower(right, node)

    def binary(
        self, op: ast.operator, left: Any, right: Any, node: ast.AST | None
    ) -> Any:
        function = _BINARY.get(type(op))
        if function is None:
            raise TypeError("Operator is not reviewed for library objects")
        profile, real_left, real_right = self._operands(left, right, node)
        return self.run(profile, node, lambda: function(real_left, real_right))

    def compare(
        self, op: ast.cmpop, left: Any, right: Any, node: ast.AST | None
    ) -> Any:
        if isinstance(op, (ast.In, ast.NotIn)):
            if type(right) is not Handle:
                raise TypeError("Unsupported membership container")
            profile, value = self.target(right, node)
            item = self.lower(left, node)
            found = self.run(
                profile, node, lambda: profile.contains(right.kind, value, item)
            )
            return (not found) if isinstance(op, ast.NotIn) else found
        function = _COMPARE.get(type(op))
        if function is None:
            raise TypeError("Comparison is not reviewed for library objects")
        profile, real_left, real_right = self._operands(left, right, node)
        return self.run(profile, node, lambda: function(real_left, real_right))

    def unary(
        self, op: ast.unaryop, operand: Handle, node: ast.AST | None
    ) -> Any:
        function = _UNARY.get(type(op))
        profile, value = self.target(operand, node)
        if function is None or not profile.supports_operators(operand.kind):
            raise TypeError("Operator is not reviewed for this library object")
        return self.run(profile, node, lambda: function(value))

    def number_builtin(
        self, name: str, args: list[Any], node: ast.AST | None
    ) -> Any:
        """Applies ``abs`` or ``round`` to a library object."""
        profile, value = self.target(args[0], node)
        if not profile.supports_operators(args[0].kind):
            raise TypeError(f"{name} is not reviewed for this library object")
        if name == "abs":
            if len(args) != 1:
                raise TypeError("abs expects one argument")
            return self.run(profile, node, lambda: abs(value))
        if len(args) > 2 or (
            len(args) == 2 and type(args[1]) not in (bool, int)
        ):
            raise TypeError("round expects a value and an integer")
        return self.run(profile, node, lambda: round(value, *args[1:]))

    def iterate(self, handle: Handle, node: ast.AST | None) -> list[Any]:
        profile, value = self.target(handle, node)
        limit = self.interp.limits.max_collection_items
        return self.run(
            profile, node, lambda: profile.iterate(handle.kind, value, limit)
        )

    def length(self, handle: Handle, node: ast.AST | None) -> int:
        profile, value = self.target(handle, node)
        return self.run(
            profile, node, lambda: profile.length(handle.kind, value)
        )

    def render(self, handle: Handle, node: ast.AST | None = None) -> str:
        """Returns a bounded text rendering of a library object."""
        profile, value = self.target(handle, node)
        limit = self.interp.limits.max_source_bytes

        def bounded() -> str:
            text = profile.render(handle.kind, value)
            return text if len(text) <= limit else text[: limit - 3] + "..."

        return self.run(profile, node, bounded)
