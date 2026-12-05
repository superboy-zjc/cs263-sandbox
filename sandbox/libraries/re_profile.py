"""Reviewed profile for the standard ``re`` module.

Without this profile the interpreter accepts only a handful of fixed patterns,
because the regular-expression engine is native code that the interpreter's
step budget cannot interrupt: a crafted pattern can run for exponential time.
Granting the profile makes general patterns available and, like every library
profile, relies on the operating-system time limit of an isolated worker to
stop such a pattern.

Rules that every entry obeys:

* Only the names in the tables below can be reached.
* A replacement is a string. A replacement function is never accepted, so the
  engine cannot call back into interpreted code.
* Pattern and subject lengths are bounded before the engine runs.
"""

from __future__ import annotations

import ast
import re
from typing import Any

from sandbox.libraries.runtime import LibraryRefusal, LibraryRuntime, Profile


MAX_PATTERN_CHARS = 2048
MAX_MATCHES = 100_000
_FLAGS = {
    "A": re.A,
    "ASCII": re.ASCII,
    "DOTALL": re.DOTALL,
    "I": re.I,
    "IGNORECASE": re.IGNORECASE,
    "M": re.M,
    "MULTILINE": re.MULTILINE,
    "S": re.S,
    "VERBOSE": re.VERBOSE,
    "X": re.X,
}
_FLAG_MASK = 0
for _value in _FLAGS.values():
    _FLAG_MASK |= int(_value)
_SEARCHES = frozenset(
    {
        "findall",
        "finditer",
        "fullmatch",
        "match",
        "search",
        "split",
        "sub",
        "subn",
    }
)
_MATCH_METHODS = frozenset(
    {"end", "group", "groupdict", "groups", "span", "start"}
)


def _check_text(value: Any, what: str) -> None:
    if type(value) is not str:
        raise TypeError(f"{what} must be a string")


def _check_flags(value: Any) -> int:
    if type(value) not in (bool, int) or int(value) & ~_FLAG_MASK:
        raise LibraryRefusal("Flag is not in the reviewed set")
    return int(value)


def _compile(pattern: Any, flags: Any = 0) -> re.Pattern:
    if isinstance(pattern, re.Pattern):
        if flags:
            raise ValueError("Flags cannot be given with a compiled pattern")
        return pattern
    _check_text(pattern, "A pattern")
    if len(pattern) > MAX_PATTERN_CHARS:
        raise ValueError("Pattern is too long")
    return re.compile(pattern, _check_flags(flags))


def _apply(
    compiled: re.Pattern, name: str, args: list[Any], kwargs: dict[str, Any]
) -> Any:
    """Runs one search with a compiled pattern and reviewed arguments."""
    if name in ("sub", "subn"):
        if not 2 <= len(args) <= 3 or set(kwargs) - {"count"}:
            raise TypeError(f"{name} expects a replacement and a string")
        _check_text(args[0], "A replacement")
        _check_text(args[1], "A subject")
        count = args[2] if len(args) == 3 else kwargs.get("count", 0)
        if type(count) not in (bool, int):
            raise TypeError("count must be an integer")
        return getattr(compiled, name)(args[0], args[1], count=count)
    if name == "split":
        if not 1 <= len(args) <= 2 or set(kwargs) - {"maxsplit"}:
            raise TypeError("split expects a string")
        _check_text(args[0], "A subject")
        limit = args[1] if len(args) == 2 else kwargs.get("maxsplit", 0)
        if type(limit) not in (bool, int):
            raise TypeError("maxsplit must be an integer")
        return compiled.split(args[0], maxsplit=limit)
    if len(args) != 1 or kwargs:
        raise TypeError(f"{name} expects one string")
    _check_text(args[0], "A subject")
    if name == "finditer":
        matches = []
        for match in compiled.finditer(args[0]):
            if len(matches) >= MAX_MATCHES:
                raise ValueError("Too many matches")
            matches.append(match)
        return matches
    return getattr(compiled, name)(args[0])


class RegexProfile(Profile):
    """The reviewed ``re`` surface."""

    name = "re"
    notes = "A replacement must be a string, not a function."
    modules = {"re": _SEARCHES | frozenset({"compile", "escape"})}
    constants = {("re", name): int(value) for name, value in _FLAGS.items()}
    methods = {"Pattern": _SEARCHES, "Match": _MATCH_METHODS}
    attributes = {
        "Pattern": frozenset({"pattern"}),
        "Match": frozenset({"string"}),
    }

    def warm_up(self) -> None:
        compiled = re.compile(r"(?P<word>\w+)\s*(\d+)?", re.I | re.M | re.S)
        compiled.sub(r"\g<word>", "ab 12")
        compiled.findall("ab 12")
        re.split(r"[,;]\s*", "a, b;c")
        re.escape("a.b")

    def kind_of(self, value: Any) -> str | None:
        if type(value) is re.Pattern:
            return "Pattern"
        if type(value) is re.Match:
            return "Match"
        return None

    def cells(self, kind: str, value: Any) -> int:
        return 0

    def call_member(
        self,
        runtime: LibraryRuntime,
        module: str,
        member: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        if member == "escape":
            if len(args) != 1 or kwargs:
                raise TypeError("escape expects one string")
            _check_text(args[0], "A pattern")
            return re.escape(args[0])
        flags = kwargs.pop("flags", 0)
        if member == "compile":
            if kwargs or not 1 <= len(args) <= 2:
                raise TypeError("compile expects a pattern and flags")
            return _compile(args[0], args[1] if len(args) == 2 else flags)
        if not args:
            raise TypeError(f"{member} expects a pattern")
        rest = list(args[1:])
        # ``re.search(pattern, string, flags)``: flags may be positional.
        positional = {"sub": 4, "subn": 4, "split": 3}.get(member, 2)
        if len(rest) == positional:
            flags = rest.pop()
        return _apply(_compile(args[0], flags), member, rest, kwargs)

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
        if kind == "Pattern":
            return _apply(value, name, args, kwargs)
        defaulted = name in ("groups", "groupdict")
        if set(kwargs) - ({"default"} if defaulted else set()):
            raise TypeError(f"{name} received an unexpected keyword")
        for item in args:
            if type(item) not in (bool, int, str, type(None)):
                raise TypeError("A group is selected by number or name")
        return getattr(value, name)(*args, **kwargs)

    def get_attribute(self, kind: str, value: Any, name: str) -> Any:
        return getattr(value, name)

    def getitem(self, kind: str, value: Any, index: Any) -> Any:
        if kind != "Match" or type(index) not in (bool, int, str):
            raise LibraryRefusal("Indexing is not reviewed for this object")
        return value[index]

    def comparison_key(self, kind: str, value: Any) -> Any:
        raise TypeError("Patterns and matches cannot be ordered")

    def render(self, kind: str, value: Any) -> str:
        if kind == "Match":
            return f"<re.Match span={value.span()} match={value.group()!r}>"
        return f"re.compile({value.pattern!r})"


PROFILE = RegexProfile()
