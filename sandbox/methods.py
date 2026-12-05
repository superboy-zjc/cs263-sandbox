"""Additional reviewed exact-type methods for ordinary agent-written code.

Every method here operates on an exact plain-data owner type and is implemented
explicitly. No host bound method is ever returned to interpreted code, and
every result that can grow is checked against the interpreter limits before or
while it is built.

The interpreter passes itself as ``interp`` and uses only its public helpers
(``checked``, ``check_key``, ``collect``, ``compare``, ``stop``, ``tick``, and
``limits``), so this module does not import the interpreter.
"""

from __future__ import annotations

import ast
from typing import Any


NOT_HANDLED = object()

EXTRA_METHODS_BY_TYPE = {
    dict: frozenset({"copy", "get", "pop", "setdefault", "update"}),
    list: frozenset({"copy", "insert"}),
    set: frozenset(
        {
            "copy",
            "difference",
            "discard",
            "issubset",
            "issuperset",
            "remove",
            "union",
            "update",
        }
    ),
    str: frozenset(
        {
            "center",
            "endswith",
            "find",
            "isalnum",
            "isnumeric",
            "ljust",
            "lstrip",
            "rfind",
            "rjust",
            "rsplit",
            "rstrip",
            "splitlines",
            "title",
            "upper",
            "zfill",
        }
    ),
    tuple: frozenset({"count"}),
}


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise TypeError(message)


def _collection_limit(interp: Any, size: int, node: ast.AST | None) -> None:
    if size > interp.limits.max_collection_items:
        interp.stop("resource_limit", "Collection size limit exceeded", node)


def _string_limit(interp: Any, size: int, node: ast.AST | None) -> None:
    if size > interp.limits.max_source_bytes:
        interp.stop("resource_limit", "String size limit exceeded", node)


def _dict_method(
    interp: Any, owner: dict, name: str, args: list[Any], node: ast.AST | None
) -> Any:
    if name == "get":
        _expect(1 <= len(args) <= 2, "dict.get expects a key and a default")
        interp.check_key(args[0])
        return owner.get(args[0], args[1] if len(args) == 2 else None)
    if name == "setdefault":
        _expect(1 <= len(args) <= 2, "dict.setdefault expects a key and value")
        interp.check_key(args[0])
        if args[0] not in owner:
            _collection_limit(interp, len(owner) + 1, node)
            owner[args[0]] = interp.checked(
                args[1] if len(args) == 2 else None, node
            )
        return owner[args[0]]
    if name == "pop":
        _expect(1 <= len(args) <= 2, "dict.pop expects a key and a default")
        interp.check_key(args[0])
        if args[0] in owner:
            return owner.pop(args[0])
        if len(args) == 2:
            return args[1]
        raise KeyError(args[0])
    if name == "update":
        _expect(
            len(args) == 1 and type(args[0]) is dict,
            "dict.update expects one dictionary",
        )
        added = sum(1 for key in args[0] if key not in owner)
        _collection_limit(interp, len(owner) + added, node)
        for key, value in args[0].items():
            interp.tick(node)
            owner[key] = interp.checked(value, node)
        return None
    _expect(not args, "dict.copy expects no arguments")
    return dict(owner)


def _list_method(
    interp: Any, owner: list, name: str, args: list[Any], node: ast.AST | None
) -> Any:
    if name == "insert":
        _expect(
            len(args) == 2 and type(args[0]) in (bool, int),
            "list.insert expects an integer index and a value",
        )
        _collection_limit(interp, len(owner) + 1, node)
        owner.insert(args[0], interp.checked(args[1], node))
        return None
    _expect(not args, "list.copy expects no arguments")
    return list(owner)


def _set_method(
    interp: Any, owner: set, name: str, args: list[Any], node: ast.AST | None
) -> Any:
    if name == "copy":
        _expect(not args, "set.copy expects no arguments")
        return set(owner)
    if name in ("discard", "remove"):
        _expect(len(args) == 1, f"set.{name} expects one value")
        interp.check_key(args[0])
        if name == "remove" and args[0] not in owner:
            raise KeyError(args[0])
        owner.discard(args[0])
        return None
    if name in ("issubset", "issuperset"):
        _expect(
            len(args) == 1 and type(args[0]) is set,
            f"set.{name} expects one set",
        )
        return owner <= args[0] if name == "issubset" else owner >= args[0]
    others = []
    for value in args:
        items = interp.collect(value, node)
        for item in items:
            interp.check_key(item)
        others.append(items)
    if name == "difference":
        result = set(owner)
        for items in others:
            result.difference_update(items)
        return result
    result = owner if name == "update" else set(owner)
    for items in others:
        for item in items:
            interp.tick(node)
            if item not in result:
                _collection_limit(interp, len(result) + 1, node)
                result.add(item)
    return None if name == "update" else result


def _str_method(
    interp: Any, owner: str, name: str, args: list[Any], node: ast.AST | None
) -> Any:
    if name in ("upper", "title", "isalnum", "isnumeric"):
        _expect(not args, f"str.{name} expects no arguments")
        # Case mapping can lengthen some characters, so the result is checked.
        return interp.checked(getattr(owner, name)(), node)
    if name == "endswith":
        _expect(len(args) == 1, "str.endswith expects one suffix")
        suffix = args[0]
        if type(suffix) is tuple:
            _expect(
                all(type(item) is str for item in suffix),
                "str.endswith expects strings",
            )
        else:
            _expect(type(suffix) is str, "str.endswith expects a string")
        return owner.endswith(suffix)
    if name in ("find", "rfind"):
        _expect(
            len(args) == 1 and type(args[0]) is str,
            f"str.{name} expects one string",
        )
        return getattr(owner, name)(args[0])
    if name in ("lstrip", "rstrip"):
        _expect(
            len(args) <= 1 and all(type(item) is str for item in args),
            f"str.{name} expects at most one string",
        )
        return getattr(owner, name)(*args)
    if name == "zfill":
        _expect(
            len(args) == 1 and type(args[0]) in (bool, int),
            "str.zfill expects one integer width",
        )
        _string_limit(interp, max(len(owner), args[0]), node)
        return owner.zfill(args[0])
    if name in ("center", "ljust", "rjust"):
        _expect(
            1 <= len(args) <= 2
            and type(args[0]) in (bool, int)
            and (
                len(args) == 1 or (type(args[1]) is str and len(args[1]) == 1)
            ),
            f"str.{name} expects a width and an optional fill character",
        )
        _string_limit(interp, max(len(owner), args[0]), node)
        return getattr(owner, name)(*args)
    if name == "splitlines":
        _expect(not args, "str.splitlines expects no arguments")
        # Every line boundary consumes at least one character.
        boundaries = owner.count("\n") + owner.count("\r")
        _collection_limit(interp, boundaries + 1, node)
        result = owner.splitlines()
        _collection_limit(interp, len(result), node)
        return result
    _expect(
        len(args) <= 2
        and (not args or type(args[0]) is str)
        and (len(args) < 2 or type(args[1]) in (bool, int)),
        "str.rsplit expects an optional separator and split count",
    )
    if args and not args[0]:
        raise ValueError("empty separator")
    upper_bound = owner.count(args[0]) + 1 if args else len(owner) // 2 + 1
    if len(args) == 2 and args[1] >= 0:
        upper_bound = min(upper_bound, args[1] + 1)
    _collection_limit(interp, upper_bound, node)
    return owner.rsplit(*args)


def extra_method(
    interp: Any,
    owner: Any,
    name: str,
    args: list[Any],
    kwargs: dict[str, Any],
    node: ast.AST | None,
) -> Any:
    """Applies one additional reviewed method, or returns ``NOT_HANDLED``.

    Args:
        interp: The interpreter that owns limits and bookkeeping.
        owner: The exact plain-data value the method was looked up on.
        name: The reviewed method name.
        args: Evaluated positional arguments.
        kwargs: Evaluated keyword arguments; none are accepted here.
        node: The call node, used for diagnostics.

    Returns:
        The method result, or ``NOT_HANDLED`` when the owner type and name are
        not one of the pairs in ``EXTRA_METHODS_BY_TYPE``.
    """
    owner_type = type(owner)
    if name not in EXTRA_METHODS_BY_TYPE.get(owner_type, frozenset()):
        return NOT_HANDLED
    if kwargs:
        raise TypeError("Reviewed method received an unexpected keyword")
    if owner_type is dict:
        return _dict_method(interp, owner, name, args, node)
    if owner_type is list:
        return _list_method(interp, owner, name, args, node)
    if owner_type is set:
        return _set_method(interp, owner, name, args, node)
    if owner_type is str:
        return _str_method(interp, owner, name, args, node)
    _expect(len(args) == 1, "tuple.count expects one value")
    total = 0
    for item in owner:
        interp.tick(node)
        if interp.compare(ast.Eq(), item, args[0]):
            total += 1
    return total
