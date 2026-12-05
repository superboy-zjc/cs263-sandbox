"""A model-readable description of what a run can use.

The text is generated from the same tables the interpreter enforces, so the
description a model is given cannot drift from the policy. It is meant to be
placed in a system prompt, and to be returned next to a rejection so that a
model can rewrite its program once instead of guessing.
"""

from __future__ import annotations

from sandbox.grants import Grants
from sandbox.policy import (
    ALLOWED_EXCEPTION_NAMES,
    MAX_FORMAT_WIDTH,
    SAFE_MODULE_MEMBERS,
    Limits,
)


_BUILTINS = (
    "abs all any bin chr complex dict divmod enumerate eval(arithmetic only) "
    "exit "
    "filter float int isinstance len list map max min ord print range "
    "reversed round set sorted str sum tuple type zip"
)
_UNSUPPORTED = (
    "classes, decorators, generators (yield), async code, lambda defaults "
    "with *args or **kwargs, keyword unpacking, set comprehensions, the "
    "walrus operator, match statements, global and nonlocal, attribute "
    "assignment, str.format with more than '{0}', and %-formatting"
)


_MAX_LISTED_MEMBERS = 64


def _join(names) -> str:
    return ", ".join(sorted(names))


def _members(names: frozenset[str]) -> str:
    """Lists member names, or counts them when the list is very long."""
    if len(names) > _MAX_LISTED_MEMBERS:
        return f"{len(names)} names"
    return _join(names)


def describe_subset(
    grants: Grants | None = None, limits: Limits | None = None
) -> str:
    """Returns a concise description of the language and granted capabilities.

    Args:
        grants: The capabilities of the run to describe; none by default.
        limits: The limits to quote; the defaults if omitted.
    """
    # Imported here to avoid a cycle: the interpreter imports the policy.
    from sandbox.interpreter import _METHODS_BY_TYPE

    grants = grants if grants is not None else Grants()
    limits = limits if limits is not None else Limits()
    methods = {
        owner.__name__: names
        for owner, names in _METHODS_BY_TYPE.items()
        if owner in (dict, list, set, str, tuple)
    }
    lines = [
        "Your code runs in a restricted Python interpreter.",
        "Supported: assignments, arithmetic, comparisons, if/for/while, "
        "functions and lambdas with positional or keyword arguments, type "
        "annotations (ignored), list and dict comprehensions, f-strings, "
        "slices, try/except/else/finally, raise, assert, and "
        "'if __name__ == \"__main__\":'.",
        f"Builtins: {_BUILTINS}.",
        "Methods: "
        + "; ".join(
            f"{owner}: {_join(names)}"
            for owner, names in sorted(methods.items())
        )
        + ".",
        "Importable modules (only these members): "
        + "; ".join(
            f"{module}: {_join(members)}"
            for module, members in sorted(SAFE_MODULE_MEMBERS.items())
        )
        + ".",
        f"Exceptions you may raise or catch: {_join(ALLOWED_EXCEPTION_NAMES)}.",
        f"Not supported: {_UNSUPPORTED}.",
        "Use f-strings for formatting (width up to "
        f"{MAX_FORMAT_WIDTH}); use dict.get instead of attribute access; no "
        "other attribute of any value is readable.",
        f"Limits: {limits.max_steps} steps, collections up to "
        f"{limits.max_collection_items} items, strings up to "
        f"{limits.max_source_bytes} characters, output up to "
        f"{limits.max_output_chars} characters.",
        "The value of the last expression is returned; print() is captured.",
    ]
    if grants.tools:
        lines.append(
            "Host tools you may call as functions: "
            + "; ".join(
                f"{tool.name}({', '.join(tool.parameters)})"
                + (f" at most {tool.max_calls} calls" if tool.max_calls else "")
                for tool in grants.tools
            )
            + ". Arguments and results are plain data."
        )
    if grants.files:
        lines.append(
            "Files you may use with open() or a library reader, by exactly "
            "these names: "
            + "; ".join(f"{item.name} ({item.mode})" for item in grants.files)
            + "."
        )
    for name in grants.libraries:
        from sandbox.libraries import load_profile

        profile = load_profile(name)
        lines.append(
            f"Library '{name}' is available with a reviewed subset. Members: "
            + "; ".join(
                f"{module}: {_members(members)}"
                for module, members in sorted(profile.modules.items())
                if members
            )
            + ". Methods: "
            + "; ".join(
                f"{kind}: {_join(names)}"
                for kind, names in sorted(profile.methods.items())
                if names
            )
            + f". {profile.notes}"
        )
    return "\n".join(lines)
