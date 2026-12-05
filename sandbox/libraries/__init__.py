"""Reviewed library profiles that a run can be granted by name.

A profile is imported only when a run is granted it, so the pure-computation
interpreter never pays the import cost or carries the library's attack surface.
"""

from __future__ import annotations

import importlib
from typing import Any

from sandbox.grants import GrantError


# Profile name -> module that defines ``PROFILE``.
_PROFILE_MODULES = {
    "datetime": "sandbox.libraries.datetime_profile",
    "matplotlib": "sandbox.libraries.matplotlib_profile",
    "numpy": "sandbox.libraries.numpy_profile",
    "pandas": "sandbox.libraries.pandas_profile",
    "pillow": "sandbox.libraries.pillow_profile",
    "re": "sandbox.libraries.re_profile",
}


def available_profiles() -> tuple[str, ...]:
    """Returns the names of all reviewed profiles, installed or not."""
    return tuple(sorted(_PROFILE_MODULES))


def load_profile(name: str) -> Any:
    """Returns the reviewed profile for a granted library name.

    Raises:
        GrantError: The name is not a reviewed profile, or the underlying
            library is not installed in this worker.
    """
    module_name = _PROFILE_MODULES.get(name)
    if module_name is None:
        raise GrantError(f"No reviewed library profile is named {name!r}")
    try:
        return importlib.import_module(module_name).PROFILE
    except ImportError as error:
        raise GrantError(
            f"Library profile {name!r} is not installed: {error.name}"
        ) from None
