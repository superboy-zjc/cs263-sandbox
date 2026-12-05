"""Count attribute chains from allowlisted modules to dangerous modules.

A sandbox that hands a real module object to a program must keep the program
from following that object's attributes to something dangerous. This script
measures how many such routes exist in the modules the sandbox allows. For
each allowlisted module it follows attributes whose value is itself a module,
up to ``--depth`` steps, and records every chain that ends at a module from
which a command can be run or a file opened (``os``, ``sys``, ``subprocess``,
and the others in ``DANGEROUS``).

Only module-valued attributes are followed. Chains through functions and
classes (``f.__globals__``, ``cls.__subclasses__()``) exist in addition and
are not counted, so the numbers are a lower bound on what a denylist of
attribute chains would have to cover.

Usage:
    python -I scripts/evaluation/reference_census.py [--depth 3]
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
import types
import warnings

from sandbox import policy
from sandbox.libraries import available_profiles, load_profile


DANGEROUS = (
    "builtins",
    "ctypes",
    "importlib",
    "io",
    "os",
    "pathlib",
    "pickle",
    "posix",
    "shutil",
    "socket",
    "subprocess",
    "sys",
)
PROFILE_ROOTS = {"pillow": "PIL"}
MAX_EXAMPLES = 3


def allowlisted_modules() -> list[str]:
    """Names of the modules a program can import, with every profile."""
    names = set(policy.SAFE_MODULE_MEMBERS)
    for profile in available_profiles():
        try:
            load_profile(profile).warm_up()
        except ImportError:
            continue
        names.add(PROFILE_ROOTS.get(profile, profile))
    return sorted(names)


def module_attributes(module: types.ModuleType) -> list[tuple[str, object]]:
    """Returns the module-valued attributes of a module, without importing."""
    found = []
    for name, value in sorted(vars(module).items()):
        if isinstance(value, types.ModuleType):
            found.append((name, value))
    return found


def chains(root: types.ModuleType, depth: int, targets: dict) -> list[tuple]:
    """Lists attribute chains of at most ``depth`` names that reach a target."""
    found = []
    frontier = [((), root)]
    for _ in range(depth):
        following = []
        for path, module in frontier:
            for name, value in module_attributes(module):
                chain = path + (name,)
                if id(value) in targets:
                    found.append((chain, targets[id(value)]))
                elif value is not root:
                    following.append((chain, value))
        frontier = following
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--depth", type=int, default=3)
    arguments = parser.parse_args()

    warnings.simplefilter("ignore")
    targets = {}
    for name in DANGEROUS:
        try:
            targets[id(importlib.import_module(name))] = name
        except ImportError:
            continue

    report = {
        "python": sys.version.split()[0],
        "depth": arguments.depth,
        "dangerous_modules": sorted(targets.values()),
        "modules": {},
    }
    total = public = reaching = 0
    for name in allowlisted_modules():
        found = chains(importlib.import_module(name), arguments.depth, targets)
        public_only = [
            chain
            for chain, _ in found
            if not any(p.startswith("_") for p in chain)
        ]
        shortest = sorted(found, key=lambda item: (len(item[0]), item[0]))
        report["modules"][name] = {
            "chains": len(found),
            "chains_with_public_names_only": len(public_only),
            "targets_reached": sorted({target for _, target in found}),
            "examples": [
                f"{name}.{'.'.join(chain)} is {target}"
                for chain, target in shortest[:MAX_EXAMPLES]
            ],
        }
        total += len(found)
        public += len(public_only)
        reaching += bool(found)
    report["summary"] = {
        "allowlisted_modules": len(report["modules"]),
        "modules_with_a_chain": reaching,
        "chains": total,
        "chains_with_public_names_only": public,
    }
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
