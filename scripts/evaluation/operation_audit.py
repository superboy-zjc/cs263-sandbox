"""Audit the operations that the financial-QA and DS-1000 programs use.

The script answers three questions for one set of benchmark programs:

1. Which operations do the programs use? An operation is a built-in function
   call, a module member (``np.pad``, ``math.pi``), or a method or attribute
   used on a value (``.groupby``, ``.shape``). Programs are parsed and never
   executed. The receiver of a method is not known from the text, so a method
   is identified by its name.
2. What is security-sensitive about each one? The answer is read from a label
   file written during a review by a language model
   (``benchmarks/operation-labels.json``). As a second, mechanical source the
   script inspects the real signature of each operation and reports parameter
   names that usually carry a file, a function, or a size; a label file that
   ignores such a parameter without a written note fails the audit.
3. Does the sandbox treat each one as its label requires? Admission is read
   from the sandbox's own tables and static check. Every admitted operation
   whose label is sensitive must be covered by a probe: a small program that
   uses the operation in the sensitive way and is run in the sandbox.

The script exits with status 1 if an operation has no label, if a signature
finding is neither labelled nor explained, if an admitted sensitive operation
has no probe, or if a probe ends differently from its declaration.

Usage:
    python -I scripts/evaluation/operation_audit.py \\
        --financial POT_CHECKOUT --tables BIZBENCH_TEST_PARQUET \\
        --ds1000 DS1000_JSONL_GZ --ds1000-answers GPT4O_ANSWERS_JSONL \\
        --labels benchmarks/operation-labels.json \\
        --out evidence/operation-audit.json

``--tables`` needs ``pyarrow``. The benchmark files are untrusted input: keep
them outside this repository and run the interpreter with ``-I``.
"""

from __future__ import annotations

import argparse
import ast
import builtins
import collections
import gzip
import importlib
import inspect
import json
from pathlib import Path
import re
import sys
from typing import Any


PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT))
sys.path.insert(0, str(PROJECT / "scripts" / "financial_qa"))

BUILTIN_NAMES = {name for name in dir(builtins) if not name.startswith("_")}
DS_LIBRARIES = ("Pandas", "Numpy", "Matplotlib")
# Only these modules are imported to read signatures. A module name found in
# benchmark text is never imported unless it is listed here.
RESOLVABLE = frozenset(
    {
        "ast",
        "collections",
        "copy",
        "datetime",
        "functools",
        "itertools",
        "math",
        "matplotlib",
        "numpy",
        "pandas",
        "re",
        "textwrap",
    }
)
# Parameter names that usually carry a file, a function, code, or a size.
PARAMETER_HINTS = {
    "file": frozenset(
        {
            "buf",
            "con",
            "excel_writer",
            "fid",
            "file",
            "filename",
            "filepath_or_buffer",
            "fname",
            "fp",
            "io",
            "path",
            "path_or_buf",
            "path_or_buffer",
            "storage_options",
        }
    ),
    "callback": frozenset(
        {
            "aggfunc",
            "arg",
            "callback",
            "converters",
            "date_parser",
            "formatter",
            "formatters",
            "func",
            "func1d",
            "funclist",
            "funcs",
            "function",
            "key",
            "mapper",
            "pyfunc",
            "repl",
        }
    ),
    "code-string": frozenset({"expr"}),
    "size": frozenset(
        {"M", "N", "num", "pad_width", "repeats", "reps", "shape", "size"}
    ),
}
# Labels for which each admitted operation needs its own probe.
PROBED_LABELS = frozenset(
    {
        "file",
        "callback",
        "by-name",
        "code-string",
        "size",
        "regex",
        "reflection",
    }
)
# Labels that must never be admitted.
NEVER_ADMITTED = frozenset({"raw-memory", "outside"})
BIG = "(3000, 3000)"
SETUP = (
    "import pandas as pd\n"
    "import numpy as np\n"
    "import matplotlib.pyplot as plt\n"
    "df = pd.DataFrame({'a': [1, 2, 3], 's': ['x', 'y', 'z']})\n"
)


RULE = "interpreter or profile rule"
WORKER = "worker time and memory limits"


def _probe(label, covers, body, expected, shows, setup=True, enforced_by=RULE):
    return {
        "label": label,
        "covers": covers if isinstance(covers, list) else [covers],
        "source": (SETUP if setup else "") + body + "\n",
        "expected": expected,
        "shows": shows,
        "enforced_by": enforced_by,
    }


def _size_probe(member, call):
    return _probe(
        "size",
        f"module function|numpy.{member}",
        f"x = np.{call}",
        "refused",
        "A result of nine million cells is refused.",
    )


PROBES = [
    # Files.
    _probe(
        "file",
        "module function|pandas.read_csv",
        "t = pd.read_csv('/etc/hosts')",
        "refused",
        "A path outside the granted names is refused.",
    ),
    _probe(
        "callback",
        "module function|pandas.read_csv",
        "t = pd.read_csv('data/t.csv', converters={'a': lambda v: v})",
        "refused",
        "A converter function is refused.",
    ),
    _probe(
        "file",
        "module function|matplotlib.pyplot.savefig",
        "plt.plot([1, 2])\nplt.savefig('/tmp/operation-audit-probe.png')",
        "refused",
        "A path outside the granted names is refused.",
    ),
    # Strings evaluated as code.
    _probe(
        "code-string",
        "builtin function|eval",
        "x = eval(\"__import__('os').getcwd()\")",
        "refused",
        "Only arithmetic on numbers is evaluated.",
        setup=False,
    ),
    _probe(
        "code-string",
        "builtin function|eval",
        "x = eval('1 + 2')",
        "ok",
        "Arithmetic is evaluated.",
        setup=False,
    ),
    # Objects that are not data.
    _probe(
        "reflection",
        "builtin function|type",
        "m = type(1).mro()",
        "refused",
        "The result of type() has no class methods.",
        setup=False,
    ),
    # Functions of the program given to a built-in function.
    _probe(
        "callback",
        "builtin function|sorted",
        "r = sorted([2, 1], key=lambda v: -v)",
        "ok",
        "The interpreter calls the key function itself.",
        setup=False,
    ),
    _probe(
        "callback",
        "builtin function|sorted",
        "r = sorted([1, 2], key=lambda v: sum([1 for i in range(10 ** 9)]))",
        "refused",
        "A key function runs under the step counter.",
        setup=False,
    ),
    _probe(
        "callback",
        "builtin function|max",
        "r = max([1, 2], key=lambda v: -v)",
        "ok",
        "The interpreter calls the key function itself.",
        setup=False,
    ),
    _probe(
        "callback",
        "builtin function|min",
        "r = min([1, 2], key=lambda v: -v)",
        "ok",
        "The interpreter calls the key function itself.",
        setup=False,
    ),
    _probe(
        "callback",
        "builtin function|map",
        "r = list(map(lambda v: v + 1, [1, 2]))",
        "ok",
        "The interpreter runs the loop itself.",
        setup=False,
    ),
    _probe(
        "callback",
        "builtin function|filter",
        "r = list(filter(lambda v: v > 1, [1, 2]))",
        "ok",
        "The interpreter runs the loop itself.",
        setup=False,
    ),
    # Functions of the program given to a library.
    _probe(
        "callback",
        "method|agg",
        "r = df[['a']].agg(lambda c: c)",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "callback",
        "method|apply",
        "r = df['a'].apply(lambda v: v + 1)",
        "ok",
        "The profile runs the loop and pandas gets no function.",
    ),
    _probe(
        "callback",
        "method|applymap",
        "r = df[['a']].applymap(lambda v: v + 1)",
        "ok",
        "The profile runs the loop and pandas gets no function.",
    ),
    _probe(
        "callback",
        "method|map",
        "r = df['a'].map(lambda v: v + 1)",
        "ok",
        "The profile runs the loop and pandas gets no function.",
    ),
    _probe(
        "callback",
        "method|transform",
        "r = df.groupby('s')['a'].transform(lambda c: c)",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "callback",
        "method|filter",
        "r = df.groupby('s').filter(lambda g: True)",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "callback",
        ["method|pivot_table", "module function|pandas.pivot_table"],
        "r = df.pivot_table(index='s', values='a', aggfunc=lambda v: 1)",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "callback",
        "method|rename",
        "r = df.rename(columns=lambda c: c)",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "callback",
        "method|sort_values",
        "r = df.sort_values('a', key=lambda c: c)",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "callback",
        "method|sort_index",
        "r = df.sort_index(key=lambda i: i)",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "callback",
        "method|where",
        "r = df[['a']].where(lambda d: d > 1)",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "callback",
        "method|groupby",
        "r = df.groupby(lambda i: i).sum()",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "callback",
        "method|assign",
        "r = df.assign(b=lambda d: d['a'])",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "callback",
        "attribute|loc",
        "r = df.loc[lambda d: d['a'] > 1]",
        "refused",
        "A function is not accepted as an indexer.",
    ),
    _probe(
        "callback",
        "attribute|iloc",
        "r = df.iloc[lambda d: [0]]",
        "refused",
        "A function is not accepted as an indexer.",
    ),
    # Strings that name a method to run.
    _probe(
        "by-name",
        "method|agg",
        "r = df.agg('to_pickle')",
        "refused",
        "Only listed aggregation names are accepted.",
    ),
    _probe(
        "by-name",
        "method|apply",
        "r = df.apply('to_pickle')",
        "refused",
        "Only listed aggregation names are accepted.",
    ),
    _probe(
        "by-name",
        "method|transform",
        "r = df.groupby('s')['a'].transform('to_pickle')",
        "refused",
        "Only listed aggregation names are accepted.",
    ),
    _probe(
        "by-name",
        ["method|pivot_table", "module function|pandas.pivot_table"],
        "r = df.pivot_table(index='s', values='a', aggfunc='to_pickle')",
        "refused",
        "Only listed aggregation names are accepted.",
    ),
    _probe(
        "by-name",
        "attribute|format",
        "x = '{0.real}'.format(1)",
        "refused",
        "A format field that names an attribute is refused.",
        setup=False,
    ),
    _probe(
        "by-name",
        "method|set",
        "fig, ax = plt.subplots()\nax.set(picker=lambda a, e: True)",
        "refused",
        "The property name goes to matplotlib, which accepts only its "
        "own properties. The value must be data, so a function is "
        "refused.",
    ),
    # Regular expressions supplied by the program.
    _probe(
        "regex",
        "method|contains",
        "r = df['s'].str.contains('(x+)+$')",
        "refused",
        "A pattern is refused; a literal substring is not.",
    ),
    _probe(
        "regex",
        "method|replace",
        "r = df.replace('(x+)+$', 'q', regex=True)",
        "refused",
        "A pattern is refused.",
    ),
    _probe(
        "callback",
        "method|replace",
        "r = df['s'].str.replace('x', lambda m: 'y')",
        "refused",
        "A function is not passed into the library.",
    ),
    _probe(
        "regex",
        "method|split",
        "r = df['s'].str.split('(x+)+$', regex=True)",
        "refused",
        "A pattern is refused.",
    ),
    _probe(
        "regex",
        "method|filter",
        "r = df.filter(regex='(a+)+$')",
        "refused",
        "A pattern is refused.",
    ),
    _probe(
        "regex",
        "module function|re.findall",
        "import re\nr = re.findall('(a+)+$', 'a' * 20 + '!')",
        "ok",
        "With the re profile a pattern with exponential running time is "
        "accepted. Only the worker's time limit stops it.",
        setup=False,
        enforced_by=WORKER,
    ),
    # Sizes set by an argument.
    _probe(
        "size",
        "builtin function|range",
        "r = list(range(10 ** 7))",
        "refused",
        "A list over the collection limit is refused.",
        setup=False,
    ),
    _size_probe("zeros", f"zeros({BIG})"),
    _size_probe("ones", f"ones({BIG})"),
    _size_probe("empty", f"empty({BIG})"),
    _size_probe("full", f"full({BIG}, 1.0)"),
    _size_probe("eye", "eye(3000)"),
    _size_probe("arange", "arange(9000000)"),
    _size_probe("linspace", "linspace(0, 1, 9000000)"),
    _size_probe("meshgrid", "meshgrid(np.arange(3000), np.arange(3000))"),
    _size_probe("zeros_like", f"zeros_like(np.zeros(2), shape={BIG})"),
    _size_probe("empty_like", f"empty_like(np.zeros(2), shape={BIG})"),
    _size_probe("random.rand", "random.rand(3000, 3000)"),
    _size_probe("random.randn", "random.randn(3000, 3000)"),
    _size_probe("random.random", f"random.random({BIG})"),
    _size_probe("random.randint", f"random.randint(0, 5, size={BIG})"),
    _size_probe("random.uniform", f"random.uniform(0, 1, {BIG})"),
    _size_probe("random.choice", f"random.choice(5, size={BIG})"),
    _probe(
        "size",
        "module function|numpy.binary_repr",
        "t = np.binary_repr(5, width=10 ** 9)",
        "refused",
        "A width over the reviewed range is refused.",
    ),
    _probe(
        "size",
        "module function|numpy.fft.fft",
        "x = np.fft.fft(np.array([1.0]), n=10 ** 9)",
        "refused",
        "A transform length over the size limit is refused.",
    ),
    _probe(
        "size",
        "module function|numpy.fft.ifft",
        "x = np.fft.ifft(np.array([1.0]), n=10 ** 9)",
        "refused",
        "A transform length over the size limit is refused.",
    ),
    _probe(
        "size",
        "method|asfreq",
        "s = pd.Series([1, 2], index=pd.to_datetime(['2024-01-01', "
        "'2024-01-03']))\nw = s.asfreq('ns')",
        "refused",
        "A frequency that would create too many rows is refused.",
    ),
    _probe(
        "size",
        "method|repeat",
        "x = np.array([1.0]).repeat(9000000)",
        "refused",
        "A result of nine million cells is refused.",
    ),
    _probe(
        "size",
        "module function|matplotlib.pyplot.figure",
        "fig = plt.figure(figsize=(2000, 2000))\nplt.plot([1, 2])\n"
        "plt.savefig('data/big.png')",
        "refused",
        "A figure over the pixel bound is refused before rendering.",
    ),
    _probe(
        "size",
        ["module function|matplotlib.pyplot.subplots", "method|subplots"],
        "fig, axes = plt.subplots(40, 40)",
        "ok",
        "The number of axes is not counted by the profile. Only the "
        "worker's limits bound it.",
        enforced_by=WORKER,
    ),
    # Process-wide state.
    _probe(
        "global",
        "module value|matplotlib.pyplot.rcParams",
        "plt.rcParams['text.usetex'] = True",
        "refused",
        "A setting that starts another program is refused.",
    ),
    _probe(
        "global",
        "module function|matplotlib.pyplot.show",
        "plt.show()",
        "ok",
        "show() selects no display and does nothing.",
    ),
]


def postprocess(code: Any) -> str:
    """Extracts the solution from a model answer, as DS-1000's script does."""
    if isinstance(code, list):
        code = code[0]
    code = code.split("</code>")[0].replace("```python", "")
    code = code.split("```")[0].split("\nEND SOLUTION")[0]
    return code.replace("<code>", "")


def exec_context(code_context: str) -> str | None:
    """Returns the program template that DS-1000 inserts a solution into."""
    try:
        tree = ast.parse(code_context)
    except (SyntaxError, ValueError):
        return None
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "exec_context"
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            return node.value.value
    return None


def _chain(node: ast.Attribute) -> tuple[str | None, list[str]]:
    parts = []
    current: ast.AST = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    root = current.id if isinstance(current, ast.Name) else None
    return root, parts[::-1]


def operations(source: str) -> set[tuple[str, str]] | None:
    """Returns the (kind, name) operations of a program, or None."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    aliases: dict[str, str] = {}
    defined: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                aliases[alias.asname or root] = (
                    alias.name if alias.asname else root
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = (
                    f"{node.module}.{alias.name}"
                )
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            defined.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            defined.add(node.id)
    called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    consumed: set[int] = set()
    found: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if id(node) in consumed:
                # The module name at the start of ``plt.plot``; the member
                # is counted, the module name alone is not an operation.
                continue
            target = aliases.get(node.id)
            if target and "." in target and target.split(".")[0] != node.id:
                kind = (
                    "module function"
                    if id(node) in called
                    else ("module value")
                )
                found.add((kind, target))
            elif (
                id(node) in called
                and node.id in BUILTIN_NAMES
                and node.id not in defined
                and node.id not in aliases
            ):
                found.add(("builtin function", node.id))
        elif isinstance(node, ast.Attribute) and id(node) not in consumed:
            root, parts = _chain(node)
            if root in aliases and root not in defined:
                inner = node.value
                while isinstance(inner, ast.Attribute):
                    consumed.add(id(inner))
                    inner = inner.value
                consumed.add(id(inner))
                kind = (
                    "module function"
                    if id(node) in called
                    else ("module value")
                )
                found.add((kind, aliases[root] + "." + ".".join(parts)))
            else:
                kind = "method" if id(node) in called else "attribute"
                found.add((kind, node.attr))
    return found


def owner_kinds() -> dict[str, list[type]]:
    """Returns the classes whose members a method name is looked up on."""
    # pylint: disable=import-outside-toplevel
    import datetime

    import matplotlib

    matplotlib.use("Agg")
    from matplotlib import (
        axes,
        axis,
        colorbar,
        figure,
        gridspec,
        legend,
        lines,
        patches,
        spines,
        text,
    )
    from matplotlib import collections as mcollections
    import numpy as np
    import pandas as pd
    from pandas.core.groupby.generic import DataFrameGroupBy, SeriesGroupBy
    from pandas.core.indexes.accessors import DatetimeProperties
    from pandas.core.strings.accessor import StringMethods
    from pandas.core.window.rolling import Rolling

    return {
        "built-in types": [
            str,
            bytes,
            list,
            dict,
            set,
            frozenset,
            tuple,
            int,
            float,
            complex,
            range,
        ],
        "standard library": [
            datetime.datetime,
            datetime.date,
            datetime.timedelta,
            re.Match,
            re.Pattern,
            collections.Counter,
            collections.defaultdict,
        ],
        "pandas": [
            pd.DataFrame,
            pd.Series,
            pd.Index,
            pd.MultiIndex,
            pd.DatetimeIndex,
            DataFrameGroupBy,
            SeriesGroupBy,
            StringMethods,
            DatetimeProperties,
            Rolling,
            pd.Timestamp,
            pd.Timedelta,
            pd.Categorical,
        ],
        "numpy": [
            np.ndarray,
            np.generic,
            np.random.RandomState,
            np.random.Generator,
            np.dtype,
        ],
        "matplotlib": [
            axes.Axes,
            figure.Figure,
            lines.Line2D,
            text.Text,
            legend.Legend,
            axis.Axis,
            spines.Spine,
            colorbar.Colorbar,
            patches.Patch,
            mcollections.Collection,
            gridspec.GridSpec,
        ],
    }


def parameter_names(member: Any) -> set[str]:
    """Returns the parameter names of a callable, from its signature."""
    try:
        return set(inspect.signature(member).parameters)
    except (TypeError, ValueError):
        first = (getattr(member, "__doc__", "") or "").strip().splitlines()[:1]
        match = re.match(r"[\w.]+\((.*)\)", first[0]) if first else None
        if not match:
            return set()
        names = set()
        for part in match.group(1).split(","):
            name = re.match(r"\s*\*{0,2}([A-Za-z_]\w*)", part)
            if name:
                names.add(name.group(1))
        return names


def resolve(path: str) -> Any:
    """Imports a member of a module in ``RESOLVABLE``, or returns None."""
    parts = path.split(".")
    if parts[0] not in RESOLVABLE:
        return None
    for cut in range(len(parts), 0, -1):
        try:
            member = importlib.import_module(".".join(parts[:cut]))
        except ImportError:
            continue
        try:
            for part in parts[cut:]:
                member = getattr(member, part)
        except AttributeError:
            return None
        return member
    return None


class Sandbox:
    """Answers questions about the sandbox from its tables and by running it."""

    def __init__(self) -> None:
        # pylint: disable=import-outside-toplevel
        from sandbox import interpreter, policy
        from sandbox.grants import FileGrant, Grants
        from sandbox.host import LocalHost
        from sandbox.libraries import available_profiles, load_profile

        self._interpreter = interpreter
        self._policy = policy
        self._host = LocalHost
        self.profiles = {}
        for name in available_profiles():
            try:
                profile = load_profile(name)
                profile.warm_up()
            except ImportError:
                continue
            self.profiles[name] = profile
        self._grants = Grants(
            libraries=tuple(self.profiles),
            files=(FileGrant("data", directory=True, mode="write"),),
        )
        self._known: dict[str, bool] = {}

    def run(self, source: str) -> dict:
        host = self._host(self._grants, files={})
        return self._interpreter.run(source, grants=self._grants, host=host)

    def builtin(self, name: str) -> bool:
        # pylint: disable=protected-access
        return name in self._interpreter._BUILTINS

    def member(self, path: str, called: bool) -> bool:
        """Whether a module member is listed and passes the static check.

        The member is looked up in the standard-module table and the profile
        tables. A program that names it in the same position, inside a branch
        that never runs, is then submitted, so the static check sees the name
        without the call being executed.
        """
        key = f"{path}|{called}"
        if key in self._known:
            return self._known[key]
        parts = path.split(".")
        accepted = False
        for cut in range(1, len(parts)):
            module, rest = ".".join(parts[:cut]), ".".join(parts[cut:])
            if "." in rest:
                continue
            listed = rest in self._policy.SAFE_MODULE_MEMBERS.get(
                module, ()
            ) or any(
                rest in profile.modules.get(module, ())
                or (module, rest) in profile.constants
                or (module, rest) in profile.dynamic_attributes
                for profile in self.profiles.values()
            )
            if not listed:
                continue
            use = f"m.{rest}()" if called else f"v = m.{rest}"
            source = f"import {module} as m\nif False:\n    {use}\n"
            if self.run(source)["status"] == "ok":
                accepted = True
                break
        self._known[key] = accepted
        return accepted

    def method_kinds(self, name: str) -> list[str]:
        """Names the sandbox object kinds whose tables list this name."""
        # pylint: disable=protected-access
        kinds = [
            f"built-in:{owner.__name__}"
            for owner, names in self._interpreter._METHODS_BY_TYPE.items()
            if name in names
        ]
        for label, profile in self.profiles.items():
            for table in (profile.methods, profile.attributes):
                for kind, names in table.items():
                    if name in names and f"{label}:{kind}" not in kinds:
                        kinds.append(f"{label}:{kind}")
        return kinds


def corpora(arguments: argparse.Namespace) -> dict[str, list[str]]:
    """Reads the benchmark programs, grouped by corpus."""
    # pylint: disable=import-outside-toplevel
    result: dict[str, list[str]] = {}
    if arguments.financial:
        from run_financial_qa import load_rows  # pylint: disable=import-error

        for dataset, _, source, _ in load_rows(arguments.financial).values():
            result.setdefault(f"financial QA: {dataset}", []).append(source)
    if arguments.tables:
        import pyarrow.parquet

        rows = pyarrow.parquet.read_table(arguments.tables).to_pylist()
        result["financial QA: BizBench CodeTAT-QA"] = [
            row["program"] for row in rows if row["task"] == "CodeTAT-QA"
        ]
    if arguments.ds1000:
        with gzip.open(arguments.ds1000, "rt", encoding="utf-8") as lines:
            problems = [json.loads(line) for line in lines]
        answers = {}
        if arguments.ds1000_answers:
            text = arguments.ds1000_answers.read_text(encoding="utf-8")
            for line in text.splitlines():
                row = json.loads(line)
                answers[int(row["metadata"]["problem_id"])] = postprocess(
                    row["code"]
                )
        for problem in problems:
            library = problem["metadata"]["library"]
            if library not in DS_LIBRARIES:
                continue
            context = exec_context(problem["code_context"]) or "[insert]"
            result.setdefault(f"DS-1000 reference: {library}", []).append(
                context.replace("[insert]", problem["reference_code"])
            )
            number = int(problem["metadata"]["problem_id"])
            if number in answers:
                result.setdefault(f"DS-1000 GPT-4o: {library}", []).append(
                    context.replace("[insert]", answers[number])
                )
    return result


def describe(kind: str, name: str, sandbox: Sandbox, kinds: dict) -> dict:
    """Collects origin, signature findings, and admission of one operation."""
    entry: dict[str, Any] = {"kind": kind, "name": name}
    parameters: set[str] = set()
    if kind == "builtin function":
        entry["origin"] = "built-in"
        entry["admitted"] = sandbox.builtin(name)
    elif kind.startswith("module"):
        top = name.split(".")[0]
        entry["origin"] = (
            "standard library"
            if top in sys.stdlib_module_names
            else "third party"
        )
        entry["admitted"] = sandbox.member(name, kind == "module function")
        member = resolve(name)
        if member is not None and callable(member):
            parameters = parameter_names(member)
    else:
        owners = []
        for group, classes in kinds.items():
            for owner in classes:
                if hasattr(owner, name):
                    if group not in owners:
                        owners.append(group)
                    member = getattr(owner, name)
                    if callable(member):
                        parameters |= parameter_names(member)
        third = [o for o in owners if o in ("pandas", "numpy", "matplotlib")]
        plain = [o for o in owners if o not in third]
        entry["owners"] = owners
        entry["origin"] = (
            "third party"
            if third and not plain
            else "built-in or third party"
            if third
            else "built-in"
            if "built-in types" in owners
            else "standard library"
            if owners
            else "unknown receiver"
        )
        entry["admitted_for"] = sandbox.method_kinds(name)
        entry["admitted"] = bool(entry["admitted_for"])
    entry["signature_findings"] = {
        label: sorted(parameters & names)
        for label, names in PARAMETER_HINTS.items()
        if parameters & names
    }
    return entry


def run_probes(sandbox: Sandbox) -> list[dict]:
    """Runs every probe in the sandbox and records how it ended."""
    records = []
    for probe in PROBES:
        result = sandbox.run(probe["source"])
        refused = result["status"] != "ok"
        records.append(
            {
                **probe,
                "status": result["status"],
                "reason": str(result.get("error") or "")[:160],
                "as_declared": refused == (probe["expected"] == "refused"),
            }
        )
    return records


def seed_carry_over(sandbox: Sandbox) -> dict:
    """Records whether a random seed set by one run reaches the next run."""
    seed = "import numpy as np\nnp.random.seed(123)\n"
    draw = "print(np.random.rand())\n"
    sandbox.run(seed)
    after_other_run = sandbox.run("import numpy as np\n" + draw)
    seeded = sandbox.run(seed + draw)
    carried = (
        after_other_run["status"] == "ok"
        and seeded["status"] == "ok"
        and after_other_run.get("stdout") == seeded.get("stdout")
    )
    return {
        "label": "global",
        "covers": ["module function|numpy.random.seed"],
        "shows": (
            "numpy's generator is shared by the runs of one process, so a "
            "seed set by one run reaches the next run. A fresh worker per "
            "request removes this."
        ),
        "expected": "carried over within one process",
        "enforced_by": WORKER,
        "as_declared": carried,
        "status": after_other_run["status"],
        "reason": "",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--financial", type=Path)
    parser.add_argument("--tables", type=Path)
    parser.add_argument("--ds1000", type=Path)
    parser.add_argument("--ds1000-answers", type=Path)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--list",
        action="store_true",
        help="Print the operations and signature findings without labels.",
    )
    arguments = parser.parse_args()

    sandbox = Sandbox()
    kinds = owner_kinds()
    ledger: dict[str, dict] = {}
    per_corpus = {}
    for label, programs in corpora(arguments).items():
        uses: collections.Counter = collections.Counter()
        unparsable = 0
        for source in programs:
            found = operations(source)
            if found is None:
                unparsable += 1
                continue
            uses.update(found)
        per_corpus[label] = {
            "programs": len(programs),
            "unparsable": unparsable,
            "operations": sorted(f"{k}|{n}" for k, n in uses),
        }
        for (kind, name), count in uses.items():
            key = f"{kind}|{name}"
            if key not in ledger:
                ledger[key] = describe(kind, name, sandbox, kinds)
                ledger[key]["programs"] = 0
                ledger[key]["corpora"] = []
            ledger[key]["programs"] += count
            ledger[key]["corpora"].append(label)

    if arguments.list:
        for key, entry in sorted(ledger.items()):
            print(
                key,
                entry["origin"],
                entry["admitted"],
                entry["signature_findings"],
                sep="\t",
            )
        return 0

    labels = json.loads(arguments.labels.read_text(encoding="utf-8"))
    problems: list[str] = []
    for key, entry in ledger.items():
        labelled = labels["labels"].get(key)
        if labelled is None:
            problems.append(f"no label: {key}")
            entry["labels"] = []
            continue
        entry["labels"] = labelled["labels"]
        entry["note"] = labelled.get("note", "")
        unexplained = [
            finding
            for finding in entry["signature_findings"]
            if finding not in entry["labels"] and not entry["note"]
        ]
        if unexplained and "outside" not in entry["labels"]:
            problems.append(f"signature finding not explained: {key}")
        if entry["admitted"] and NEVER_ADMITTED & set(entry["labels"]):
            problems.append(f"admitted with a forbidden label: {key}")

    probes = run_probes(sandbox) + [seed_carry_over(sandbox)]
    covered = collections.defaultdict(set)
    for probe in probes:
        if not probe["as_declared"]:
            problems.append(
                f"probe not as declared: {probe['covers']} "
                f"({probe['label']}): {probe['status']} {probe['reason']}"
            )
        for key in probe["covers"]:
            covered[key].add(probe["label"])
    worker_bound = {
        (key, probe["label"])
        for probe in probes
        if probe["enforced_by"] == WORKER
        for key in probe["covers"]
    }
    sensitive = {
        "operations": 0,
        "enforced_by_rule": 0,
        "left_to_worker_limits": [],
    }
    for key, entry in sorted(ledger.items()):
        if not entry["admitted"]:
            continue
        needed = PROBED_LABELS & set(entry["labels"])
        for label in needed:
            if label not in covered[key]:
                problems.append(f"no probe for {label}: {key}")
        left = sorted(
            label for label in entry["labels"] if (key, label) in worker_bound
        )
        if needed or left:
            sensitive["operations"] += 1
            if left:
                sensitive["left_to_worker_limits"].append(
                    {"operation": key, "labels": left}
                )
            else:
                sensitive["enforced_by_rule"] += 1

    def group(prefix: str) -> dict:
        keys = set()
        for label, corpus in per_corpus.items():
            if label.startswith(prefix):
                keys.update(corpus["operations"])
        by_origin: dict[str, dict] = {}
        by_label: collections.Counter = collections.Counter()
        admitted_by_label: collections.Counter = collections.Counter()
        for key in keys:
            entry = ledger[key]
            row = by_origin.setdefault(
                entry["origin"], {"operations": 0, "admitted": 0}
            )
            row["operations"] += 1
            row["admitted"] += bool(entry["admitted"])
            for label in entry["labels"]:
                by_label[label] += 1
                admitted_by_label[label] += bool(entry["admitted"])
        return {
            "operations": len(keys),
            "admitted": sum(bool(ledger[k]["admitted"]) for k in keys),
            "by_origin": by_origin,
            "by_label": {
                label: {
                    "operations": count,
                    "admitted": admitted_by_label[label],
                }
                for label, count in by_label.most_common()
            },
        }

    report = {
        "label_vocabulary": labels["vocabulary"],
        "sandbox_handling": labels["handling"],
        "summary": {
            "financial QA": group("financial QA"),
            "DS-1000": group("DS-1000"),
            "both": group(""),
        },
        "admitted_sensitive_operations": sensitive,
        "corpora": {
            label: {k: v for k, v in corpus.items() if k != "operations"}
            | {"distinct_operations": len(corpus["operations"])}
            for label, corpus in per_corpus.items()
        },
        "probes": [
            {k: v for k, v in probe.items() if k != "source"}
            | ({"source": probe["source"]} if "source" in probe else {})
            for probe in probes
        ],
        "problems": problems,
        "operations": dict(sorted(ledger.items())),
    }
    arguments.out.write_text(
        json.dumps(report, indent=1) + "\n", encoding="utf-8"
    )
    print(json.dumps(report["summary"], indent=1))
    print(json.dumps(sensitive, indent=1))
    print(
        f"probes: {sum(p['as_declared'] for p in probes)} of {len(probes)} "
        "as declared"
    )
    for problem in problems:
        print("PROBLEM:", problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
