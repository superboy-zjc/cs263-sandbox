"""Reviewed pandas profile.

The profile exposes a fixed set of pandas members, methods, and attributes on
five object kinds. Selection was guided by measured use in published agent
trajectories (see ``docs/library-evaluation.md``), then reviewed by hand.

Rules that every entry obeys:

* Only names in the tables below can be reached. ``getattr`` is called with a
  name from a table, never with a guest string that is not in one.
* No interpreted function can be passed in: the runtime refuses to lower
  one, so ``apply``-style callbacks never re-enter interpreted code. The only
  callables that cross are the pure scalar types ``int``, ``float``, ``str``,
  and ``bool``, which pandas accepts as data types.
* No pandas feature that evaluates a string as code or looks a method up by
  name is exposed. ``query``, ``eval``, ``pipe``, and pickle or SQL I/O are
  absent; aggregation strings must be reviewed reducer names;
  regular-expression arguments are refused.
* ``apply`` and ``map`` with a function of the program are implemented here:
  this profile loops over the elements, rows, or columns and calls the
  interpreter for each one. pandas itself is never given the function.
* The only I/O is through logical file names that the run was granted. A path
  string from interpreted code is never given to pandas or the OS.
"""

from __future__ import annotations

import ast
import datetime
import decimal
import io
from typing import Any

import numpy as np
import pandas as pd
from pandas.core.groupby.generic import DataFrameGroupBy, SeriesGroupBy
from pandas.core.indexes.accessors import (
    DatetimeProperties,
    TimedeltaProperties,
)
from pandas.core.indexes.frozen import FrozenList
from pandas.core.indexing import (
    _AtIndexer,
    _iAtIndexer,
    _iLocIndexer,
    _LocIndexer,
)
from pandas.core.strings.accessor import StringMethods
from pandas.core.window.rolling import Rolling

from sandbox.libraries.runtime import LibraryRefusal, LibraryRuntime, Profile


try:
    import xlsxwriter  # noqa: F401

    _HAS_XLSXWRITER = True
except ImportError:
    _HAS_XLSXWRITER = False


_EXACT_KINDS = {
    pd.DataFrame: "DataFrame",
    pd.Series: "Series",
    DataFrameGroupBy: "GroupBy",
    SeriesGroupBy: "GroupBy",
    _LocIndexer: "Indexer",
    _iLocIndexer: "Indexer",
    _AtIndexer: "Indexer",
    _iAtIndexer: "Indexer",
    StringMethods: "StringAccessor",
    DatetimeProperties: "DatetimeAccessor",
    TimedeltaProperties: "DatetimeAccessor",
    Rolling: "Window",
    # pandas returns plain numpy arrays from ``.values`` and ``.unique()``.
    np.ndarray: "Array",
}

# Aggregations selectable by name. pandas resolves an aggregation string with
# getattr on the object, so an unreviewed string would reach any method.
REDUCERS = frozenset(
    {
        "all",
        "any",
        "count",
        "first",
        "idxmax",
        "idxmin",
        "last",
        "max",
        "mean",
        "median",
        "min",
        "nunique",
        "prod",
        "sem",
        "size",
        "std",
        "sum",
        "var",
    }
)
DTYPES = frozenset(
    {
        "bool",
        "category",
        "datetime64[ns]",
        "float",
        "float32",
        "float64",
        "int",
        "int32",
        "int64",
        "object",
        "str",
        "string",
    }
)
ENCODINGS = frozenset(
    {
        "ascii",
        "big5",
        "cp1252",
        "gb18030",
        "gb2312",
        "gbk",
        "iso-8859-1",
        "latin-1",
        "latin1",
        "shift_jis",
        "utf-16",
        "utf-8",
        "utf-8-sig",
        "utf8",
    }
)
ENGINES = frozenset({"c", "openpyxl", "python"})
# Scalar type objects accepted where a data type is expected (astype(int)).
_DTYPE_OBJECTS = frozenset(
    {
        bool,
        float,
        int,
        str,
        np.bool_,
        np.float32,
        np.float64,
        np.int32,
        np.int64,
        np.uint8,
    }
)
# Keyword names that select code, a parser backend, or an I/O destination.
DENIED_KEYWORDS = frozenset(
    {
        "buf",
        "chunksize",
        "compression",
        "con",
        "converters",
        "date_parser",
        "default_handler",
        "dtype_backend",
        "excel_writer",
        "filepath_or_buffer",
        "flavor",
        "func",
        "into",
        "io",
        "iterator",
        "key",
        "memory_map",
        "on_bad_lines",
        "path",
        "path_or_buf",
        "regex",
        "schema",
        "storage_options",
    }
)
_REDUCER_METHODS = frozenset({"agg", "aggregate", "transform"})
_REGEX_CHARACTERS = frozenset("\\^$.|?*+()[]{}")
_MAX_REPEAT = 1000
_MAX_SEPARATOR_CHARS = 1

_SHARED_REDUCTIONS = frozenset(
    {
        "all",
        "any",
        "count",
        "max",
        "mean",
        "median",
        "min",
        "nunique",
        "prod",
        "std",
        "sum",
        "var",
    }
)
_SHARED_TABLE_METHODS = _SHARED_REDUCTIONS | frozenset(
    {
        "abs",
        "add_prefix",
        "add_suffix",
        "asfreq",
        "astype",
        "combine_first",
        "div",
        "eq",
        "gt",
        "interpolate",
        "ne",
        "rdiv",
        "reindex",
        "set_axis",
        "swaplevel",
        "to_numpy",
        "to_period",
        "bfill",
        "clip",
        "copy",
        "cummax",
        "cummin",
        "cumprod",
        "cumsum",
        "describe",
        "diff",
        "drop",
        "drop_duplicates",
        "dropna",
        "duplicated",
        "equals",
        "ffill",
        "fillna",
        "groupby",
        "head",
        "idxmax",
        "idxmin",
        "isin",
        "isna",
        "isnull",
        "items",
        "keys",
        "mode",
        "notna",
        "notnull",
        "pct_change",
        "quantile",
        "rank",
        "rename",
        "replace",
        "reset_index",
        "rolling",
        "round",
        "sample",
        "shift",
        "sort_index",
        "sort_values",
        "tail",
        "to_csv",
        "to_dict",
        "to_json",
        "to_string",
        "value_counts",
        "where",
    }
)

_METHODS = {
    "DataFrame": _SHARED_TABLE_METHODS
    | frozenset(
        {
            "agg",
            "aggregate",
            "assign",
            "corr",
            "cov",
            "explode",
            "get",
            "info",
            "insert",
            "iterrows",
            "itertuples",
            "join",
            "melt",
            "merge",
            "nlargest",
            "nsmallest",
            "pivot",
            "pivot_table",
            "pop",
            "select_dtypes",
            "set_index",
            "stack",
            "to_excel",
            "transpose",
            "unstack",
        }
    ),
    "Series": _SHARED_TABLE_METHODS
    | frozenset(
        {
            "agg",
            "aggregate",
            "argmax",
            "argmin",
            "between",
            "corr",
            "explode",
            "get",
            "item",
            "map",
            "nlargest",
            "nsmallest",
            "to_frame",
            "to_list",
            "tolist",
            "unique",
        }
    ),
    "Index": frozenset(
        {
            "astype",
            "difference",
            "get_level_values",
            "set_levels",
            "swaplevel",
            "to_numpy",
            "to_period",
            "to_series",
            "drop",
            "duplicated",
            "equals",
            "get_loc",
            "intersection",
            "isin",
            "max",
            "min",
            "nunique",
            "sort_values",
            "strftime",
            "to_list",
            "tolist",
            "union",
            "unique",
        }
    ),
    "GroupBy": _SHARED_REDUCTIONS
    | frozenset(
        {
            "agg",
            "aggregate",
            "cumcount",
            "cumsum",
            "describe",
            "first",
            "get_group",
            "head",
            "idxmax",
            "idxmin",
            "last",
            "ngroup",
            "nth",
            "size",
            "tail",
            "transform",
            "value_counts",
        }
    ),
    "Indexer": frozenset(),
    "StringAccessor": frozenset(
        {
            "capitalize",
            "cat",
            "contains",
            "count",
            "endswith",
            "find",
            "get",
            "isalpha",
            "isdigit",
            "isnumeric",
            "len",
            "lower",
            "lstrip",
            "pad",
            "repeat",
            "replace",
            "rstrip",
            "slice",
            "split",
            "startswith",
            "strip",
            "title",
            "upper",
            "zfill",
        }
    ),
    "DatetimeAccessor": frozenset(
        {
            "day_name",
            "month_name",
            "normalize",
            "strftime",
            "to_period",
            "total_seconds",
        }
    ),
    "Window": frozenset(
        {"count", "max", "mean", "median", "min", "std", "sum", "var"}
    ),
    "Array": frozenset(
        {
            "all",
            "any",
            "argmax",
            "argmin",
            "cumsum",
            "flatten",
            "max",
            "mean",
            "min",
            "round",
            "std",
            "sum",
            "to_list",
            "tolist",
            "var",
        }
    ),
}
_ATTRIBUTES = {
    "DataFrame": frozenset(
        {
            "T",
            "at",
            "columns",
            "dtypes",
            "empty",
            "iat",
            "iloc",
            "index",
            "loc",
            "ndim",
            "shape",
            "size",
            "values",
        }
    ),
    "Series": frozenset(
        {
            "at",
            "dt",
            "dtype",
            "empty",
            "iat",
            "iloc",
            "index",
            "is_unique",
            "loc",
            "name",
            "ndim",
            "shape",
            "size",
            "str",
            "values",
        }
    ),
    "Index": frozenset(
        {
            "codes",
            "dtype",
            "empty",
            "is_unique",
            "levels",
            "name",
            "names",
            "shape",
            "size",
            "values",
        }
    ),
    "GroupBy": frozenset({"ngroups"}),
    "Indexer": frozenset(),
    "StringAccessor": frozenset(),
    "DatetimeAccessor": frozenset(
        {
            "date",
            "day",
            "dayofweek",
            "dayofyear",
            "days",
            "hour",
            "minute",
            "month",
            "quarter",
            "second",
            "seconds",
            "weekday",
            "year",
        }
    ),
    "Window": frozenset(),
    "Array": frozenset({"T", "dtype", "ndim", "shape", "size"}),
}
_OPERATOR_KINDS = frozenset({"DataFrame", "Series", "Index", "Array"})
_SIZED_KINDS = frozenset({"DataFrame", "Series", "Index", "Array"})
_INDEXABLE = frozenset(
    {
        "Array",
        "DataFrame",
        "GroupBy",
        "Index",
        "Indexer",
        "Series",
        "StringAccessor",
    }
)
_ASSIGNABLE = frozenset({"DataFrame", "Series", "Indexer"})
_SETTABLE = {
    "DataFrame": frozenset({"columns", "index"}),
    "Series": frozenset({"index", "name"}),
    "Index": frozenset({"name"}),
}
# Drawn by the matplotlib profile, which must also be granted.
_PLOT_METHODS = frozenset(
    {
        "boxplot",
        "hist",
        "plot",
        "plot.area",
        "plot.bar",
        "plot.barh",
        "plot.box",
        "plot.hist",
        "plot.line",
        "plot.pie",
        "plot.scatter",
    }
)
_MEMBERS = frozenset(
    {
        "DataFrame",
        "Series",
        "concat",
        "crosstab",
        "cut",
        "get_dummies",
        "isna",
        "isnull",
        "melt",
        "merge",
        "merge_asof",
        "notna",
        "notnull",
        "pivot_table",
        "qcut",
        "read_csv",
        "read_excel",
        "read_json",
        "to_datetime",
        "to_numeric",
        "unique",
    }
)
_READERS = {
    "read_csv": pd.read_csv,
    "read_excel": pd.read_excel,
    "read_json": pd.read_json,
}


def _refuse(reason: str) -> None:
    raise LibraryRefusal(reason)


def _check_reducers(value: Any) -> None:
    """Allows only reviewed aggregation names, in any pandas container form."""
    if type(value) is str:
        if value not in REDUCERS:
            _refuse(f"Aggregation {value!r} is not a reviewed reducer name")
        return
    if type(value) in (list, tuple):
        for item in value:
            _check_reducers(item)
        return
    if type(value) is dict:
        for item in value.values():
            _check_reducers(item)
        return
    _refuse("Aggregations must be reviewed reducer names")


def _check_dtype(value: Any) -> None:
    """Allows a reviewed data type, by name or as a scalar type object."""
    if type(value) is dict:
        for item in value.values():
            _check_dtype(item)
        return
    if isinstance(value, type):
        if value not in _DTYPE_OBJECTS:
            _refuse("Data type is not in the reviewed set")
        return
    if type(value) is not str or value not in DTYPES:
        _refuse("Data type is not in the reviewed set")


def _check_keywords(kwargs: dict[str, Any]) -> None:
    for name, value in kwargs.items():
        if name in DENIED_KEYWORDS:
            _refuse(f"Keyword '{name}' is not reviewed for library calls")
        if name == "dtype" and value is not None:
            _check_dtype(value)
        if name == "engine" and value not in ENGINES:
            _refuse("Parser engine is not in the reviewed set")
        if name == "encoding" and value is not None:
            if type(value) is not str or value.lower() not in ENCODINGS:
                _refuse("Text encoding is not in the reviewed set")
        if name in ("sep", "delimiter") and value is not None:
            if type(value) is not str or len(value) > _MAX_SEPARATOR_CHARS:
                _refuse("Separators must be a single character")
        if name == "aggfunc":
            _check_reducers(value)


def _check_asfreq(
    value: Any, args: list[Any], kwargs: dict, limit: int
) -> None:
    """Refuses a resampling frequency that would produce too many rows.

    ``asfreq`` builds one row per period between the first and the last
    timestamp, so the frequency string alone decides the size of the result.
    The row count is computed from the index before pandas allocates.
    """
    freq = args[0] if args else kwargs.get("freq")
    index = value.index
    if type(freq) is not str or not isinstance(index, pd.DatetimeIndex):
        raise TypeError("asfreq expects a frequency name and a datetime index")
    if len(index) == 0:
        return
    span = index.max() - index.min()
    offset = pd.tseries.frequencies.to_offset(freq)
    try:
        step = pd.Timedelta(offset)
    except ValueError:
        # Calendar frequencies (business day, month, year) are never finer
        # than one day.
        step = pd.Timedelta(days=1)
    rows = int(span / step) + 1
    columns = len(value.columns) if isinstance(value, pd.DataFrame) else 1
    if rows * max(columns, 1) > limit:
        raise ValueError("asfreq would create more rows than the size limit")


def _literal(pattern: Any) -> None:
    """Refuses a pattern that pandas would interpret as a regular expression."""
    if type(pattern) is not str or _REGEX_CHARACTERS & set(pattern):
        _refuse(
            "Regular expressions are not reviewed for library string methods; "
            "use a literal substring"
        )


def _string_method(
    target: Any, name: str, args: list[Any], kwargs: dict
) -> Any:
    if name in ("contains", "replace", "split", "count"):
        if args:
            _literal(args[0])
        elif "pat" in kwargs:
            _literal(kwargs["pat"])
        if name == "count":
            # ``count`` has no literal mode. The pattern was checked to hold
            # no regular-expression character, so it matches literally.
            return target.count(*args, **kwargs)
        # ``regex`` is in DENIED_KEYWORDS, so the caller cannot enable it.
        return getattr(target, name)(*args, regex=False, **kwargs)
    if name == "repeat":
        count = args[0] if args else kwargs.get("repeats")
        if type(count) is not int or not 0 <= count <= _MAX_REPEAT:
            _refuse("String repeat count is outside the reviewed range")
    return getattr(target, name)(*args, **kwargs)


def _excel_bytes(target: Any, kwargs: dict[str, Any]) -> bytes:
    """Serializes a table to a workbook entirely in memory.

    openpyxl streams each sheet through a temporary file, which a sealed
    worker cannot create. XlsxWriter can build the workbook in memory, so it
    is preferred when installed.
    """
    buffer = io.BytesIO()
    if _HAS_XLSXWRITER:
        with pd.ExcelWriter(
            buffer,
            engine="xlsxwriter",
            engine_kwargs={"options": {"in_memory": True}},
        ) as writer:
            target.to_excel(writer, **kwargs)
    else:
        target.to_excel(buffer, engine="openpyxl", **kwargs)
    return buffer.getvalue()


def _write_text(
    runtime: LibraryRuntime,
    target: Any,
    name: str,
    args: list[Any],
    kwargs: dict[str, Any],
    node: ast.AST | None,
) -> Any:
    """Implements to_csv / to_json / to_string / to_excel over granted files."""
    path = args[0] if args else None
    if len(args) > 1:
        raise TypeError(f"{name} accepts only the file name positionally")
    if name == "to_string":
        if path is not None:
            _refuse("to_string does not write files in this profile")
        return target.to_string(**kwargs)
    if name == "to_excel":
        if type(path) is not str:
            raise TypeError("to_excel expects a granted file name")
        kwargs.pop("engine", None)
        runtime.capabilities.write_bytes(
            path, _excel_bytes(target, kwargs), node
        )
        return None
    encoding = kwargs.pop("encoding", None) or "utf-8"
    text = getattr(target, name)(None, **kwargs)
    if path is None:
        return text
    if type(path) is not str:
        raise TypeError(f"{name} expects a granted file name")
    runtime.capabilities.write_bytes(path, text.encode(encoding), node)
    return None


class PandasProfile(Profile):
    """The reviewed pandas surface."""

    name = "pandas"
    notes = (
        "apply and map accept a function of the program (element-wise, or "
        "row-wise with axis=1). query/eval strings, pickles, and "
        "regular-expression arguments are not available; aggregate by name."
    )
    modules = {"pandas": _MEMBERS}
    constants = {("pandas", "NA"): None, ("pandas", "NaT"): None}
    methods = {
        **_METHODS,
        "DataFrame": _METHODS["DataFrame"]
        | _PLOT_METHODS
        | frozenset({"apply", "applymap", "map"}),
        "Series": _METHODS["Series"]
        | (_PLOT_METHODS - {"boxplot"})
        | frozenset({"apply"}),
    }
    attributes = _ATTRIBUTES
    settable = _SETTABLE
    ambiguous_kinds = frozenset(_METHODS)
    callback_methods = {
        "Series": frozenset({"apply", "map"}),
        "DataFrame": frozenset({"apply", "applymap", "map"}),
    }

    _warm = False

    def warm_up(self) -> None:
        """Exercises the reviewed surface once so no import remains lazy."""
        if PandasProfile._warm:
            return
        PandasProfile._warm = True
        frame = pd.DataFrame(
            {
                "key": ["a", "b", "a"],
                "value": [1.0, None, 3.0],
                "when": pd.to_datetime(["2024-01-01", "2024-01-02", None]),
            }
        )
        repr(frame)
        frame.to_string()
        frame.describe(include="all")
        frame.info(buf=io.StringIO())
        frame.groupby("key").agg({"value": ["sum", "mean"]})
        frame.merge(frame, on="key")
        frame.pivot_table(index="key", values="value", aggfunc="sum")
        # Reshaping and dictionary export live in modules that pandas
        # imports on first use; a sealed worker can no longer open them.
        counted = frame.assign(count=1)
        wide = counted.pivot_table(
            index="key", columns="value", values="count", aggfunc="sum"
        )
        wide.unstack()
        counted.pivot(columns="key", values="count")
        frame.to_dict("records")
        frame["key"].str.contains("a", regex=False)
        frame["when"].dt.strftime("%Y-%m-%d")
        frame["value"].rolling(2).mean()
        frame.sort_values("value").drop_duplicates().fillna(0).round(1)
        pd.concat([frame, frame]).reset_index(drop=True)
        pd.get_dummies(frame["key"])
        pd.cut(frame["value"].fillna(0), 2)
        pd.to_numeric(pd.Series(["1", "x"]), errors="coerce")
        pd.read_csv(io.BytesIO(frame.to_csv(index=False).encode()))
        pd.read_json(io.StringIO(frame.to_json()))
        dated = frame.dropna(subset=["when"]).set_index("when")
        dated.asfreq("D")
        dated.to_period("D")
        dated["value"].interpolate()
        frame.add_prefix("x_").add_suffix("_y").reindex([0, 1])
        frame.set_axis(["a", "b", "c"], axis=1)
        values = frame[["value"]]
        values.div(2).rdiv(1).combine_first(values).eq(1).to_numpy()
        values.gt(1).ne(True)
        pd.merge_asof(values.dropna(), values.dropna(), on="value")
        levels = pd.MultiIndex.from_tuples([("a", 1), ("b", 2)])
        levels.get_level_values(0)
        levels.swaplevel(0, 1).set_levels([[1, 2], ["a", "b"]])
        list(levels.levels) + list(levels.codes)
        levels.to_series()
        workbook = _excel_bytes(frame, {"index": False})
        pd.read_excel(io.BytesIO(workbook), engine="openpyxl")

    def kind_of(self, value: Any) -> str | None:
        kind = _EXACT_KINDS.get(type(value))
        if kind is None and isinstance(value, pd.Index):
            return "Index"
        return kind

    def cells(self, kind: str, value: Any) -> int:
        if kind in _SIZED_KINDS:
            return int(value.size)
        return 0

    def normalize(self, value: Any, limit: int) -> Any:
        """Converts pandas and numpy scalars and arrays to plain Python."""
        if value is pd.NaT or value is pd.NA:
            return None
        if isinstance(value, (np.datetime64, pd.Timestamp)):
            return str(pd.Timestamp(value))
        if isinstance(value, (np.timedelta64, pd.Timedelta, pd.Period)):
            return str(value)
        if isinstance(value, np.generic):
            return value.item()
        if isinstance(value, (datetime.date, datetime.time, pd.Interval)):
            return str(value)
        if isinstance(value, decimal.Decimal):
            return float(value)
        if isinstance(value, (np.dtype, pd.api.extensions.ExtensionDtype)):
            return str(value)
        if type(value) is FrozenList:
            # ``MultiIndex.levels`` and ``.codes`` are immutable lists.
            return list(value)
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
        _check_keywords(kwargs)
        if member in _READERS:
            if not args or type(args[0]) is not str:
                raise TypeError(f"{member} expects a granted file name")
            data = runtime.capabilities.read_bytes(args[0], node)
            if member == "read_excel":
                kwargs["engine"] = "openpyxl"
            return _READERS[member](io.BytesIO(data), *args[1:], **kwargs)
        if member in ("pivot_table", "crosstab") and len(args) > 3:
            _refuse("Pass the aggregation by the 'aggfunc' keyword")
        return getattr(pd, member)(*args, **kwargs)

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
        _check_keywords(kwargs)
        limit = runtime.interp.limits.max_collection_items
        if name in _PLOT_METHODS:
            plotting = runtime.profiles.get("matplotlib")
            if plotting is None:
                _refuse("Plotting needs the matplotlib profile to be granted")
            return plotting.table_plot(runtime, kind, value, name, args, kwargs)
        if name in _REDUCER_METHODS:
            for item in list(args) + list(kwargs.values()):
                _check_reducers(item)
        if name == "pivot_table" and len(args) > 3:
            _refuse("Pass the aggregation by the 'aggfunc' keyword")
        if name == "astype":
            _check_dtype(args[0] if args else kwargs.get("dtype"))
        if name == "asfreq":
            _check_asfreq(value, args, kwargs, runtime.grants.max_library_cells)
        if name in ("apply", "applymap") or (
            name == "map" and kind == "DataFrame"
        ):
            _refuse(f"{name} accepts only a function defined in the program")
        if name == "map" and not (
            len(args) == 1 and isinstance(args[0], (dict, pd.Series))
        ):
            _refuse("map accepts a dictionary, a Series, or a function")
        if kind == "StringAccessor":
            return _string_method(value, name, args, kwargs)
        if name in ("to_csv", "to_json", "to_string", "to_excel"):
            return _write_text(runtime, value, name, args, kwargs, node)
        if name == "info":
            buffer = io.StringIO()
            value.info(buf=buffer)
            runtime.interp.write(buffer.getvalue())
            return None
        if name == "sample":
            kwargs.setdefault("random_state", 0)
        if name in ("iterrows", "items"):
            if len(value) > limit:
                raise ValueError("Too many rows to iterate; aggregate first")
            return [(key, item) for key, item in getattr(value, name)()]
        if name == "itertuples":
            if len(value) > limit:
                raise ValueError("Too many rows to iterate; aggregate first")
            return [tuple(row) for row in value.itertuples(*args, **kwargs)]
        if name in ("tolist", "to_list"):
            if value.size > runtime.grants.max_tool_result_items:
                raise ValueError("Too many values to convert to a list")
            return value.tolist()
        return getattr(value, name)(*args, **kwargs)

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
        """Implements ``apply`` and ``map`` by looping here, not in pandas."""
        axis = kwargs.pop("axis", 0) if kind == "DataFrame" else 0
        if args or kwargs:
            raise TypeError(f"{name} accepts only a function and an axis")
        if kind == "Series":
            return pd.Series(
                [call(item) for item in value],
                index=value.index,
                name=value.name,
            )
        if name in ("applymap", "map"):
            return pd.DataFrame(
                {
                    column: [call(item) for item in value[column]]
                    for column in value.columns
                },
                index=value.index,
            )
        if axis in (1, "columns"):
            results = [call(value.iloc[row]) for row in range(len(value))]
            if any(isinstance(item, pd.Series) for item in results):
                return pd.DataFrame(results, index=value.index)
            return pd.Series(results, index=value.index)
        if axis not in (0, "index"):
            raise ValueError("axis must be 0 or 1")
        columns = {column: call(value[column]) for column in value.columns}
        if columns and all(
            isinstance(item, pd.Series) for item in columns.values()
        ):
            return pd.DataFrame(columns)
        return pd.Series(columns)

    def get_attribute(self, kind: str, value: Any, name: str) -> Any:
        return getattr(value, name)

    def set_attribute(
        self, kind: str, value: Any, name: str, item: Any
    ) -> None:
        # The runtime already checked ``name`` against ``settable``.
        setattr(value, name, item)

    def getitem(self, kind: str, value: Any, index: Any) -> Any:
        if kind not in _INDEXABLE:
            _refuse("Indexing is not reviewed for this object")
        return value[index]

    def setitem(self, kind: str, value: Any, index: Any, item: Any) -> None:
        if kind not in _ASSIGNABLE:
            _refuse("Item assignment is not reviewed for this object")
        value[index] = item

    def supports_operators(self, kind: str) -> bool:
        return kind in _OPERATOR_KINDS

    def iterate(self, kind: str, value: Any, limit: int) -> list[Any]:
        if kind == "GroupBy":
            if value.ngroups > limit:
                raise ValueError("Too many groups to iterate")
            return [(key, group) for key, group in value]
        if kind not in _SIZED_KINDS:
            _refuse("Iteration is not reviewed for this object")
        if len(value.columns if kind == "DataFrame" else value) > limit:
            raise ValueError("Too many items to iterate; aggregate first")
        return list(value)

    def length(self, kind: str, value: Any) -> int:
        if kind not in _SIZED_KINDS and kind != "GroupBy":
            _refuse("len() is not reviewed for this object")
        return len(value)

    def contains(self, kind: str, value: Any, item: Any) -> bool:
        if kind not in _SIZED_KINDS:
            _refuse("Membership is not reviewed for this object")
        return bool(item in value)

    def render(self, kind: str, value: Any) -> str:
        if kind == "Array":
            return str(value)
        if kind in _SIZED_KINDS:
            return repr(value)
        return f"<pandas {kind}>"


PROFILE = PandasProfile()
