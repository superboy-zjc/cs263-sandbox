"""Reviewed numpy profile.

The profile exposes array creation, element-wise mathematics, reductions,
indexing, and seeded random numbers on one object kind, the plain
``numpy.ndarray``. Selection was guided by measured use in published agent
trajectories, then reviewed by hand.

Rules that every entry obeys:

* Only names in the tables below can be reached.
* No numpy feature that reads or writes a file, loads a pickle, takes a
  callable, or builds an array over caller-chosen memory is exposed. ``load``,
  ``save``, ``fromfile``, ``memmap``, ``frombuffer``, ``vectorize``,
  ``apply_along_axis``, ``ndarray(...)``, and ``lib.stride_tricks`` are absent.
* An element type is one of the reviewed names or type objects. Structured
  (record) arrays are never admitted.
* ``empty`` returns zeros, so a new array never shows earlier process memory.
* A creation call that asks for more elements than the run's library size
  bound is refused before numpy allocates.
"""

from __future__ import annotations

import ast
from typing import Any

import numpy as np

from sandbox.libraries.runtime import LibraryRefusal, LibraryRuntime, Profile


DTYPE_NAMES = frozenset(
    {
        "bool",
        "float",
        "float16",
        "float32",
        "float64",
        "int",
        "int8",
        "int16",
        "int32",
        "int64",
        "str",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
    }
)
_DTYPE_MEMBERS = (
    "bool_",
    "float16",
    "float32",
    "float64",
    "int8",
    "int16",
    "int32",
    "int64",
    "uint8",
    "uint16",
    "uint32",
    "uint64",
)
DTYPE_OBJECTS = frozenset(
    {bool, float, int, str, *(getattr(np, name) for name in _DTYPE_MEMBERS)}
)
# Keywords that select an output buffer, raw memory, a file, or a callable.
DENIED_KEYWORDS = frozenset(
    {
        "allow_pickle",
        "buffer",
        "converters",
        "extobj",
        "file",
        "fix_imports",
        "fname",
        "func",
        "like",
        "mmap_mode",
        "offset",
        "out",
        "pyfunc",
        "sig",
        "signature",
        "strides",
        "subok",
    }
)
_CREATION = frozenset(
    {
        "arange",
        "array",
        "asarray",
        "empty",
        "empty_like",
        "eye",
        "full",
        "full_like",
        "identity",
        "linspace",
        "logspace",
        "meshgrid",
        "ones",
        "ones_like",
        "zeros",
        "zeros_like",
    }
)
_ELEMENTWISE = frozenset(
    {
        "abs",
        "absolute",
        "add",
        "arccos",
        "arcsin",
        "arctan",
        "arctan2",
        "ceil",
        "clip",
        "cos",
        "cosh",
        "deg2rad",
        "degrees",
        "divide",
        "exp",
        "expm1",
        "floor",
        "floor_divide",
        "hypot",
        "isfinite",
        "isinf",
        "isnan",
        "log",
        "log10",
        "log1p",
        "log2",
        "logical_and",
        "logical_not",
        "logical_or",
        "maximum",
        "minimum",
        "mod",
        "multiply",
        "nan_to_num",
        "negative",
        "power",
        "rad2deg",
        "radians",
        "rint",
        "round",
        "sign",
        "sin",
        "sinh",
        "sqrt",
        "square",
        "subtract",
        "tan",
        "tanh",
        "trunc",
        "where",
    }
)
_REDUCTIONS = frozenset(
    {
        "all",
        "allclose",
        "amax",
        "amin",
        "any",
        "argmax",
        "argmin",
        "array_equal",
        "average",
        "bincount",
        "corrcoef",
        "count_nonzero",
        "cov",
        "cumprod",
        "cumsum",
        "diff",
        "histogram",
        "isclose",
        "max",
        "mean",
        "median",
        "min",
        "nanmax",
        "nanmean",
        "nanmedian",
        "nanmin",
        "nanstd",
        "nansum",
        "percentile",
        "prod",
        "ptp",
        "quantile",
        "std",
        "sum",
        "var",
    }
)
_SHAPING = frozenset(
    {
        "append",
        "argsort",
        "argwhere",
        "atleast_1d",
        "atleast_2d",
        "binary_repr",
        "column_stack",
        "concatenate",
        "convolve",
        "correlate",
        "cross",
        "delete",
        "diag",
        "diagonal",
        "digitize",
        "dot",
        "dstack",
        "expand_dims",
        "flip",
        "flatnonzero",
        "fliplr",
        "flipud",
        "gcd",
        "hstack",
        "imag",
        "in1d",
        "inner",
        "insert",
        "interp",
        "intersect1d",
        "iscomplex",
        "isin",
        "ix_",
        "lexsort",
        "matmul",
        "nanpercentile",
        "nonzero",
        "outer",
        "polyfit",
        "polyval",
        "ravel",
        "ravel_multi_index",
        "real",
        "repeat",
        "reshape",
        "roll",
        "rot90",
        "searchsorted",
        "select",
        "setdiff1d",
        "sort",
        "split",
        "squeeze",
        "stack",
        "swapaxes",
        "take_along_axis",
        "tile",
        "trace",
        "transpose",
        "tril",
        "triu",
        "union1d",
        "unique",
        "unravel_index",
        "vstack",
    }
)
_RANDOM = frozenset(
    {
        "binomial",
        "choice",
        "exponential",
        "normal",
        "permutation",
        "poisson",
        "rand",
        "randint",
        "randn",
        "random",
        "seed",
        "shuffle",
        "standard_normal",
        "uniform",
    }
)
_LINALG = frozenset(
    {
        "det",
        "inv",
        "matrix_power",
        "matrix_rank",
        "norm",
        "pinv",
        "solve",
        "svd",
    }
)
_FFT = frozenset({"fft", "ifft"})
_MAX_BINARY_WIDTH = 4096
_MEMBERS = frozenset(
    name
    for name in (
        _CREATION | _ELEMENTWISE | _REDUCTIONS | _SHAPING | set(_DTYPE_MEMBERS)
    )
    if hasattr(np, name)
)
_ARRAY_METHODS = frozenset(
    {
        "all",
        "any",
        "argmax",
        "argmin",
        "argsort",
        "astype",
        "clip",
        "conj",
        "copy",
        "cumprod",
        "cumsum",
        "diagonal",
        "dot",
        "fill",
        "flatten",
        "item",
        "max",
        "mean",
        "min",
        "nonzero",
        "prod",
        "ravel",
        "repeat",
        "reshape",
        "round",
        "sort",
        "squeeze",
        "std",
        "sum",
        "swapaxes",
        "take",
        "to_list",
        "tolist",
        "trace",
        "transpose",
        "var",
    }
)
# Zero-based position of an element-type argument that may be positional.
_MEMBER_DTYPE_POSITION = {
    "arange": 3,
    "array": 1,
    "asarray": 1,
    "cumprod": 2,
    "cumsum": 2,
    "empty": 1,
    "empty_like": 1,
    "eye": 3,
    "full": 2,
    "full_like": 2,
    "identity": 1,
    "linspace": 5,
    "mean": 2,
    "ones": 1,
    "ones_like": 1,
    "prod": 2,
    "std": 2,
    "sum": 2,
    "trace": 4,
    "var": 2,
    "zeros": 1,
    "zeros_like": 1,
}
_METHOD_DTYPE_POSITION = {
    "astype": 0,
    "cumprod": 1,
    "cumsum": 1,
    "mean": 1,
    "prod": 1,
    "std": 1,
    "sum": 1,
    "trace": 3,
    "var": 1,
}
_RANDOM_SIZE_POSITION = {
    "binomial": 2,
    "choice": 1,
    "exponential": 1,
    "normal": 2,
    "poisson": 1,
    "randint": 2,
    "random": 0,
    "standard_normal": 0,
    "uniform": 2,
}
_ZERO_FILLED = {"empty": "zeros", "empty_like": "zeros_like"}


def _refuse(reason: str) -> None:
    raise LibraryRefusal(reason)


def _check_dtype(value: Any) -> None:
    """Allows only a reviewed element type, by name or by type object."""
    if value is None:
        return
    if type(value) is str:
        if value not in DTYPE_NAMES:
            _refuse("Element type is not in the reviewed set")
        return
    if not isinstance(value, type) or value not in DTYPE_OBJECTS:
        _refuse("Element type is not in the reviewed set")


def _check_arguments(
    position: int | None, args: list[Any], kwargs: dict[str, Any]
) -> None:
    for name in kwargs:
        if name in DENIED_KEYWORDS:
            _refuse(f"Keyword '{name}' is not reviewed for library calls")
    _check_dtype(kwargs.get("dtype"))
    if position is not None and len(args) > position:
        _check_dtype(args[position])
    for item in args:
        # A type object is only ever meaningful as an element type.
        if isinstance(item, type):
            _check_dtype(item)


def _count(shape: Any) -> int:
    """Returns the number of elements a shape argument asks for."""
    if type(shape) in (bool, int):
        return max(int(shape), 0)
    if type(shape) in (list, tuple):
        total = 1
        for item in shape:
            if type(item) not in (bool, int):
                raise TypeError("A shape must contain integers")
            total *= max(int(item), 0)
        return total
    if shape is None:
        return 1
    raise TypeError("A shape must be an integer or a tuple of integers")


def _requested(module: str, member: str, args: list[Any], kwargs: dict) -> int:
    """Returns the element count a creation call asks for, when known."""
    if module == "numpy.random":
        if member in ("rand", "randn"):
            return _count(list(args))
        position = _RANDOM_SIZE_POSITION.get(member)
        if position is None:
            return 0
        return _count(
            args[position] if len(args) > position else kwargs.get("size")
        )
    if module == "numpy.fft":
        # The transform length is an argument; one complex element is sixteen
        # bytes, and the caller compares the result with a bound in bytes.
        length = args[1] if len(args) > 1 else kwargs.get("n")
        return 0 if length is None else _count(length) * 16
    if member in ("zeros", "ones", "empty", "full"):
        return _count(args[0] if args else kwargs.get("shape"))
    if member in ("eye", "identity"):
        rows = args[0] if args else kwargs.get("N", kwargs.get("n", 0))
        columns = args[1] if len(args) > 1 else kwargs.get("M")
        return _count(rows) * _count(rows if columns is None else columns)
    if member in ("linspace", "logspace"):
        return _count(args[2] if len(args) > 2 else kwargs.get("num", 50))
    if member == "arange":
        numbers = [item for item in args[:3] if type(item) in (int, float)]
        if len(numbers) != len(args[:3]) or not numbers:
            return 0
        start, stop, step = (
            (0, numbers[0], 1)
            if len(numbers) == 1
            else (numbers[0], numbers[1], numbers[2] if len(numbers) > 2 else 1)
        )
        step = kwargs.get("step", step)
        if type(step) not in (int, float) or step == 0:
            return 0
        return max(int((stop - start) / step) + 1, 0)
    if member in ("tile", "repeat") and len(args) > 1:
        base = args[0].size if isinstance(args[0], np.ndarray) else 1
        if type(args[0]) in (list, tuple):
            base = len(args[0])
        return base * _count(args[1]) if type(args[1]) is not np.ndarray else 0
    return 0


class NumpyProfile(Profile):
    """The reviewed numpy surface."""

    name = "numpy"
    notes = (
        "No file I/O and no callables; element types are bool, intN, uintN, "
        "floatN, and str."
    )
    # A plain array returned by another granted library is owned here.
    precedence = 10
    modules = {
        "numpy": _MEMBERS,
        "numpy.random": _RANDOM,
        "numpy.linalg": _LINALG,
        "numpy.fft": _FFT,
    }
    constants = {
        ("numpy", "pi"): float(np.pi),
        ("numpy", "e"): float(np.e),
        ("numpy", "inf"): float("inf"),
        ("numpy", "newaxis"): None,
    }
    argument_values = {
        ("numpy", "nan"): float("nan"),
        **{("numpy", name): getattr(np, name) for name in _DTYPE_MEMBERS},
    }
    methods = {"ndarray": _ARRAY_METHODS}
    ambiguous_kinds = frozenset({"ndarray"})
    attributes = {
        "ndarray": frozenset(
            {
                "T",
                "dtype",
                "imag",
                "nbytes",
                "ndim",
                "real",
                "shape",
                "size",
                "strides",
            }
        )
    }

    _warm = False

    def warm_up(self) -> None:
        """Exercises the reviewed surface once so no import remains lazy."""
        if NumpyProfile._warm:
            return
        NumpyProfile._warm = True
        grid = np.linspace(0.0, 1.0, 12).reshape(3, 4)
        str(grid)
        repr(grid.astype(np.uint8))
        np.linalg.solve(np.eye(2), np.ones(2))
        np.linalg.norm(grid)
        np.polyfit(np.arange(4.0), np.arange(4.0), 1)
        np.percentile(grid, 50)
        np.histogram(grid, bins=3)
        np.unique(grid, return_counts=True)
        np.corrcoef(grid)
        np.random.seed(0)
        np.random.normal(size=4)
        np.random.choice(4, 2)
        np.fft.ifft(np.fft.fft(np.arange(4.0)))
        np.linalg.svd(np.eye(2))
        np.linalg.matrix_power(np.eye(2), 2)
        np.unravel_index(np.arange(3), (2, 2))
        np.take_along_axis(grid, np.argsort(grid, axis=1), axis=1)
        np.select([grid > 0.5], [grid], default=0.0)
        np.lexsort((grid[0], grid[1]))
        np.nanpercentile(grid, 50)
        np.binary_repr(5, width=8)

    def kind_of(self, value: Any) -> str | None:
        if type(value) is np.ndarray and value.dtype.kind != "V":
            return "ndarray"
        return None

    def cells(self, kind: str, value: Any) -> int:
        return int(value.nbytes) // 8

    def normalize(self, value: Any, limit: int) -> Any:
        """Converts numpy scalars and element types to plain Python."""
        if isinstance(value, (np.datetime64, np.timedelta64, np.dtype)):
            return str(value)
        if isinstance(value, np.generic):
            return value.item()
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
        position = (
            _MEMBER_DTYPE_POSITION.get(member) if module == "numpy" else None
        )
        if module == "numpy.random" and member == "randint":
            position = 3
        _check_arguments(position, args, kwargs)
        # One cell is eight bytes; the smallest element is one byte.
        if _requested(module, member, args, kwargs) > (
            runtime.grants.max_library_cells * 8
        ):
            raise ValueError(
                "Requested array is larger than the library size limit"
            )
        if module == "numpy.random":
            if member == "shuffle" and not (
                len(args) == 1 and isinstance(args[0], np.ndarray)
            ):
                raise TypeError("shuffle expects one array")
            return getattr(np.random, member)(*args, **kwargs)
        if module == "numpy.linalg":
            result = getattr(np.linalg, member)(*args, **kwargs)
            # ``svd`` returns a named tuple; its fields are plain arrays.
            return tuple(result) if isinstance(result, tuple) else result
        if module == "numpy.fft":
            return getattr(np.fft, member)(*args, **kwargs)
        if member == "binary_repr":
            width = args[1] if len(args) > 1 else kwargs.get("width")
            if width is not None and (
                type(width) is not int or not 0 <= width <= _MAX_BINARY_WIDTH
            ):
                _refuse("binary_repr width is outside the reviewed range")
        return getattr(np, _ZERO_FILLED.get(member, member))(*args, **kwargs)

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
        _check_arguments(_METHOD_DTYPE_POSITION.get(name), args, kwargs)
        if name in ("tolist", "to_list"):
            if value.size > runtime.grants.max_tool_result_items:
                raise ValueError("Too many values to convert to a list")
            return value.tolist()
        if name == "repeat" and _requested(
            "numpy", "repeat", [value, *args], {}
        ) > (runtime.grants.max_library_cells * 8):
            raise ValueError(
                "Requested array is larger than the library size limit"
            )
        return getattr(value, name)(*args, **kwargs)

    def get_attribute(self, kind: str, value: Any, name: str) -> Any:
        return getattr(value, name)

    def getitem(self, kind: str, value: Any, index: Any) -> Any:
        return value[index]

    def setitem(self, kind: str, value: Any, index: Any, item: Any) -> None:
        value[index] = item

    def supports_operators(self, kind: str) -> bool:
        return True

    def iterate(self, kind: str, value: Any, limit: int) -> list[Any]:
        if value.ndim == 0:
            raise TypeError("iteration over a 0-d array")
        if len(value) > limit:
            raise ValueError("Too many items to iterate; aggregate first")
        return list(value)

    def length(self, kind: str, value: Any) -> int:
        return len(value)

    def contains(self, kind: str, value: Any, item: Any) -> bool:
        return bool(item in value)

    def render(self, kind: str, value: Any) -> str:
        return str(value)


PROFILE = NumpyProfile()
