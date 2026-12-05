"""Reviewed matplotlib profile.

The profile exposes the ``pyplot`` functions and the figure and axes methods
that agents use to draw charts, and writes a rendered figure to a granted
file. Selection was guided by measured use in published agent trajectories,
then reviewed by hand.

Rules that every entry obeys:

* Only names in the tables below can be reached.
* ``pyplot`` keeps its figures in one registry for the whole process. This
  profile never uses that registry: the ``pyplot`` functions are implemented
  here over figures owned by one run, and style settings (``rcParams``) are
  kept per run and applied only while one of its operations executes. Two runs
  in one process therefore cannot see or draw on each other's figures.
* Rendering is in memory with the Agg or SVG writer. No display backend is
  selected, ``show`` does nothing, and the only output is bytes for a granted
  file name. A PDF is written as one page holding the rendered image, because
  the vector PDF writer reads font files while it saves, which a sealed
  worker cannot do.
* No setting that starts another program or names a file is reachable:
  ``usetex``, external font files and font patterns, backends, and path-valued
  ``rcParams`` are refused. Fonts are the ones bundled with matplotlib.
* A figure whose pixel count exceeds the run's library size bound is refused
  before it is rendered.
"""

from __future__ import annotations

import ast
import io
import posixpath
from typing import Any

import matplotlib
from matplotlib import artist as _artist
from matplotlib import axes as _axes
from matplotlib import colorbar as _colorbar
from matplotlib import container as _container
from matplotlib import font_manager as _font_manager
from matplotlib import patches as _patches
from matplotlib import spines as _spines
from matplotlib import style as _style
from matplotlib import transforms as _transforms
from matplotlib.backends.backend_agg import FigureCanvasAgg, RendererAgg
from matplotlib.figure import Figure
import numpy as np

from sandbox.libraries.runtime import LibraryRefusal, LibraryRuntime, Profile


SAVE_FORMATS = frozenset({"jpeg", "jpg", "pdf", "png", "svg"})
MAX_FIGURES = 64
# The Agg buffer holds four bytes for each pixel; one cell is eight bytes.
_PIXELS_PER_CELL = 2
# Names that select a font file or pattern, another program, or a backend.
DENIED_KEYWORDS = frozenset(
    {
        "agg_filter",
        "backend",
        "clip_path",
        "fname",
        "font",
        "font_properties",
        "fontproperties",
        "math_fontfamily",
        "metadata",
        "path_effects",
        "picker",
        "pil_kwargs",
        "url",
        "usetex",
    }
)
_FONT_DICT_KEYS = frozenset({"family", "size", "style", "weight"})
_FIGURE_KEYWORDS = frozenset(
    {
        "constrained_layout",
        "dpi",
        "edgecolor",
        "facecolor",
        "figsize",
        "frameon",
        "layout",
        "tight_layout",
    }
)
_SAVE_KEYWORDS = frozenset(
    {
        "bbox_inches",
        "dpi",
        "edgecolor",
        "facecolor",
        "format",
        "pad_inches",
        "transparent",
    }
)
RC_KEYS = frozenset(
    {
        "axes.edgecolor",
        "axes.facecolor",
        "axes.grid",
        "axes.labelsize",
        "axes.labelweight",
        "axes.linewidth",
        "axes.spines.bottom",
        "axes.spines.left",
        "axes.spines.right",
        "axes.spines.top",
        "axes.titlesize",
        "axes.titleweight",
        "axes.unicode_minus",
        "figure.autolayout",
        "figure.dpi",
        "figure.facecolor",
        "figure.figsize",
        "figure.titlesize",
        "font.family",
        "font.monospace",
        "font.sans-serif",
        "font.serif",
        "font.size",
        "font.weight",
        "grid.alpha",
        "grid.color",
        "grid.linestyle",
        "grid.linewidth",
        "image.cmap",
        "legend.fontsize",
        "legend.frameon",
        "lines.linewidth",
        "lines.markersize",
        "savefig.dpi",
        "xtick.labelsize",
        "ytick.labelsize",
    }
)
_DRAWING = frozenset(
    {
        "annotate",
        "axhline",
        "axhspan",
        "axis",
        "axvline",
        "axvspan",
        "bar",
        "bar_label",
        "barh",
        "boxplot",
        "contour",
        "contourf",
        "errorbar",
        "fill_between",
        "fill_betweenx",
        "grid",
        "hist",
        "hist2d",
        "hlines",
        "imshow",
        "legend",
        "loglog",
        "margins",
        "pcolormesh",
        "pie",
        "plot",
        "scatter",
        "semilogx",
        "semilogy",
        "stackplot",
        "stem",
        "step",
        "text",
        "tick_params",
        "twinx",
        "twiny",
        "violinplot",
        "vlines",
    }
)
# pyplot name -> axes method that sets the same thing.
_RENAMED = {
    "title": "set_title",
    "xlabel": "set_xlabel",
    "xscale": "set_xscale",
    "ylabel": "set_ylabel",
    "yscale": "set_yscale",
}
_PYPLOT = (
    _DRAWING
    | frozenset(_RENAMED)
    | frozenset(
        {
            "cla",
            "clf",
            "close",
            "colorbar",
            "figtext",
            "figure",
            "gca",
            "gcf",
            "imread",
            "savefig",
            "sca",
            "show",
            "subplot",
            "subplots",
            "subplots_adjust",
            "suptitle",
            "tight_layout",
            "xlim",
            "xticks",
            "ylim",
            "yticks",
        }
    )
)
_PATCHES = frozenset(
    {
        "Arc",
        "Circle",
        "Ellipse",
        "FancyBboxPatch",
        "Patch",
        "Polygon",
        "Rectangle",
        "RegularPolygon",
        "Wedge",
    }
)
_COLORMAPS = frozenset(
    name for name in matplotlib.colormaps if name.isidentifier()
)
_AXES_METHODS = _DRAWING | frozenset(
    {
        "add_patch",
        "autoscale",
        "cla",
        "clear",
        "get_figure",
        "get_legend",
        "get_legend_handles_labels",
        "get_title",
        "get_xlabel",
        "get_xlim",
        "get_xticklabels",
        "get_xticks",
        "get_ylabel",
        "get_ylim",
        "get_yticklabels",
        "get_yticks",
        "invert_xaxis",
        "invert_yaxis",
        "label_outer",
        "remove",
        "set",
        "set_aspect",
        "set_axis_off",
        "set_axis_on",
        "set_axisbelow",
        "set_facecolor",
        "set_frame_on",
        "set_title",
        "set_visible",
        "set_xlabel",
        "set_xlim",
        "set_xmargin",
        "set_xscale",
        "set_xticklabels",
        "set_xticks",
        "set_ylabel",
        "set_ylim",
        "set_ymargin",
        "set_yscale",
        "set_yticklabels",
        "set_yticks",
    }
)
_FIGURE_METHODS = frozenset(
    {
        "add_axes",
        "add_subplot",
        "autofmt_xdate",
        "clear",
        "clf",
        "colorbar",
        "gca",
        "get_axes",
        "get_size_inches",
        "legend",
        "savefig",
        "set_dpi",
        "set_facecolor",
        "set_figheight",
        "set_figwidth",
        "set_size_inches",
        "show",
        "subplots",
        "subplots_adjust",
        "suptitle",
        "supxlabel",
        "supylabel",
        "text",
        "tight_layout",
    }
)
_ARTIST_METHODS = frozenset(
    {
        "get_color",
        "get_facecolor",
        "get_frame",
        "get_height",
        "get_label",
        "get_lines",
        "get_position",
        "get_text",
        "get_texts",
        "get_ticklabels",
        "get_title",
        "get_width",
        "get_x",
        "get_xdata",
        "get_xy",
        "get_y",
        "get_ydata",
        "grid",
        "remove",
        "set_alpha",
        "set_bbox_to_anchor",
        "set_color",
        "set_edgecolor",
        "set_facecolor",
        "set_fontsize",
        "set_fontweight",
        "set_ha",
        "set_hatch",
        "set_height",
        "set_horizontalalignment",
        "set_label",
        "set_label_coords",
        "set_label_position",
        "set_linestyle",
        "set_linewidth",
        "set_markeredgecolor",
        "set_markerfacecolor",
        "set_position",
        "set_rotation",
        "set_text",
        "set_ticks",
        "set_ticks_position",
        "set_title",
        "set_va",
        "set_verticalalignment",
        "set_visible",
        "set_width",
        "set_xy",
        "set_zorder",
        "tick_right",
        "tick_top",
    }
)
_METHODS = {
    "Figure": _FIGURE_METHODS,
    "Axes": _AXES_METHODS,
    "AxesArray": frozenset({"flatten", "ravel"}),
    "Artist": _ARTIST_METHODS,
    "Spines": frozenset(),
    "Transform": frozenset(),
    "Settings": frozenset({"update"}),
}
_ATTRIBUTES = {
    "Figure": frozenset({"axes", "dpi", "transFigure"}),
    "Axes": frozenset(
        {
            "containers",
            "figure",
            "lines",
            "patches",
            "spines",
            "texts",
            "transAxes",
            "transData",
            "xaxis",
            "yaxis",
        }
    ),
    "AxesArray": frozenset({"flat", "shape", "size"}),
    "Artist": frozenset({"ax", "datavalues", "patches"}),
    "Spines": frozenset(),
    "Transform": frozenset(),
    "Settings": frozenset(),
}
_LIST_ATTRIBUTES = frozenset(
    {"axes", "containers", "flat", "lines", "patches", "texts"}
)
_NO_OPERATION = frozenset({"show"})
_PANDAS_KINDS = frozenset(
    {"area", "bar", "barh", "box", "hist", "line", "pie", "scatter"}
)


class _Settings:
    """The per-run view of ``rcParams`` that interpreted code can index."""

    def __init__(self, values: dict[str, Any]):
        self.values = values

    def read(self, key: Any) -> Any:
        _check_setting(key)
        return self.values.get(key, matplotlib.rcParams[key])

    def write(self, key: Any, value: Any) -> None:
        _check_setting(key)
        # The library's own validator rejects a malformed value here, so a
        # stored setting can always be applied later.
        self.values[key] = matplotlib.rcParams.validate[key](value)


class _State:
    """Figures and settings owned by one run."""

    def __init__(self) -> None:
        self.figures: dict[int, Figure] = {}
        self.current: Figure | None = None
        self.mappable: Any = None
        self.subplots: dict[tuple, Any] = {}
        self.settings = _Settings({})

    def new_figure(self, runtime: LibraryRuntime, **kwargs: Any) -> Figure:
        unknown = set(kwargs) - _FIGURE_KEYWORDS
        if unknown:
            raise TypeError(
                f"figure received an unexpected keyword: {sorted(unknown)[0]}"
            )
        if len(self.figures) >= MAX_FIGURES:
            raise ValueError("Too many open figures; close some first")
        figure = Figure(**kwargs)
        FigureCanvasAgg(figure)
        _check_pixels(runtime, figure, None)
        number = max(self.figures, default=0) + 1
        self.figures[number] = figure
        self.current = figure
        return figure

    def gcf(self, runtime: LibraryRuntime) -> Figure:
        if self.current is None:
            return self.new_figure(runtime)
        return self.current

    def gca(self, runtime: LibraryRuntime) -> Any:
        return self.gcf(runtime).gca()

    def adopt(self, figure: Any) -> None:
        """Makes a figure current, registering it if it is new."""
        if type(figure) is not Figure:
            return
        if figure not in self.figures.values():
            if len(self.figures) >= MAX_FIGURES:
                raise ValueError("Too many open figures; close some first")
            self.figures[max(self.figures, default=0) + 1] = figure
        self.current = figure

    def close(self, target: Any) -> None:
        if target == "all":
            self.figures.clear()
        elif target is None:
            target = self.current
        if type(target) in (bool, int):
            target = self.figures.get(target)
        for number, figure in list(self.figures.items()):
            if figure is target:
                del self.figures[number]
        if self.current not in self.figures.values():
            self.current = (
                self.figures[max(self.figures)] if self.figures else None
            )
            self.mappable = None


def _refuse(reason: str) -> None:
    raise LibraryRefusal(reason)


def _check_setting(key: Any) -> None:
    if type(key) is not str or key not in RC_KEYS:
        _refuse("Setting is not in the reviewed set")


def _check_arguments(value: Any, depth: int = 0) -> None:
    """Refuses a denied keyword name at any depth of the arguments."""
    if depth > 8:
        raise ValueError("Arguments are nested too deeply")
    if type(value) is dict:
        for key, item in value.items():
            if key in DENIED_KEYWORDS:
                _refuse(f"Keyword '{key}' is not reviewed for library calls")
            if key == "prop" and item is not None:
                if type(item) is not dict or set(item) - _FONT_DICT_KEYS:
                    _refuse("prop accepts only size, weight, family, style")
            _check_arguments(item, depth + 1)
    elif type(value) in (list, tuple):
        for item in value:
            _check_arguments(item, depth + 1)


def _check_pixels(runtime: LibraryRuntime, figure: Figure, dpi: Any) -> None:
    """Refuses a figure whose rendered size exceeds the library bound."""
    if dpi in (None, "figure"):
        dpi = figure.dpi
    if type(dpi) not in (int, float) or dpi <= 0:
        raise ValueError("dpi must be a positive number")
    width, height = figure.get_size_inches()
    limit = runtime.grants.max_library_cells * _PIXELS_PER_CELL
    if width * dpi * height * dpi > limit:
        raise ValueError("Figure is larger than the library size limit")


def _save(
    runtime: LibraryRuntime,
    figure: Figure,
    args: list[Any],
    kwargs: dict[str, Any],
    node: ast.AST | None,
) -> None:
    if len(args) != 1 or type(args[0]) is not str:
        raise TypeError("savefig expects one granted file name")
    unknown = set(kwargs) - _SAVE_KEYWORDS
    if unknown:
        _refuse(f"Keyword '{sorted(unknown)[0]}' is not reviewed for savefig")
    name = args[0]
    runtime.capabilities.granted_name(name, "write", node)
    chosen = kwargs.pop("format", None)
    if chosen is None:
        chosen = posixpath.splitext(name)[1].lstrip(".") or "png"
    if type(chosen) is not str or chosen.lower() not in SAVE_FORMATS:
        raise ValueError(f"Unsupported figure format: {str(chosen)[:16]}")
    _check_pixels(runtime, figure, kwargs.get("dpi"))
    chosen = chosen.lower()
    buffer = io.BytesIO()
    if chosen == "pdf":
        from PIL import Image

        figure.savefig(buffer, format="png", **kwargs)
        page = Image.open(buffer, formats=["PNG"]).convert("RGB")
        buffer = io.BytesIO()
        resolution = kwargs.get("dpi")
        if resolution in (None, "figure"):
            resolution = figure.dpi
        page.save(buffer, format="PDF", resolution=float(resolution))
    else:
        figure.savefig(buffer, format=chosen, **kwargs)
    runtime.capabilities.write_bytes(name, buffer.getvalue(), node)


def _ticks(axes: Any, which: str, args: list[Any], kwargs: dict) -> tuple:
    """Implements ``pyplot.xticks`` and ``pyplot.yticks`` on one axes."""
    ticks = args[0] if args else kwargs.pop("ticks", None)
    labels = args[1] if len(args) > 1 else kwargs.pop("labels", None)
    if len(args) > 2:
        raise TypeError(f"{which}ticks expects ticks and labels")
    if ticks is None:
        if labels is not None:
            raise TypeError("labels cannot be given without ticks")
        positions = getattr(axes, f"get_{which}ticks")()
    else:
        positions = getattr(axes, f"set_{which}ticks")(ticks)
    if labels is None:
        texts = getattr(axes, f"get_{which}ticklabels")()
        for text in texts:
            text.update(kwargs)
    else:
        texts = getattr(axes, f"set_{which}ticklabels")(labels, **kwargs)
    return positions, texts


def _read_image(runtime: LibraryRuntime, args: list[Any], node) -> Any:
    """Implements ``pyplot.imread`` over a granted file."""
    from PIL import Image

    if len(args) != 1 or type(args[0]) is not str:
        raise TypeError("imread expects one granted file name")
    data = runtime.capabilities.read_bytes(args[0], node)
    image = Image.open(io.BytesIO(data), formats=["PNG", "JPEG"])
    limit = runtime.grants.max_library_cells * _PIXELS_PER_CELL
    if image.width * image.height > limit:
        raise ValueError("Image is larger than the library size limit")
    return np.asarray(image)


class MatplotlibProfile(Profile):
    """The reviewed matplotlib surface."""

    name = "matplotlib"
    notes = (
        "Use pyplot or figure/axes methods, then savefig to a granted file "
        "name ending in .png, .jpg, .svg, or .pdf. show() does nothing. "
        "Table objects also have plot(kind=...) and hist()."
    )
    # An array of axes must be recognized before the array profile sees it.
    precedence = 20
    modules = {
        "matplotlib": frozenset({"use"}),
        "matplotlib.cm": _COLORMAPS,
        "matplotlib.patches": _PATCHES,
        "matplotlib.pyplot": _PYPLOT,
        "matplotlib.pyplot.cm": _COLORMAPS,
        "matplotlib.pyplot.style": frozenset({"use"}),
        "matplotlib.style": frozenset({"use"}),
    }
    argument_values = {
        (module, name): matplotlib.colormaps[name]
        for module in ("matplotlib.cm", "matplotlib.pyplot.cm")
        for name in _COLORMAPS
    }
    dynamic_attributes = frozenset(
        {("matplotlib", "rcParams"), ("matplotlib.pyplot", "rcParams")}
    )
    methods = _METHODS
    attributes = _ATTRIBUTES
    ambiguous_kinds = frozenset({"AxesArray"})

    _warm = False

    def warm_up(self) -> None:
        """Renders once with every bundled font so none is opened later."""
        if MatplotlibProfile._warm:
            return
        MatplotlibProfile._warm = True
        _load_fonts()
        figure = Figure()
        FigureCanvasAgg(figure)
        axes = figure.subplots(1, 2)
        for family in ("sans-serif", "serif", "monospace"):
            for weight in ("normal", "bold"):
                for style in ("normal", "italic"):
                    axes[0].text(
                        0.1,
                        0.1,
                        "Ag1",
                        family=family,
                        weight=weight,
                        style=style,
                    )
        axes[0].set_title(r"$\alpha^2 + \frac{1}{2} \sum_i x_i \sqrt{y}$")
        axes[0].plot([1, 2, 3], [2, 1, 3], "o-", label="a")
        axes[0].bar(["a", "b"], [1, 2])
        axes[0].legend()
        image = axes[1].imshow(np.arange(12.0).reshape(3, 4), cmap="viridis")
        figure.colorbar(image, ax=axes[1])
        axes[1].hist(np.arange(10.0))
        axes[1].pie([1, 2], labels=["x", "y"], autopct="%1.1f%%")
        figure.tight_layout()
        for chosen in sorted(SAVE_FORMATS - {"pdf"}):
            figure.savefig(io.BytesIO(), format=chosen, bbox_inches="tight")
        try:
            import pandas as pd
        except ImportError:
            return
        series = pd.Series(
            [1.0, 2.0, 3.0],
            index=pd.to_datetime(["2024-01-01", "2024-01-02", "2024-01-03"]),
        )
        dated = Figure()
        FigureCanvasAgg(dated)
        series.plot(ax=dated.add_subplot())
        series.to_frame("v").plot(kind="bar", ax=dated.add_subplot())
        dated.autofmt_xdate()
        dated.savefig(io.BytesIO(), format="png")
        _close_registry()

    def prepare_worker(self) -> None:
        """Reopens the bundled fonts in a freshly forked worker.

        matplotlib empties its font cache in the child of a fork. A sealed
        worker cannot open a font file afterwards, so every bundled font and
        every family, weight, and style combination is loaded again here.
        """
        _load_fonts()

    def sealed_paths(self) -> list[str]:
        """The bundled fonts, which matplotlib checks for before each use."""
        return _bundled_fonts()

    def begin(self, runtime: LibraryRuntime) -> None:
        runtime.state[self.name] = _State()

    def kind_of(self, value: Any) -> str | None:
        if type(value) is Figure:
            return "Figure"
        if isinstance(value, _axes.Axes):
            return "Axes"
        if isinstance(
            value, (_artist.Artist, _container.Container, _colorbar.Colorbar)
        ):
            return "Artist"
        if type(value) is np.ndarray and value.dtype == object:
            if value.size and all(
                isinstance(item, _axes.Axes) for item in value.flat
            ):
                return "AxesArray"
            return None
        if type(value) is _spines.Spines:
            return "Spines"
        if isinstance(value, _transforms.Transform):
            return "Transform"
        if type(value) is _Settings:
            return "Settings"
        return None

    def cells(self, kind: str, value: Any) -> int:
        return 0

    def normalize(self, value: Any, limit: int) -> Any:
        """Converts stray numpy values when no array profile is granted."""
        if isinstance(value, np.generic):
            return value.item()
        if type(value) is np.ndarray and value.dtype.kind in "biufUS":
            if value.size > limit:
                raise ValueError("Result is too large to return as a list")
            return value.tolist()
        if isinstance(value, _axes.Axes.ArtistList):
            return list(value)
        return value

    def module_attribute(
        self, runtime: LibraryRuntime, module: str, name: str
    ) -> Any:
        return runtime.state[self.name].settings

    # ------------------------------------------------------------------
    # Module functions
    # ------------------------------------------------------------------

    def call_member(
        self,
        runtime: LibraryRuntime,
        module: str,
        member: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        _check_arguments(args)
        _check_arguments(kwargs)
        state = runtime.state[self.name]
        if module == "matplotlib":
            if (
                len(args) != 1
                or kwargs
                or type(args[0]) is not str
                or args[0].lower() != "agg"
            ):
                _refuse("Only the in-memory Agg renderer is available")
            return None
        if module.endswith("style"):
            if len(args) != 1 or kwargs or type(args[0]) is not str:
                raise TypeError("style.use expects one style name")
            if args[0] != "default" and args[0] not in _style.library:
                raise ValueError(f"Unknown style: {args[0][:32]}")
            state.settings.values.clear()
            if args[0] != "default":
                state.settings.values.update(_style.library[args[0]])
            return None
        with matplotlib.rc_context(rc=state.settings.values):
            if module.endswith("cm"):
                return matplotlib.colormaps[member](*args, **kwargs)
            if module == "matplotlib.patches":
                return getattr(_patches, member)(*args, **kwargs)
            return self._pyplot(runtime, state, member, args, kwargs, node)

    def _pyplot(
        self,
        runtime: LibraryRuntime,
        state: _State,
        member: str,
        args: list[Any],
        kwargs: dict[str, Any],
        node: ast.AST | None,
    ) -> Any:
        """Implements one ``pyplot`` function over the run's own figures."""
        if member in _NO_OPERATION:
            return None
        if member == "figure":
            number = args[0] if args else kwargs.pop("num", None)
            if len(args) > 1:
                raise TypeError("figure accepts only a number positionally")
            if type(number) in (bool, int) and number in state.figures:
                state.current = state.figures[number]
                return state.current
            return state.new_figure(runtime, **kwargs)
        if member == "close":
            if kwargs or len(args) > 1:
                raise TypeError("close expects at most one figure")
            state.close(args[0] if args else None)
            return None
        if member == "subplots":
            options = {
                key: kwargs.pop(key)
                for key in list(kwargs)
                if key in _FIGURE_KEYWORDS
            }
            figure = state.new_figure(runtime, **options)
            return figure, figure.subplots(*args, **kwargs)
        figure = state.gcf(runtime)
        if member == "gcf":
            return figure
        if member == "subplot":
            key = (id(figure), tuple(args))
            if key not in state.subplots or (
                state.subplots[key] not in figure.axes
            ):
                state.subplots[key] = figure.add_subplot(*args, **kwargs)
            figure.sca(state.subplots[key])
            return state.subplots[key]
        if member == "sca":
            if len(args) != 1 or not isinstance(args[0], _axes.Axes):
                raise TypeError("sca expects one axes")
            state.adopt(args[0].get_figure())
            args[0].get_figure().sca(args[0])
            return None
        if member == "savefig":
            return _save(runtime, figure, args, kwargs, node)
        if member == "clf":
            state.mappable = None
            return figure.clear()
        if member in ("suptitle", "tight_layout", "subplots_adjust"):
            return getattr(figure, member)(*args, **kwargs)
        if member == "figtext":
            return figure.text(*args, **kwargs)
        if member == "imread":
            return _read_image(runtime, args, node)
        if member == "colorbar":
            mappable = args[0] if args else kwargs.pop("mappable", None)
            if mappable is None:
                mappable = state.mappable
            if mappable is None:
                raise RuntimeError("No image or collection to add a colorbar")
            if kwargs.get("ax") is None and kwargs.get("cax") is None:
                kwargs["ax"] = figure.gca()
            return figure.colorbar(mappable, *args[1:], **kwargs)
        axes = figure.gca()
        if member == "gca":
            return axes
        if member == "cla":
            return axes.clear()
        if member in ("xlim", "ylim"):
            if args or kwargs:
                return getattr(axes, f"set_{member}")(*args, **kwargs)
            return getattr(axes, f"get_{member}")()
        if member in ("xticks", "yticks"):
            return _ticks(axes, member[0], args, kwargs)
        result = getattr(axes, _RENAMED.get(member, member))(*args, **kwargs)
        if member in ("imshow", "scatter", "contourf", "pcolormesh", "hist2d"):
            state.mappable = result[-1] if member == "hist2d" else result
        return result

    # ------------------------------------------------------------------
    # Objects
    # ------------------------------------------------------------------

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
        _check_arguments(args)
        _check_arguments(kwargs)
        state = runtime.state[self.name]
        if kind == "Settings":
            if len(args) != 1 or kwargs or type(args[0]) is not dict:
                raise TypeError("update expects one dictionary")
            for key, item in args[0].items():
                value.write(key, item)
            return None
        if kind == "AxesArray":
            return list(value.flat)
        if name in _NO_OPERATION:
            return None
        with matplotlib.rc_context(rc=state.settings.values):
            if kind == "Figure":
                state.adopt(value)
                if name == "savefig":
                    return _save(runtime, value, args, kwargs, node)
                if name in ("set_size_inches", "set_dpi"):
                    result = getattr(value, name)(*args, **kwargs)
                    _check_pixels(runtime, value, None)
                    return result
                if name == "clf":
                    name = "clear"
            if kind == "Axes":
                state.adopt(value.get_figure())
                if name == "cla":
                    name = "clear"
            result = getattr(value, name)(*args, **kwargs)
            if kind == "Axes" and name in (
                "imshow",
                "scatter",
                "contourf",
                "pcolormesh",
            ):
                state.mappable = result
            return result

    def get_attribute(self, kind: str, value: Any, name: str) -> Any:
        if kind == "AxesArray" and name == "shape":
            return tuple(value.shape)
        result = getattr(value, name)
        if name in _LIST_ATTRIBUTES:
            return list(result)
        return result

    def getitem(self, kind: str, value: Any, index: Any) -> Any:
        if kind == "Settings":
            return value.read(index)
        if kind == "Spines":
            if type(index) is not str:
                raise TypeError("A spine is selected by name")
            return value[index]
        if kind == "AxesArray" or (
            kind == "Artist" and isinstance(value, _container.Container)
        ):
            return value[index]
        _refuse("Indexing is not reviewed for this object")

    def setitem(self, kind: str, value: Any, index: Any, item: Any) -> None:
        if kind != "Settings":
            _refuse("Item assignment is not reviewed for this object")
        value.write(index, item)

    def iterate(self, kind: str, value: Any, limit: int) -> list[Any]:
        if kind == "AxesArray" or (
            kind == "Artist" and isinstance(value, _container.Container)
        ):
            if len(value) > limit:
                raise ValueError("Too many items to iterate")
            return list(value)
        _refuse("Iteration is not reviewed for this object")

    def length(self, kind: str, value: Any) -> int:
        if kind == "AxesArray" or (
            kind == "Artist" and isinstance(value, _container.Container)
        ):
            return len(value)
        _refuse("len() is not reviewed for this object")

    def render(self, kind: str, value: Any) -> str:
        if kind == "Figure":
            width, height = value.get_size_inches()
            return f"<Figure size {width * value.dpi:g}x{height * value.dpi:g}>"
        return f"<matplotlib {kind}>"

    # ------------------------------------------------------------------
    # Table plotting, called by the pandas profile
    # ------------------------------------------------------------------

    def table_plot(
        self,
        runtime: LibraryRuntime,
        table_kind: str,
        value: Any,
        name: str,
        args: list[Any],
        kwargs: dict[str, Any],
    ) -> Any:
        """Draws a table or column on a figure owned by this run.

        pandas would otherwise create its figure in the process-wide
        ``pyplot`` registry. An axes of this run is always supplied instead.
        """
        _check_arguments(args)
        _check_arguments(kwargs)
        state = runtime.state[self.name]
        if name.startswith("plot."):
            kwargs["kind"], name = name[5:], "plot"
        if name == "plot":
            chosen = kwargs.get("kind", args[2] if len(args) > 2 else "line")
            if len(args) > 2 or chosen not in _PANDAS_KINDS:
                _refuse("Plot kind is not in the reviewed set")
        if kwargs.get("subplots") or "layout" in kwargs:
            _refuse("Pass one axes per plot instead of subplots or layout")
        with matplotlib.rc_context(rc=state.settings.values):
            if kwargs.get("ax") is None:
                if table_kind == "Series" and name in ("plot", "hist"):
                    # A column is drawn on the current axes, as in pyplot.
                    kwargs["ax"] = state.gca(runtime)
                else:
                    options = {}
                    if kwargs.get("figsize") is not None:
                        options["figsize"] = kwargs["figsize"]
                    kwargs["ax"] = state.new_figure(runtime, **options).gca()
            elif not isinstance(kwargs["ax"], _axes.Axes):
                raise TypeError("ax must be an axes")
            if table_kind == "Series" and name == "hist":
                # Without this pandas looks the figure up in the registry.
                kwargs["figure"] = kwargs["ax"].get_figure()
            try:
                result = getattr(value, name)(*args, **kwargs)
            finally:
                _close_registry()
        state.adopt(kwargs["ax"].get_figure())
        return result


def _bundled_fonts() -> list[str]:
    return sorted(
        _font_manager.findSystemFonts(
            fontpaths=[str(matplotlib.get_data_path()) + "/fonts/ttf"]
        )
    )


def _load_fonts() -> None:
    """Loads every bundled font into matplotlib's font cache."""
    for path in _bundled_fonts():
        _font_manager.get_font(path)
    renderer = RendererAgg(8, 8, 72)
    for family in ("sans-serif", "serif", "monospace"):
        for weight in ("normal", "bold"):
            for style in ("normal", "italic"):
                properties = _font_manager.FontProperties(
                    family=family, weight=weight, style=style
                )
                renderer.get_text_width_height_descent("Ag", properties, False)
    renderer.get_text_width_height_descent(
        r"$\alpha^2 + \frac{1}{2} \sum_i x_i \sqrt{y}$",
        _font_manager.FontProperties(),
        True,
    )


def _close_registry() -> None:
    """Drops any figure a library put in the process-wide registry."""
    from matplotlib import _pylab_helpers

    if _pylab_helpers.Gcf.figs:
        _pylab_helpers.Gcf.destroy_all()


PROFILE = MatplotlibProfile()
