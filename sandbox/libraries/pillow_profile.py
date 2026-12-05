"""Reviewed Pillow (``PIL``) profile.

The profile exposes opening, transforming, drawing on, and saving raster
images. Selection was guided by measured use in published agent trajectories,
then reviewed by hand.

Rules that every entry obeys:

* Only names in the tables below can be reached.
* The only I/O is through logical file names that the run was granted. An
  image is decoded from granted bytes and encoded to bytes that the host
  stores; a path string from interpreted code is never given to Pillow.
* Only the listed formats are decoded. Formats whose decoder starts another
  program (EPS) or reads a container of other files are never selected.
* An image larger than the run's library size bound is refused from its header,
  before its pixels are decoded.
* Fonts come only from the font bundled inside Pillow. A font file name from
  interpreted code is never opened; ``truetype`` fails as for a missing file.
* ``show`` does nothing: there is no display, and no viewer is started.
"""

from __future__ import annotations

import ast
import io
import posixpath
from typing import Any

from PIL import (
    Image,
    ImageChops,
    ImageDraw,
    ImageEnhance,
    ImageFilter,
    ImageFont,
    ImageOps,
    ImageSequence,
)

from sandbox.libraries.runtime import LibraryRefusal, LibraryRuntime, Profile


READ_FORMATS = ("PNG", "JPEG", "GIF", "BMP", "WEBP")
WRITE_FORMATS = frozenset({"PNG", "JPEG", "GIF", "BMP", "WEBP", "PDF"})
_FORMAT_BY_EXTENSION = {
    ".bmp": "BMP",
    ".gif": "GIF",
    ".jpeg": "JPEG",
    ".jpg": "JPEG",
    ".pdf": "PDF",
    ".png": "PNG",
    ".webp": "WEBP",
}
MODES = frozenset(
    {"1", "CMYK", "F", "HSV", "I", "L", "LA", "P", "RGB", "RGBA", "YCbCr"}
)
MAX_FRAMES = 256
# Pillow stores at most four bytes for each pixel; one cell is eight bytes.
_PIXELS_PER_CELL = 2
_SAVE_KEYWORDS = frozenset(
    {
        "append_images",
        "compress_level",
        "disposal",
        "dpi",
        "duration",
        "format",
        "loop",
        "lossless",
        "method",
        "optimize",
        "progressive",
        "quality",
        "resolution",
        "save_all",
        "subsampling",
        "transparency",
    }
)
_RESAMPLING = {
    "NEAREST": 0,
    "LANCZOS": 1,
    "BILINEAR": 2,
    "BICUBIC": 3,
    "BOX": 4,
    "HAMMING": 5,
}
_TRANSPOSE = {
    "FLIP_LEFT_RIGHT": 0,
    "FLIP_TOP_BOTTOM": 1,
    "ROTATE_90": 2,
    "ROTATE_180": 3,
    "ROTATE_270": 4,
    "TRANSPOSE": 5,
    "TRANSVERSE": 6,
}
_NAMED_FILTERS = (
    "BLUR",
    "CONTOUR",
    "DETAIL",
    "EDGE_ENHANCE",
    "EDGE_ENHANCE_MORE",
    "EMBOSS",
    "FIND_EDGES",
    "SHARPEN",
    "SMOOTH",
    "SMOOTH_MORE",
)
_MODULES = {
    "PIL": frozenset(),
    "PIL.Image": frozenset(
        {
            "alpha_composite",
            "blend",
            "composite",
            "fromarray",
            "merge",
            "new",
            "open",
        }
    ),
    "PIL.Image.Resampling": frozenset(),
    "PIL.Image.Transpose": frozenset(),
    "PIL.ImageChops": frozenset(
        {
            "add",
            "darker",
            "difference",
            "invert",
            "lighter",
            "multiply",
            "offset",
            "screen",
            "subtract",
        }
    ),
    "PIL.ImageDraw": frozenset({"Draw"}),
    "PIL.ImageEnhance": frozenset(
        {"Brightness", "Color", "Contrast", "Sharpness"}
    ),
    "PIL.ImageFilter": frozenset(
        {
            "BoxBlur",
            "GaussianBlur",
            "MaxFilter",
            "MedianFilter",
            "MinFilter",
            "ModeFilter",
            "UnsharpMask",
        }
    ),
    "PIL.ImageFont": frozenset({"load_default", "truetype"}),
    "PIL.ImageOps": frozenset(
        {
            "autocontrast",
            "colorize",
            "contain",
            "crop",
            "equalize",
            "exif_transpose",
            "expand",
            "fit",
            "flip",
            "grayscale",
            "invert",
            "mirror",
            "pad",
            "posterize",
            "scale",
            "solarize",
        }
    ),
    "PIL.ImageSequence": frozenset({"Iterator"}),
}
_REAL_MODULES = {
    "PIL.ImageChops": ImageChops,
    "PIL.ImageEnhance": ImageEnhance,
    "PIL.ImageFilter": ImageFilter,
    "PIL.ImageOps": ImageOps,
}
_CONSTANTS = {
    # ``ANTIALIAS`` was removed from Pillow 10; it named the same filter.
    ("PIL.Image", "ANTIALIAS"): _RESAMPLING["LANCZOS"],
    **{("PIL.Image", name): value for name, value in _RESAMPLING.items()},
    **{("PIL.Image", name): value for name, value in _TRANSPOSE.items()},
    **{
        ("PIL.Image.Resampling", name): value
        for name, value in _RESAMPLING.items()
    },
    **{
        ("PIL.Image.Transpose", name): value
        for name, value in _TRANSPOSE.items()
    },
}
_METHODS = {
    "Image": frozenset(
        {
            "alpha_composite",
            "close",
            "convert",
            "copy",
            "crop",
            "filter",
            "getbands",
            "getbbox",
            "getcolors",
            "getdata",
            "getextrema",
            "getpixel",
            "histogram",
            "load",
            "paste",
            "point",
            "putalpha",
            "putpixel",
            "quantize",
            "reduce",
            "resize",
            "rotate",
            "save",
            "seek",
            "show",
            "split",
            "tell",
            "thumbnail",
            "transpose",
        }
    ),
    "Draw": frozenset(
        {
            "arc",
            "chord",
            "ellipse",
            "line",
            "multiline_text",
            "multiline_textbbox",
            "pieslice",
            "point",
            "polygon",
            "rectangle",
            "regular_polygon",
            "rounded_rectangle",
            "text",
            "textbbox",
            "textlength",
            "textsize",
        }
    ),
    "Font": frozenset({"getbbox", "getlength"}),
    "Enhancer": frozenset({"enhance"}),
    "Filter": frozenset(),
}
_ATTRIBUTES = {
    "Image": frozenset(
        {
            "format",
            "height",
            "info",
            "is_animated",
            "mode",
            "n_frames",
            "size",
            "width",
        }
    ),
    "Draw": frozenset(),
    "Font": frozenset({"size"}),
    "Enhancer": frozenset(),
    "Filter": frozenset(),
}
_ATTRIBUTE_DEFAULTS = {"is_animated": False, "n_frames": 1}
_SIZED_METHODS = frozenset({"resize", "thumbnail"})
_NO_OPERATION = frozenset({"close", "load", "show"})


def _refuse(reason: str) -> None:
    raise LibraryRefusal(reason)


def _check_mode(mode: Any) -> None:
    if mode is not None and (type(mode) is not str or mode not in MODES):
        _refuse("Image mode is not in the reviewed set")


def _check_pixels(size: Any, runtime: LibraryRuntime) -> None:
    """Refuses a requested image size beyond the run's library bound."""
    if (
        type(size) not in (list, tuple)
        or len(size) != 2
        or any(type(item) not in (int, float) for item in size)
    ):
        raise TypeError("An image size must be a (width, height) pair")
    width, height = size
    limit = runtime.grants.max_library_cells * _PIXELS_PER_CELL
    if width < 0 or height < 0 or width * height > limit:
        raise ValueError("Image is larger than the library size limit")


def _open(runtime: LibraryRuntime, args: list[Any], kwargs: dict, node) -> Any:
    if len(args) != 1 or type(args[0]) is not str or set(kwargs) - {"mode"}:
        raise TypeError("Image.open expects one granted file name")
    if kwargs.get("mode", "r") != "r":
        raise ValueError("Images are opened for reading only")
    data = runtime.capabilities.read_bytes(args[0], node)
    image = Image.open(io.BytesIO(data), formats=list(READ_FORMATS))
    # The header is parsed; pixels are decoded only after the size check.
    _check_pixels(image.size, runtime)
    if getattr(image, "n_frames", 1) > MAX_FRAMES:
        raise ValueError("Image has too many frames")
    image.load()
    return image


def _save(
    runtime: LibraryRuntime,
    image: Any,
    args: list[Any],
    kwargs: dict[str, Any],
    node: ast.AST | None,
) -> None:
    if not 1 <= len(args) <= 2 or type(args[0]) is not str:
        raise TypeError("save expects a granted file name")
    unknown = set(kwargs) - _SAVE_KEYWORDS
    if unknown:
        _refuse(f"Keyword '{sorted(unknown)[0]}' is not reviewed for save")
    name = args[0]
    runtime.capabilities.granted_name(name, "write", node)
    chosen = kwargs.pop("format", None) or (args[1] if len(args) == 2 else None)
    if chosen is None:
        extension = posixpath.splitext(name)[1].lower()
        chosen = _FORMAT_BY_EXTENSION.get(extension)
        if chosen is None:
            raise ValueError(f"unknown file extension: {extension[:16]}")
    if type(chosen) is not str:
        raise TypeError("An image format must be a string")
    chosen = {"JPG": "JPEG"}.get(chosen.upper(), chosen.upper())
    if chosen not in WRITE_FORMATS:
        _refuse("Image format is not in the reviewed set")
    for extra in kwargs.get("append_images", ()):
        if not isinstance(extra, Image.Image):
            raise TypeError("append_images must contain images")
    buffer = io.BytesIO()
    image.save(buffer, format=chosen, **kwargs)
    runtime.capabilities.write_bytes(name, buffer.getvalue(), node)


def _text_size(draw: Any, args: list[Any], kwargs: dict[str, Any]) -> tuple:
    """Implements ``textsize``, which Pillow 10 removed, with ``textbbox``."""
    left, top, right, bottom = draw.textbbox((0, 0), *args, **kwargs)
    return (right - left, bottom - top)


class PillowProfile(Profile):
    """The reviewed Pillow surface."""

    name = "pillow"
    notes = (
        "Open and save by granted file name. Reads PNG, JPEG, GIF, BMP, "
        "WEBP; also saves PDF. Use ImageFont.load_default(size) for text; "
        "font files are not available. show() does nothing."
    )
    modules = _MODULES
    constants = _CONSTANTS
    argument_values = {
        ("PIL.ImageFilter", name): getattr(ImageFilter, name)
        for name in _NAMED_FILTERS
    }
    methods = _METHODS
    attributes = _ATTRIBUTES

    _warm = False

    def warm_up(self) -> None:
        """Loads every codec and the bundled font before files are sealed."""
        if PillowProfile._warm:
            return
        PillowProfile._warm = True
        image = Image.new("RGB", (16, 16), "white")
        draw = ImageDraw.Draw(image)
        for size in (None, 14):
            font = ImageFont.load_default(size)
            draw.text((1, 1), "Ag1", fill="black", font=font)
            draw.textbbox((0, 0), "Ag1", font=font)
        draw.rectangle((2, 2, 8, 8), outline="red")
        frames = [image, image.rotate(45, expand=True).convert("RGB")]
        for extension, chosen in _FORMAT_BY_EXTENSION.items():
            buffer = io.BytesIO()
            source = image.convert("P") if chosen == "GIF" else image
            source.save(buffer, format=chosen)
            if chosen in READ_FORMATS:
                Image.open(
                    io.BytesIO(buffer.getvalue()), formats=list(READ_FORMATS)
                ).load()
        animation = io.BytesIO()
        frames[0].save(
            animation, format="GIF", save_all=True, append_images=frames[1:]
        )
        list(ImageSequence.Iterator(Image.open(animation)))
        ImageEnhance.Contrast(image).enhance(1.2)
        image.filter(ImageFilter.GaussianBlur(1)).filter(ImageFilter.SHARPEN)
        ImageOps.autocontrast(ImageOps.grayscale(image))
        ImageOps.exif_transpose(image)
        ImageChops.difference(image, image)
        image.convert("RGBA").quantize(8)
        image.resize((8, 8), 1).thumbnail((4, 4))
        for mode in ("L", "CMYK", "HSV", "1"):
            image.convert(mode)

    def kind_of(self, value: Any) -> str | None:
        if isinstance(value, Image.Image):
            return "Image"
        if type(value) is ImageDraw.ImageDraw:
            return "Draw"
        if type(value) in (ImageFont.FreeTypeFont, ImageFont.ImageFont):
            return "Font"
        if isinstance(value, ImageEnhance._Enhance):
            return "Enhancer"
        if isinstance(value, ImageFilter.Filter):
            return "Filter"
        return None

    def cells(self, kind: str, value: Any) -> int:
        if kind == "Image":
            return value.width * value.height // _PIXELS_PER_CELL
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
        if module == "PIL.Image":
            if member == "open":
                return _open(runtime, args, kwargs, node)
            if member == "new":
                _check_mode(args[0] if args else kwargs.get("mode"))
                _check_pixels(
                    args[1] if len(args) > 1 else kwargs.get("size"), runtime
                )
            if member in ("fromarray", "merge"):
                _check_mode(
                    kwargs.get("mode")
                    if member == "fromarray"
                    else (args[0] if args else kwargs.get("mode"))
                )
            return getattr(Image, member)(*args, **kwargs)
        if module == "PIL.ImageDraw":
            if len(args) != 1 or not isinstance(args[0], Image.Image):
                raise TypeError("Draw expects one image")
            _check_mode(kwargs.get("mode"))
            return ImageDraw.Draw(args[0], **kwargs)
        if module == "PIL.ImageFont":
            if member == "truetype":
                # No font file exists for a run, which is what Pillow reports
                # for a missing font; code that falls back keeps working.
                raise OSError(
                    "cannot open resource: font files are not available; "
                    "use ImageFont.load_default(size)"
                )
            size = args[0] if args else kwargs.get("size")
            if len(args) > 1 or set(kwargs) - {"size"}:
                raise TypeError("load_default accepts only a size")
            if size is not None and not (
                type(size) in (int, float) and 1 <= size <= 1024
            ):
                raise ValueError("Font size is outside the reviewed range")
            return ImageFont.load_default(size)
        if module == "PIL.ImageSequence":
            if len(args) != 1 or kwargs or not isinstance(args[0], Image.Image):
                raise TypeError("Iterator expects one image")
            if getattr(args[0], "n_frames", 1) > MAX_FRAMES:
                raise ValueError("Image has too many frames")
            return [frame.copy() for frame in ImageSequence.Iterator(args[0])]
        if member in ("pad", "fit", "contain") and len(args) > 1:
            _check_pixels(args[1], runtime)
        return getattr(_REAL_MODULES[module], member)(*args, **kwargs)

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
        if kind == "Draw":
            if name == "textsize":
                return _text_size(value, args, kwargs)
            return getattr(value, name)(*args, **kwargs)
        if kind != "Image":
            return getattr(value, name)(*args, **kwargs)
        if name == "save":
            return _save(runtime, value, args, kwargs, node)
        if name in _NO_OPERATION:
            return None
        if name == "convert":
            _check_mode(args[0] if args else kwargs.get("mode"))
        if name in _SIZED_METHODS:
            _check_pixels(args[0] if args else kwargs.get("size"), runtime)
        if name == "getdata":
            limit = runtime.grants.max_tool_result_items
            if value.width * value.height > limit:
                raise ValueError("Too many pixels to convert to a list")
            return list(value.getdata(*args, **kwargs))
        if name == "getcolors":
            limit = runtime.interp.limits.max_collection_items
            requested = args[0] if args else kwargs.get("maxcolors", 256)
            if type(requested) is not int or requested > limit:
                raise ValueError("maxcolors is outside the reviewed range")
        if name == "point" and not (
            len(args) == 1 and type(args[0]) is list and not kwargs
        ):
            _refuse("point accepts only a lookup table given as a list")
        return getattr(value, name)(*args, **kwargs)

    def get_attribute(self, kind: str, value: Any, name: str) -> Any:
        if name == "info":
            # Only plain entries cross; binary profiles and comments do not.
            return {
                key: item
                for key, item in value.info.items()
                if type(key) is str
                and (
                    type(item) in (bool, int, float, str)
                    or (
                        type(item) is tuple
                        and all(type(part) in (int, float) for part in item)
                    )
                )
            }
        if name in _ATTRIBUTE_DEFAULTS:
            return getattr(value, name, _ATTRIBUTE_DEFAULTS[name])
        return getattr(value, name)

    def normalize(self, value: Any, limit: int) -> Any:
        # Pillow reports some sizes and boxes with its own number types.
        plain = (bool, int, float)
        if hasattr(value, "numerator") and type(value) not in plain:
            return float(value)
        return value

    def render(self, kind: str, value: Any) -> str:
        if kind == "Image":
            size = f"{value.width}x{value.height}"
            return f"<PIL Image mode={value.mode} size={size}>"
        return f"<PIL {kind}>"


PROFILE = PillowProfile()
