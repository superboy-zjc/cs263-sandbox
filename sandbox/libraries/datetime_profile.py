"""Reviewed profile for the standard ``datetime`` module.

Dates, times, and durations are immutable values with no I/O, so the profile
exposes their constructors, arithmetic, comparison, and formatting. Interpreted
code holds a handle to each value; the result of a run shows it as text.

Rules that every entry obeys:

* Only the names in the tables below can be reached.
* Format strings for ``strftime`` and ``strptime`` may use only the reviewed
  directives, so a guest string never selects platform-specific behavior of
  the C library formatter.
* The only time zone is ``timezone.utc``. Local time is whatever the worker
  process was started with; the profile does not read time zone files.
"""

from __future__ import annotations

import ast
import datetime as _dt
import re
from typing import Any

from sandbox.libraries.runtime import LibraryRefusal, LibraryRuntime, Profile


MAX_FORMAT_CHARS = 256
_DIRECTIVE = re.compile(r"%(-?[aAwdbBmyYHIpMSfzZjUWcxXGuV]|%)")
_KINDS = {
    _dt.datetime: "datetime",
    _dt.date: "date",
    _dt.time: "time",
    _dt.timedelta: "timedelta",
}
_CONSTRUCTORS = {
    "datetime": (
        _dt.datetime,
        (
            "year",
            "month",
            "day",
            "hour",
            "minute",
            "second",
            "microsecond",
            "tzinfo",
        ),
    ),
    "date": (_dt.date, ("year", "month", "day")),
    "time": (_dt.time, ("hour", "minute", "second", "microsecond", "tzinfo")),
    "timedelta": (
        _dt.timedelta,
        (
            "days",
            "seconds",
            "microseconds",
            "milliseconds",
            "minutes",
            "hours",
            "weeks",
        ),
    ),
}
_REPLACE_FIELDS = frozenset(
    {"year", "month", "day", "hour", "minute", "second", "microsecond"}
)
_DATE_METHODS = frozenset(
    {
        "ctime",
        "isocalendar",
        "isoformat",
        "isoweekday",
        "replace",
        "strftime",
        "toordinal",
        "weekday",
    }
)
_METHODS = {
    "datetime": _DATE_METHODS | frozenset({"date", "time", "timestamp"}),
    "date": _DATE_METHODS,
    "time": frozenset({"isoformat", "replace", "strftime"}),
    "timedelta": frozenset({"total_seconds"}),
}
_ATTRIBUTES = {
    "datetime": frozenset(
        {"year", "month", "day", "hour", "minute", "second", "microsecond"}
    ),
    "date": frozenset({"year", "month", "day"}),
    "time": frozenset({"hour", "minute", "second", "microsecond"}),
    "timedelta": frozenset({"days", "seconds", "microseconds"}),
}


def _check_format(value: Any) -> str:
    """Returns a format string that uses only reviewed directives."""
    if type(value) is not str or len(value) > MAX_FORMAT_CHARS:
        raise TypeError("A date format must be a short string")
    if "%" in _DIRECTIVE.sub("", value):
        raise ValueError("Date format uses an unsupported directive")
    return value


def _check_zone(value: Any) -> None:
    if value is not None and value is not _dt.timezone.utc:
        raise LibraryRefusal("The only reviewed time zone is timezone.utc")


class DatetimeProfile(Profile):
    """The reviewed ``datetime`` surface."""

    name = "datetime"
    notes = "The only time zone is timezone.utc."
    modules = {
        "datetime": frozenset(_CONSTRUCTORS),
        "datetime.datetime": frozenset(
            {
                "combine",
                "fromisoformat",
                "fromtimestamp",
                "now",
                "strptime",
                "today",
                "utcnow",
            }
        ),
        "datetime.date": frozenset({"fromisoformat", "today"}),
        "datetime.time": frozenset({"fromisoformat"}),
        "datetime.timedelta": frozenset(),
        "datetime.timezone": frozenset(),
    }
    argument_values = {("datetime.timezone", "utc"): _dt.timezone.utc}
    methods = _METHODS
    attributes = _ATTRIBUTES

    def warm_up(self) -> None:
        """Loads the lazily imported parser and the process time zone."""
        moment = _dt.datetime.strptime(
            "2024-01-02 03:04:05 PM Tue Jan", "%Y-%m-%d %I:%M:%S %p %a %b"
        )
        moment.strftime("%A %B %c %x %X %j %U %W %Z %z %f %G %u %V %y")
        _dt.datetime.now().timestamp()
        _dt.datetime.fromtimestamp(0)
        _dt.datetime.fromisoformat("2024-01-02T03:04:05")
        _dt.date.today().isocalendar()

    def kind_of(self, value: Any) -> str | None:
        kind = _KINDS.get(type(value))
        if kind is not None:
            return kind
        # A timestamp or duration from a table library is a subclass.
        for base, kind in _KINDS.items():
            if isinstance(value, base):
                return kind
        return None

    def cells(self, kind: str, value: Any) -> int:
        return 0

    def normalize(self, value: Any, limit: int) -> Any:
        if isinstance(value, tuple) and type(value) is not tuple:
            # ``isocalendar`` returns a named tuple of three integers.
            return tuple(value)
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
        if module == "datetime":
            constructor, fields = _CONSTRUCTORS[member]
            if set(kwargs) - set(fields):
                raise TypeError(f"{member} received an unexpected keyword")
            if "tzinfo" in fields:
                position = fields.index("tzinfo")
                _check_zone(
                    args[position]
                    if len(args) > position
                    else kwargs.get("tzinfo")
                )
            return constructor(*args, **kwargs)
        zoned = {"now": 0, "fromtimestamp": 1}
        if set(kwargs) - ({"tz"} if member in zoned else set()):
            raise TypeError(f"{member} received an unexpected keyword")
        if module == "datetime.date":
            if member == "today":
                return _dt.date.today()
            return _dt.date.fromisoformat(*args)
        if module == "datetime.time":
            return _dt.time.fromisoformat(*args)
        if member == "strptime":
            if len(args) != 2 or type(args[0]) is not str:
                raise TypeError("strptime expects a string and a format")
            return _dt.datetime.strptime(args[0], _check_format(args[1]))
        if member in zoned:
            position = zoned[member]
            if len(args) > position + 1:
                raise TypeError(f"{member} received too many arguments")
            _check_zone(
                args[position] if len(args) > position else kwargs.get("tz")
            )
        if member == "combine" and len(args) != 2:
            raise TypeError("combine expects a date and a time")
        return getattr(_dt.datetime, member)(*args, **kwargs)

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
        if name == "strftime":
            if kwargs or len(args) != 1:
                raise TypeError("strftime expects one format string")
            return value.strftime(_check_format(args[0]))
        if name == "replace":
            if args or set(kwargs) - _REPLACE_FIELDS:
                raise TypeError("replace accepts only date and time fields")
            return value.replace(**kwargs)
        if name == "isoformat":
            if kwargs or len(args) > 1 or any(
                type(item) is not str or len(item) != 1 for item in args
            ):
                raise TypeError("isoformat accepts one separator character")
            return value.isoformat(*args)
        if args or kwargs:
            raise TypeError(f"{name} takes no arguments")
        return getattr(value, name)()

    def get_attribute(self, kind: str, value: Any, name: str) -> Any:
        return getattr(value, name)

    def supports_operators(self, kind: str) -> bool:
        return True

    def comparison_key(self, kind: str, value: Any) -> Any:
        """Orders values of one kind as Python does.

        Values of different kinds inside containers order by kind name, where
        Python would raise ``TypeError``.
        """
        if kind == "timedelta":
            return (value.days, value.seconds, value.microseconds)
        if kind == "date":
            return (value.year, value.month, value.day)
        if kind == "datetime" and value.tzinfo is not None:
            value = value.astimezone(_dt.timezone.utc)
        clock = (value.hour, value.minute, value.second, value.microsecond)
        if kind == "time":
            return clock
        return (value.year, value.month, value.day, *clock)

    def render(self, kind: str, value: Any) -> str:
        return str(value)


PROFILE = DatetimeProfile()
