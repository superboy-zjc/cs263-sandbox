"""Zygote and worker processes for ``sandbox.isolation``.

Run as ``python -m sandbox.isolation_worker --control-fd N``. The zygote reads
``spawn`` commands on standard input and forks one worker per command. The
worker applies its operating-system limits, installs the system-call filter,
and then serves steps on the same pipes while the zygote waits for it. When
the worker exits, the zygote reports the exit status on the control pipe.

Nothing in this module trusts guest code, and the worker holds no credentials:
every effect is a request to the application at the other end of the pipe.
"""

from __future__ import annotations

import argparse
import base64
import codecs
import gc
import os
import platform
import sys
import time
from typing import Any
import unicodedata  # noqa: F401  The parser imports it for some identifiers.


# Thread pools must be disabled before any numeric library is imported: a
# worker may not create threads once its limits are in force.
for _name in (
    "OPENBLAS_NUM_THREADS",
    "OMP_NUM_THREADS",
    "MKL_NUM_THREADS",
    "NUMEXPR_NUM_THREADS",
    "NUMEXPR_MAX_THREADS",
):
    os.environ.setdefault(_name, "1")

from sandbox import seccomp  # noqa: E402
from sandbox.grants import Grants  # noqa: E402
from sandbox.host import Host, HostRefused, ToolFailed  # noqa: E402
from sandbox.interpreter import Session, run  # noqa: E402
from sandbox.isolation import (  # noqa: E402
    IsolationError,
    ProcessLimits,
    apply_process_limits,
    install_syscall_filter,
    read_frame,
    write_frame,
)
from sandbox.libraries import load_profile  # noqa: E402
from sandbox.policy import Limits  # noqa: E402


REQUEST_FD = 0
RESPONSE_FD = 1
# Run once in the zygote so that modules CPython imports on first use (for
# example identifier normalization and text codecs) are already loaded when a
# worker can no longer open files.
_WARM_UP_SOURCE = """
import collections, copy, hashlib, heapq, itertools, math, random, re, string
from functools import reduce
caf\u00e9 = {'k': [1, 2, 3]}
\ufb01eld = f"{math.pi:.3f} {len(caf\u00e9['k']):03d} {'x'!r}"
values = sorted([3, 1, 2], key=lambda v: -v) + list(range(3))
counts = collections.Counter('abca')
digest = hashlib.md5('abc'.encode('utf-8')).hexdigest()
match = re.search('ab{2,3}', 'xxabbbz')
try:
    values[99]
except IndexError as error:
    message = str(error)
total = reduce(lambda a, b: a + b, values)
[\ufb01eld, total, counts['a'], digest, match.group(), message]
"""
_EXIT_INTERNAL_ERROR = 70
_MAX_DETAIL_CHARS = 200
# Text codecs are imported lazily by CPython. Loading the reviewed ones here
# keeps a worker from needing to open a file after the filter is installed.
_PRELOADED_CODECS = (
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
)


class PipeHost(Host):
    """Forwards capability requests to the application over the pipe."""

    def __init__(self, frame_limit: int):
        self._limit = frame_limit

    def _ask(self, request: dict[str, Any]) -> Any:
        request["type"] = "host"
        write_frame(RESPONSE_FD, request, self._limit)
        reply = read_frame(REQUEST_FD, self._limit)
        if reply is None or reply.get("type") != "reply":
            raise HostRefused("The host closed the connection")
        status = reply.get("status")
        if status == "ok":
            return reply.get("value")
        if status == "failed":
            raise ToolFailed(str(reply.get("message", "")))
        raise HostRefused(str(reply.get("reason", "Refused")))

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        return self._ask({"op": "tool", "name": name, "arguments": arguments})

    def read_file(self, name: str) -> bytes:
        value = self._ask({"op": "read", "name": name})
        if type(value) is not str:
            raise HostRefused("The host returned malformed file content")
        return base64.b64decode(value, validate=True)

    def write_file(self, name: str, data: bytes) -> None:
        self._ask(
            {
                "op": "write",
                "name": name,
                "data": base64.b64encode(data).decode("ascii"),
            }
        )

    def list_files(self, name: str) -> list[str]:
        value = self._ask({"op": "list", "name": name})
        if type(value) is not list:
            raise HostRefused("The host returned a malformed listing")
        return value

    def make_directory(self, name: str) -> None:
        self._ask({"op": "mkdir", "name": name})


def _freeze_metadata(paths: list[str]) -> None:
    """Answers later ``os.stat`` calls for these paths from a record.

    Libraries test that a bundled file exists before using an object they
    already hold for it. The sealed worker cannot stat a path, so the answer
    for each declared file is recorded now. Every other path still reaches
    the operating system and is refused there.
    """
    if not paths:
        return
    record = {path: os.stat(path) for path in paths}
    system_stat = os.stat

    def stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if type(path) is str and not args and not kwargs and path in record:
            return record[path]
        return system_stat(path, *args, **kwargs)

    os.stat = stat


def _serve(command: dict[str, Any], frame_limit: int) -> None:
    """Runs in the forked worker: drop privileges, then serve steps."""
    limits = Limits(**command["limits"])
    process = ProcessLimits(**command["process"])
    grants = Grants.from_json(command["grants"])
    host = PipeHost(frame_limit)
    # Build the session first so a granted library profile is resolved while
    # the worker may still read files; nothing guest-controlled has run yet.
    session = Session(limits, grants, host) if command["session"] else None
    for name in grants.libraries:
        # Import every module the profile may need before files are sealed,
        # and reopen what the library drops when a process forks.
        profile = load_profile(name)
        profile.warm_up()
        profile.prepare_worker()
        _freeze_metadata(profile.sealed_paths())
    # A sealed worker may still ask for its current directory; make the
    # answer say nothing about where the application was started.
    os.chdir("/")
    controls: dict[str, Any] = apply_process_limits(process)
    controls["syscall_filter"] = install_syscall_filter(process.syscall_filter)
    write_frame(
        RESPONSE_FD,
        {"type": "ready", "pid": os.getpid(), "controls": controls},
        frame_limit,
    )
    while True:
        request = read_frame(REQUEST_FD, frame_limit)
        if request is None or request.get("op") != "step":
            return
        code = request.get("code")
        if session is not None:
            result = session.run(code)
        else:
            result = run(code, limits=limits, grants=grants, host=host)
        write_frame(
            RESPONSE_FD, {"type": "result", "result": result}, frame_limit
        )
        if session is None:
            return


def _spawn(command: dict[str, Any], control_fd: int, frame_limit: int) -> None:
    """Forks one worker, waits for it, and reports how it ended."""
    started = time.monotonic()
    pid = os.fork()
    if pid == 0:
        code = _EXIT_INTERNAL_ERROR
        try:
            os.close(control_fd)
            _serve(command, frame_limit)
            code = 0
        except BaseException as error:  # Report, then leave without cleanup.
            report = {"type": "worker_error", "error": type(error).__name__}
            if isinstance(error, IsolationError):
                # Raised by the trusted set-up with a fixed message, such as
                # a required system-call filter that the host lacks. Other
                # errors may carry text of the program and stay unnamed.
                report["detail"] = str(error)[:_MAX_DETAIL_CHARS]
            try:
                write_frame(RESPONSE_FD, report, frame_limit)
            except BaseException:
                pass
        finally:
            os._exit(code)
    _, status, usage = os.wait4(pid, 0)
    write_frame(
        control_fd,
        {
            "type": "exit",
            "pid": pid,
            "exit_code": os.WEXITSTATUS(status)
            if os.WIFEXITED(status)
            else None,
            "signal": os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
            # ``ru_maxrss`` is in bytes on macOS and in KiB on Linux.
            "max_rss_kib": usage.ru_maxrss // 1024
            if sys.platform == "darwin"
            else usage.ru_maxrss,
            "user_seconds": round(usage.ru_utime, 6),
            "system_seconds": round(usage.ru_stime, 6),
            "lifetime_ms": round((time.monotonic() - started) * 1000, 3),
        },
        frame_limit,
    )


def main(argv: list[str] | None = None) -> int:
    """Serves spawn commands until standard input closes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control-fd", type=int, required=True)
    parser.add_argument("--max-frame-bytes", type=int, default=16 * 1024 * 1024)
    parser.add_argument("--preload", action="append", default=[])
    arguments = parser.parse_args(argv)
    for codec in _PRELOADED_CODECS:
        # ``codecs.lookup`` imports the codec module; an empty encode would
        # take a built-in fast path and leave the module unloaded.
        codecs.lookup(codec)
    for name in arguments.preload:
        load_profile(name).warm_up()
    warm_up = run(_WARM_UP_SOURCE)
    if warm_up["status"] != "ok":
        raise RuntimeError(f"Interpreter warm-up failed: {warm_up['error']}")
    seccomp.prepare()
    # Objects created so far are shared with every worker. Freezing them keeps
    # the collector in a worker from touching (and so copying) those pages.
    gc.collect()
    gc.freeze()
    limit = arguments.max_frame_bytes
    write_frame(
        arguments.control_fd,
        {
            "type": "zygote_ready",
            "pid": os.getpid(),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "preloaded": list(arguments.preload),
        },
        limit,
    )
    while True:
        try:
            command = read_frame(REQUEST_FD, limit)
        except (IsolationError, ValueError):
            return 1
        if command is None:
            return 0
        if command.get("op") == "spawn":
            # Any other frame is a late message for a worker that already
            # exited; it is ignored so it cannot stop the zygote.
            _spawn(command, arguments.control_fd, limit)


if __name__ == "__main__":
    sys.exit(main())
