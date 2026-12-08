"""Per-request process isolation without a container runtime.

The language interpreter decides what interpreted code may reach. This module
adds the operating-system boundary that the interpreter cannot provide by
itself: a hard wall-clock deadline, CPU and memory limits, no new files,
sockets, or processes, and no way to signal other processes. It needs only a
POSIX kernel, so it also fits devices that cannot run a container daemon or a
hypervisor.

Three processes are involved:

* the *application* holds credentials and host tools and uses
  ``IsolatedRunner``;
* a *zygote* is started once with a scrubbed environment, imports the
  interpreter, and forks;
* one *worker* per request (or per session) is a fork of the zygote that drops
  its limits, installs the system-call filter, and then interprets guest code.

The worker reaches the application only through a framed pipe. Every tool call
and file access is a request that the application's ``Host`` re-checks against
the grants. A worker that is fully compromised can therefore only send requests
the host would refuse or permit on their own merits.

Linux provides every control. Other POSIX systems apply the subset they support
and each result record lists exactly which controls were active.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path
import resource
import select
import signal
import struct
import subprocess
import sys
import time
from typing import Any

from sandbox import seccomp
from sandbox.grants import Grants
from sandbox.host import Host, HostRefused, ToolFailed
from sandbox.policy import Limits


MEBIBYTE = 1024 * 1024
FRAME_HEADER = struct.Struct(">I")
_FILTER_MODES = frozenset({"auto", "required", "off"})
_ZYGOTE_START_SECONDS = 60.0
_EXIT_REPORT_SECONDS = 5.0
_READ_CHUNK_BYTES = 65_536
# Only these variables reach the zygote; credentials in the application
# environment are never copied into a process that runs guest code.
_PASSED_ENVIRONMENT = ("PATH", "LANG", "LC_ALL", "TZ", "HOME", "TMPDIR")
_SINGLE_THREAD_ENVIRONMENT = {
    "OPENBLAS_NUM_THREADS": "1",
    "OMP_NUM_THREADS": "1",
    "MKL_NUM_THREADS": "1",
    "NUMEXPR_NUM_THREADS": "1",
    "NUMEXPR_MAX_THREADS": "1",
    "PYTHONHASHSEED": "0",
    "PYTHONDONTWRITEBYTECODE": "1",
}


class IsolationError(RuntimeError):
    """The isolation infrastructure failed (not a guest outcome)."""


@dataclass(frozen=True)
class ProcessLimits:
    """Operating-system limits applied to each worker process.

    Attributes:
        wall_seconds: Hard deadline for one step; the worker is killed after it.
        cpu_seconds: CPU time for the worker process (cumulative in a session).
        memory_bytes: Memory the worker may add above the zygote baseline.
        max_frame_bytes: Largest single protocol frame in either direction.
        max_open_files: File-descriptor limit after startup.
        syscall_filter: ``"auto"`` installs the filter where supported,
            ``"required"`` fails if it cannot be installed, ``"off"`` skips it.
    """

    wall_seconds: float = 5.0
    cpu_seconds: int = 5
    memory_bytes: int = 256 * MEBIBYTE
    max_frame_bytes: int = 16 * MEBIBYTE
    max_open_files: int = 8
    syscall_filter: str = "auto"

    def __post_init__(self) -> None:
        if not (
            isinstance(self.wall_seconds, (int, float))
            and 0 < self.wall_seconds <= 3600
        ):
            raise ValueError("wall_seconds must be in (0, 3600]")
        for name, minimum, maximum in (
            ("cpu_seconds", 1, 3600),
            ("memory_bytes", MEBIBYTE, 64 * 1024 * MEBIBYTE),
            ("max_frame_bytes", 4096, 256 * MEBIBYTE),
            ("max_open_files", 4, 1024),
        ):
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"{name} must be in [{minimum}, {maximum}]")
        if self.syscall_filter not in _FILTER_MODES:
            raise ValueError("syscall_filter must be auto, required, or off")

    def to_json(self) -> dict[str, Any]:
        """Returns a JSON-compatible description of these limits."""
        return {
            "wall_seconds": self.wall_seconds,
            "cpu_seconds": self.cpu_seconds,
            "memory_bytes": self.memory_bytes,
            "max_frame_bytes": self.max_frame_bytes,
            "max_open_files": self.max_open_files,
            "syscall_filter": self.syscall_filter,
        }


def write_frame(descriptor: int, message: dict[str, Any], limit: int) -> None:
    """Writes one length-prefixed JSON frame, refusing oversized frames."""
    payload = json.dumps(message, allow_nan=False).encode("utf-8")
    if len(payload) > limit:
        raise IsolationError("Protocol frame exceeds the size limit")
    data = FRAME_HEADER.pack(len(payload)) + payload
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        view = view[written:]


def read_frame(descriptor: int, limit: int) -> dict[str, Any] | None:
    """Reads one frame with blocking I/O; returns ``None`` at end of file."""

    def read_exact(count: int) -> bytes | None:
        chunks = []
        while count:
            chunk = os.read(descriptor, min(count, _READ_CHUNK_BYTES))
            if not chunk:
                return None
            chunks.append(chunk)
            count -= len(chunk)
        return b"".join(chunks)

    header = read_exact(FRAME_HEADER.size)
    if header is None:
        return None
    (length,) = FRAME_HEADER.unpack(header)
    if length > limit:
        raise IsolationError("Protocol frame exceeds the size limit")
    payload = read_exact(length)
    if payload is None:
        return None
    message = json.loads(payload)
    if type(message) is not dict:
        raise IsolationError("Protocol frame is not an object")
    return message


def _baseline_data_bytes() -> int | None:
    """Returns the current data-segment size on Linux, if readable."""
    try:
        fields = Path("/proc/self/statm").read_text().split()
        return int(fields[5]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return None


def apply_process_limits(limits: ProcessLimits) -> dict[str, bool]:
    """Applies resource limits to the calling process and reports each one.

    Call this in a freshly forked worker before it handles guest input. The
    returned mapping records which controls the kernel accepted, so a result
    never implies a limit that was not actually in force.
    """
    controls: dict[str, bool] = {}

    def limit(name: str, kind: int, soft: int, hard: int | None = None) -> None:
        try:
            resource.setrlimit(kind, (soft, soft if hard is None else hard))
            controls[name] = True
        except (ValueError, OSError):
            controls[name] = False

    limit(
        "cpu_time",
        resource.RLIMIT_CPU,
        limits.cpu_seconds,
        limits.cpu_seconds + 1,
    )
    baseline = _baseline_data_bytes()
    if baseline is not None:
        # Private writable memory, including anonymous mappings, on Linux.
        limit("memory", resource.RLIMIT_DATA, baseline + limits.memory_bytes)
    else:
        limit("memory", resource.RLIMIT_AS, limits.memory_bytes)
    limit("no_file_writes", resource.RLIMIT_FSIZE, 0)
    limit("no_core_dump", resource.RLIMIT_CORE, 0)
    limit("no_new_processes", resource.RLIMIT_NPROC, 0)
    limit("open_files", resource.RLIMIT_NOFILE, limits.max_open_files)
    return controls


def install_syscall_filter(mode: str) -> bool:
    """Installs the system-call filter according to ``mode``.

    Returns:
        Whether the filter is active.

    Raises:
        IsolationError: ``mode`` is ``"required"`` and installation failed.
    """
    if mode == "off":
        return False
    try:
        seccomp.install()
        return True
    except seccomp.FilterUnavailable as error:
        if mode == "required":
            raise IsolationError(str(error)) from None
        return False


class _FrameBuffer:
    """Incrementally decodes frames from a non-blocking descriptor."""

    def __init__(self, descriptor: int, limit: int):
        self.descriptor = descriptor
        self.limit = limit
        self.data = bytearray()
        self.closed = False

    def fill(self) -> None:
        """Reads whatever is available without blocking."""
        try:
            chunk = os.read(self.descriptor, _READ_CHUNK_BYTES)
        except BlockingIOError:
            return
        if chunk:
            self.data.extend(chunk)
        else:
            self.closed = True

    def pop(self) -> dict[str, Any] | None:
        """Returns the next complete frame, if one is buffered."""
        if len(self.data) < FRAME_HEADER.size:
            return None
        (length,) = FRAME_HEADER.unpack_from(self.data)
        if length > self.limit:
            raise IsolationError("Protocol frame exceeds the size limit")
        end = FRAME_HEADER.size + length
        if len(self.data) < end:
            return None
        payload = bytes(self.data[FRAME_HEADER.size : end])
        del self.data[:end]
        try:
            message = json.loads(payload)
        except (ValueError, RecursionError):
            raise IsolationError("Protocol frame is not valid JSON") from None
        if type(message) is not dict:
            raise IsolationError("Protocol frame is not an object")
        return message

    def discard(self) -> None:
        """Drops buffered and pending bytes after a worker died mid-frame."""
        self.fill()
        self.data.clear()


def _answer_host_request(host: Host, request: dict[str, Any]) -> dict[str, Any]:
    """Performs one host request from a worker and builds the reply frame.

    The host (not this function, and not the worker) decides whether the
    request is within the grants.
    """
    operation = request.get("op")
    name = request.get("name")
    try:
        if operation == "tool":
            arguments = request.get("arguments")
            if type(arguments) is not dict:
                raise HostRefused("Tool arguments must be an object")
            value = host.call_tool(name, arguments)
            json.dumps(value, allow_nan=False)  # Must be plain JSON data.
            return {"type": "reply", "status": "ok", "value": value}
        if operation == "read":
            data = host.read_file(name)
            return {
                "type": "reply",
                "status": "ok",
                "value": base64.b64encode(data).decode("ascii"),
            }
        if operation == "write":
            data = base64.b64decode(request.get("data", ""), validate=True)
            host.write_file(name, data)
            return {"type": "reply", "status": "ok", "value": None}
        if operation == "list":
            entries = host.list_files(name)
            return {"type": "reply", "status": "ok", "value": list(entries)}
        if operation == "mkdir":
            host.make_directory(name)
            return {"type": "reply", "status": "ok", "value": None}
        raise HostRefused("Unknown host operation")
    except HostRefused as refusal:
        return {"type": "reply", "status": "refused", "reason": refusal.reason}
    except ToolFailed as failure:
        return {"type": "reply", "status": "failed", "message": failure.message}
    except (TypeError, ValueError) as error:
        return {
            "type": "reply",
            "status": "failed",
            "message": "Host produced a non-plain value: "
            + type(error).__name__,
        }


class IsolatedSession:
    """One isolated worker that keeps variables across several steps."""

    def __init__(
        self, runner: IsolatedRunner, host: Host, ready: dict, keep_state: bool
    ):
        self._runner = runner
        self._host = host
        self.keep_state = keep_state
        self.pid: int = ready["pid"]
        self.controls: dict[str, Any] = ready["controls"]
        self.spawn_ms: float = ready["spawn_ms"]
        self.exit: dict[str, Any] | None = None

    def run(self, code: str) -> dict[str, Any]:
        """Runs one step in this session's worker under the wall deadline."""
        if self.exit is not None:
            raise IsolationError("The isolated session has ended")
        return self._runner._step(self, self._host, code)

    def close(self) -> dict[str, Any]:
        """Ends the worker and returns its exit record."""
        if self.exit is None:
            self._runner._finish(self)
        return self.exit

    def __enter__(self) -> IsolatedSession:
        return self

    def __exit__(self, *unused: Any) -> None:
        self.close()


class IsolatedRunner:
    """Runs guest code in forked, limited worker processes.

    The runner starts one zygote lazily and reuses it. Requests are handled
    one at a time. After a timeout or crash the zygote is replaced, so a
    failure cannot affect a later request.
    """

    def __init__(
        self,
        limits: Limits | None = None,
        process: ProcessLimits | None = None,
        preload: tuple[str, ...] = (),
        python: str | None = None,
    ):
        """Creates a runner.

        Args:
            limits: Interpreter limits for every run.
            process: Operating-system limits for every worker.
            preload: Library profiles to import once in the zygote, so workers
                that are granted them start without paying the import.
            python: The interpreter executable for the zygote.
        """
        self.limits = limits if limits is not None else Limits()
        self.process = process if process is not None else ProcessLimits()
        self.preload = tuple(preload)
        self.python = python or sys.executable
        self._zygote: subprocess.Popen | None = None
        self._data: _FrameBuffer | None = None
        self._control: _FrameBuffer | None = None
        self.zygote_info: dict[str, Any] = {}

    # ------------------------------------------------------------------
    # Zygote lifecycle
    # ------------------------------------------------------------------

    def _start(self) -> None:
        control_read, control_write = os.pipe()
        environment = {
            name: os.environ[name]
            for name in _PASSED_ENVIRONMENT
            if name in os.environ
        }
        environment.update(_SINGLE_THREAD_ENVIRONMENT)
        environment["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
        command = [
            self.python,
            "-m",
            "sandbox.isolation_worker",
            "--control-fd",
            str(control_write),
            "--max-frame-bytes",
            str(self.process.max_frame_bytes),
        ]
        for name in self.preload:
            command += ["--preload", name]
        try:
            self._zygote = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=environment,
                pass_fds=(control_write,),
                close_fds=True,
                start_new_session=True,
            )
        finally:
            os.close(control_write)
        os.set_blocking(control_read, False)
        os.set_blocking(self._zygote.stdout.fileno(), False)
        os.set_blocking(self._zygote.stdin.fileno(), False)
        limit = self.process.max_frame_bytes
        self._control = _FrameBuffer(control_read, limit)
        self._data = _FrameBuffer(self._zygote.stdout.fileno(), limit)
        ready = self._wait(
            self._control, time.monotonic() + _ZYGOTE_START_SECONDS
        )
        if ready is None or ready.get("type") != "zygote_ready":
            self.close()
            raise IsolationError("The isolation zygote did not start")
        self.zygote_info = ready

    def close(self) -> None:
        """Stops the zygote and any worker it still has."""
        zygote, self._zygote = self._zygote, None
        if zygote is None:
            return
        try:
            os.killpg(zygote.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        for stream in (zygote.stdin, zygote.stdout):
            try:
                stream.close()
            except OSError:
                pass
        zygote.wait()
        if self._control is not None:
            os.close(self._control.descriptor)
        self._control = None
        self._data = None

    def __enter__(self) -> IsolatedRunner:
        return self

    def __exit__(self, *unused: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Framing
    # ------------------------------------------------------------------

    def _send(
        self, message: dict[str, Any], deadline: float | None = None
    ) -> None:
        """Writes one frame to the worker without blocking past ``deadline``.

        A worker that stops reading must not be able to stall the application,
        so the pipe is non-blocking and each write waits only until the
        deadline. A missed deadline is reported as a protocol failure, and the
        caller then kills the worker.
        """
        if deadline is None:
            deadline = time.monotonic() + self.process.wall_seconds
        payload = json.dumps(message, allow_nan=False).encode("utf-8")
        if len(payload) > self.process.max_frame_bytes:
            raise IsolationError("Protocol frame exceeds the size limit")
        view = memoryview(FRAME_HEADER.pack(len(payload)) + payload)
        descriptor = self._zygote.stdin.fileno()
        try:
            while view:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise IsolationError(
                        "Worker did not accept a frame in time"
                    )
                _, writable, _ = select.select([], [descriptor], [], remaining)
                if not writable:
                    continue
                try:
                    written = os.write(descriptor, view[:_READ_CHUNK_BYTES])
                except BlockingIOError:
                    continue
                view = view[written:]
        except (BrokenPipeError, OSError) as error:
            raise IsolationError(f"Worker pipe failed: {type(error).__name__}")

    def _wait(self, buffer: _FrameBuffer, deadline: float) -> dict | None:
        """Waits for one frame on ``buffer`` until ``deadline``."""
        while True:
            message = buffer.pop()
            if message is not None:
                return message
            remaining = deadline - time.monotonic()
            if remaining <= 0 or buffer.closed:
                return None
            readable, _, _ = select.select(
                [buffer.descriptor], [], [], remaining
            )
            if readable:
                buffer.fill()

    def _wait_any(self, deadline: float) -> tuple[str, dict | None]:
        """Waits for a worker data frame or a zygote exit report."""
        while True:
            message = self._data.pop()
            if message is not None:
                return "data", message
            message = self._control.pop()
            if message is not None:
                return "control", message
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "timeout", None
            readable, _, _ = select.select(
                [self._data.descriptor, self._control.descriptor],
                [],
                [],
                remaining,
            )
            for descriptor in readable:
                if descriptor == self._data.descriptor:
                    self._data.fill()
                else:
                    self._control.fill()
            if self._control.closed:
                return "control", None

    # ------------------------------------------------------------------
    # Requests
    # ------------------------------------------------------------------

    def session(
        self,
        grants: Grants | None = None,
        host: Host | None = None,
        *,
        keep_state: bool = True,
    ) -> IsolatedSession:
        """Starts one worker and returns the session that drives it."""
        grants = grants if grants is not None else Grants()
        if self._zygote is None or self._zygote.poll() is not None:
            self.close()
            self._start()
        started = time.monotonic()
        self._send(
            {
                "op": "spawn",
                "limits": vars(self.limits),
                "process": self.process.to_json(),
                "grants": grants.to_json(),
                "session": keep_state,
            }
        )
        kind, ready = self._wait_any(started + _ZYGOTE_START_SECONDS)
        if kind != "data" or ready.get("type") != "ready":
            self.close()
            detail = ""
            if ready:
                detail = ready.get("detail") or ready.get("error", "")
            raise IsolationError(
                "The isolated worker did not start"
                + (f": {detail}" if detail else "")
            )
        ready["spawn_ms"] = round((time.monotonic() - started) * 1000, 3)
        return IsolatedSession(
            self, host if host is not None else Host(), ready, keep_state
        )

    def run(
        self, code: str, grants: Grants | None = None, host: Host | None = None
    ) -> dict[str, Any]:
        """Runs one program in a fresh worker and returns its record."""
        session = self.session(grants, host, keep_state=False)
        result = session.run(code)
        if session.exit is None:
            self._finish(session)
        result["isolation"]["exit"] = session.exit
        return result

    def _step(
        self, session: IsolatedSession, host: Host, code: str
    ) -> dict[str, Any]:
        started = time.monotonic()
        deadline = started + self.process.wall_seconds
        outcome = "completed"
        result: dict[str, Any] | None = None
        try:
            self._send({"op": "step", "code": code}, deadline)
            while True:
                kind, message = self._wait_any(deadline)
                if kind == "timeout":
                    outcome = "wall_timeout"
                    break
                if kind == "control":
                    # The worker exited before it sent a result.
                    session.exit = message or {}
                    outcome = _exit_outcome(session.exit)
                    break
                if message.get("type") == "host":
                    self._send(_answer_host_request(host, message), deadline)
                    continue
                if message.get("type") == "result":
                    candidate = message.get("result")
                    if type(candidate) is dict and "status" in candidate:
                        result = candidate
                    else:
                        outcome = "protocol_error"
                    break
                outcome = "protocol_error"
                break
        except IsolationError:
            outcome = "protocol_error"
        if result is None:
            self._kill(session)
            result = _failure(outcome, session.exit)
        result["isolation"] = {
            "mode": "process",
            "outcome": outcome,
            "pid": session.pid,
            "controls": session.controls,
            "spawn_ms": session.spawn_ms,
            "wall_ms": round((time.monotonic() - started) * 1000, 3),
            "exit": session.exit,
        }
        return result

    def _collect_exit(self, session: IsolatedSession) -> None:
        if self._control is None:
            session.exit = session.exit or {}
            return
        message = self._wait(
            self._control, time.monotonic() + _EXIT_REPORT_SECONDS
        )
        session.exit = message if message is not None else {}

    def _kill(self, session: IsolatedSession) -> None:
        """Kills a worker, records its exit, and resets the zygote."""
        if session.exit is None:
            try:
                os.kill(session.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            self._collect_exit(session)
        # A killed worker may have left a partial frame; start clean.
        self.close()

    def _finish(self, session: IsolatedSession) -> None:
        """Ends a healthy worker and reads its exit report."""
        if session.keep_state:
            # A one-shot worker exits by itself after its single result.
            try:
                self._send({"op": "close"})
            except IsolationError:
                pass
        self._collect_exit(session)
        if not session.exit:
            self.close()
        elif self._data is not None:
            self._data.discard()


def _exit_outcome(report: dict[str, Any]) -> str:
    """Names the external outcome implied by a worker exit report."""
    number = report.get("signal")
    if number == signal.SIGSYS:
        return "os_violation"
    if number == signal.SIGXCPU:
        return "cpu_timeout"
    if number == signal.SIGKILL:
        return "killed"
    if number or report.get("exit_code"):
        return "crashed"
    return "protocol_error"


def _failure(outcome: str, report: dict[str, Any] | None) -> dict[str, Any]:
    """Builds a result record for a run the worker did not complete."""
    if (
        outcome == "wall_timeout"
        and report
        and report.get("signal")
        not in (
            None,
            signal.SIGKILL,
        )
    ):
        outcome = _exit_outcome(report)
    return {
        "status": outcome,
        "value": None,
        "stdout": "",
        "steps": None,
        "events": [],
        "error": f"The isolated worker ended without a result: {outcome}",
        "elapsed_ms": None,
    }
