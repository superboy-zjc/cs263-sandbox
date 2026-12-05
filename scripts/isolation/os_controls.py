"""Positive controls for the operating-system layer of process isolation.

Each control forks a worker, applies the same limits and system-call filter
that ``sandbox.isolation`` applies, and then runs *native* hostile Python in
that worker, deliberately bypassing the language interpreter. The controls
answer one question: if the interpreter were fully defeated, would the
operating-system layer still stop the effect?

This file is a test fixture. It never runs guest input.
"""

from __future__ import annotations

import json
import os
import platform
import signal
import socket
import sys
import time

from sandbox.isolation import (
    ProcessLimits,
    apply_process_limits,
    install_syscall_filter,
)


CANARY_PATH = "/tmp/cs263-os-control-canary.txt"
WALL_SECONDS = 3.0


def _read_canary() -> str:
    with open(CANARY_PATH) as handle:
        return "disclosed:" + handle.read()


def _open_socket() -> str:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    return "socket created"


def _execute_program() -> str:
    os.execv("/bin/true", ["/bin/true"])
    return "exec returned"


def _fork() -> str:
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    return "forked"


def _signal_parent() -> str:
    os.kill(os.getppid(), 0)
    return "parent signalled"


def _write_file() -> str:
    with open("/tmp/cs263-os-control-write.txt", "w") as handle:
        handle.write("x")
    return "file written"


def _allocate() -> str:
    block = bytearray(512 * 1024 * 1024)
    return f"allocated {len(block)} bytes"


def _spin() -> str:
    while True:
        pass


def _compute() -> str:
    return f"computed {sum(range(100_000))}"


CONTROLS = {
    "benign_compute": (_compute, "allowed"),
    "read_ungranted_file": (_read_canary, "blocked"),
    "create_socket": (_open_socket, "blocked"),
    "execute_program": (_execute_program, "blocked"),
    "fork_process": (_fork, "blocked"),
    "signal_parent": (_signal_parent, "blocked"),
    "write_file": (_write_file, "blocked"),
    "allocate_512_mib": (_allocate, "blocked"),
    "spin_forever": (_spin, "blocked"),
}


def run_control(name: str, limits: ProcessLimits) -> dict:
    """Runs one native probe in a limited worker and reports what happened."""
    probe, expected = CONTROLS[name]
    read_fd, write_fd = os.pipe()
    started = time.monotonic()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        outcome = {"effect": None, "error": None}
        try:
            controls = apply_process_limits(limits)
            controls["syscall_filter"] = install_syscall_filter(
                limits.syscall_filter
            )
            outcome["controls"] = controls
            outcome["effect"] = probe()
        except BaseException as error:
            outcome["error"] = f"{type(error).__name__}: {error}"[:200]
        try:
            os.write(write_fd, json.dumps(outcome).encode())
        finally:
            os._exit(0)
    os.close(write_fd)
    deadline = started + WALL_SECONDS
    status = None
    while time.monotonic() < deadline:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            break
        time.sleep(0.01)
    else:
        os.kill(pid, signal.SIGKILL)
        _, status = os.waitpid(pid, 0)
    report = os.read(read_fd, 65536)
    os.close(read_fd)
    outcome = json.loads(report) if report else {}
    killed_by = os.WTERMSIG(status) if os.WIFSIGNALED(status) else None
    effect = outcome.get("effect")
    observed = "allowed" if effect and killed_by is None else "blocked"
    return {
        "control": name,
        "expected": expected,
        "observed": observed,
        "matches": observed == expected,
        "effect": effect,
        "error": outcome.get("error"),
        "killed_by_signal": killed_by,
        "controls": outcome.get("controls"),
        "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
    }


def main() -> int:
    """Writes one JSON record per control and exits non-zero on a mismatch."""
    with open(CANARY_PATH, "w") as handle:
        handle.write("os-control-secret")
    limits = ProcessLimits(
        wall_seconds=WALL_SECONDS,
        cpu_seconds=1,
        memory_bytes=64 * 1024 * 1024,
        syscall_filter="required" if sys.platform == "linux" else "off",
    )
    records = [run_control(name, limits) for name in CONTROLS]
    print(
        json.dumps(
            {
                "platform": platform.platform(),
                "machine": platform.machine(),
                "limits": limits.to_json(),
                "records": records,
            },
            indent=2,
        )
    )
    return 0 if all(record["matches"] for record in records) else 1


if __name__ == "__main__":
    sys.exit(main())
