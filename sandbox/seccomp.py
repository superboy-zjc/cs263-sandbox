"""A minimal seccomp-BPF system-call filter installed with ``prctl``.

After the filter is installed the worker can compute, allocate memory, and use
the file descriptors it already holds. It cannot open files, create sockets,
start processes, or signal other processes. The filter is default-deny:

* calls in ``ALLOWED`` proceed;
* calls in ``KILLED`` have no benign use in a worker and end the process with
  ``SIGSYS``, which the supervisor observes;
* every other call fails with ``EPERM``, so an incidental library probe (for
  example a lazy import) fails softly instead of killing a benign request.

``getcwd`` is allowed because libraries normalize a file name against the
current directory even when they then write to memory. It returns a path
string and grants no access; the worker moves to ``/`` before it is sealed, so
the string is constant.

Only Linux on aarch64 and x86-64 is supported. The x86-64 table was written
from the kernel headers and has not been exercised by this project's tests,
which run on aarch64. No third-party library is required.
"""

from __future__ import annotations

import ctypes
import errno
import platform
import struct
import sys


PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000
_BPF_LOAD_WORD_ABSOLUTE = 0x20
_BPF_JUMP_EQUAL_CONSTANT = 0x15
_BPF_RETURN_CONSTANT = 0x06
_OFFSET_SYSCALL_NUMBER = 0
_OFFSET_ARCHITECTURE = 4
_MAX_JUMP = 255

_ARCHITECTURES = {
    "aarch64": 0xC00000B7,
    "x86_64": 0xC000003E,
}
_SYSCALLS = {
    "aarch64": {
        "brk": 214,
        "clock_getres": 114,
        "clock_gettime": 113,
        "clock_nanosleep": 115,
        "close": 57,
        "dup": 23,
        "dup3": 24,
        "exit": 93,
        "exit_group": 94,
        "fcntl": 25,
        "fstat": 80,
        "futex": 98,
        "getcwd": 17,
        "getegid": 177,
        "geteuid": 175,
        "getgid": 176,
        "getpid": 172,
        "getppid": 173,
        "getrandom": 278,
        "getrusage": 165,
        "gettid": 178,
        "gettimeofday": 169,
        "getuid": 174,
        "ioctl": 29,
        "lseek": 62,
        "madvise": 233,
        "membarrier": 283,
        "mmap": 222,
        "mprotect": 226,
        "mremap": 216,
        "munmap": 215,
        "nanosleep": 101,
        "read": 63,
        "readv": 65,
        "restart_syscall": 128,
        "rseq": 293,
        "rt_sigaction": 134,
        "rt_sigprocmask": 135,
        "rt_sigreturn": 139,
        "sched_getaffinity": 123,
        "sched_yield": 124,
        "set_robust_list": 99,
        "sigaltstack": 132,
        "uname": 160,
        "write": 64,
        "writev": 66,
        # Calls that end the worker.
        "bpf": 280,
        "chroot": 51,
        "execve": 221,
        "execveat": 281,
        "finit_module": 273,
        "init_module": 105,
        "kexec_load": 104,
        "mount": 40,
        "perf_event_open": 241,
        "pivot_root": 41,
        "process_vm_readv": 270,
        "process_vm_writev": 271,
        "ptrace": 117,
        "reboot": 142,
        "umount2": 39,
        "userfaultfd": 282,
    },
    "x86_64": {
        "brk": 12,
        "clock_getres": 229,
        "clock_gettime": 228,
        "clock_nanosleep": 230,
        "close": 3,
        "dup": 32,
        "dup3": 292,
        "exit": 60,
        "exit_group": 231,
        "fcntl": 72,
        "fstat": 5,
        "futex": 202,
        "getcwd": 79,
        "getegid": 108,
        "geteuid": 107,
        "getgid": 104,
        "getpid": 39,
        "getppid": 110,
        "getrandom": 318,
        "getrusage": 98,
        "gettid": 186,
        "gettimeofday": 96,
        "getuid": 102,
        "ioctl": 16,
        "lseek": 8,
        "madvise": 28,
        "membarrier": 324,
        "mmap": 9,
        "mprotect": 10,
        "mremap": 25,
        "munmap": 11,
        "nanosleep": 35,
        "read": 0,
        "readv": 19,
        "restart_syscall": 219,
        "rseq": 334,
        "rt_sigaction": 13,
        "rt_sigprocmask": 14,
        "rt_sigreturn": 15,
        "sched_getaffinity": 204,
        "sched_yield": 24,
        "set_robust_list": 273,
        "sigaltstack": 131,
        "uname": 63,
        "write": 1,
        "writev": 20,
        "bpf": 321,
        "chroot": 161,
        "execve": 59,
        "execveat": 322,
        "finit_module": 313,
        "init_module": 175,
        "kexec_load": 246,
        "mount": 165,
        "perf_event_open": 298,
        "pivot_root": 155,
        "process_vm_readv": 310,
        "process_vm_writev": 311,
        "ptrace": 101,
        "reboot": 169,
        "umount2": 166,
        "userfaultfd": 323,
    },
}
KILLED = frozenset(
    {
        "bpf",
        "chroot",
        "execve",
        "execveat",
        "finit_module",
        "init_module",
        "kexec_load",
        "mount",
        "perf_event_open",
        "pivot_root",
        "process_vm_readv",
        "process_vm_writev",
        "ptrace",
        "reboot",
        "umount2",
        "userfaultfd",
    }
)
ALLOWED = frozenset(_SYSCALLS["aarch64"]) - KILLED
if any(set(table) != set(_SYSCALLS["aarch64"]) for table in _SYSCALLS.values()):
    raise ImportError("System-call tables must name the same calls")


class FilterUnavailable(RuntimeError):
    """The system-call filter cannot be installed on this platform."""


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


def is_supported() -> bool:
    """Whether this platform has a reviewed system-call table."""
    return sys.platform == "linux" and platform.machine() in _SYSCALLS


def build_program(machine: str) -> list[tuple[int, int, int, int]]:
    """Builds the BPF program as ``(code, jump_true, jump_false, k)`` tuples.

    Layout: check the architecture, load the system-call number, compare it
    against each killed and each allowed number, and fall through to EPERM.
    """
    table = _SYSCALLS[machine]
    killed = sorted(table[name] for name in KILLED)
    allowed = sorted(table[name] for name in ALLOWED)
    comparisons = len(killed) + len(allowed)
    if comparisons > _MAX_JUMP - 2:
        raise FilterUnavailable("System-call table exceeds the jump range")
    program = [
        (_BPF_LOAD_WORD_ABSOLUTE, 0, 0, _OFFSET_ARCHITECTURE),
        # A foreign architecture skips every comparison and reaches the kill.
        (_BPF_JUMP_EQUAL_CONSTANT, 0, comparisons + 2, _ARCHITECTURES[machine]),
        (_BPF_LOAD_WORD_ABSOLUTE, 0, 0, _OFFSET_SYSCALL_NUMBER),
    ]
    # After the comparisons come three returns: errno, kill, allow.
    for index, number in enumerate(killed + allowed):
        remaining = comparisons - index - 1
        target = remaining + (1 if index < len(killed) else 2)
        program.append((_BPF_JUMP_EQUAL_CONSTANT, target, 0, number))
    program.append(
        (_BPF_RETURN_CONSTANT, 0, 0, SECCOMP_RET_ERRNO | errno.EPERM)
    )
    program.append((_BPF_RETURN_CONSTANT, 0, 0, SECCOMP_RET_KILL_PROCESS))
    program.append((_BPF_RETURN_CONSTANT, 0, 0, SECCOMP_RET_ALLOW))
    return program


_prepared: tuple[ctypes.CDLL, _SockFprog] | None = None


def prepare() -> bool:
    """Builds the filter and loads libc ahead of time; returns availability.

    A zygote calls this once so that each forked worker only makes the two
    ``prctl`` calls. The returned structures stay referenced by this module.
    """
    global _prepared
    if _prepared is not None:
        return True
    if not is_supported():
        return False
    program = build_program(platform.machine())
    instructions = (_SockFilter * len(program))(
        *(_SockFilter(*instruction) for instruction in program)
    )
    descriptor = _SockFprog(len(program), instructions)
    _prepared = (ctypes.CDLL(None, use_errno=True), descriptor)
    return True


def install() -> None:
    """Installs the filter on the calling process, irreversibly.

    Raises:
        FilterUnavailable: The platform is unsupported or the kernel refused.
    """
    if not prepare():
        raise FilterUnavailable("No reviewed system-call table for this host")
    libc, descriptor = _prepared
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise FilterUnavailable("PR_SET_NO_NEW_PRIVS was refused")
    if (
        libc.prctl(
            PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(descriptor), 0, 0
        )
        != 0
    ):
        code = ctypes.get_errno()
        raise FilterUnavailable(f"The kernel refused the filter (errno {code})")


def describe() -> dict[str, object]:
    """Returns a bounded description of the filter for result records."""
    machine = platform.machine()
    return {
        "supported": is_supported(),
        "machine": machine,
        "allowed_calls": len(ALLOWED),
        "killed_calls": len(KILLED),
        "default_action": "EPERM",
        "program_bytes": (
            len(build_program(machine)) * struct.calcsize("HBBI")
            if machine in _SYSCALLS
            else 0
        ),
    }
