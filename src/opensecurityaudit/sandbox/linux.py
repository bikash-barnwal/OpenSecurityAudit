"""Linux confinement from inside the process: namespaces, read-only mounts, Landlock and seccomp. No outside tools needed.

Each layer reports whether it is active. The caller decides whether that is enough.
"""

from __future__ import annotations

import ctypes
import os
import platform
import resource
import struct
from pathlib import Path

LIBC = ctypes.CDLL(None, use_errno=True)
CLONE = {"user": 0x10000000, "net": 0x40000000, "mount": 0x00020000, "ipc": 0x08000000, "uts": 0x04000000}
MS_BIND, MS_REC, MS_PRIVATE = 0x1000, 0x4000, 0x40000
AT_RECURSIVE = 0x8000
ATTR_RDONLY, ATTR_NOSUID, ATTR_NODEV, ATTR_NOEXEC = 0x1, 0x2, 0x4, 0x8
PR_SET_PDEATHSIG, PR_SET_SECCOMP, PR_CAPBSET_DROP, PR_SET_NO_NEW_PRIVS = 1, 22, 24, 38
# The same numbers on x86_64 and arm64.
NR_LANDLOCK_CREATE, NR_LANDLOCK_ADD, NR_LANDLOCK_RESTRICT, NR_MOUNT_SETATTR = 444, 445, 446, 442
FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR = 1, 2, 4, 8
FS_ALL = {1: (1 << 13) - 1, 2: (1 << 14) - 1, 3: (1 << 15) - 1, 4: (1 << 15) - 1}
FS_FILE_ONLY = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | (1 << 14) | (1 << 15)
SYSCALLS = {  # calls that a scanner has no reason to make
    "x86_64": {"socket": 41, "connect": 42, "bind": 49, "listen": 50, "ptrace": 101, "mount": 165, "umount2": 166, "swapon": 167, "reboot": 169, "init_module": 175, "add_key": 248, "request_key": 249, "keyctl": 250, "unshare": 272,
               "perf_event_open": 298, "open_by_handle_at": 304, "setns": 308, "process_vm_readv": 310, "process_vm_writev": 311, "finit_module": 313, "kexec_file_load": 320, "bpf": 321, "userfaultfd": 323, "io_uring_setup": 425},
    "aarch64": {"socket": 198, "connect": 203, "bind": 200, "listen": 201, "ptrace": 117, "mount": 40, "umount2": 39, "swapon": 224, "reboot": 142, "init_module": 105, "add_key": 217, "request_key": 218, "keyctl": 219, "unshare": 97,
                "perf_event_open": 241, "open_by_handle_at": 265, "setns": 268, "process_vm_readv": 270, "process_vm_writev": 271, "finit_module": 273, "kexec_file_load": 294, "bpf": 280, "userfaultfd": 282, "io_uring_setup": 425},
}
PAIR, CLONE_CALL, CLONE3 = {"x86_64": 53, "aarch64": 199}, {"x86_64": 56, "aarch64": 220}, 435
NEW_SPACES = 0x7E020000  # every flag that makes a new namespace
AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}


def _check(result: int, what: str) -> int:
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, f"{what}: {os.strerror(code)}")
    return result


def die_with_parent() -> None:
    LIBC.prctl(PR_SET_PDEATHSIG, 9, 0, 0, 0)


def namespaces() -> list[str]:
    """New user, network, mount, IPC and host-name spaces. The network space starts with no working interface."""
    uid, gid = os.getuid(), os.getgid()
    os.unshare(CLONE["user"] | CLONE["net"] | CLONE["mount"] | CLONE["ipc"] | CLONE["uts"])
    Path("/proc/self/setgroups").write_text("deny")
    Path("/proc/self/uid_map").write_text(f"65534 {uid} 1")
    Path("/proc/self/gid_map").write_text(f"65534 {gid} 1")
    return ["user", "network", "mount", "ipc", "uts"]


def read_only(target: str) -> None:
    """Mounts the target over itself, read-only and without program execution, in this process's own view."""
    _check(LIBC.mount(b"none", b"/", None, ctypes.c_ulong(MS_REC | MS_PRIVATE), None), "private mounts")
    path = os.fsencode(target)
    _check(LIBC.mount(path, path, None, ctypes.c_ulong(MS_BIND | MS_REC), None), "bind the target")
    attr = struct.pack("QQQQ", ATTR_RDONLY | ATTR_NOSUID | ATTR_NODEV | ATTR_NOEXEC, 0, 0, 0)
    _check(LIBC.syscall(NR_MOUNT_SETATTR, -100, path, AT_RECURSIVE, attr, len(attr)), "make the target read-only")


def landlock(read: list[str], run: list[str], write: list[str]) -> int:
    """Only the listed paths can be used. Returns the Landlock version in use."""
    abi = LIBC.syscall(NR_LANDLOCK_CREATE, None, 0, 1)
    _check(abi, "Landlock")
    handled = FS_ALL.get(abi, (1 << 16) - 1)
    net = 3 if abi >= 4 else 0  # no TCP bind or connect
    scope = 3 if abi >= 6 else 0  # no signals or abstract sockets to processes outside
    raw = struct.pack("QQQ", handled, net, scope)[: 24 if abi >= 6 else 16 if abi >= 4 else 8]
    ruleset = _check(LIBC.syscall(NR_LANDLOCK_CREATE, raw, len(raw), 0), "Landlock ruleset")
    look = FS_READ_FILE | FS_READ_DIR
    for paths, rights in ((read, look), (run, look | FS_EXECUTE), (write, handled & ~FS_EXECUTE)):
        for name in paths:
            try:
                fd = os.open(name, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue
            allowed = rights & handled if os.path.isdir(name) else rights & handled & FS_FILE_ONLY
            rule = struct.pack("=Qi", allowed, fd)
            result = LIBC.syscall(NR_LANDLOCK_ADD, ruleset, 1, rule, 0)
            os.close(fd)
            _check(result, f"Landlock rule for {name}")
    LIBC.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    _check(LIBC.syscall(NR_LANDLOCK_RESTRICT, ruleset, 0), "Landlock restrict")
    os.close(ruleset)
    return abi


def drop_capabilities() -> None:
    for cap in range(64):
        LIBC.prctl(PR_CAPBSET_DROP, cap, 0, 0, 0)
    header = struct.pack("Ii", 0x20080522, 0)
    _check(LIBC.capset(header, struct.pack("IIIIII", 0, 0, 0, 0, 0, 0)), "drop capabilities")


def no_new_privileges() -> None:
    _check(LIBC.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no-new-privileges")


def seccomp() -> None:
    """Refuses calls that reach outside, change the kernel or touch other processes.

    No socket of any family: a local one can reach the Docker service or the desktop bus through a path, which a network namespace doesn't stop.
    Connected pairs between own processes stay, apart from the kind that can be pointed at another address later.
    """
    machine = platform.machine()
    if machine not in SYSCALLS:
        raise OSError(f"no system-call list for {machine}")
    numbers = SYSCALLS[machine]
    load, jump_eq, jump_ge, ret = 0x20, 0x15, 0x35, 0x06
    equal_bits, any_bit = 0x54, 0x45
    allow, refuse, unknown, kill = 0x7FFF0000, 0x00050000 | 1, 0x00050000 | 38, 0x80000000
    code: list[tuple[int, int, int, int]] = [(load, 0, 0, 4), (jump_eq, 1, 0, AUDIT_ARCH[machine]), (ret, 0, 0, kill), (load, 0, 0, 0)]
    if machine == "x86_64":  # the x32 call table would get round the numbers below
        code += [(jump_ge, 0, 1, 0x40000000), (ret, 0, 0, refuse)]
    for number in numbers.values():
        code += [(jump_eq, 0, 1, number), (ret, 0, 0, refuse)]
    code += [(jump_eq, 0, 5, PAIR[machine]), (load, 0, 0, 24), (equal_bits, 0, 0, 0xF), (jump_eq, 0, 1, 2), (ret, 0, 0, refuse), (load, 0, 0, 0)]  # datagram pairs
    code += [(jump_eq, 0, 4, CLONE_CALL[machine]), (load, 0, 0, 16), (any_bit, 0, 1, NEW_SPACES), (ret, 0, 0, refuse), (load, 0, 0, 0)]
    code += [(jump_eq, 0, 1, CLONE3), (ret, 0, 0, unknown)]  # its flags can't be read here; without it the system library uses clone
    code.append((ret, 0, 0, allow))
    program = b"".join(struct.pack("HBBI", *line) for line in code)
    keep = ctypes.create_string_buffer(program, len(program))
    head = struct.pack("HxxxxxxP", len(code), ctypes.addressof(keep))
    _check(LIBC.prctl(PR_SET_SECCOMP, 2, head, 0, 0), "seccomp")


def limits(memory_mb: int, cpu_s: int, processes: int, file_mb: int) -> dict[str, int]:
    mega = 1024 * 1024
    # A fixed stack size, because every thread reserves one. Where the system sets 16 MB, the threads of semgrep alone pass the memory limit.
    wanted = {"RLIMIT_CORE": 0, "RLIMIT_CPU": cpu_s, "RLIMIT_FSIZE": file_mb * mega, "RLIMIT_DATA": memory_mb * mega, "RLIMIT_STACK": 8 * mega, "RLIMIT_NOFILE": 1024, "RLIMIT_NPROC": processes}
    done = {}
    for name, value in wanted.items():
        kind = getattr(resource, name, None)
        if kind is None:
            continue
        hard = resource.getrlimit(kind)[1]
        value = value if hard == resource.RLIM_INFINITY else min(value, hard)
        try:
            resource.setrlimit(kind, (value, value))
            done[name] = value
        except (ValueError, OSError):
            continue
    return done
