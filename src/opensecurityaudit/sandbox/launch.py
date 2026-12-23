"""Parent side of the sandbox: builds the rules, starts the confined process and collects its answer."""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path

INSIDE = Path(__file__).with_name("inside.py")
SYSTEM_RUN = ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"]
SYSTEM_READ = ["/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/localtime", "/etc/ssl/openssl.cnf", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/os-release",
               "/etc/ssl/certs", "/etc/ssl/ca-bundle.pem", "/etc/pki/ca-trust/extracted/pem", "/usr/share/ca-certificates", "/usr/local/share/ca-certificates",  # public certificates: semgrep won't start without them
               "/proc", "/dev/urandom", "/dev/random", "/dev/null", "/sys/devices/system/cpu", "/sys/fs/cgroup"]
MAX_ANSWER = 512 * 1024 * 1024


class SandboxError(RuntimeError):
    """The confined process could not be started, was refused, or did not finish."""


@dataclass(slots=True)
class Limits:
    memory_mb: int = 6000
    cpu_s: int = 1800
    processes: int = 512
    file_mb: int = 1024
    wall_s: int = 1200


@dataclass(slots=True)
class Job:
    target: Path
    mode: str = "scan"  # scan, probe or exec
    write: list[Path] = field(default_factory=list)
    read: list[Path] = field(default_factory=list)
    run: list[Path] = field(default_factory=list)
    payload: dict = field(default_factory=dict)
    argv: list[str] = field(default_factory=list)
    limits: Limits = field(default_factory=Limits)
    allow_weak: bool = False


@dataclass(slots=True)
class Answer:
    code: int
    out: bytes
    err: str


def clean_environment(scratch: Path) -> dict[str, str]:
    """Starts from nothing. No tokens, agent sockets, proxies or cloud settings reach the child."""
    return {
        "PATH": f"{Path(sys.executable).parent}:/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(scratch), "TMPDIR": str(scratch), "XDG_CONFIG_HOME": str(scratch),
        "XDG_CACHE_HOME": str(scratch), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "NO_COLOR": "1",
    }


def _python_paths() -> list[str]:
    own = Path(__file__).resolve().parents[2]
    import site

    found = {sys.prefix, sys.base_prefix, sys.exec_prefix, str(own), str(Path(sys.executable).resolve().parent), *site.getsitepackages()}
    return sorted(p for p in found if p not in ("/", ""))


def run(job: Job) -> Answer:
    target = job.target.resolve(strict=True)
    scratch = Path(tempfile.mkdtemp(prefix="opensecurityaudit-"))
    secret = tempfile.NamedTemporaryFile(prefix="canary-", dir=_canary_folder(), delete=False)
    secret.write(b"a scanner must not be able to read this")
    secret.close()
    listener = socket.create_server(("127.0.0.1", 0))
    door = Path(tempfile.mkdtemp(prefix="opensecurityaudit-door-"))
    local = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        local.bind(str(door / "s"))
        local.listen(1)
        spec = {
            "mode": job.mode, "target": str(target), "scratch": str(scratch), "write": [str(scratch), "/dev/null", *map(str, job.write)], "read": [*SYSTEM_READ, *map(str, job.read)],
            "run": [*SYSTEM_RUN, *_python_paths(), *map(str, job.run)], "limits": {k: getattr(job.limits, k) for k in ("memory_mb", "cpu_s", "processes", "file_mb")},
            "canary_port": listener.getsockname()[1], "canary_socket": str(door / "s"), "canary_file": secret.name, "allow_weak": job.allow_weak, "argv": job.argv, "payload": job.payload,
        }
        command = [sys.executable, "-I", "-B", str(INSIDE)]
        if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists():
            spec["seatbelt"] = True
            command = ["/usr/bin/sandbox-exec", "-p", _seatbelt([str(scratch), *map(str, job.write)]), *command]
        return _start(command, spec, scratch, job.limits.wall_s)
    finally:
        listener.close()
        local.close()
        shutil.rmtree(door, ignore_errors=True)
        os.unlink(secret.name)
        shutil.rmtree(scratch, ignore_errors=True)


def _canary_folder() -> str:
    """Somewhere the sandbox has no right to read. The home folder stands for keys and cloud credentials."""
    home = Path.home()
    return str(home) if os.access(home, os.W_OK) else tempfile.gettempdir()


def _start(command: list[str], spec: dict, scratch: Path, wall_s: int) -> Answer:
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=scratch, env=clean_environment(scratch), start_new_session=True)
    noise: list[bytes] = []
    reader = threading.Thread(target=lambda: noise.append(proc.stderr.read(200_000)), daemon=True)
    reader.start()
    timer = threading.Timer(wall_s, _kill, [proc])
    timer.start()
    try:
        proc.stdin.write(json.dumps(spec).encode())
        proc.stdin.close()
        out = proc.stdout.read(MAX_ANSWER)
        code = proc.wait()
    except BaseException:
        _kill(proc)
        proc.wait()
        raise
    finally:
        timed_out = not timer.is_alive()
        timer.cancel()
        _kill(proc)
    reader.join(2)
    err = b"".join(noise).decode("utf-8", "replace")
    if timed_out and code < 0:
        raise SandboxError(f"The scan ran longer than {wall_s} seconds and was stopped.")
    return Answer(code, out, err)


def _kill(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _seatbelt(write: list[str]) -> str:
    allowed = " ".join(f"(subpath {json.dumps(os.path.realpath(w))})" for w in write)
    return f'(version 1)(allow default)(deny network*)(deny file-write*)(allow file-write* {allowed} (literal "/dev/null"))'


def probe(target: Path) -> dict:
    """What the sandbox can enforce on this machine."""
    answer = run(Job(target=target, mode="probe", allow_weak=True, limits=Limits(wall_s=30)))
    try:
        return json.loads(answer.out)["sandbox"]
    except (ValueError, KeyError) as exc:
        raise SandboxError(f"The sandbox gave no answer (code {answer.code}): {answer.err[-300:]}") from exc
