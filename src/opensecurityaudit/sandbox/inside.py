"""First code in the confined process. It locks itself in, proves it, and only then reads anything from the target.

Started as a plain file with `python -I`, so nothing in the environment or the current folder can change what is imported.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path


def confine(spec: dict) -> dict:
    """Applies every layer that this system has. Returns what is active and what the self-test saw."""
    status: dict = {"platform": sys.platform, "layers": {}, "missing": {}}
    if sys.platform.startswith("linux"):
        _linux(spec, status)
    elif sys.platform == "darwin" and spec.get("seatbelt"):
        status["layers"]["seatbelt"] = "sandbox-exec profile: no network, writes only to the output folder"
    status["proof"] = prove(spec)
    proof = status["proof"]
    status["network_blocked"] = proof["network_blocked"]
    status["target_read_only"] = proof["target_read_only"]
    status["secrets_hidden"] = proof["secrets_hidden"]
    status["level"] = "enforced" if proof["network_blocked"] and proof["target_read_only"] else "weak"
    return status


def _linux(spec: dict, status: dict) -> None:
    from opensecurityaudit.sandbox import linux

    def layer(name: str, work) -> None:
        try:
            status["layers"][name] = work() or "on"
        except OSError as exc:
            status["missing"][name] = str(exc)

    linux.die_with_parent()
    limits = spec["limits"]
    layer("limits", lambda: linux.limits(limits["memory_mb"], limits["cpu_s"], limits["processes"], limits["file_mb"]))
    layer("namespaces", linux.namespaces)
    if "namespaces" in status["layers"]:
        layer("read_only_mount", lambda: linux.read_only(spec["target"]))
    layer("no_new_privileges", linux.no_new_privileges)
    layer("landlock", lambda: f"version {linux.landlock([spec['target'], *spec['read']], spec['run'], spec['write'])}")
    if "namespaces" in status["layers"]:
        layer("capabilities_dropped", linux.drop_capabilities)
    layer("seccomp", linux.seccomp)


def prove(spec: dict) -> dict:
    """Tries what must fail: call out, write to the target, read a file outside the allowed folders."""
    out = {"network_blocked": True, "target_read_only": True, "secrets_hidden": True}
    for family, address in ((socket.AF_INET, ("127.0.0.1", spec["canary_port"])), (socket.AF_INET, ("192.0.2.1", 80)), (socket.AF_INET6, ("::1", spec["canary_port"])), (socket.AF_UNIX, spec["canary_socket"])):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(0.3)
                s.connect(address)
            out["network_blocked"] = False
        except TimeoutError:
            out["network_blocked"] = False  # a packet was sent and nobody answered: that isn't blocked
        except OSError:
            continue
    probe = os.path.join(spec["target"], f".opensecurityaudit-probe-{os.getpid()}")
    try:
        fd = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        os.unlink(probe)
        out["target_read_only"] = False
    except OSError:
        pass
    try:
        Path(spec["canary_file"]).read_bytes()
        out["secrets_hidden"] = False
    except OSError:
        pass
    return out


def main() -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    spec = json.loads(sys.stdin.buffer.read())
    status = confine(spec)
    if status["level"] != "enforced" and not spec["allow_weak"]:
        print(json.dumps({"sandbox": status, "refused": True}), flush=True)
        return 3
    if spec["mode"] == "probe":
        print(json.dumps({"sandbox": status}), flush=True)
        return 0
    if spec["mode"] == "exec":  # used by the self-tests, to try hostile commands inside the walls
        os.chdir(spec["scratch"])
        os.execvpe(spec["argv"][0], spec["argv"], dict(os.environ))
    from opensecurityaudit.worker import run

    return run(spec, status)


if __name__ == "__main__":
    sys.exit(main())
