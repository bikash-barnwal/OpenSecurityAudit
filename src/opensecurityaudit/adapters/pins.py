"""Knows exactly which files make up each outside scanner, and refuses to run one that has changed."""

from __future__ import annotations

import hashlib
import importlib.metadata as metadata
import json
import platform
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

SHIPPED = Path(__file__).resolve().parents[1] / "data" / "engines.lock.json"
SKIP = ("INSTALLER", "REQUESTED", "RECORD", "direct_url.json")


@dataclass(frozen=True, slots=True)
class Pin:
    version: str
    digest: str
    files: int = 0


def system() -> str:
    return f"{sys.platform}-{platform.machine()}"


def measure(name: str, binary: str = "") -> Pin | None:
    """SHA-256 over every file that the tool is made of. None when it isn't installed."""
    try:
        dist = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        return _program(binary)
    total, count = hashlib.sha256(), 0
    for item in sorted(dist.files or [], key=str):
        if item.suffix == ".pyc" or item.name in SKIP:
            continue
        path = Path(dist.locate_file(item))
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if data[:2] == b"#!" and ".." in item.parts:
            continue  # the start script holds this machine's Python path
        total.update(f"{item}\0".encode() + hashlib.sha256(data).digest())
        count += 1
    return Pin(dist.version, total.hexdigest(), count)


def _program(binary: str) -> Pin | None:
    path = shutil.which(binary) if binary else None
    if not path:
        return None
    with open(path, "rb") as fh:
        return Pin("", hashlib.file_digest(fh, "sha256").hexdigest(), 1)


def expected(own: Path | None) -> dict[str, dict]:
    """The operator's lock wins over the one that ships with the auditor."""
    out: dict[str, dict] = {}
    for path in (SHIPPED, own):
        if path and path.is_file():
            data = json.loads(path.read_text("utf-8"))
            for name, record in data["engines"].items():
                digest = record.get("sha256", {}).get(system()) or record.get("sha256", {}).get("any")
                if digest:
                    out[name] = {"version": record["version"], "sha256": digest, "lock": "your own" if path == own else "shipped"}
    return out


def check(name: str, binary: str, own: Path | None) -> tuple[str, str, Pin | None]:
    """State (ready, missing, unpinned, changed), a plain explanation and what was measured."""
    found = measure(name, binary)
    if found is None:
        return "missing", f"{name} is not installed.", None
    want = expected(own).get(name)
    if want is None:
        return "unpinned", f"{name} {found.version} is installed, and no lock covers it on {system()}. Run `opensecurityaudit tools --pin {name}` after you have checked where it came from.", found
    if want["sha256"] != found.digest:
        return "changed", f"{name} {found.version} doesn't match the {want['lock']} lock for version {want['version']}. It was not run.", found
    return "ready", f"matches the {want['lock']} lock", found


def pin(name: str, binary: str, own: Path) -> Pin:
    found = measure(name, binary)
    if found is None:
        raise LookupError(f"{name} is not installed.")
    data = json.loads(own.read_text("utf-8")) if own.is_file() else {"schema": 1, "engines": {}}
    record = data["engines"].setdefault(name, {"sha256": {}})
    if record.get("version") != found.version:
        record["sha256"] = {}
    record["version"] = found.version
    record["sha256"][system()] = found.digest
    own.parent.mkdir(parents=True, exist_ok=True)
    own.write_text(json.dumps(data, indent=2) + "\n", "utf-8")
    return found
