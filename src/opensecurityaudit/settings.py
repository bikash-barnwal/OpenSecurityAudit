"""Where the auditor keeps its own files. Nothing here is ever read from the audited repository."""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

BUNDLED_DB = Path(__file__).resolve().parent / "data" / "advisories.db"


def home() -> Path:
    if given := os.environ.get("OPENSECURITYAUDIT_HOME"):
        return Path(given).expanduser().resolve()
    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/opensecurityaudit"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "opensecurityaudit"


def ensure_home() -> Path:
    path = home()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def advisories() -> Path | None:
    own = home() / "advisories.db"
    return own if own.is_file() else BUNDLED_DB if BUNDLED_DB.is_file() else None


def lock_file() -> Path:
    return home() / "engines.lock.json"


def history_file() -> Path:
    return home() / "history.db"


def secret_key() -> bytes:
    """One key per installation. It makes the marks of a secret the same in every scan here, and useless anywhere else."""
    path = ensure_home() / "fingerprint.key"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        key = path.read_bytes()
        if len(key) != 32:
            raise RuntimeError(f"{path} is damaged. Delete it to get a new key.") from None
        return key
    key = secrets.token_bytes(32)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key
