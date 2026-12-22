"""The one command that talks to the internet: it fetches the public advisory lists. It never sends anything about your code."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

from .advisories import build

SOURCES = {
    "advisories": ("https://github.com/github/advisory-database", "advisories/github-reviewed"),
    "malicious": ("https://github.com/ossf/malicious-packages", "osv/malicious"),
    "kev": ("https://github.com/cisagov/kev-data", ""),
}


class UpdateFailed(RuntimeError):
    pass


def _git(arguments: list[str], cwd: Path, seconds: int) -> str:
    git = shutil.which("git")
    if not git:
        raise UpdateFailed("git isn't installed. Install it, or give folders with --advisories and --malicious.")
    keep = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "GIT_SSL_CAINFO", "XDG_CONFIG_HOME", "SYSTEMROOT")}
    done = subprocess.run([git, "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "core.symlinks=false", *arguments], cwd=cwd, env={**keep, "GIT_TERMINAL_PROMPT": "0"}, capture_output=True, text=True, timeout=seconds, check=False)
    if done.returncode:
        raise UpdateFailed(f"git {arguments[0]} failed: {done.stderr.strip()[-300:]}")
    return done.stdout.strip()


def fetch(name: str, folder: Path) -> tuple[Path, str]:
    address, part = SOURCES[name]
    place = folder / name
    extra = ["--filter=blob:none", "--sparse"] if part else []
    _git(["clone", "--quiet", "--depth", "1", "--no-tags", *extra, address, str(place)], folder, 1800)
    if part:
        _git(["sparse-checkout", "set", part], place, 1800)
    return place / part if part else place, _git(["rev-parse", "HEAD"], place, 30)


def update(target: Path, say: Callable[[str], None], advisories: Path | None = None, malicious: Path | None = None, kev: Path | None = None, epss: Path | None = None) -> dict[str, str]:
    local = advisories is not None
    notes = {"source": "folders given by the operator" if local else ", ".join(a.removeprefix("https://github.com/") for a, _ in SOURCES.values())}
    with tempfile.TemporaryDirectory(prefix="opensecurityaudit-db-") as temp:
        work = Path(temp)
        if not local:
            say("Fetching the GitHub advisories (about 0.5 GB of temporary space)")
            advisories, notes["advisories_commit"] = fetch("advisories", work)
            say("Fetching the OpenSSF list of hostile packages (about 2 GB of temporary space)")
            malicious, notes["malicious_commit"] = fetch("malicious", work)
            say("Fetching the CISA list of exploited flaws")
            folder, notes["kev_commit"] = fetch("kev", work)
            kev = next(iter(folder.rglob("known_exploited_vulnerabilities.json")), None)
        say("Building the local copy")
        return build(target, advisories, malicious, kev=kev, epss=epss, notes=notes)
