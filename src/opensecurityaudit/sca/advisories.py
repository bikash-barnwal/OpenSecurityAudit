"""A local copy of published flaws and hostile packages. A scan only reads it. Only `db-update` writes it."""

from __future__ import annotations

import csv
import gzip
import json
import sqlite3
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from ..core.models import Component
from .versions import affected, key

ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "go": "Go", "crates.io": "crates.io", "rubygems": "RubyGems", "packagist": "Packagist", "maven": "Maven", "nuget": "NuGet"}
STALE_DAYS = 7
CODES = {name: number for number, name in enumerate(ECOSYSTEMS.values(), 1)}  # never renumber: the files on people's machines use these
# Rows live inside their own index (WITHOUT ROWID), and names that repeat are numbers. That makes the file 40% smaller.
SCHEMA = """
CREATE TABLE meta(name TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID;
CREATE TABLE advisory(num INTEGER PRIMARY KEY, id TEXT, cve TEXT, summary TEXT, severity TEXT, vector TEXT, cwe TEXT, published TEXT);
CREATE TABLE package(ecosystem INT, name TEXT, advisory INT, ranges TEXT, exact TEXT, PRIMARY KEY(ecosystem, name, advisory, ranges, exact)) WITHOUT ROWID;
CREATE TABLE malicious(ecosystem INT, name TEXT, id, ranges TEXT, exact TEXT, PRIMARY KEY(ecosystem, name, id, ranges, exact)) WITHOUT ROWID;
CREATE TABLE exploited(cve TEXT PRIMARY KEY, added TEXT, name TEXT) WITHOUT ROWID;
CREATE TABLE epss(cve TEXT PRIMARY KEY, score REAL, day TEXT) WITHOUT ROWID;
"""


class DatabaseMissing(RuntimeError):
    pass


def short_id(given: str) -> int | str:
    """MAL-2025-192884 as the number 2025192884, if the text can be written again from it."""
    _, _, rest = given.partition("MAL-")
    year, _, number = rest.partition("-")
    if len(year) == 4 and rest.replace("-", "", 1).isascii() and year.isdigit() and number.isdigit():
        packed = int(year) * 10_000_000 + int(number)
        if long_id(packed) == given:
            return packed
    return given


def long_id(stored: int | str) -> str:
    return stored if isinstance(stored, str) else f"MAL-{stored // 10_000_000}-{stored % 10_000_000}"


def plain_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return name.replace("_", "-").replace(".", "-").lower()
    return name.lower() if ecosystem in ("NuGet", "Packagist") else name


def _parse(path: str) -> dict | None:
    try:
        return parse(Path(path).read_bytes())
    except OSError:
        return None


def parse(raw: bytes) -> dict | None:
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict) or not data.get("id") or data.get("withdrawn"):
        return None
    packages = []
    for item in data.get("affected", []):
        eco = ECOSYSTEMS.get(str(item.get("package", {}).get("ecosystem", "")).split(":")[0].lower())
        if not eco:
            continue
        ranges = [[e for e in r.get("events", []) if "limit" not in e] for r in item.get("ranges", []) if r.get("type") != "GIT"]
        last = (item.get("database_specific") or {}).get("last_known_affected_version_range", "")
        if last.startswith("<= "):
            ranges = [r if any("fixed" in e or "last_affected" in e for e in r) else [*r, {"last_affected": last[3:]}] for r in ranges]
        packages.append((eco, plain_name(eco, item["package"]["name"]), ranges, item.get("versions") or []))
    special = data.get("database_specific") or {}
    vectors = {s["type"]: s["score"] for s in data.get("severity", []) if "score" in s}
    return {
        "id": data["id"], "cve": next((a for a in data.get("aliases", []) if a.startswith("CVE-")), ""), "summary": (data.get("summary") or data.get("details", ""))[:300], "severity": str(special.get("severity", "")).lower(),
        "vector": vectors.get("CVSS_V4") or vectors.get("CVSS_V3", ""), "cwe": (special.get("cwe_ids") or [""])[0], "published": data.get("published", "")[:10], "packages": packages,
    }


def _files(folder: Path) -> Iterable[str]:
    return (str(p) for p in folder.rglob("*.json") if p.is_file() and not p.is_symlink())


def build(target: Path, advisories: Path | None, malicious: Path | None = None, *, kev: Path | None = None, epss: Path | None = None, notes: dict[str, str] | None = None) -> dict[str, str]:
    """Writes a new database next to the old one and swaps it in at the end, so a failed update leaves the old copy."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fresh = target.with_name(target.name + ".new")
    fresh.unlink(missing_ok=True)
    db = sqlite3.connect(fresh)
    db.executescript(SCHEMA)
    counts = {"advisories": 0, "malicious_packages": 0, "exploited": 0, "epss": 0}
    newest = ""
    with ProcessPoolExecutor() as pool:
        for a in pool.map(_parse, _files(advisories), chunksize=400) if advisories else ():
            if not a or not a["packages"]:
                continue
            number = counts["advisories"] + 1
            db.execute("INSERT INTO advisory VALUES (?,?,?,?,?,?,?,?)", [number, *(a[k] for k in ("id", "cve", "summary", "severity", "vector", "cwe", "published"))])
            db.executemany("INSERT OR IGNORE INTO package VALUES (?,?,?,?,?)", [(CODES[e], n, number, json.dumps(r, separators=(",", ":")), json.dumps(v) if v else "") for e, n, r, v in a["packages"]])
            counts["advisories"] = number
            newest = max(newest, a["published"])
        for a in pool.map(_parse, _files(malicious), chunksize=1000) if malicious else ():
            for e, n, r, v in (a or {"packages": []})["packages"]:
                whole = any(ev.get("introduced") == "0" for rng in r for ev in rng) and not any("fixed" in ev or "last_affected" in ev for rng in r for ev in rng)
                db.execute("INSERT OR IGNORE INTO malicious VALUES (?,?,?,?,?)", (CODES[e], n, short_id(a["id"]), "" if whole else json.dumps(r, separators=(",", ":")), "" if whole else json.dumps(v)))
                counts["malicious_packages"] += 1
    for given, name in ((advisories, "advisories"), (malicious, "malicious_packages")):
        if given and not counts[name]:
            db.close()
            fresh.unlink(missing_ok=True)
            raise ValueError(f"{given} holds no usable OSV files.")
    if kev:
        rows = json.loads(kev.read_bytes())["vulnerabilities"]
        db.executemany("INSERT OR REPLACE INTO exploited VALUES (?,?,?)", [(r["cveID"], r["dateAdded"], r["vulnerabilityName"][:200]) for r in rows])
        counts["exploited"] = len(rows)
    if epss:
        counts["epss"] = _load_epss(db, epss)
    meta = {**{k: str(v) for k, v in counts.items()}, "built_at": datetime.now(UTC).isoformat(timespec="seconds"), "newest_advisory": newest, "schema": "2", **(notes or {})}
    db.executemany("INSERT INTO meta VALUES (?,?)", meta.items())
    db.commit()
    db.execute("VACUUM")
    db.close()
    fresh.replace(target)
    return meta


def _load_epss(db: sqlite3.Connection, path: Path) -> int:
    opened = gzip.open(path, "rt") if path.suffix == ".gz" else path.open()
    with opened as fh:
        head = fh.readline()
        day = head.partition("score_date:")[2][:10] if head.startswith("#") else ""
        rows = [(r["cve"], float(r["epss"]), day) for r in csv.DictReader(fh if day else [head, *fh])]
    db.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", rows)
    return len(rows)


class Advisories:
    """Read-only lookups."""

    def __init__(self, path: Path) -> None:
        if not path.is_file():
            raise DatabaseMissing(str(path))
        self.db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
        self.meta = dict(self.db.execute("SELECT name, value FROM meta"))
        self.old = self.meta.get("schema") == "1"  # a copy that db-update made before version 1.2
        self.link = "a.id = p.advisory" if self.old else "a.num = p.advisory"

    @property
    def age_days(self) -> int:
        return (datetime.now(UTC) - datetime.fromisoformat(self.meta["built_at"])).days

    def _code(self, part: Component) -> int | str:
        return part.ecosystem if self.old else CODES.get(part.ecosystem, 0)

    def flaws(self, part: Component) -> list[dict]:
        name = plain_name(part.ecosystem, part.name)
        out: dict[str, dict] = {}
        rows = self.db.execute(f"SELECT a.id, a.cve, a.summary, a.severity, a.vector, a.cwe, a.published, p.ranges, p.exact FROM package p JOIN advisory a ON {self.link} WHERE p.ecosystem = ? AND p.name = ?", (self._code(part), name))
        for aid, cve, summary, severity, vector, cwe, published, ranges, exact in rows:
            hit, fixed = affected(part.ecosystem, part.version, json.loads(ranges), json.loads(exact) if exact else [])
            if hit and aid not in out:
                kev = self.db.execute("SELECT added, name FROM exploited WHERE cve = ?", (cve,)).fetchone() if cve else None
                epss = self.db.execute("SELECT score, day FROM epss WHERE cve = ?", (cve,)).fetchone() if cve else None
                out[aid] = {"id": aid, "cve": cve, "summary": summary, "severity": severity, "vector": vector, "cwe": cwe, "published": published, "fixed": fixed, "kev": kev, "epss": epss}
        return list(out.values())

    def malicious(self, part: Component) -> str:
        for mid, ranges, exact in self.db.execute("SELECT id, ranges, exact FROM malicious WHERE ecosystem = ? AND name = ?", (self._code(part), plain_name(part.ecosystem, part.name))):
            if not ranges and not exact or affected(part.ecosystem, part.version, json.loads(ranges or "[]"), json.loads(exact or "[]"))[0]:
                return long_id(mid)
        return ""

    def readable(self, part: Component) -> bool:
        return key(part.ecosystem, part.version) is not None
