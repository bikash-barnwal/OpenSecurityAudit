"""Runs one audit from start to end: checks the target, starts the sandbox, and turns its answer into a report folder."""

from __future__ import annotations

import json
import os
import platform
import secrets
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from . import __version__, coverage, dispositions, graph, normalise, settings
from .adapters import catalog, pins
from .core.models import Component, CoverageRow, CoverageStatus, Finding, Inventory, Raw, ScanMetadata, ScanResult, Severity, Suppression, Validation
from .core.registry import RULES, STANDARDS, ruleset_version
from .core.text import line
from .discover.walk import tree_digest
from .sandbox import launch
from .sca.advisories import STALE_DAYS, Advisories

PROFILES = ("fast", "standard", "deep", "active-safe", "active-staging")
NO_DB = "Database unavailable — vulnerability enrichment not performed"


class BadSetup(ValueError):
    """The request can't be carried out safely as it was given."""


@dataclass(slots=True)
class Options:
    target: Path
    output: Path
    profile: str = "standard"
    categories: list[str] = field(default_factory=list)
    severity: Severity = Severity.INFO
    history: bool = False
    allow_weak: bool = False
    dispositions: Path | None = None
    scope: Path | None = None
    allow_local: bool = False
    seconds: int = 1200


def check_target(target: Path, output: Path) -> tuple[Path, Path]:
    try:
        root = target.expanduser().resolve(strict=True)
    except OSError as exc:
        raise BadSetup(f"{target} can't be opened: {exc.strerror}") from exc
    if not root.is_dir():
        raise BadSetup(f"{target} is not a folder.")
    if root in (Path("/"), Path.home()) or root.parent == Path("/") and root.name in ("etc", "usr", "proc", "sys", "dev", "var"):
        raise BadSetup(f"{root} is a system or home folder. Give the folder of one project.")
    out = output.expanduser().resolve()
    if out == root or root in out.parents:
        raise BadSetup(f"The output folder {out} is inside the audited folder. The audit never writes there. Choose another one with --output.")
    if root in Path(sys.prefix).resolve().parents:
        raise BadSetup(f"The auditor is installed inside the audited folder ({sys.prefix}), and the sandbox runs no program from there. Install it somewhere else, or audit a copy of the project without that folder.")
    if settings.home() == root or root in settings.home().parents:
        raise BadSetup("The auditor's own data folder is inside the audited folder. Set OPENSECURITYAUDIT_HOME to another place.")
    return root, out


def run(options: Options, say: Callable[[str], None] = lambda _: None) -> tuple[ScanResult, Path]:
    root, out = check_target(options.target, options.output)
    chosen = dispositions.load(_outside(options.dispositions, root)) if options.dispositions else []
    started, clock = datetime.now(UTC), time.monotonic()
    scan_id = f"{started:%Y%m%d%H%M%S}-{secrets.token_hex(4)}"
    say("Taking a digest of the folder, to prove later that nothing in it changed")
    before = tree_digest(root)
    engines, tools, rows = _engines(options.profile)
    db, advisory_info = _database(rows)
    say("Reading and checking the code inside the sandbox")
    answer = _confined(root, options, engines, db)
    say("Joining the results")
    result = _result(answer, options, chosen, root, scan_id, started, rows, advisory_info, tools)
    if options.profile.startswith("active"):
        from .runtime.checks import validate

        say("Running the live checks that the scope file allows")
        validate(result, options.scope, options.profile, options.allow_local)
    after = tree_digest(root)
    meta = result.metadata
    meta.tree_digest, meta.tree_digest_after, meta.target_unchanged = before, after, before == after
    if before != after:
        meta.failures.append("The folder changed while it was read. Run the audit again on a copy that nobody is working on.")
    result.nodes, result.edges, result.paths = graph.build([f for f in result.findings if f.validation not in (Validation.FALSE_POSITIVE, Validation.NOT_APPLICABLE)], result.inventory)
    meta.finished_at, meta.seconds = datetime.now(UTC).isoformat(timespec="seconds"), round(time.monotonic() - clock, 1)
    return result, out / f"{started:%Y%m%dT%H%M%SZ}_{scan_id}"


def _outside(path: Path, root: Path) -> Path:
    full = path.expanduser().resolve()
    if root in full.parents:
        raise BadSetup(f"{path} lies inside the audited folder. Decisions and scope files must come from you, not from the repository.")
    return full


def _engines(profile: str) -> tuple[dict, list[dict], list[CoverageRow]]:
    """Only scanners whose files match a lock are used. Everything else is reported and left alone."""
    ready, tools, rows = {}, [], []
    for name in catalog.ADAPTERS:
        tool, slot = catalog.BY_NAME[name], "flow" if name in ("semgrep", "opengrep") else name
        state, why, pin = pins.check(name, tool.binary, settings.lock_file())
        tools.append({"name": name, "version": pin.version if pin else "", "state": state, "sha256": pin.digest if pin else "", "note": why})
        if state == "ready" and slot not in ready and profile != "fast":
            ready[slot] = {"name": name, "binary": tool.binary, "version": pin.version if pin else ""}
        elif state == "changed":
            rows.append(CoverageRow(kind="adapter", name=name, status=CoverageStatus.FAILED, explanation=why))
        elif name != "opengrep" and state != "ready":
            rows.append(CoverageRow(kind="adapter", name=name, status=CoverageStatus.NOT_RUN, explanation=why))
        elif profile == "fast" and state == "ready":
            rows.append(CoverageRow(kind="adapter", name=name, status=CoverageStatus.SKIPPED, explanation="Left out by the fast profile."))
    return ready, tools, rows


def _database(rows: list[CoverageRow]) -> tuple[Path | None, dict]:
    path = settings.advisories()
    if path is None:
        return None, {"available": False, "note": NO_DB}
    try:
        db = Advisories(path)
        info = {"available": True, "age_days": db.age_days, "stale": db.age_days > STALE_DAYS, "bundled": path == settings.BUNDLED_DB, **db.meta}
        db.db.close()
        return path, info
    except Exception as exc:  # a damaged copy must not end the scan, and must be reported
        rows.append(CoverageRow(kind="adapter", name="advisory database", status=CoverageStatus.FAILED, explanation=f"{path.name} can't be read ({type(exc).__name__}). Run db-update."))
        return None, {"available": False, "note": NO_DB}


def _confined(root: Path, options: Options, engines: dict, db: Path | None) -> dict:
    deep = options.profile == "deep"
    payload = {"key": settings.secret_key().hex(), "db": str(db) if db else "", "profile": options.profile, "history": options.history or deep, "engines": engines, "step_seconds": 900 if deep else 60 if options.profile == "fast" else 240}
    job = launch.Job(target=root, read=[db] if db else [], payload=payload, allow_weak=options.allow_weak, limits=launch.Limits(wall_s=options.seconds * (3 if deep else 1)))
    answer = launch.run(job)
    try:
        data = json.loads(answer.out)
    except ValueError as exc:
        raise launch.SandboxError(f"The confined process gave no usable answer (code {answer.code}). {line(answer.err[-400:], 400)}") from exc
    if data.get("refused"):
        missing = "; ".join(f"{k}: {v}" for k, v in data["sandbox"]["missing"].items()) or "the self-test found a gap"
        raise launch.SandboxError(f"This machine can't enforce the sandbox ({missing}). Nothing was read. Run `opensecurityaudit doctor` for details, or accept the weaker mode with --allow-weak-sandbox.")
    return data


def _result(answer: dict, options: Options, chosen: list, root: Path, scan_id: str, started: datetime, rows: list[CoverageRow], advisories: dict, tools: list[dict]) -> ScanResult:
    when = started.isoformat(timespec="seconds")
    raws = [Raw.model_validate(r) for r in answer["found"] if r["rule"] in RULES]
    items, alone = normalise.findings(raws, answer["digests"], when)
    inventory = Inventory.model_validate(answer["inventory"])
    stages = [CoverageRow.model_validate(r) for r in answer["coverage"]]
    versions = {t["name"]: t["version"] for t in tools}
    for item in items:
        for source in item.sources:
            source.version = versions.get(source.engine, __version__)
    notes = dispositions.apply(items, chosen)
    table = coverage.rows([*stages, *rows], items, inventory, answer["languages"], options.categories)
    shown = [f for f in items if f.severity.rank <= options.severity.rank and (not options.categories or f.domain.value in options.categories)]
    broken = [f"{r.name}: {r.explanation}" for r in table if r.kind in ("stage", "adapter") and r.status in (CoverageStatus.FAILED, CoverageStatus.TIMED_OUT)]
    meta = ScanMetadata(
        scan_id=scan_id, auditor_version=__version__, started_at=when, target=str(root), profile=options.profile, revision=answer["revision"], ruleset_version=ruleset_version(), ruleset_rules=len(RULES), sandbox=answer["sandbox"], tools=tools, advisories=advisories, standards=STANDARDS,
        options={"categories": options.categories, "severity": options.severity.value, "history": options.history or options.profile == "deep", "hidden_by_filter": len(items) - len(shown), "left_out": sum(v["files"] - v["own"] for v in answer["languages"].values()), "egress": "none during the code audit"}, failures=broken, platform=f"{platform.system()} {platform.release()} {platform.machine()}, Python {platform.python_version()}", git_history=answer["history"],
    )
    return ScanResult(
        metadata=meta, inventory=inventory, findings=shown, ruled_out=[{"rule": r["rule"], "file": r["file"], "line": r["line"], "reason": r["dropped"] or r["what"], "engine": r["engine"]} for r in answer["dropped"]], coverage=table, suppressions=[Suppression.model_validate(s) for s in answer["suppressions"]],
        components=[Component.model_validate(c) for c in answer["components"]], review_queue=[*notes, *_queue(shown, alone, answer["gaps"])],
    )


def _queue(items: list[Finding], alone: list[Raw], gaps: list[str]) -> list[str]:
    out = [f"{f.id} ({f.title}, {f.file}:{f.line}): {f.investigate}" for f in items if f.confidence.value == "low" and f.severity.rank <= Severity.MEDIUM.rank]
    out += [f"Only {r.engine} reported this ({r.engine_rule}): {r.what} {r.file}:{r.line}" for r in alone[:60]]
    return [*out[:150], *(f"Not fully read: {g}" for g in gaps[:60])]


def incomplete(result: ScanResult) -> bool:
    return bool(result.metadata.failures)


def reached(result: ScanResult, level: Severity) -> list[Finding]:
    """Findings that count for --fail-on: at this level or worse, and not set aside by a person."""
    return [f for f in result.findings if f.severity.rank <= level.rank and f.validation not in (Validation.FALSE_POSITIVE, Validation.NOT_APPLICABLE) and f.extra.get("disposition", {}).get("status") != "accepted-risk"]


def private_folder(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=False, mode=0o700)
    os.chmod(path, 0o700)
