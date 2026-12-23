"""Everything that touches the repository's content. It runs inside the sandbox and answers with plain records."""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .adapters import run as outside
from .analyzers import access, code, credentials, infra, logins, malware, pipeline, services, templates, transport, unused, workspace
from .analyzers.common import Context, hit
from .core.models import Confidence, CoverageRow, CoverageStatus, Raw
from .core.text import line, sha, tidy
from .discover import githist, suppress, tech, walk
from .engines import python as py_engine
from .engines.js import routers
from .engines.js.flow import Flow
from .engines.js.parse import SUFFIXES as JS_FILES
from .engines.js.parse import Project as JsProject
from .engines.js.results import collect
from .engines.js.routes import routes as js_routes
from .sca import flaws, hygiene, lifetime, manifests
from .sca.advisories import Advisories

ANALYZERS: dict[str, Callable[[Context], list[Raw]]] = {"access rules": access.scan, "code patterns": code.scan, "logins and keys": logins.scan, "cookies and encryption": transport.scan, "templates": templates.scan, "cloud and container files": infra.scan, "pipelines": pipeline.scan, "workspace files": workspace.scan, "malware signs": malware.scan, "data and AI services": services.scan, "unused protection": unused.scan}
FAST = {"access rules", "code patterns", "cloud and container files", "pipelines", "workspace files", "malware signs"}


class TooSlow(BaseException):
    pass


class Stages:
    """Runs each step on its own clock. One step that fails or hangs is recorded, and the others go on."""

    def __init__(self, seconds: float) -> None:
        self.rows: list[CoverageRow] = []
        self.step_s = seconds
        signal.signal(signal.SIGALRM, self._ring)

    @staticmethod
    def _ring(*_: Any) -> None:
        raise TooSlow

    def run(self, name: str, work: Callable[[], Any], default: Any, seconds: float = 0) -> Any:
        signal.setitimer(signal.ITIMER_REAL, seconds or self.step_s)
        try:
            answer = work()
            checks = isinstance(answer, list)
            self.rows.append(CoverageRow(kind="stage", name=name, status=CoverageStatus.FINDINGS if checks and answer else CoverageStatus.CLEAN, explanation=f"{len(answer)} places noted." if checks else "This step finished."))
            return answer
        except TooSlow:
            self.rows.append(CoverageRow(kind="stage", name=name, status=CoverageStatus.TIMED_OUT, explanation=f"Stopped after {seconds or self.step_s:.0f} seconds. Its results are missing."))
        except (Exception, RecursionError, MemoryError) as exc:
            self.rows.append(CoverageRow(kind="stage", name=name, status=CoverageStatus.FAILED, explanation=f"{type(exc).__name__}: {line(str(exc), 160)} ({_where(exc)})"))
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        return default

    def result(self, found: list[Raw]) -> None:
        """For steps that return more than a list of findings."""
        self.rows[-1].status = CoverageStatus.FINDINGS if found else CoverageStatus.CLEAN
        self.rows[-1].explanation = f"{len(found)} places noted."

    def cut_short(self, why: str) -> None:
        """The step gave findings and didn't get to the end. That must not look like a complete scan."""
        self.rows[-1].status = CoverageStatus.TIMED_OUT
        self.rows[-1].explanation += f" {why}"

    def note(self, name: str, status: CoverageStatus, why: str) -> None:
        self.rows.append(CoverageRow(kind="stage", name=name, status=status, explanation=why))


def _where(exc: BaseException) -> str:
    tb = exc.__traceback__
    while tb and tb.tb_next:
        tb = tb.tb_next
    return f"{os.path.basename(tb.tb_frame.f_code.co_filename)}:{tb.tb_lineno}" if tb else "?"


def run(spec: dict, status: dict) -> int:
    answer_to = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)  # nothing that a library prints can mix with the answer
    sys.setrecursionlimit(6000)
    result = scan(Path(spec["target"]), Path(spec["scratch"]), spec["payload"])
    result["sandbox"] = status
    with answer_to:
        answer_to.write(json.dumps(tidy(result)).encode())
    return 0


def scan(root: Path, scratch: Path, options: dict) -> dict:
    started = time.monotonic()
    fast, key = options.get("profile") == "fast", bytes.fromhex(options["key"])
    stages = Stages(float(options.get("step_seconds", 240)))
    repo = stages.run("read the files", lambda: walk.read(root, walk.Limits(**options.get("limits", {}))), walk.Repo(root), 600)
    ctx = Context(repo, tech.Inventory())
    if repo.truncated:
        stages.note("size of the project", CoverageStatus.FAILED, f"The limit of {walk.Limits.max_files:,} files or {walk.Limits.max_bytes // 10**9} GB was reached, and {repo.excluded['(past the size limit)']:,} files were not read. Scan the parts one by one.")
    parts, gaps, unread = stages.run("package files", lambda: manifests.components(repo), ([], [], []))
    ctx.gaps += gaps
    if unread:
        stages.note("unreadable package files", CoverageStatus.FAILED, f"{len(unread)} package files could not be read, so their packages weren't checked: {', '.join(line(p, 80) for p in unread[:5])}.")
    others = Outside(ctx, {} if fast else options, scratch, stages.step_s)
    ctx.packages = stages.run("declared packages", lambda: tech.declared(repo), set()) | {p.name for p in parts if p.direct}
    ctx.inventory = stages.run("inventory", lambda: tech.inventory(repo, parts, ctx.packages), tech.Inventory())
    suppressions = stages.run("suppressions", lambda: suppress.inventory(repo), [])
    found: list[Raw] = []
    dropped: list[Raw] = []
    if not fast:
        _python(ctx, stages, found, dropped)
        _javascript(ctx, stages, found, dropped)
    for name, work in ANALYZERS.items():
        if fast and name not in FAST:
            stages.note(name, CoverageStatus.SKIPPED, "Left out by the fast profile.")
            continue
        found += stages.run(name, lambda work=work: work(ctx), [])
    secrets = stages.run("secrets", lambda: credentials.scan(ctx, key), [])
    history = _history(root, stages, options, {r.key for r in secrets}, key)
    found += secrets + history[0] + _packages(ctx, parts, stages, options)
    adapters = others.collect(found)
    found += _suppressed(suppressions)
    _attach_routes(ctx, found)
    touched = {r.file for r in found} | {s.file for r in found for s in r.trace}
    secret_files = {r.file for r in found if r.extra.get("secret_file")}
    ctx.inventory.routes = ctx.routes[:3000]
    return {
        "found": [_safe(r) for r in found if not r.dropped], "dropped": [_safe(r) for r in [*dropped, *(r for r in found if r.dropped)]][:4000], "inventory": ctx.inventory.model_dump(mode="json"), "suppressions": [_safe_dump(s) for s in suppressions],
        "coverage": [r.model_dump(mode="json") for r in [*stages.rows, *adapters]], "components": [p.model_dump(mode="json") for p in parts], "gaps": [line(g, 300) for g in ctx.gaps][:400], "revision": githist.revision(root), "history": history[1],
        # A plain hash of a file that holds a short secret would let anyone test guesses, so those get a keyed one.
        "digests": {p: ("keyed:" + credentials.keyed(key, repo.files[p].sha256) if p in secret_files else "sha256:" + repo.files[p].sha256) for p in touched if p in repo.files},
        "languages": _languages(ctx), "seconds": round(time.monotonic() - started, 2), "excluded": dict(repo.excluded),
    }


def _python(ctx: Context, stages: Stages, found: list[Raw], dropped: list[Raw]) -> None:
    if not any(f.suffix == ".py" for f in ctx.repo.files.values()):
        stages.note("Python data flow", CoverageStatus.NOT_RUN, "No Python files.")
        return
    answer = stages.run("Python data flow", lambda: py_engine.scan(ctx.repo, stages.step_s * 0.7), None)
    if answer:
        good, ruled_out, ctx.py, routes, bodies, gaps = answer
        stages.result(good)
        found += good
        dropped += ruled_out
        ctx.routes += routes
        ctx.bodies |= bodies
        ctx.gaps += gaps
        if py_engine.TIME_LIMIT in gaps:
            stages.cut_short(py_engine.TIME_LIMIT)


def _javascript(ctx: Context, stages: Stages, found: list[Raw], dropped: list[Raw]) -> None:
    files = {f.path: f.text for f in ctx.repo.own(*JS_FILES)}
    if not files:
        stages.note("JavaScript data flow", CoverageStatus.NOT_RUN, "No JavaScript or TypeScript files.")
        return

    def work():
        project = JsProject(files)
        ctx.js = project
        flow = Flow(project, stages.step_s * 0.7)
        flow.run()
        return project, *collect(flow), *js_routes(project), flow.timed_out

    answer = stages.run("JavaScript data flow", work, None)
    if answer:
        project, good, ruled_out, routes, bodies, unread, late = answer
        stages.result(good)
        if project.failed:
            stages.rows[-1].status = CoverageStatus.PARTIAL
            stages.rows[-1].explanation += f" {len(project.failed)} functions or files weren't followed. See the gaps."
        if late:
            stages.cut_short("JavaScript data flow reached its time limit, so some functions were not followed.")
        if unread:
            stages.note("JavaScript routes", CoverageStatus.PARTIAL, routers.unread_note(unread, len(routes)))
            ctx.gaps.append(f"JavaScript routes: {routers.unread_note(unread, len(routes))}")
        found += good
        dropped += ruled_out
        ctx.routes += routes
        ctx.bodies |= bodies
        ctx.gaps += [f"{x} (part of this file wasn't followed)" for x in project.failed]


def _history(root: Path, stages: Stages, options: dict, current: set[str], key: bytes) -> tuple[list[Raw], str]:
    if not options.get("history"):
        return [], "skipped: ask for it with --include-git-history"
    rows, status = stages.run("Git history", lambda: githist.scan(root, credentials.look), ([], "failed"), 300)
    if status.startswith(("failed", "partial", "skipped: the repo")):
        stages.note("old commits", CoverageStatus.PARTIAL if "limit reached" in status else CoverageStatus.FAILED, status)
    return credentials.history(rows, current, key), status


def _packages(ctx: Context, parts: list, stages: Stages, options: dict) -> list[Raw]:
    out = stages.run("package hygiene", lambda: hygiene.scan(ctx, parts), []) + stages.run("end of life", lambda: lifetime.scan(ctx, parts), [])
    if not options.get("db"):
        stages.note("known flaws in packages", CoverageStatus.NOT_RUN, "Database unavailable — vulnerability enrichment not performed")
        return out
    return out + stages.run("known flaws in packages", lambda: flaws.scan(ctx, parts, Advisories(Path(options["db"]))), [])


class Outside:
    """The outside scanners. They are separate programs, so they work at the same time as this audit's own checks."""

    def __init__(self, ctx: Context, options: dict, scratch: Path, seconds: float) -> None:
        self.pool = ThreadPoolExecutor(3)
        self.jobs: list[tuple[dict, Future]] = []
        for name, work in (("flow", outside.flow), ("bandit", outside.bandit), ("zizmor", outside.zizmor)):
            engine = options.get("engines", {}).get(name)
            if engine:
                self.jobs.append((engine, self.pool.submit(work, ctx, scratch, seconds, engine["binary"])))

    def collect(self, found: list[Raw]) -> list[CoverageRow]:
        rows = []
        for engine, job in self.jobs:
            try:
                result = job.result()
            except Exception as exc:  # one broken adapter must not end the scan, and must be reported
                rows.append(CoverageRow(kind="adapter", name=engine["name"], status=CoverageStatus.FAILED, explanation=f"The adapter itself failed: {type(exc).__name__} ({_where(exc)}).", version=engine["version"]))
                continue
            found += result.found
            rows.append(CoverageRow(kind="adapter", name=engine["name"], status=result.status, explanation=result.note, files=result.files, version=engine["version"]))
        self.pool.shutdown()
        return rows


def _suppressed(rows: list) -> list[Raw]:
    """One finding for all inline directives and one per settings file. The full list is in suppression-inventory.json."""
    inline = [s for s in rows if s.kind == "inline"]
    out = [hit("sup.config", s.file, s.line, f"These settings change what {s.tool} reports: {s.affects}.", code=s.text, conf=Confidence.MEDIUM, key=s.file) for s in rows if s.kind != "inline"][:40]
    if inline:
        first = inline[0]
        tools = ", ".join(sorted({s.tool for s in inline}))
        out.append(hit("sup.directive", first.file, first.line, f"{len(inline)} comments tell a scanner to look away ({tools}). This is the first one.", code=first.text, conf=Confidence.MEDIUM, key="inline"))
    return out


def _attach_routes(ctx: Context, found: list[Raw]) -> None:
    """Names the route that a finding belongs to, and which checks run before it."""
    spans: dict[str, list[tuple[int, int, Any]]] = {}
    for route in ctx.routes:
        size = ctx.bodies.get((route.file, route.line), "").count("\n")
        spans.setdefault(route.handler_file or route.file, []).append((route.handler_line or route.line, (route.handler_line or route.line) + size, route))
    for raw in found:
        if raw.extra.get("secret_file") or raw.rule.startswith(("dep.", "ci.", "ws.", "sup.")):
            continue
        for file, number in ([(raw.trace[0].file, raw.trace[0].line)] if raw.trace else []) + [(raw.file, raw.line)]:
            hits = [s for s in spans.get(file, []) if s[0] <= number <= s[1]]
            if hits:
                route = min(hits, key=lambda s: s[1] - s[0])[2]
                raw.route = raw.route or route.label
                raw.extra = {**raw.extra, "route_checks": route.auth[:4]}
                break


def _languages(ctx: Context) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for file in ctx.repo.files.values():
        name = walk.LANGUAGES.get(file.suffix)
        if name:
            row = out.setdefault(name, {"files": 0, "own": 0, "read": 0})
            row["files"] += 1
            row["own"] += not file.copied and not file.test
            row["read"] += file.text is not None and not file.copied
    return out


def _safe(raw: Raw) -> dict:
    """Last gate inside the sandbox: no secret, terminal code or hidden character gets past it."""
    data = raw.model_dump(mode="json")
    for field in ("code", "what", "symbol", "route", "entry", "dropped"):
        data[field] = line(credentials.redact(data[field][:6000]), 600 if field == "what" else 260)
    for step in data["trace"]:
        step["note"], step["code"] = line(credentials.redact(step["note"][:4000]), 200), line(credentials.redact(step["code"][:4000]), 240)
    data["extra"] = _hide(data["extra"])
    data["key"] = data["key"] if data["key"].startswith("secret:") else sha(data["key"])[:24] if len(data["key"]) > 120 else data["key"]
    return data


def _hide(value: Any) -> Any:
    """Masks each text by itself, so that a mask can't break the shape of the data around it."""
    if isinstance(value, str):
        return credentials.redact(value[:4000])
    if isinstance(value, dict):
        return {k: _hide(v) for k, v in value.items()}
    return [_hide(v) for v in value] if isinstance(value, list) else value


def _safe_dump(item: Any) -> dict:
    return {k: line(credentials.redact(v[:4000]), 200) if isinstance(v, str) else v for k, v in item.model_dump(mode="json").items()}
