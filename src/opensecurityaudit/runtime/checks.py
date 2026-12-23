"""The live checks. All of them only read, and each one says what would prove it wrong."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from .. import normalise, settings
from ..core.models import Confidence, CoverageRow, CoverageStatus, Raw, Runtime, RuntimeCheck, ScanResult, Severity, Validation
from ..core.text import line
from .gate import Blocked, Gate, Reply, Stopped
from .scope import PROBES, Scope, Target, load, refuse

LEAKS = re.compile(r"Traceback \(most recent call last\)|Werkzeug Debugger|\bat [\w.<>]{1,200} \(/[^)\n]{1,300}:\d{1,9}:\d{1,9}\)|<title>[^<]{0,300}(?:DEBUG = True|Whoops)|DJANGO_SETTINGS_MODULE|SQLSTATE\[|java\.lang\.\w+Exception", re.I)
SHAPES = [re.compile(r"^[ \t]*[A-Z][A-Z0-9_]+\s*=", re.M), re.compile(r"^ref: refs/"), re.compile(r"^\[core\]", re.M)]
FILES = list(zip(PROBES["exposed-files"], SHAPES, strict=True))
STRANGER = "https://opensecurityaudit.invalid"


class Recorder:
    def __init__(self, result: ScanResult, gate: Gate) -> None:
        self.result, self.gate, self.checks, self.raws = result, gate, [], []

    def note(self, name: str, target: Target, outcome: str, detail: str) -> None:
        self.checks.append(RuntimeCheck(name=name, target=target.url, result=outcome, detail=detail))

    def prove(self, rule: str, target: Target, route: str, what: str, severity: Severity | None = None) -> None:
        self.raws.append(Raw(rule=rule, file="(live target)", line=0, code=f"{route} on {target.url}", what=what, route=route, severity=severity, confidence=Confidence.HIGH, validation=Validation.RUNTIME, engine="OpenSecurityAudit live checks", engine_rule=rule, key=f"{target.url}{route}"))


def validate(result: ScanResult, scope_file: Path | None, profile: str, allow_local: bool) -> None:
    from ..audit import BadSetup, _outside

    if scope_file is None:
        raise BadSetup(f"The profile {profile} sends requests to a running system, so it needs --scope with a scope file.")
    try:
        scope, digest = load(_outside(scope_file, Path(result.metadata.target)))
    except ValueError as exc:
        raise BadSetup(str(exc)) from exc
    if why := refuse(scope, profile, allow_local):
        raise BadSetup(why)
    gate = Gate(scope, result.metadata.scan_id, settings.home() / "STOP")
    book = Recorder(result, gate)
    status, words = CoverageStatus.CLEAN, "All live checks ran."
    try:
        gate.pin()
        for target in scope.targets:
            for path in scope.paths:
                _page(book, target, path)
            _strangers(book, target, scope.paths[0])
            for name, check in (("error-page", _error_page), ("exposed-files", _left_files)):
                if name in scope.probes:
                    check(book, target)
                else:
                    book.note(name.replace("-", " "), target, "skipped", f"The scope file doesn't list the probe {name}.")
            if profile == "active-staging":
                _objects(book, target, scope)
    except Stopped as exc:
        status, words = CoverageStatus.PARTIAL, str(exc)
        result.metadata.failures.append(f"live checks stopped early: {exc}")
    _merge(result, book)
    result.runtime = Runtime(executed=True, profile=profile, scope_hash=digest, checks=book.checks, gate_log=gate.log)
    result.metadata.options["egress"] = f"{gate.sent} requests, only to {', '.join(sorted(set(gate.pinned.values())))}"
    result.coverage.append(CoverageRow(kind="stage", name="live checks", status=CoverageStatus.FINDINGS if book.raws and status is CoverageStatus.CLEAN else status, explanation=words))


def _ask(book: Recorder, name: str, target: Target, path: str, headers: dict[str, str] | None = None, who: str = "nobody") -> Reply | None:
    try:
        return book.gate.send(target, "GET", path, headers, who)
    except Blocked as exc:
        book.note(name, target, "blocked", f"{path}: {exc}")
    except ConnectionError as exc:
        book.note(name, target, "inconclusive", f"{path}: {exc}")
    return None


def _page(book: Recorder, target: Target, path: str) -> None:
    reply = _ask(book, "response headers", target, path)
    if reply is None:
        return
    if "html" in reply.get("content-type"):
        missing = [h for h in ("Content-Security-Policy", "X-Content-Type-Options") if not reply.get(h)]
        if not reply.get("X-Frame-Options") and "frame-ancestors" not in reply.get("Content-Security-Policy"):
            missing.append("frame-ancestors or X-Frame-Options")
            book.prove("client.frame-any", target, f"GET {path}", "The live page sends neither frame-ancestors nor X-Frame-Options.")
        if target.url.startswith("https") and not reply.get("Strict-Transport-Security"):
            missing.append("Strict-Transport-Security")
        book.note("response headers", target, "fail" if missing else "pass", f"{path}: " + (f"missing {', '.join(missing)}" if missing else "all expected headers are set"))
    else:
        book.note("response headers", target, "pass", f"{path}: status {reply.status}, not a web page")
    for cookie in reply.every("Set-Cookie"):
        name, _, rest = cookie.partition("=")
        if not re.search(r"sess|auth|token|jwt|sid", name, re.I):
            continue
        flags = rest.lower()
        for flag, rule in (("httponly", "auth.cookie-httponly"), ("secure", "auth.cookie-secure")):
            if flag not in flags and not (flag == "secure" and target.url.startswith("http://")):
                book.prove(rule, target, f"GET {path}", f"The live server sets the cookie '{line(name, 60)}' without {flag}.")
        book.note("cookie flags", target, "pass" if "httponly" in flags else "fail", f"{line(name, 60)}: {'HttpOnly is set' if 'httponly' in flags else 'HttpOnly is missing'}")
    if reply.tls:
        book.note("TLS version", target, "pass" if reply.tls in ("TLSv1.2", "TLSv1.3") else "fail", f"{reply.tls}, and the certificate fits the name")


def _strangers(book: Recorder, target: Target, path: str) -> None:
    reply = _ask(book, "cross-site access", target, path, {"Origin": STRANGER})
    if reply is None:
        return
    origin, cookies = reply.get("Access-Control-Allow-Origin"), reply.get("Access-Control-Allow-Credentials").lower() == "true"
    bad = origin == STRANGER and cookies
    if bad:
        book.prove("api.cors-any", target, f"GET {path}", f"The live server answered an unknown site ({STRANGER}) with permission to read replies that carry cookies.", Severity.HIGH)
    book.note("cross-site access", target, "fail" if bad else "pass", f"{path}: an unknown site gets '{line(origin, 80) or 'no permission'}'{' with cookies' if cookies else ''}")


def _error_page(book: Recorder, target: Target) -> None:
    reply = _ask(book, "error page", target, PROBES["error-page"][0])
    if reply is None:
        return
    leak = LEAKS.search(reply.text)
    if leak:
        book.prove("api.debug-on", target, "GET (unknown page)", f"The live error page shows internals: '{line(leak.group(), 80)}'.")
    book.note("error page", target, "fail" if leak else "pass", "shows internals" if leak else f"status {reply.status}, no internals seen")


def _left_files(book: Recorder, target: Target) -> None:
    for path, shape in FILES:
        reply = _ask(book, "exposed files", target, path)
        if reply is None:
            continue
        seen = reply.status == 200 and bool(shape.search(reply.text[:5000])) and "<html" not in reply.text[:500].lower()
        if seen:
            book.prove("secret.data-file", target, f"GET {path}", f"The live server hands out {path}. The content was recognised and not saved.", Severity.CRITICAL if path == "/.env" else None)
        book.note("exposed files", target, "fail" if seen else "pass", f"{path}: {'served' if seen else f'status {reply.status}'}")


def _objects(book: Recorder, target: Target, scope: Scope) -> None:
    """One record, three callers: its owner (must work), the other account and nobody (must both fail)."""
    login: dict[str, dict[str, str]] = {}
    for name, identity in scope.identities.items():
        value = os.environ.get(identity.env, "")
        if not value:
            book.note("record ownership", target, "inconclusive", f"The environment variable {identity.env} for '{name}' is empty.")
            return
        login[name] = {identity.header: value}
    for item in scope.objects:
        other = next(n for n in scope.identities if n != item.owner)
        mine = _ask(book, "record ownership", target, item.path, login[item.owner], item.owner)
        if mine is None:
            continue
        if mine.status != 200 or item.marker and item.marker not in mine.text:
            book.note("record ownership", target, "inconclusive", f"{item.path}: the owner '{item.owner}' got status {mine.status}, so there is nothing to compare with.")
            continue
        for who, headers, rule in ((other, login[other], "authz.object-owner"), ("nobody", {}, "auth.missing")):
            reply = _ask(book, "record ownership", target, item.path, headers, who)
            if reply is None:
                continue
            same = reply.status == 200 and (item.marker in reply.text if item.marker else hashlib.sha256(reply.body).digest() == hashlib.sha256(mine.body).digest())
            if same:
                words = f"'{who}' could read a record that belongs to '{item.owner}'." if who != "nobody" else "The record can be read with no login at all."
                book.prove(rule, target, f"GET {item.path}", f"{words} The owner's request and this one gave the same record.", Severity.HIGH)
            book.note("record ownership", target, "fail" if same else "pass", f"{item.path} as {who}: status {reply.status}{', the same record came back' if same else ', no access'}")


def _merge(result: ScanResult, book: Recorder) -> None:
    """A live proof strengthens the matching code finding. Without a match it becomes a finding of its own."""
    left = []
    for raw in book.raws:
        match = next((f for f in result.findings if f.rule == raw.rule and (_fits(f.route, raw.route) or raw.rule in ("api.cors-any", "api.debug-on", "client.frame-any") or raw.rule.startswith("auth.cookie"))), None)
        if match is None:
            left.append(raw)
            continue
        match.validation, match.confidence = Validation.RUNTIME, Confidence.HIGH
        match.observed = f"{match.observed} Live test: {raw.what}"
        match.test_method = f"{match.test_method.removesuffix(' The code was read and not run.')} Then confirmed with read-only requests inside the approved scope."
    if left:
        fresh, _ = normalise.findings(left, {}, result.metadata.started_at)
        start = max((int(f.id[4:]) for f in result.findings), default=0)
        for index, item in enumerate(fresh, start + 1):
            item.id = f"SEC-{index:03d}"
            item.test_method = "Read-only requests to the running system, inside the approved scope."
            item.limitations = "Shows how this system answered at this moment, with this data."
            for number, proof in enumerate(item.evidence, 1):
                proof.id, proof.path, proof.kind = f"{item.id}-E{number}", f"evidence/{item.id}/runtime-{number}.json", "runtime"
        result.findings += fresh


def _fits(route: str, live: str) -> bool:
    """GET /orders/{id} in the code and GET /orders/17 on the wire."""
    if not route or " " not in route:
        return False
    pattern = re.sub(r"\\?[{<\[:]\\?[^/]*", "[^/]+", re.escape(route.partition(" ")[2]).replace(r"\{", "{").replace(r"\<", "<").replace(r"\[", "[").replace(r"\:", ":"))
    return live.partition(" ")[0] in route.partition(" ")[0] + "ANY" and bool(re.fullmatch(pattern, live.partition(" ")[2]))
