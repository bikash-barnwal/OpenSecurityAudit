"""Turns the Python engine's results into the shared record type."""

from __future__ import annotations

import ast

from ..core.models import Confidence, Raw, Route, Severity, TraceStep, Validation
from ..discover.walk import Repo
from .models import Finding as Old
from .models import Verdict
from .python_flow import analyse
from .python_patterns import AUTH_MARK, Checker, _has_auth
from .pytaint.indexer import Project, decorator_names

RULES = {
    "py-template-xss": "inj.xss", "py-autoescape-off": "client.raw-html", "py-csrf-exempt": "client.csrf-off", "py-csrf-missing": "client.csrf-off", "py-debug-server": "api.debug-on", "py-debug-setting": "api.debug-on",
    "py-jwt-unverified": "auth.jwt-unverified", "py-tls-off": "crypto.tls-off", "py-password-hash": "auth.fast-hash", "py-weak-random": "auth.weak-random", "py-cookie-httponly": "auth.cookie-httponly",
    "py-cookie-secure": "auth.cookie-secure", "py-tar-extract": "file.tar-extract", "py-mktemp": "file.temp-race", "py-cors-any": "api.cors-any", "py-plain-password": "auth.plain-password", "py-error-detail": "api.error-detail",
    "py-missing-auth": "auth.missing", "py-hardcoded-secret": "secret.named", "py-protection-off": "auth.cookie-secure",
}


def scan(repo: Repo, budget_s: float) -> tuple[list[Raw], list[Raw], Project, list[Route], dict[tuple[str, int], str], list[str]]:
    files = [repo.root / f.path for f in repo.files.values() if f.suffix == ".py" and f.text is not None and not f.copied]
    pages = [repo.root / f.path for f in repo.own(".html", ".htm", ".jinja", ".jinja2", ".j2", ".tpl")]
    old, project, engine = analyse(repo.root, files, pages, budget_s)
    old += list(Checker(project).run())
    found, dropped = [], []
    for item in old:
        raw = convert(item, project)
        if repo.files.get(raw.file) and repo.files[raw.file].test:
            continue
        (dropped if raw.dropped else found).append(raw)
    gaps = [f"{path}: {why}" for path, why in project.skipped]
    if engine.timed_out:
        gaps.append("Python data flow reached its time limit, so some functions were not followed.")
    found_routes, bodies = routes(project)
    return found, dropped, project, found_routes, bodies, gaps


def convert(item: Old, project: Project | None = None) -> Raw:
    rule = RULES.get(item.rule) or f"inj.{item.rule.removeprefix('py-')}"
    if item.rule == "py-hardcoded-secret" and item.cwe == "CWE-321":
        rule = "auth.fixed-key"
    if item.rule == "py-protection-off":
        rule = {"CWE-352": "client.csrf-off", "CWE-1004": "auth.cookie-httponly"}.get(item.cwe, "auth.cookie-secure")
    strong = item.verdict is Verdict.CONFIRMED
    symbol = _symbol(project, item.file, item.line) if project else ""
    return Raw(
        rule=rule, file=item.file, line=item.line, code=item.code, what=item.why, symbol=symbol, entry=item.trace[0].note if item.trace else "",
        trace=[TraceStep(file=s.file, line=s.line, note=s.note, code=s.code) for s in item.trace], severity=Severity(item.severity.value) if rule.startswith("inj.") else None,
        confidence=Confidence.HIGH if strong else Confidence.MEDIUM, validation=Validation.STRONG if strong else Validation.POTENTIAL, cwe=item.cwe, engine=item.engine, engine_rule=item.rule,
        dropped=item.why if item.verdict is Verdict.DROPPED else "",
    )


def _symbol(project: Project, file: str, line: int) -> str:
    best, size = "", 10**9
    for module in project.modules.values():
        if module.path != file:
            continue
        for name, func in module.funcs.items():
            start, end = func.node.lineno, func.node.end_lineno or func.node.lineno
            if start <= line <= end and end - start < size:
                best, size = name, end - start
    return best


def routes(project: Project) -> tuple[list[Route], dict[tuple[str, int], str]]:
    out, bodies = [], {}
    for module in project.modules.values():
        framework = next((f for f in ("fastapi", "flask", "django", "aiohttp", "tornado", "starlette", "sanic", "quart", "litestar") if any(v.split(".")[0] == f for v in module.imports.values())), "python")
        shared = _shared_auth(module)
        for name, func in module.funcs.items():
            if not func.routes:
                continue
            verbs = _verbs(func.node)
            marks = [d for d in decorator_names(func.node) if AUTH_MARK.search(d) and d.rpartition(".")[2] not in ("route", "get", "post", "put", "delete", "patch")]
            if not marks and _has_auth(func):
                marks = ["a check in the function or its dependencies"]
            bodies[(module.path, func.node.lineno)] = "\n".join(module.lines[func.node.lineno - 1 : func.node.end_lineno])
            for path in func.routes:
                out.append(Route(framework=framework, methods=verbs, path=path or "/", file=module.path, line=func.node.lineno, symbol=name, auth=[*marks, *shared], inputs=[p for p in func.params if p not in ("self", "request")][:12]))
    return out, bodies


def _verbs(node: ast.AST) -> list[str]:
    out: list[str] = []
    for deco in node.decorator_list:
        text = ast.unparse(deco)
        for verb in ("get", "post", "put", "patch", "delete"):
            if f".{verb}(" in text or f"'{verb.upper()}'" in text:
                out.append(verb.upper())
    return sorted(set(out)) or ["ANY"]


def _shared_auth(module) -> list[str]:
    """Checks set on the whole router or for every request."""
    text = "\n".join(module.lines)
    out = []
    if "before_request" in text and AUTH_MARK.search(text[text.index("before_request") :][:600]):
        out.append("before_request hook")
    for line in module.lines:
        if "APIRouter(" in line and "dependencies" in line and AUTH_MARK.search(line):
            out.append("router dependency")
    return out


