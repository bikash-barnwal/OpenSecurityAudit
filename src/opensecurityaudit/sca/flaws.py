"""Matches the package list against the local advisory copy. One finding per package, with every advisory listed in it."""

from __future__ import annotations

import re
from collections import defaultdict

from ..analyzers.common import Context
from ..core.models import Component, Confidence, Raw, Severity, Validation
from .advisories import Advisories

RANK = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "moderate": Severity.MEDIUM, "medium": Severity.MEDIUM, "low": Severity.LOW}
IMPORT_NAMES = {"pyyaml": "yaml", "pillow": "PIL", "beautifulsoup4": "bs4", "python-jose": "jose", "pyjwt": "jwt", "scikit-learn": "sklearn", "opencv-python": "cv2", "python-multipart": "multipart", "django": "django", "msgpack-python": "msgpack"}


def scan(ctx: Context, parts: list[Component], db: Advisories) -> list[Raw]:
    out: list[Raw] = []
    unread: dict[str, int] = defaultdict(int)
    for part in _one_per_place(parts):
        if bad := db.malicious(part):
            out.append(_raw(ctx, "dep.malicious", part, f"{part.name} {part.version} is listed as a malicious package ({bad}).", [], severity=Severity.CRITICAL, advisories=[{"id": bad}]))
            continue
        if not db.readable(part):
            unread[part.ecosystem] += 1
            continue
        flaws = sorted(db.flaws(part), key=lambda f: (not f["kev"], RANK.get(f["severity"], Severity.MEDIUM).rank, -int(f["published"].replace("-", "") or 0), f["id"]))
        if flaws:
            out.append(_known(ctx, part, flaws))
    ctx.gaps += [f"{eco}: {count} package versions could not be compared, because the version text isn't a plain version." for eco, count in unread.items()]
    return out


def _one_per_place(parts: list[Component]) -> list[Component]:
    """The same package and version in several lockfiles is one finding per lockfile."""
    seen: dict[tuple, Component] = {}
    for p in parts:
        seen.setdefault((p.file, p.ecosystem, p.name, p.version), p)
    return list(seen.values())


def _known(ctx: Context, part: Component, flaws: list[dict]) -> Raw:
    used = _imported(ctx, part)
    worst = flaws[0]
    severity = min((RANK.get(f["severity"], Severity.MEDIUM) for f in flaws), key=lambda s: s.rank)
    exploited = [f for f in flaws if f["kev"]]
    names = ", ".join(f["cve"] or f["id"] for f in flaws[:6]) + (f" and {len(flaws) - 6} more" if len(flaws) > 6 else "")
    kind = "directly" if part.direct else "through another package" if part.direct is False else "in the lockfile"
    what = f"{part.name} {part.version}, used {kind}, has {len(flaws)} published {'flaw' if len(flaws) == 1 else 'flaws'}: {names}."
    if exploited:
        what += f" {exploited[0]['cve']} is on the CISA list of flaws that attackers use (added {exploited[0]['kev'][0]})."
    what += {True: " The project's own code imports this package.", False: " No import of it was found in the project's own code.", None: ""}[used]
    if part.dev:
        severity = _lower(severity)
        what += " It is a development dependency."
    if used is False and part.direct is False and not exploited:
        severity = _lower(severity)
    fixes = sorted({f["fixed"] for f in flaws if f["fixed"]})
    return _raw(ctx, "dep.known-exploited" if exploited else "dep.known-flaw", part, what, fixes, severity=severity, cwe=worst["cwe"], advisories=flaws, imported=used)


def _lower(severity: Severity) -> Severity:
    return list(Severity)[min(severity.rank + 1, Severity.LOW.rank)]


def _raw(ctx: Context, rule: str, part: Component, what: str, fixes: list[str], *, severity: Severity, advisories: list[dict], cwe: str = "", imported: bool | None = None) -> Raw:
    from .versions import highest

    return Raw(
        rule=rule, file=part.file, line=part.line, code=ctx.repo.line(part.file, part.line).strip()[:200], what=what, key=part.purl, severity=severity, cwe=cwe, engine="OpenSecurityAudit packages", engine_rule="advisory-match",
        confidence=Confidence.HIGH, validation=Validation.STRONG if rule == "dep.malicious" else Validation.POTENTIAL,
        extra={"purl": part.purl, "package": part.name, "version": part.version, "dev": part.dev, "direct": part.direct, "imported": imported, "fixed_in": highest(part.ecosystem, fixes), "advisories": advisories[:40]},
    )


def _imported(ctx: Context, part: Component) -> bool | None:
    """Whether the project's own source mentions the package in an import. None for languages where this can't be told."""
    if part.ecosystem == "npm":
        names = _npm_imports(ctx)
        return part.name in names if names else None
    if part.ecosystem == "PyPI":
        names = _python_imports(ctx)
        return bool({IMPORT_NAMES.get(part.name, ""), part.name.replace("-", "_"), part.name.partition("-")[2] if part.name.startswith("python-") else ""} & names) if names else None
    return None


def _npm_imports(ctx: Context) -> set[str]:
    if "npm_imports" not in ctx.cache:
        rx = re.compile(r"""(?:from\s+|require\(\s*|import\(\s*|^[ \t]*import\s+)["']((?:@[\w.-]+/)?[\w.-]+)""", re.M)
        ctx.cache["npm_imports"] = {m.group(1) for f in ctx.repo.own(".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte") for m in rx.finditer(f.text)}
    return ctx.cache["npm_imports"]


def _python_imports(ctx: Context) -> set[str]:
    if "py_imports" not in ctx.cache:
        rx = re.compile(r"^[ \t]*(?:from|import)\s+(\w+)", re.M)
        ctx.cache["py_imports"] = {m.group(1) for f in ctx.repo.own(".py") for m in rx.finditer(f.text)}
    return ctx.cache["py_imports"]
