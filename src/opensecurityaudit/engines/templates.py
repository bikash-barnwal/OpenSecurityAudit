"""Server templates that print a user-looking value without escaping it."""

from __future__ import annotations

import re
from pathlib import Path

from .models import Finding, Severity, Verdict
from .pytaint.knowledge import INFO
from .secrets import short_lines

SUFFIXES = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".tpl", ".ejs", ".pug", ".hbs", ".handlebars", ".njk", ".mustache"}
USER_TEXT = re.compile(r"(comment|message|\bbio\b|review|description|user_?name|full_?name|\bname\b|title|text|query|search|country|address|email|feedback|note|response|\bmsg\b|input)", re.I)
CLEANED = re.compile(r"(\|\s*(escape|e|bleach|sanitize|tojson|json_script|clean|markdown|linebreaks|format|localize|date)\b|sanitize|escape|purify|stringify|include|partial|csrf|\bt\(|i18n|__\()", re.I)
RAW: dict[str, list[tuple[re.Pattern[str], str]]] = {
    "jinja": [(re.compile(r"\{\{-?\s{0,5}([\w.\[\]'\"]{1,120})[^{}]{0,200}?\|\s{0,5}safe\b[^{}]{0,200}\}\}"), "|safe")],
    "ejs": [(re.compile(r"<%-\s{0,5}([^%]{1,300}?)\s{0,5}-?%>"), "<%- %>")],
    "pug": [(re.compile(r"^[ \t]{0,200}[\w.#-]{0,100}!=[ \t]{0,20}(.+)$", re.M), "!="), (re.compile(r"!\{([^}]+)\}"), "!{ }")],
    "hbs": [(re.compile(r"\{\{\{\s*([\w.@/\[\]]+)\s*\}\}\}"), "{{{ }}}")],
}


def scan(root: Path, files: list[Path], known: set[tuple[str, int]]) -> list[Finding]:
    title, cwe, impact, _ = INFO["xss"]
    out: list[Finding] = []
    for path in files:
        if path.stat().st_size > 300_000:
            continue
        text = short_lines(path.read_text("utf-8", "replace"))
        rel = path.relative_to(root).as_posix()
        kind = {".ejs": "ejs", ".pug": "pug", ".hbs": "hbs", ".handlebars": "hbs", ".mustache": "hbs"}.get(path.suffix, "jinja")
        lines = text.splitlines()
        for pattern, mark in RAW[kind]:
            for m in pattern.finditer(text):
                at = text.count("\n", 0, m.start(1)) + 1
                if (rel, at) in known or not USER_TEXT.search(m.group(1)) or CLEANED.search(m.group(0)):
                    continue
                known.add((rel, at))
                out.append(Finding(
                    rule="template-raw", title=title, severity=Severity.MEDIUM, verdict=Verdict.LIKELY, cwe=cwe, file=rel, line=at,
                    code=lines[at - 1].strip()[:200], why=f"The template prints '{m.group(1).strip()[:60]}' with {mark}, so any HTML stored in it runs as is.",
                    impact=impact, fix="Print it with normal escaping, or clean the HTML with a sanitiser before saving it.", engine="templates",
                ))
    return out
