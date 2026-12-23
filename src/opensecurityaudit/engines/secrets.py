"""Finds secrets in any text file: known key formats first, then named values with enough randomness."""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

from ..core.prefilter import possible
from .models import Category, Finding, Severity, Verdict

# Vendor formats are specific enough that a match is a real key shape.
FORMATS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key", re.compile(r"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b")),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("GitLab token", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b")),
    ("Slack token", re.compile(r"\b(xox[abpors]-[A-Za-z0-9-]{20,})\b")),
    ("Stripe live key", re.compile(r"\b([sr]k_live_[A-Za-z0-9]{20,})\b")),
    ("Google API key", re.compile(r"\b(AIza[A-Za-z0-9_-]{35})\b")),
    ("OpenAI or Anthropic key", re.compile(r"\b(sk-(?:ant-|proj-)[A-Za-z0-9_-]{30,})")),
    ("SendGrid key", re.compile(r"\b(SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,})")),
    ("npm token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("Private key", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----)\s*\\?n?[A-Za-z0-9+/=\\\s]{60,}")),
]
URL_LOGIN = re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)(?:\+\w{1,20})?://[^\s:/@'\"<>{}$]{1,100}:([^\s@'\"<>{}$]{3,200})@([^\s/'\":]{1,200})")
NAMED = re.compile(r"""(?ix)["']?\b([\w-]{0,40}(?:secret|passw(?:or)?d|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token)[\w-]{0,40})["']?\s{0,20}[:=]\s{0,20}["']([^"'\s]{5,120})["']""")
ENV_LINE = re.compile(r"(?im)^[ \t]*(?:-\s+)?(?:export\s+)?([A-Z0-9_]{0,60}(?:SECRET|PASSWORD|API_KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN)[A-Z0-9_]{0,60})\s{0,20}=\s{0,20}([^\s#'\"]{6,200})\s*$")
VENDORED = re.compile(r"(jquery|bootstrap|\.min\.|\.bundle\.|/vendor/|/lib(s|raries)?/)", re.I)
PLACEHOLDER = re.compile(
    r"(example|sample|placeholder|your[_-]|<|>|\{|\}|\$\(|\$\w|%\(|xxx|\*\*\*|\.\.\.|dummy|fake|redacted|todo|insert|replace|n/a|none$|null$|undefined|process\.env|os\.environ|getenv|^\w+\(\)|optional|required|invalid|incorrect)",
    re.I,
)
LOCAL_HOST = re.compile(r"^(localhost|127\.|0\.0\.0\.0|\[?::1|[\w-]+$)", re.I)  # a bare name is a container on the same machine
DEMO_VALUE = re.compile(r"^(demo|test|admin|user|passw(or|0r)d|secret|welcome|change-?me)[\w-]*[!@#$]*$", re.I)
SIGNING = re.compile(r"^(secret|.*(jwt|session|cookie|app|token|signing)[_-]?secret.*|secret[_-]?key)$", re.I)
WORDY = re.compile(r"^[A-Za-z]+([ _.-][A-Za-z]+)*$")
CODE_LIKE = re.compile(r"^(?:workspace|catalog|npm|file|link|portal|patch|git\+\w+|github):|^[\^~<>=v]{0,2}\d+(\.[\dx*]+)+([-+][\w.]+)?$|^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+(\(.*)?$|^/|^https?://|^\w+://")
TRANSLATIONS = re.compile(r"(^|/)(i18n|l10n|locales?|lang|languages?|translations?|messages)(/|\.)", re.I)
SKIP_NAMES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Cargo.lock", "go.sum")
CODE_SUFFIXES = {".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".vue", ".java", ".go", ".rb", ".php", ".cs", ".kt", ".scala", ".sh"}
CONFIG_SUFFIXES = {".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml", ".tf", ""}
MAX_BYTES = 1_000_000


def entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values()) if text else 0.0


def is_real_secret(value: str, named: bool, signing: bool = False) -> bool:
    """A value that somebody would use as a secret, not a label, a path or a placeholder."""
    if signing:  # any fixed signing key is a flaw, however weak it looks
        return 0 < len(value) <= 400 and not PLACEHOLDER.search(value)
    if len(value) < 4 or len(value) > 400 or PLACEHOLDER.search(value) or CODE_LIKE.match(value) or " " in value.strip():
        return False
    if len(set(value)) < 3:
        return False
    if not named:
        return entropy(value) >= 3.5 and not WORDY.match(value)
    return value.lower() not in ("password", "passwd", "secret", "token", "string", "text", "hidden", "basic", "bearer", "true", "false", "default", "guest", "anonymous")


def scan(root: Path, files: list[Path]) -> list[Finding]:
    out: list[Finding] = []
    for path in files:
        if path.name in SKIP_NAMES or path.stat().st_size > MAX_BYTES or path.name.endswith((".min.js", ".map")):
            continue
        try:
            text = path.read_text("utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        out.extend(_scan_text(path.relative_to(root).as_posix(), text, path))
    return out


def short_lines(text: str, limit: int = 2000) -> str:
    """Cuts very long lines, so that no pattern can be made to run for minutes on one hostile line."""
    if len(text) <= limit:
        return text
    return "\n".join(line[:limit] for line in text.split("\n"))


def _prose_lines(text: str) -> set[int]:
    """Lines inside Python docstrings and comments."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    out = {i for i, line in enumerate(text.splitlines(), 1) if line.lstrip().startswith("#")}
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            out |= set(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    return out


def redact(text: str) -> str:
    """Blanks anything that may be a secret. Errs on the side of hiding too much."""
    text = short_lines(text)
    for _, pattern in FORMATS:
        text = pattern.sub("***", text)
    for pattern, group in ((URL_LOGIN, 1), (NAMED, 2), (ENV_LINE, 2)):
        text = pattern.sub(lambda m, g=group: m.group(0).replace(m.group(g), "***"), text)
    return text


def _all(pattern: re.Pattern[str], text: str, folded: str) -> Iterator[re.Match[str]]:
    return pattern.finditer(text) if possible(pattern.pattern, pattern.flags, text, folded) else iter(())


def _scan_text(rel: str, text: str, path: Path) -> list[Finding]:
    text = short_lines(text)
    found: list[Finding] = []
    taken: set[int] = set()

    def add(kind: str, start: int, secret: str, why: str, sev: Severity, verdict: Verdict = Verdict.CONFIRMED) -> None:
        line = text.count("\n", 0, start) + 1
        if line in taken:
            return
        taken.add(line)
        raw = text.splitlines()[line - 1].strip()[:200]
        found.append(Finding(
            rule="secret-" + kind.lower().replace(" ", "-"), title=f"{kind} in the repository", category=Category.SECRET, severity=sev,
            verdict=verdict, cwe="CWE-798", file=rel, line=line, code=raw.replace(secret, secret[:3] + "***"), why=why,
            impact="Anyone who can read the repository, or its history, can use it.",
            fix="Revoke it now, issue a new one, and load it from the environment or a secret manager.", engine="secrets",
        ))

    folded = text.casefold()
    for kind, pattern in FORMATS:
        for m in _all(pattern, text, folded):
            if not PLACEHOLDER.search(m.group(1)):
                add(kind, m.start(), m.group(1), f"The text matches the exact format of a {kind}.", Severity.CRITICAL)
                if kind == "Private key":
                    found[-1].cwe = "CWE-321"
    name = path.name.lower()
    sample = bool(re.search(r"\.(example|sample|template|dist)$|^(example|sample)", name))
    prose = _prose_lines(text) if path.suffix == ".py" else set()
    for m in _all(URL_LOGIN, text, folded):
        if PLACEHOLDER.search(m.group(0)) or m.group(1).lower() in ("password", "pass") or "[" in m.group(0) or text.count("\n", 0, m.start()) + 1 in prose:
            continue
        if sample or LOCAL_HOST.match(m.group(2)):
            add("database password", m.start(), m.group(1), "The address points at a local or example database, so the password guards nothing.", Severity.LOW, Verdict.DROPPED)
        else:
            add("database password", m.start(), m.group(1), "A database address contains its password.", Severity.HIGH)
    is_env = name.startswith(".env") and not sample
    if is_env or path.suffix.lower() in (".yml", ".yaml"):
        for m in _all(ENV_LINE, text, folded):
            if is_real_secret(m.group(2), named=True):
                add("Secret", m.start(1), m.group(2), f"'{m.group(1)}' has a value in a committed settings file.", Severity.HIGH)
    if path.suffix.lower() in CODE_SUFFIXES | CONFIG_SUFFIXES and path.suffix != ".py" and not VENDORED.search(rel) and not TRANSLATIONS.search(rel):
        strict = path.suffix.lower() in CODE_SUFFIXES
        for m in _all(NAMED, text, folded):
            value = m.group(2)
            line_start = text.rfind("\n", 0, m.start()) + 1
            if not value.isascii() or text[line_start : m.start()].lstrip().startswith(("#", "//")):
                continue
            if re.search(r"(name|field|url|path|label|type|placeholder|hint|error|message|regex|param|header|text|title|i18n)$", m.group(1), re.I):
                continue
            if strict and DEMO_VALUE.match(value):
                add("Secret", m.start(1), value, "The value is a demo login shown in the page.", Severity.LOW, Verdict.DROPPED)
            elif is_real_secret(value, named=True) and (not WORDY.match(value) or re.search(r"secret|private", m.group(1), re.I) and strict and len(value) > 7):
                add("Secret", m.start(1), value, f"'{m.group(1)}' is set to a fixed value.", Severity.HIGH)
                if SIGNING.search(m.group(1)):
                    found[-1].cwe = "CWE-321"
    return found
