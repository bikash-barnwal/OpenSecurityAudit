"""Secrets in files and in the Git history. The value itself never leaves this module: reports get a mask and a keyed fingerprint."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from ..core.models import Confidence, Raw, Severity, Validation
from ..core.prefilter import possible
from ..core.text import keyed
from ..discover.walk import File
from ..engines import secrets as base
from .common import Context, line_at

HIGH, MEDIUM, LOW = Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW
KEYS: list[tuple[str, str]] = [
    ("AWS access key", r"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b"), ("GitHub token", r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"), ("GitLab token", r"\b(gl(?:pat|dt|rt|ptt|soat)-[A-Za-z0-9_-]{20,})"),
    ("Slack token", r"\b(xox[abeoprs]-[A-Za-z0-9-]{20,}|xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{40,})"), ("Slack webhook", r"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})"), ("Discord webhook", r"(https://discord(?:app)?\.com/api/webhooks/\d{17,20}/[\w-]{60,})"),
    ("Stripe live key", r"\b([sr]k_live_[A-Za-z0-9]{20,})"), ("Stripe webhook secret", r"\b(whsec_[A-Za-z0-9+/=]{32,})"), ("OpenAI key", r"\b(sk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"),
    ("Anthropic key", r"\b(sk-ant-(?:api|admin|oat)\d\d-[A-Za-z0-9_-]{60,})"), ("Hugging Face token", r"\b(hf_[A-Za-z]{34})\b"), ("Groq key", r"\b(gsk_[A-Za-z0-9]{52})\b"), ("Google OAuth secret", r"\b(GOCSPX-[A-Za-z0-9_-]{28})"),
    ("Google service account key", r'"private_key_id"\s*:\s*"([a-f0-9]{40})"'), ("SendGrid key", r"\b(SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,})"), ("Twilio key", r"\b(SK[a-f0-9]{32})\b"), ("npm token", r"\b(npm_[A-Za-z0-9]{36})\b"), ("PyPI token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})"),
    ("Docker Hub token", r"\b(dckr_pat_[A-Za-z0-9_-]{27,})"), ("DigitalOcean token", r"\b(do[opr]_v1_[a-f0-9]{64})\b"), ("Shopify token", r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"), ("Supabase secret key", r"\b(sb_secret_[A-Za-z0-9_-]{22,}|sbp_[a-f0-9]{40})"),
    ("Telegram bot token", r"\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b"), ("Mailgun key", r"\b(key-[a-f0-9]{32})\b"), ("Linear key", r"\b(lin_api_[A-Za-z0-9]{40})\b"), ("Notion token", r"\b(ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43})\b"), ("Vault token", r"\b(hvs\.[A-Za-z0-9_-]{24,})"),
    ("Terraform Cloud token", r"\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,})"), ("age secret key", r"\b(AGE-SECRET-KEY-1[A-Z0-9]{58})\b"), ("Azure storage key", r"AccountKey=([A-Za-z0-9+/]{86}==)"), ("Razorpay live key", r"\b(rzp_live_[A-Za-z0-9]{14})\b"),
    ("Google API key", r"\b(AIza[A-Za-z0-9_-]{35})\b"),
]
PRIVATE = re.compile(r"-----BEGIN ((?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----\s*(?:\\n|\s)*([A-Za-z0-9+/=\\\s]{60,})")
SERVICE_JWT = re.compile(r"(?<![\w-])(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})")
CUT = re.compile(r"""(?<![\w-])(?:AKIA|ASIA|gh[pousr]_|github_pat_|gl(?:pat|dt|rt|ptt|soat)-|xox[a-z]-|[sr]k_live_|rzp_live_|whsec_|sk-(?:ant|proj|svcacct|admin)-|npm_|AIza|hf_|gsk_|GOCSPX-|pypi-AgEI|eyJ)[\w.+/=-]{6,}(?:$|(?=\s?\[cut\]|["']))""")  # the start of a key whose end was cut off
FLAG = re.compile(r"""((?<![\w-])--?[\w-]{0,40}(?:key|token|secret|passw(?:or)?d|credential)s?(?:["']\s?,\s?["']|=["']?|\s{1,3}["']?))([^\s"',$-][^\s"',]{3,})""", re.I)
BEARER = re.compile(r"\b((?:Bearer|Basic)\s{1,3})[\w.+/=~-]{12,}", re.I)
RX = [(name, re.compile(rx)) for name, rx in KEYS]
FAKE = re.compile(r"example|sample|placeholder|your[_-]?|dummy|fake|redacted|xxxx|\.\.\.|\*\*\*|1234567890|abcdefgh|test[_-]?key|(.)\1{7,}", re.I)
# `PASSWORD_PREFIX = "jdbc."` and `password="@DB_PASSWORD@"` hold no secret
LABEL = re.compile(r"[a-z0-9]_?(?:PREFIX|SUFFIX|FILE|FILENAME|PATH|HEADER|PARAM|FIELD|COLUMN|Prefix|Suffix|File|FileName|Path|Header|Param|Field|Column)[\"']?\s*(?::\s*\w+\s*)?[:=]\s*[\"'`]?$", re.I)
FILLED_LATER = re.compile(r"^@[\w.-]+@$|^(?:classpath|file):")
SAMPLE = re.compile(r"\.(example|sample|template|dist|tpl)$|(^|[./])(example|sample)", re.I)


@dataclass(slots=True)
class Secret:
    kind: str
    rule: str
    line: int
    value: str
    what: str
    confidence: Confidence = HIGH
    severity: Severity | None = None
    dropped: str = ""


def exact(text: str) -> Iterator[Secret]:
    """Values whose shape belongs to one vendor."""
    for kind, rx in RX:
        if not possible(rx.pattern, rx.flags, text, ""):  # none of them ignores case
            continue
        for m in rx.finditer(text):
            value = m.group(1)
            if FAKE.search(value) or base.entropy(value) < 3:
                continue
            if kind == "Google API key":  # Firebase web keys are public by design; the restriction matters
                yield Secret(kind, "secret.key", line_at(text, m.start(1)), value, "The text has the exact shape of a Google API key. Keys for web pages are public by design, so check which APIs it may call.", MEDIUM, Severity.MEDIUM)
                continue
            yield Secret(kind, "secret.key", line_at(text, m.start(1)), value, f"The text has the exact shape of a {kind}.")
    for m in PRIVATE.finditer(text):
        body = re.sub(r"\\n|\s", "", m.group(2))
        if len(set(body)) > 15 and not re.match(r"(MII)?(.)\2{10}", body):
            locked = m.group(1).startswith("ENCRYPTED")
            yield Secret("Private key", "secret.private-key", line_at(text, m.start()), body[:200], f"A {m.group(1).lower()} block is stored here{', protected by a password' if locked else ''}.", severity=Severity.MEDIUM if locked else None)
    for m in SERVICE_JWT.finditer(text):
        if _payload(m.group(1), "service_role"):
            yield Secret("Supabase service role key", "secret.key", line_at(text, m.start()), m.group(1), "This token carries the service_role claim, which skips every row policy.")


def _payload(token: str, word: str) -> bool:
    import base64

    part = token.split(".")[1]
    try:
        return word.encode() in base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except ValueError:
        return False


def in_file(path: str, text: str) -> list[Secret]:
    shapes = {(s.line, s.value): s for s in exact(base.short_lines(text, 200_000))}  # these patterns are quick on long lines
    lines = {s.line for s in shapes.values()}
    return [*shapes.values(), *(s for s in _named(path, base.short_lines(text)) if s.line not in lines)]


def _named(path: str, text: str) -> Iterator[Secret]:
    from pathlib import Path

    for item in base._scan_text(path, text, Path(path)):
        raw = text.split("\n")[item.line - 1] if item.line <= text.count("\n") + 1 else ""
        value = _value(raw)
        rule = "secret.database" if "database" in item.title.lower() else "auth.fixed-key" if item.cwe == "CWE-321" and "Private" not in item.title else "secret.private-key" if "Private" in item.title else "secret.named"
        if not value or rule == "secret.private-key" or item.severity.value == "critical":
            continue  # exact shapes are handled above, with fewer false alarms
        if LABEL.search(raw.partition(value)[0]) or FILLED_LATER.search(value):
            continue
        yield Secret(item.title, rule, item.line, value, item.why, HIGH if rule == "secret.database" else MEDIUM, dropped=item.why if item.verdict.value == "dropped" else "")


def _value(row: str) -> str:
    if m := base.URL_LOGIN.search(row):
        return m.group(1)
    if m := base.NAMED.search(row):
        return m.group(2)
    if m := base.ENV_LINE.search(row):
        return m.group(2)
    return ""


def scan(ctx: Context, key: bytes) -> list[Raw]:
    out: list[Raw] = []
    for file in ctx.repo.files.values():
        if file.text is None or file.name in base.SKIP_NAMES or file.name.endswith(".map"):
            continue
        found = list(exact(base.short_lines(file.text, 20_000))) if file.copied else in_file(file.path, file.text)
        out += [_raw(file, s, key) for s in found]
    return out


DEMO_LOGIN = re.compile(r"(?:demo|test|example|admin|agent|user|dispatcher)[\w.+-]*@[\w.-]+\.(?:test|example|local|demo|invalid)\b|@(?:example|test|demo)\.", re.I)


def _raw(file: File, s: Secret, key: bytes) -> Raw:
    row = file.lines[s.line - 1] if s.line <= len(file.lines) else ""
    if s.rule == "secret.named" and not s.dropped and DEMO_LOGIN.search("\n".join(file.lines[max(0, s.line - 3) : s.line + 2])):
        s.dropped = "It stands next to a demo mail address, so it looks like a sample login. Check that the account doesn't exist in production."
    where = ""
    severity, confidence, dropped = s.severity, s.confidence, s.dropped
    if s.rule in ("auth.fixed-key", "secret.named") and _names_itself(row, s.value):
        severity, confidence, where = Severity.LOW, LOW, " The value repeats the words of its own name, so it may be the name of a setting and not the key."
    if file.test or SAMPLE.search(file.name):
        where = " The file looks like a test, an example or documentation."
        if s.rule in ("secret.named", "auth.fixed-key", "secret.database"):
            dropped = dropped or "The value is in a test, example or documentation file."
        severity, confidence = Severity.LOW if s.rule == "secret.private-key" else Severity.MEDIUM, MEDIUM
    elif re.match(r"\.env", file.name):
        where = " Environment files belong outside the repository."
    return Raw(
        rule=s.rule, file=file.path, line=s.line, code=mask(row, s.value), what=s.what + where, key="secret:" + keyed(key, s.value)[:32], severity=severity, confidence=confidence,
        validation=Validation.STRONG if confidence is HIGH else Validation.POTENTIAL, engine="OpenSecurityAudit secrets", engine_rule=s.kind, extra={"kind": s.kind, "length": len(s.value), "secret_file": True}, dropped=dropped,
    )


def _names_itself(row: str, value: str) -> bool:
    """`SIGNING_SECRET_KEY = "signing_secret"` is a label. `SECRET = "secret"` stays a weak key."""
    said = {w.lower() for w in re.findall(r"[A-Za-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", value))}
    named = {w.lower() for w in re.findall(r"[A-Za-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", row.partition(value)[0]))}
    return len(said) > 1 and bool(re.fullmatch(r"[A-Za-z]+(?:[_.:-][A-Za-z]+)*", value)) and said <= named


def history(rows: list[tuple[str, str, Secret]], current: set[str], key: bytes) -> list[Raw]:
    """Secrets that are in old commits and no longer in the files."""
    out: dict[str, Raw] = {}
    for commit, path, s in rows:
        mark = "secret:" + keyed(key, s.value)[:32]
        if mark in current or mark in out or s.dropped:
            continue
        severity = Severity.CRITICAL if s.rule in ("secret.key", "secret.private-key") and s.confidence is HIGH else None
        out[mark] = Raw(rule="secret.history", file=path, line=s.line, code=f"commit {commit}", what=f"{s.kind} in commit {commit}. It is no longer in the current files.", key=mark, severity=severity, confidence=s.confidence, engine="OpenSecurityAudit secrets", engine_rule=s.kind, extra={"kind": s.kind, "commit": commit, "secret_file": True})
    return list(out.values())


def look(path: str, text: str) -> list[Secret]:
    """For old commits: exact shapes and database logins, which are clear without the rest of the project."""
    if re.search(r"(^|/)(tests?|spec|fixtures|examples?|docs?)/", path) or SAMPLE.search(path):
        return [s for s in exact(base.short_lines(text)) if s.rule == "secret.key"]
    return [s for s in in_file(path, text) if s.rule in ("secret.key", "secret.private-key", "secret.database") and not s.dropped or s.rule == "secret.named" and re.search(r"(^|/)\.env", path) and not SAMPLE.search(path)]


def mask(row: str, value: str) -> str:
    row = row.strip()
    if value and value in row:
        start = max(0, row.index(value) - 100)
        row = row[start:].replace(value, f"[secret, {len(value)} characters]")
    return redact(row[:4000])[:240]


def redact(text: str) -> str:
    """Blanks everything that has the shape of a secret, whoever found it. Used on all text that goes into a report."""
    for _, rx in RX:
        text = rx.sub(lambda m: m.group(0).replace(m.group(1), "[secret]"), text)
    text = SERVICE_JWT.sub("[token]", text)
    text = CUT.sub("[secret]", text)
    text = FLAG.sub(lambda m: m.group(0) if base.PLACEHOLDER.search(m.group(2)) else f"{m.group(1)}[secret]", text)
    text = BEARER.sub(r"\1[secret]", text)
    text = re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----)[\s\S]*", r"\1 [secret]", text)
    for rx, group in ((base.URL_LOGIN, 1), (base.NAMED, 2), (base.ENV_LINE, 2)):
        text = rx.sub(lambda m, g=group: m.group(0) if m.group(g).startswith("[secret") or base.PLACEHOLDER.search(m.group(g)) else m.group(0).replace(m.group(g), "[secret]"), text)
    return text
