"""Weak spots around logins: fallback keys, codes that can be guessed, tokens that are read and not checked, cheap password hashes."""

from __future__ import annotations

import re

from ..core.models import Confidence, Raw, Severity
from ..discover.walk import File
from .code import JS, _comment
from .common import Context, hit, search
from .credentials import mask

LOW, MEDIUM, HIGH = Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH
NAME = r"(\w{0,60}(?:SECRET|PASSWORD|PASSPHRASE|TOKEN|SALT|KEY)\w{0,40})"
TEXT = r"(['\"`])([^'\"`$\n]{1,200})"
# Each way to say "read this setting, and use that text when it is missing". Groups: name, quote, value.
FALLBACKS: list[tuple[tuple[str, ...], str]] = [
    (JS, rf"process\.env(?:\.|\[['\"]){NAME}(?:['\"]\])?!?\s*(?:\|\||\?\?)\s*{TEXT}\2"),
    (JS, rf"\b(?:config|configService|cfg|env|conf)\w*\.get(?:OrThrow)?(?:<[^>\n]{{1,60}}>)?\(\s*['\"](?:[\w.]{{1,60}}\.)?{NAME}['\"]\s*,\s*{TEXT}\2"),
    ((".rb",), rf"ENV\.fetch\(\s*['\"]{NAME}['\"]\s*,\s*{TEXT}\2"),
    ((".php",), rf"\benv\(\s*['\"]{NAME}['\"]\s*,\s*{TEXT}\2"),
    ((".java", ".kt", ".properties", ".yml", ".yaml"), rf"\$\{{(?:[\w.-]{{1,60}}[._-])?{NAME}:-?()([^?}}$\n][^}}$\n]{{2,200}})\}}"),
]
NOT_SECRET = re.compile(r"PUBLISH|PUBLIC|SITE_?KEY|KEY_?ID|_URL|_URI|_PATH|_FILE|_NAME|EXPIR|TTL|LENGTH|_AGE|HEADER|PREFIX|ISSUER|AUDIENCE|MAX_|LIMIT|KEYBOARD|TOKENS|KEYWORD|_ID$|KEY-?STORE$", re.I)
SIGNS = re.compile(r"SECRET|SIGN|JWT|SESSION|COOKIE|ENCRYPT|CIPHER|HMAC|STATE|SALT|MASTER", re.I)
NOTHING = re.compile(r"^(?:|none|null|undefined|false|true|\d{1,5}|https?://.*|/.*)$", re.I)
SETTINGS = (".yml", ".yaml", ".properties")
STOPS = re.compile(r"NODE_ENV\s*[!=]==?\s*['\"]production|isProd(?:uction)?\b")
IN_CALL = [  # keys written straight into the call that signs
    r"\b(?:session|cookieSession|expressSession|expressjwt|expressJwt|fastifyJwt|fastifySession|JwtModule\.register|jwt|new\s+JwtStrategy|super)\s*\(\s*\{[^{}]{0,400}?\b(?:secret|secretOrKey|keys)\s*:\s*\[?\s*(['\"])([^'\"\n]{1,200})\1",
    r"\b(?:jwt|jsonwebtoken|JWT)\.(?:sign|verify)\((?:[^;\n]|\n(?!\s*\n)){1,200}?,\s*(['\"])([^'\"\n]{1,200})\1\s*[,)]",
    r"\bcookieParser\(\s*(['\"])([^'\"\n]{1,200})\1",
]
CODE_WORD = re.compile(r"verif|reset|\botp|one.?time|\bmfa|2fa|two.?factor|log-?in|sign-?in|passw|invit|\bpin\b|recover|kiosk|unlock|challenge|access.?code|expires", re.I)
SIGNATURE = re.compile(r"createHmac|createVerify|timingSafeEqual|jwtVerify|\.verify\w*\(|crypto\.subtle|verifyIdToken|constructEvent|skipSignature")
IN_BROWSER = re.compile(r"(^|/)(components?|pages(?!/api)|views|client|frontend|public|hooks|stores?|contexts?|web/src|src/app(?!/api))/", re.I)


def scan(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for kinds, pattern in FALLBACKS:
        for file in ctx.repo.own(*kinds):
            found = [x for number, m in search(file, pattern, re.I if ".yml" in kinds else 0) for x in _fallback(file, number, m.group(1), m.group(3))]
            out += _joined(file, found) if file.suffix in SETTINGS else found
    for file in ctx.repo.own(*JS):
        out += _in_call(file) + _codes(file) + _unchecked(file)
    for file in ctx.repo.own(*JS, ".py", ".java", ".kt", ".rb", ".php"):
        out += _cheap_hash(file)
    return out


def _fallback(file: File, number: int, name: str, value: str) -> list[Raw]:
    row = file.lines[number - 1]
    if NOT_SECRET.search(name) or NOTHING.match(value) or _comment(row):
        return []
    signs = bool(SIGNS.search(name))
    guarded = bool(STOPS.search(file.text or "")) and bool(re.search(r"\bthrow\b|process\.exit", file.text or ""))
    what = f"When {name} isn't set, the program uses the value that is written here and says nothing. Everyone who can read the code knows it."
    if guarded:
        what += " The file also treats production in its own way, so check whether the start fails there without the setting."
    return [hit("auth.fixed-key" if signs else "secret.named", file, number, what, code=mask(row, value), conf=LOW if guarded else MEDIUM, severity=None if signs and not guarded else Severity.MEDIUM, key=f"fallback:{name}")]


def _joined(file: File, found: list[Raw]) -> list[Raw]:
    """A settings file often has ten such lines. They are one habit with one fix, so they become one finding."""
    if len(found) < 2:
        return found
    first = next((f for f in found if f.rule == "auth.fixed-key"), found[0])
    first.what += f" This file has {len(found)} such settings, in lines {', '.join(str(f.line) for f in found[:20])}."
    first.extra = {"places": [f"{f.file}:{f.line}" for f in found[:200]]}
    return [first]


def _in_call(file: File) -> list[Raw]:
    out = []
    for pattern in IN_CALL:
        for number, m in search(file, pattern):
            value = m.group(2)
            line = number + m.group(0).rstrip(",) ").count("\n")
            row = file.lines[line - 1] if line <= len(file.lines) else ""
            if value in row and not NOTHING.match(value) and not _comment(row):
                out.append(hit("auth.fixed-key", file, line, "The key that signs the login is written into this call.", code=mask(row, value), conf=HIGH, key="in-call"))
    return out


def _codes(file: File) -> list[Raw]:
    out = []
    for number, m in search(file, r"\b(\w*(?:[cC]ode|[pP]in|[oO]tp|OTP|[pP]asscode|[lL]ink|[tT]icket|[iI]d))\s*(?::\s*string\s*)?[:=]\s*[^;\n]{0,80}Math\.random\("):
        near = "\n".join(file.lines[max(0, number - 12) : number + 12])
        plain = re.fullmatch(r"\w*[iI]d", m.group(1)) and not re.search(r"session", m.group(1), re.I)
        if plain or _comment(file.lines[number - 1]) or not CODE_WORD.search(near + " " + file.path):
            continue
        out.append(hit("auth.weak-random", file, number, f"'{m.group(1)}' comes from Math.random(), which can be predicted. The code around it handles a login, a reset or a check.", conf=MEDIUM))
    return out


def _unchecked(file: File) -> list[Raw]:
    """A token is only worth something once its signature was checked. Browser code may read its own token."""
    if IN_BROWSER.search(file.path) or "'use client'" in (file.text or "")[:200] or '"use client"' in (file.text or "")[:200]:
        return []
    out = []
    for number, m in search(file, r"\b(?:jwt|JWT|jsonwebtoken|jose|jwtService|\w*Jwt)\.decode\(|\bjwtDecode\(|\bdecodeJwt\(|JSON\.parse\(\s*(?:Buffer\.from\(|atob\(|\w*(?:b64|base64|Base64)\w*\()[^;\n]{0,120}(?:\[1\]|payload|claims|body)"):
        if _comment(file.lines[number - 1]):
            continue
        near = "\n".join(file.lines[max(0, number - 25) : number + 25])
        by_hand = m.group(0).startswith("JSON")
        if SIGNATURE.search(near) or by_hand and not re.search(r"split\(\s*['\"]\.['\"]\s*\)", near) or re.search(r"complete\s*:\s*true|\.header\b|\bkid\b", near):
            continue
        out.append(hit("auth.jwt-unverified", file, number, "The content of the token is used here, and no signature check was seen near it. Reading a token doesn't prove who wrote it.", conf=MEDIUM, severity=Severity.HIGH))
    return out


CHEAP: list[tuple[tuple[str, ...], str, int]] = [  # file kinds, pattern with the cost in a group, smallest cost that is fine
    (JS, r"\bbcrypt\w*\.(?:hash|hashSync|genSalt|genSaltSync)\((?:[^,()\n]{1,80},)?\s*(?:[\w.?]{1,60}\s*(?:\|\||\?\?)\s*)?(\d{1,2})\s*[,)]", 10),
    (JS, r"\bpbkdf2(?:Sync)?\([^,\n]{1,80},[^,\n]{1,80},\s*(\d{1,6})\s*,", 100_000),
    ((".py",), r"\bbcrypt\.gensalt\(\s*(?:rounds\s*=\s*)?(\d{1,2})\s*[,)]", 10),
    ((".py",), r"\bpbkdf2_hmac\([^,\n]{1,60},[^,\n]{1,80},[^,\n]{1,80},\s*(?:iterations\s*=\s*)?(\d{1,6})\s*[,)]", 100_000),
    ((".java", ".kt"), r"new\s+BCryptPasswordEncoder\(\s*(\d{1,2})\s*[,)]", 10),
    ((".rb",), r"BCrypt::Password\.create\([^)\n]{1,80}cost:\s*(\d{1,2})", 10),
    ((".php",), r"password_hash\([^;\n]{1,120}['\"]cost['\"]\s*=>\s*(\d{1,2})", 10),
]


def _cheap_hash(file: File) -> list[Raw]:
    out = []
    for kinds, pattern, enough in CHEAP:
        if file.suffix not in kinds:
            continue
        for number, m in search(file, pattern):
            if int(m.group(1)) < enough and not _comment(file.lines[number - 1]):
                out.append(hit("auth.weak-cost", file, number, f"The cost of this hash is {int(m.group(1)):,}. From {enough:,} on, guessing gets slow enough.", conf=MEDIUM))
    return out
