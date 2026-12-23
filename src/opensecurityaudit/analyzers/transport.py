"""How secrets travel and are kept: cookie flags, keys sent without TLS, encryption that doesn't notice changes."""

from __future__ import annotations

import re

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .code import _block, _comment
from .code_lines import JS
from .common import Context, hit, search

MEDIUM = Confidence.MEDIUM
LOGIN_NAME = r"[\w.-]*(?:token|sess|auth|jwt|sid|trust|passcode|login)[\w.-]*"
SETTINGS = (".yml", ".yaml", ".properties")
# Machines without a dot in the name, such as http://api:8080, are neighbours in one container network.
NEAR = r"(?!localhost|127\.|0\.0\.0\.0|\[::1|10\.|192\.168\.|host\.docker|[\w-]+(?::\d+)?[/?])"
SECRET_FIELD = r"(?:api_?key|apikey|access_?token|auth_?token|token|secret|passw(?:or)?d|client_secret)"
CBC = [  # file kinds, decryption in CBC mode, a check that the text wasn't changed
    (JS, r"createDecipheriv\(\s*['\"`]aes-?\d{3}-cbc", r"createHmac|timingSafeEqual|createVerify"),
    ((".py",), r"\bmodes\.CBC\(|\bAES\.MODE_CBC\b", r"\bhmac\b|\bHMAC\b|\bFernet\b"),
    ((".java", ".kt"), r"Cipher\.getInstance\(\s*\"AES/CBC", r"Mac\.getInstance|Signature\.getInstance"),
]


def scan(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for file in ctx.repo.own(*JS):
        out += _set_by_call(file)
    for file in ctx.repo.own(*JS, ".py", ".php", ".java", ".kt", ".rb", ".go"):
        out += _set_by_text(file) + _plain_http(file)
    for file in ctx.repo.own(*SETTINGS):
        out += _set_by_settings(file)
    for kinds, pattern, checked in CBC:
        for file in ctx.repo.own(*kinds):
            out += _no_integrity(file, pattern, checked)
    return out


def _flags(file: File, number: int, name: str, http_only: bool, secure: bool) -> list[Raw]:
    out = []
    for fine, flag, rule, words in ((http_only, "httpOnly", "auth.cookie-httponly", "HttpOnly isn't set."), (secure, "secure", "auth.cookie-secure", "Secure isn't set.")):
        if not fine:
            out.append(hit(rule, file, number, f"Cookie '{name}' looks like a login cookie. {words}", conf=MEDIUM, key=flag))
    return out


def _set_by_call(file: File) -> list[Raw]:
    out = []
    for number, m in search(file, rf"\b(?:res|response|reply|cookies\(\)|cookieStore)\.(?:cookie|setCookie|set)\(\s*(?:['\"]({LOGIN_NAME})['\"]|['\"]([\w.-]+)['\"]\s*,\s*{LOGIN_NAME}\s*,)", re.I):
        call = _block(file, number, 12)
        if re.search(r"maxAge\s*:\s*0|expires\s*:\s*new Date\(0|\.\.\.\w*(?:cookie|options)|,\s*\w*(?:[oO]ptions|[oO]pts|COOKIE\w*)\s*\)|,\s*['\"]{2}", call):
            continue
        out += _flags(file, number, m.group(1) or m.group(2), *(bool(re.search(rf"\b{flag}\b\s*(?::\s*(?!false)|[,}}])", call)) for flag in ("httpOnly", "secure")))
    return out


def _set_by_text(file: File) -> list[Raw]:
    """`Set-Cookie` written by hand: `sid=${id}; Path=/`. An empty value or Max-Age=0 removes a cookie."""
    out = []
    for number, m in search(file, rf"(['\"`])({LOGIN_NAME})=(?:\$\{{[^}}\n]{{1,80}}\}}|\{{[^}}\n]{{1,80}}\}}|%s|['\"]\s*\+[^;\n]{{1,80}}\+\s*['\"])([^'\"`\n]*;\s*(?:Path|Max-Age|HttpOnly|Secure|SameSite|Expires|Domain)\b[^'\"`\n]*)", re.I):
        flags = m.group(3).lower()
        if re.search(r"max-age=0\b", flags) or "${" in flags and re.search(r"\$\{\w*(?:flag|attr|opt|secure)", flags) or _comment(file.lines[number - 1]):
            continue
        out += _flags(file, number, m.group(2), "httponly" in flags, "secure" in flags)
    return out


def _set_by_settings(file: File) -> list[Raw]:
    out = []
    for number, m in search(file, r"\b(http-?only|secure)\s*[:=]\s*(?:false\b|\$\{\w{1,60}:false\})", re.I):
        near = "\n".join(file.lines[max(0, number - 5) : number])
        if "cookie" not in near.lower() or _comment(file.lines[number - 1]):
            continue
        only = m.group(1).lower() != "secure"
        out.append(hit("auth.cookie-httponly" if only else "auth.cookie-secure", file, number, f"This setting switches {'HttpOnly' if only else 'Secure'} off for the login cookie{', unless the environment says otherwise' if '${' in m.group(0) else ''}.", conf=MEDIUM))
    return out


def _plain_http(file: File) -> list[Raw]:
    out = []
    for number, m in search(file, rf"['\"`]http://{NEAR}[^'\"`\s]{{3,200}}?[?&]{SECRET_FIELD}=(?:\$?\{{|%s|['\"]\s*[+.])", re.I):
        if not _comment(file.lines[number - 1]):
            out.append(hit("crypto.plain-http", file, number, "A key or password is part of an address that starts with http://. It crosses the network as readable text and ends up in logs.", conf=MEDIUM))
    return out


def _no_integrity(file: File, pattern: str, checked: str) -> list[Raw]:
    text = file.text or ""
    if re.search(checked, text) or not re.search("decrypt|createDecipher", text, re.I):
        return []
    for number, _ in search(file, pattern):
        if not _comment(file.lines[number - 1]):
            return [hit("crypto.no-integrity", file, number, "This file decrypts data in CBC mode, and no check was seen that the data is unchanged. If callers can tell a padding error from another error, they can read the data step by step.", conf=MEDIUM)]
    return []
