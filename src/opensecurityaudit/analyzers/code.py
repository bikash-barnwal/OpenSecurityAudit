"""Checks on code that need no data flow: browser code, crypto, logins, logging, files, errors that open the door."""

from __future__ import annotations

import re

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .code_lines import JS, LOW, SIMPLE
from .common import Context, hit, line_at, search


def scan(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for rule, kinds, pattern, words, conf, unless in SIMPLE:
        skip = re.compile(unless, re.I) if unless else None
        for file in ctx.repo.own(*kinds):
            per_file = 0
            for number, m in search(file, pattern):
                row = file.lines[number - 1]
                if skip and skip.search(row) or _comment(row):
                    continue
                per_file += 1
                if per_file > 25:
                    ctx.gaps.append(f"{rule}: more than 25 places in {file.path}. The rest are not listed one by one.")
                    break
                out.append(hit(rule, file, number, words, conf=conf, end_line=line_at(file.text, min(m.end(), len(file.text)))))
    for file in ctx.repo.own(*JS):
        out += _post_message(file)
        out += _jwt_expiry(file)
        out += _websocket(file)
        out += _webhook(file)
        out += _fail_open(file)
        out += _zip_slip(file)
    for file in ctx.repo.own(".java", ".kt"):
        out += _java_random(file)
    for file in ctx.repo.own(".py"):
        out += _py_webhook(file)
        out += _py_expiry(file)
    out = _habits(out)
    out += _fail_open_py(ctx)
    out += _login_limit(ctx)
    out += _public_env(ctx)
    return out


def _habits(found: list[Raw]) -> list[Raw]:
    """A minor pattern that a project repeats everywhere is one finding with a count, not a hundred."""
    out: list[Raw] = []
    for rule in ("api.error-detail", "log.injection", "log.secret", "log.whole-request", "native.unsafe-block", "client.no-sri", "crypto.weak-hash"):
        rows = [r for r in found if r.rule == rule and (r.confidence is LOW or rule in ("native.unsafe-block", "client.no-sri"))]
        if len(rows) > 5:
            first = rows[0]
            first.what += f" The same pattern is in {len(rows)} places in {len({r.file for r in rows})} files. This is the first one."
            first.extra = {"places": [f"{r.file}:{r.line}" for r in rows[:200]]}
            drop = {id(r) for r in rows[1:]}
            found = [r for r in found if id(r) not in drop]
    out += found
    return out


def _comment(row: str) -> bool:
    return row.lstrip().startswith(("//", "#", "*", "/*", "<!--"))


def _block(file: File, line: int, size: int = 40) -> str:
    """The lines after a point, up to the matching end of the block."""
    out, depth = [], 0
    for row in file.lines[line - 1 : line - 1 + size]:
        out.append(row)
        depth += row.count("{") - row.count("}") + row.count("(") - row.count(")")
        if depth <= 0 and len(out) > 1:
            break
    return "\n".join(out)


def _post_message(file: File) -> list[Raw]:
    out = []
    for number, _ in search(file, r"addEventListener\(\s*['\"]message['\"]|\bonmessage\s*=\s*(?:async\s*)?(?:function|\()"):
        body = _block(file, number, 60)
        named = re.search(r"['\"]message['\"]\s*,\s*(?:this\.)?([\w$]+)\s*[,)]", file.lines[number - 1])
        if named:
            body += "\n".join(_block(file, n, 60) for n, _ in search(file, rf"(?:function\s+{re.escape(named.group(1))}\b|\b{re.escape(named.group(1))}\s*=)"))
        if re.search(r"\.origin\b|\.source\s*[!=]==?|isTrusted", body) or re.search(r"\b(?:self|worker|port\d?|ws|socket|channel|eventSource|es|bc|\w*Worker|parentPort)\.(?:addEventListener|onmessage)", file.lines[number - 1], re.I) or "importScripts" in (file.text or ""):
            continue
        out.append(hit("client.postmessage", file, number, "The handler never looks at event.origin.", conf=Confidence.MEDIUM, entry="A message from any window"))
    return out


def _jwt_expiry(file: File) -> list[Raw]:
    if "jsonwebtoken" not in file.text and "jwt." not in file.text:
        return []
    out = []
    for number, _ in search(file, r"\bjwt\.sign\("):
        call = _block(file, number, 12)
        options = re.search(r",\s*([A-Za-z_$][\w$]*)\s*(?:,\s*[\w$]+\s*)?\)", call)
        above = "\n".join(file.lines[max(0, number - 25) : number]) if options else ""
        if not re.search(r"expiresIn|\bexp\b", call) and not (options and re.search(rf"\b{re.escape(options.group(1))}\s*(?::[^=\n]+)?=\s*\{{[^}}]*\b(?:expiresIn|exp)\b", above)):
            out.append(hit("auth.jwt-no-expiry", file, number, "The token is signed without expiresIn or exp.", conf=Confidence.MEDIUM))
    return out


def _py_expiry(file: File) -> list[Raw]:
    out = []
    for number, _ in search(file, r"\bjwt\.encode\("):
        near = "\n".join(file.lines[max(0, number - 12) : number + 6])
        if not re.search(r"['\"]exp['\"]|\bexp\s*=|expires", near):
            out.append(hit("auth.jwt-no-expiry", file, number, "The token is signed and no 'exp' claim is set nearby.", conf=Confidence.MEDIUM))
    return out


def _websocket(file: File) -> list[Raw]:
    out = []
    for number, _ in search(file, r"new\s+(?:WebSocketServer|WebSocket\.Server|WSServer)\(|new\s+Server\([^)]*\{[^}]*cors\s*:\s*\{\s*origin\s*:\s*['\"]\*"):
        if not re.search(r"verifyClient|\borigin\b", file.text.replace("origin: '*'", "").replace('origin: "*"', "")):
            out.append(hit("api.ws-no-origin", file, number, "Neither verifyClient nor an origin check was found in this file.", conf=Confidence.MEDIUM))
    return out


def _webhook(file: File) -> list[Raw]:
    out = []
    for number, m in search(file, r"\.(?:post|all)\(\s*['\"`][^'\"`]*(?:webhook|/hooks?/)[^'\"`]*['\"`]"):
        body = _block(file, number, 90)
        if re.search(r"/(?:test|replay|:id|\{id\})\b|require\w*Auth|authenticate|isAdmin|requireRole", m.group(0) + body.split("=>")[0]):
            continue  # managing one's own webhooks, not receiving them
        if not re.search(r"signature|constructEvent|createHmac|timingSafeEqual|verify\w*\(|svix|x-hub|hmac|WebhookSecret|webhook_?secret", body, re.I) and body.count("\n") > 1:
            out.append(hit("api.webhook-unsigned", file, number, "The handler reads the event and no signature check was seen.", conf=Confidence.MEDIUM, route=m.group(0)[:120]))
    if re.search(r"(^|/)app/.*webhooks?/.*route\.(t|j)s$|pages/api/.*webhook", file.path) and not re.search(r"webhooks?(?:Endpoint|Subscription)?\.create\(|(?:target|callback|endpoint)_?url|getServerSession|requireAuth|await auth\(", file.text, re.I) and not re.search(r"signature|constructEvent|createHmac|timingSafeEqual|verify\w*\(|svix|hmac", file.text, re.I):
        number = next((n for n, _ in search(file, r"export\s+(?:async\s+)?function\s+POST|export\s+default")), 1)
        out.append(hit("api.webhook-unsigned", file, number, "The handler reads the event and no signature check was seen.", conf=Confidence.MEDIUM))
    return out


def _py_webhook(file: File) -> list[Raw]:
    out = []
    for number, _ in search(file, r"@\w+(?:\.\w+)*\.(?:post|route)\(\s*['\"][^'\"]*webhook"):
        body = "\n".join(file.lines[number - 1 : number + 45])
        if not re.search(r"signature|construct_event|hmac|compare_digest|verify|svix", body, re.I):
            out.append(hit("api.webhook-unsigned", file, number, "The handler reads the event and no signature check was seen.", conf=Confidence.MEDIUM))
    return out


JAVA_METHOD = re.compile(r"\s*(?:(?:public|private|protected|static|final|synchronized|fun|override)\s+)+[^=;]*\([^;]*$")


def _java_random(file: File) -> list[Raw]:
    """java.util.Random close to a login, a session or a token. Elsewhere it is fine."""
    out = []
    for number, _ in search(file, r"new\s+(?:java\.util\.)?Random\(|\bMath\.random\("):
        starts = [n for n, row in enumerate(file.lines) if JAVA_METHOD.match(row)]
        first, last = max((n for n in starts if n < number), default=0), min((n for n in starts if n >= number), default=len(file.lines))
        near = "\n".join(file.lines[max(first, number - 40) : min(last, number + 80)])
        if re.search(r"remember_?me|session_?id|\btoken|\botp\b|passw(?:or)?d|\bcookie|reset_?code|api_?key|\bcaptcha", near, re.I) and not re.search(r"(?i)token\w*\s*[:=]\s*[^;\n]{0,80}(?:new Random|Math\.random)", file.lines[number - 1]):
            out.append(hit("auth.weak-random", file, number, "This generator is predictable, and the code around it handles a login, a cookie or a token.", conf=Confidence.LOW))
    return out


CHECK_NAME = r"(?:is|has|can|check|verify|validate|authenticate|authorize|require|ensure)\w*(?:auth\w*|admin|permission|access|token|user|role|login|allowed|signature|owner|session)\w*"


def _fail_open(file: File) -> list[Raw]:
    out = []
    for number, m in search(file, rf"(?:function\s+|const\s+|async\s+)({CHECK_NAME})\s*(?:=\s*(?:async\s*)?)?\(", re.I):
        body = _block(file, number, 60)
        caught = re.search(r"catch\s*(?:\([^)]*\))?\s*\{((?:[^{}]|\{[^{}]*\}){0,600})\}", body)
        if caught and re.search(r"return\s+true\b|\bnext\(\s*\)|callback\(null,\s*true", caught.group(1)):
            at = number + body[: caught.start()].count("\n")
            out.append(hit("fail.open-auth", file, at, f"When {m.group(1)}() hits an error, it lets the caller through.", symbol=m.group(1)))
        elif caught and not caught.group(1).strip():
            at = number + body[: caught.start()].count("\n")
            out.append(hit("fail.swallowed", file, at, f"{m.group(1)}() ignores its errors.", conf=Confidence.LOW, symbol=m.group(1)))
    return out


def _fail_open_py(ctx: Context) -> list[Raw]:
    import ast

    out: list[Raw] = []
    if ctx.py is None:
        return out
    for module in ctx.py.modules.values():
        file = ctx.repo.files.get(module.path)
        if file is None or file.test:
            continue
        for name, func in module.funcs.items():
            short = name.rpartition(".")[2]
            if not re.fullmatch(CHECK_NAME, short.lstrip("_"), re.I):
                continue
            for node in ast.walk(func.node):
                if not isinstance(node, ast.ExceptHandler):
                    continue
                if any(isinstance(n, ast.Return) and isinstance(n.value, ast.Constant) and n.value.value is True for n in ast.walk(node)):
                    out.append(hit("fail.open-auth", file, node.lineno, f"When {short}() hits an error, it returns True.", symbol=name))
                elif len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    out.append(hit("fail.swallowed", file, node.lineno, f"{short}() ignores its errors.", conf=Confidence.LOW, symbol=name))
    return out


def _zip_slip(file: File) -> list[Raw]:
    """Archive entries whose own name is joined to a folder, in code that also writes files."""
    out = []
    for number, m in search(file, r"path\.(?:join|resolve)\([^)\n]*\b(entry\.(?:path|name|entryName|fileName)|header\.name|zipEntry\.\w+|file\.path)\b"):
        near = "\n".join(file.lines[max(0, number - 8) : number + 14])
        if re.search(r"unzip|yauzl|tar\b|adm-zip|zip|archive|extract", file.text, re.I) and re.search(r"write|pipe\(|mkdir", near) and not re.search(r"startsWith\(|path\.relative\(|basename\(", near):
            out.append(hit("file.zip-slip", file, number, f"The archive decides the path through {m.group(1)}, and nothing nearby keeps it inside the folder.", conf=Confidence.MEDIUM))
    return out


def _login_limit(ctx: Context) -> list[Raw]:
    logins = [r for r in ctx.routes if re.search(r"(^|[/:-])(log-?in|sign-?in|authenticate|token|password-?reset|forgot-?password|otp|verify-?code)$", r.path, re.I) and {"POST", "ANY"} & set(r.methods) and not ctx.repo.files[r.file].test]
    if not logins:
        return []
    limiter = re.compile(r"rate.?limit|throttl|slow-?down|brute|limiter|limit_req|captcha|turnstile|lockout|failed_?attempts|django.?axes|bucket4j|@upstash/ratelimit", re.I)
    for file in ctx.repo.files.values():
        if file.text and not file.copied and file.suffix not in (".md", ".lock") and file.name not in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml") and limiter.search(file.text):
            return []
    first = logins[0]
    return [hit("auth.no-login-limit", first.file, first.line, f"{first.label} checks a login, and nothing in the repository limits attempts.", repo=ctx.repo, conf=Confidence.LOW, route=first.label, symbol=first.symbol)]


def _public_env(ctx: Context) -> list[Raw]:
    out, seen = [], set()
    pattern = r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|OPENAI|ANTHROPIC|STRIPE_SK|ADMIN_KEY|ACCESS_TOKEN)[A-Z0-9_]*)\b"
    for file in ctx.repo.files.values():
        if file.text is None or file.copied or file.test or file.suffix in (".md", ".lock"):
            continue
        for number, m in search(file, pattern):
            if m.group(1) in seen or re.search(r"PUBLISHABLE|PUBLIC_KEY|SITE_KEY|ANON", m.group(1)):
                continue
            seen.add(m.group(1))
            out.append(hit("client.public-secret", file, number, f"{m.group(1)} has the prefix that makes the build copy it into the browser, and its name says it's a secret.", conf=Confidence.MEDIUM, key=m.group(1), entry="Anyone who opens the page's source"))
    return out
