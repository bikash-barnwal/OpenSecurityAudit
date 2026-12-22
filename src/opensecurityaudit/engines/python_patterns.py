"""Python checks that need no data flow: unsafe settings, weak crypto, hard-coded secrets, missing login checks."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from .models import Category, Finding, Severity, Verdict
from .pytaint.indexer import Func, Module, Project, decorator_names, dotted
from .secrets import is_real_secret

SECRET_NAME = re.compile(r"(secret|passw(or)?d|passwd|pwd|api_?key|access_?key|private_?key|auth_?token|access_?token|signing_?key|encryption_?key)", re.I)
NOT_SECRET_NAME = re.compile(r"(_(url|uri|name|field|header|prefix|type|path|file|id|label|key_name|hash|regex|pattern|length|len|ttl|expiry|expires?|param|env|var|help|text|msg|message|error|form|class|validators?)$|^(url|uri|path|file|label|help|msg|no|invalid|wrong|reset|forgot|change|min|max|confirm)_)", re.I)
SIGNING_NAME = re.compile(r"^(app\.)?(flask_)?(secret_key|jwt_secret(_key)?|jwt_key|session_secret|cookie_secret)$", re.I)
SECURITY_WORD = re.compile(r"(token|secret|session|passw|otp|nonce|csrf|salt|api_?key|verification|reset_?code|auth)", re.I)
RANDOM_CALLS = {f"random.{n}" for n in ("random", "randint", "choice", "choices", "randrange", "getrandbits", "sample", "uniform")}
AUTH_MARK = re.compile(r"(login|auth|permission|jwt|token_required|token_auth|require|protected|admin|current_user|get_user|verify|role|principal|access|session)", re.I)
WRITE_VERBS = re.compile(r"(post|put|patch|delete)", re.I)
OPEN_ROUTE = re.compile(r"(login|log_in|signin|sign_in|register|signup|sign_up|logout|health|ping|webhook|callback|forgot|reset|token|index|home|public|refresh|contact|subscribe)", re.I)


class Checker:
    def __init__(self, project: Project) -> None:
        self.p = project
        self.web = any(f.routes for f in project.funcs.values())
        self.routes = {id(f.node) for f in project.funcs.values() if f.routes or f.params[:1] == ["request"]}

    def run(self) -> Iterator[Finding]:
        for module in self.p.modules.values():
            for node, func in _walk(module.tree, None):
                yield from self.visit(module, node, func)
            yield from self.unguarded_routes(module)
        yield from self.flask_csrf()

    def visit(self, m: Module, node: ast.AST, func: ast.AST | None) -> Iterator[Finding]:
        if isinstance(node, ast.Call):
            yield from self.call(m, node, func)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            yield from self.assignment(m, node)
        elif isinstance(node, ast.Compare):
            yield from self.password_compare(m, node, func)
        elif isinstance(node, ast.ExceptHandler):
            yield from self.error_leak(m, node, func)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and "csrf_exempt" in " ".join(decorator_names(node)):
            yield self.make(m, node, "csrf-exempt", "CSRF protection turned off for a view", "CWE-352", Severity.MEDIUM, Verdict.LIKELY,
                            "@csrf_exempt removes Django's cross-site request check from this view.",
                            "Another website can submit this form as a logged-in visitor.",
                            "Remove @csrf_exempt, or require a token header that browsers don't send by themselves.")

    # ---- calls --------------------------------------------------------------
    def call(self, m: Module, node: ast.Call, func: ast.AST | None) -> Iterator[Finding]:
        name = _full(m, dotted(node.func))
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else name
        if attr == "run" and _is(kw.get("debug"), True):
            yield self.make(m, node, "debug-server", "Debug mode is on", "CWE-489", Severity.HIGH, Verdict.CONFIRMED,
                            "The app starts with debug=True, which serves an interactive Python console on errors.",
                            "Anyone who can reach the server and trigger an error may run code.", "Read debug from the environment and default it to off.")
        if name in ("jwt.decode", "jwt.encode", "jose.jwt.decode", "jose.jwt.encode") and len(node.args) > 1 and _fixed(node.args[1]):
            yield self.secret(m, node.args[1], "the JWT signing key")
        if name in ("jinja2.Environment", "jinja2.sandbox.SandboxedEnvironment") and "autoescape" not in kw and self.web and None not in {k.arg for k in node.keywords}:
            yield self.make(m, node, "autoescape-off", "Template escaping is off", "CWE-79", Severity.MEDIUM, Verdict.LIKELY,
                            "jinja2.Environment() doesn't escape HTML unless you ask, and this project serves web pages.",
                            "Any value a user can set may run as script.", "Pass autoescape=select_autoescape().")
        if name in ("jwt.decode", "jose.jwt.decode"):
            yield from self.jwt(m, node, kw)
        if _is(kw.get("verify"), False) and name.split(".")[0] in ("requests", "httpx") or name == "ssl._create_unverified_context":
            yield self.make(m, node, "tls-off", "TLS certificate check is off", "CWE-295", Severity.MEDIUM, Verdict.CONFIRMED,
                            "The call accepts any certificate.", "Someone on the network can read and change this traffic.",
                            "Remove verify=False. For a private CA, pass its certificate file instead.")
        if name in ("hashlib.md5", "hashlib.sha1", "hashlib.sha256", "hashlib.sha512", "hashlib.sha224"):
            yield from self.password_hash(m, node, name, func)
        if name in RANDOM_CALLS and self.security_context(m, node, func):
            yield self.make(m, node, "weak-random", "Predictable random value used for security", "CWE-330", Severity.MEDIUM, Verdict.LIKELY,
                            f"{name}() is predictable, and the surrounding names suggest a token, code or key.",
                            "An attacker can guess the value.", "Use the secrets module, for example secrets.token_urlsafe(32).")
        if attr == "set_cookie" and node.args:
            yield from self.cookie(m, node, kw)
        if attr == "extractall" and not {"filter", "members"} & kw.keys() and any(v.startswith("tarfile") for v in m.imports.values()):
            yield self.make(m, node, "tar-extract", "Archive can write outside its folder", "CWE-22", Severity.MEDIUM, Verdict.LIKELY,
                            "tarfile.extractall() has no filter. Python before 3.14 then follows ../ and links inside the archive.",
                            "A crafted archive can overwrite files elsewhere on disk.", "Pass filter='data'.")
        if name in ("yaml.load", "yaml.load_all", "yaml.unsafe_load"):
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            chosen = _full(m, dotted(loader)).rpartition(".")[2] if loader is not None else ""
            if name == "yaml.unsafe_load" or chosen in ("", "Loader", "CLoader", "UnsafeLoader") and (loader is None or chosen):
                yield self.make(m, node, "deser", "YAML loaded with the unsafe loader", "CWE-502", Severity.HIGH, Verdict.LIKELY,
                                "This loader can build any Python object that the file names, which can run code.",
                                "Anyone who can change the YAML file can run code here.", "Use yaml.safe_load().")
        if name == "tempfile.mktemp":
            yield self.make(m, node, "mktemp", "Race on a temporary file", "CWE-377", Severity.LOW, Verdict.LIKELY,
                            "mktemp() returns a name without creating the file.", "Another local user can create the file first.", "Use NamedTemporaryFile or mkstemp.")
        if name.endswith("Environment") and _is(kw.get("autoescape"), False) or attr == "setup_jinja" and _is(kw.get("autoescape"), False):
            yield self.make(m, node, "autoescape-off", "Template escaping is off", "CWE-79", Severity.MEDIUM, Verdict.LIKELY,
                            "autoescape=False prints every variable as raw HTML.", "Any value a user can set may run as script.", "Set autoescape=True or select_autoescape().")
        if "CORSMiddleware" in ast.unparse(node)[:400] or name.endswith("CORS"):
            wild = any("'*'" in ast.unparse(v) for k, v in kw.items() if k in ("allow_origins", "origins", "resources"))
            if wild and (_is(kw.get("allow_credentials"), True) or _is(kw.get("supports_credentials"), True)):
                yield self.make(m, node, "cors-any", "Any website may call this API with cookies", "CWE-942", Severity.MEDIUM, Verdict.CONFIRMED,
                                "Origins are '*' while credentials are allowed.", "A hostile page can act as a logged-in visitor.", "List the exact origins you trust.")
        if name in ("os.getenv", "os.environ.get") and len(node.args) == 2 and _text(node.args[0]) and _text(node.args[1]):
            if SECRET_NAME.search(_text(node.args[0])) and is_real_secret(_text(node.args[1]), named=True):
                yield self.secret(m, node, _text(node.args[0]), " as the fallback when the environment variable is missing")
        for key, value in kw.items():
            if _text(value) and _secret_name(key) and is_real_secret(_text(value), named=True) and key not in ("password_field",):
                yield self.secret(m, value, key)

    def jwt(self, m: Module, node: ast.Call, kw: dict[str, ast.expr]) -> Iterator[Finding]:
        options = ast.unparse(kw["options"]) if "options" in kw else ""
        algorithms = ast.unparse(kw["algorithms"]).lower() if "algorithms" in kw else ""
        positional_off = len(node.args) > 2 and _is(node.args[2], False)
        if _is(kw.get("verify"), False) or re.search(r"verify_signature['\"]?\s*:\s*False", options) or "'none'" in algorithms or positional_off:
            yield self.make(m, node, "jwt-unverified", "Token signature is not checked", "CWE-347", Severity.HIGH, Verdict.CONFIRMED,
                            "The JWT is decoded with signature checking off (or with the 'none' algorithm allowed).",
                            "Anyone can write their own token and log in as any user.", "Verify the signature and pass one fixed algorithm, such as algorithms=['HS256'].")

    def password_hash(self, m: Module, node: ast.Call, name: str, func: ast.AST | None) -> Iterator[Finding]:
        near = " ".join(ast.unparse(a) for a in node.args) + " " + _target_of(m, node)
        if not re.search(r"passw|pwd", near + " " + getattr(func, "name", ""), re.I):
            return
        weak = name.endswith(("md5", "sha1"))
        yield self.make(m, node, "password-hash", "Password stored with a fast hash", "CWE-328" if weak else "CWE-916", Severity.HIGH, Verdict.LIKELY,
                        f"{name}() is built for speed, so a leaked table can be guessed quickly.", "Attackers can recover most passwords from a leak.",
                        "Use argon2, bcrypt or scrypt.")

    def cookie(self, m: Module, node: ast.Call, kw: dict[str, ast.expr]) -> Iterator[Finding]:
        label = _text(node.args[0]) or ast.unparse(node.args[0])
        clears = (len(node.args) > 1 and _text(node.args[1]) == "" and isinstance(node.args[1], ast.Constant)) or any(_is(kw.get(k), 0) for k in ("expires", "max_age"))
        if clears:
            return
        if not re.search(r"(sess|token|auth|jwt|sid\b|user)", label, re.I) or any(k.arg is None for k in node.keywords):
            return
        for flag, rule, cwe, effect in (("httponly", "cookie-httponly", "CWE-1004", "Page scripts can read this cookie."),
                                        ("secure", "cookie-secure", "CWE-614", "The cookie is also sent over plain HTTP.")):
            if flag not in kw or _is(kw[flag], False):
                yield self.make(m, node, rule, f"Login cookie without {flag}", cwe, Severity.LOW, Verdict.LIKELY,
                                f"Cookie '{label}' looks like a login cookie and {flag} is not set.", effect, f"Pass {flag}=True.")

    # ---- names and values ---------------------------------------------------
    def assignment(self, m: Module, node: ast.Assign | ast.AnnAssign) -> Iterator[Finding]:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = node.value
        if value is None:
            return
        if isinstance(value, ast.Dict):
            for k, v in zip(value.keys, value.values, strict=True):
                if len(value.keys) >= 3 and re.search(r"[.-]", _text(k) or "") and re.fullmatch(r"[a-z]+(?:[._-][a-z]+)*", _text(v) or ""):
                    continue  # {"weak-password": "auth.weak", …} maps names to names
                if k is not None and _text(k) and _text(v) and _secret_name(_text(k)) and is_real_secret(_text(v), named=True):
                    yield self.secret(m, v, _text(k))
        for target in targets:
            name = _text(target.slice) if isinstance(target, ast.Subscript) else dotted(target).rpartition(".")[2]
            if not name:
                continue
            if _fixed(value) and _secret_name(name) and "(?:" not in _fixed(value) and not re.sub(r"\W|_", "", name).lower() == re.sub(r"\W|_", "", _fixed(value)).lower() and is_real_secret(_fixed(value), named=True, signing=bool(SIGNING_NAME.search(name))):
                yield self.secret(m, node, name)
            if name == "DEBUG" and _is(value, True) and "settings" in m.path:
                yield self.make(m, node, "debug-setting", "Debug mode is on", "CWE-489", Severity.MEDIUM, Verdict.LIKELY,
                                "DEBUG = True in the settings file.", "Error pages show source code, settings and queries.", "Read DEBUG from the environment and default it to off.")
            if name in ("SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY", "CSRF_COOKIE_SECURE", "WTF_CSRF_ENABLED") and _is(value, False):
                cwe = {"SESSION_COOKIE_HTTPONLY": "CWE-1004", "WTF_CSRF_ENABLED": "CWE-352"}.get(name, "CWE-614")
                yield self.make(m, node, "protection-off", f"{name} is off", cwe, Severity.MEDIUM, Verdict.CONFIRMED,
                                f"{name} is set to False.", "A built-in browser protection is switched off.", f"Set {name} = True outside local development.")
            if name == "MIDDLEWARE" and isinstance(value, (ast.List, ast.Tuple)) and "sessions" in ast.unparse(value) and "csrf" not in ast.unparse(value).lower():
                yield self.make(m, node, "csrf-missing", "CSRF protection is missing", "CWE-352", Severity.MEDIUM, Verdict.CONFIRMED,
                                "Django's CsrfViewMiddleware is not in MIDDLEWARE.", "Another website can submit forms as a logged-in visitor.", "Add django.middleware.csrf.CsrfViewMiddleware.")

    def password_compare(self, m: Module, node: ast.Compare, func: ast.AST | None) -> Iterator[Finding]:
        if len(node.ops) != 1 or not isinstance(node.ops[0], (ast.Eq, ast.NotEq)) or func is None or func.name in ("__eq__", "__ne__"):
            return
        left, right = ast.unparse(node.left), ast.unparse(node.comparators[0])
        both = f"{left} {right}"
        if not (re.search(r"[.\['\"](password|passwd|pwd)\b", left) or re.search(r"[.\['\"](password|passwd|pwd)\b", right)):
            return
        if not re.search(r"passw|pwd", left, re.I) or not re.search(r"passw|pwd", right, re.I):
            return
        if re.search(r"confirm|again|repeat|verify|2|new|old|hash|digest|crypt", both, re.I) or re.search(r"hash|crypt", "".join(m.lines[func.lineno - 1 : func.end_lineno]), re.I):
            return
        yield self.make(m, node, "plain-password", "Passwords appear to be stored as plain text", "CWE-256", Severity.HIGH, Verdict.LIKELY,
                        f"The login check compares the stored and typed passwords directly ({left} vs {right}).",
                        "A database leak exposes every password.", "Store argon2 or bcrypt hashes and compare with the library's verify function.")

    def error_leak(self, m: Module, node: ast.ExceptHandler, func: ast.AST | None) -> Iterator[Finding]:
        if not node.name or func is None or id(func) not in self.routes:
            return
        for inner in ast.walk(node):
            if isinstance(inner, ast.Return) and inner.value is not None and re.search(rf"\b(str|repr)\({node.name}\)|\{{{node.name}(!r)?\}}|traceback", ast.unparse(inner.value)):
                yield self.make(m, inner, "error-detail", "Internal error text is sent to the visitor", "CWE-209", Severity.LOW, Verdict.LIKELY,
                                "The view returns the exception text.", "Attackers learn table names, paths and library versions.", "Log the error and return a generic message.")
                return

    def security_context(self, m: Module, node: ast.Call, func: ast.AST | None) -> bool:
        return bool(SECURITY_WORD.search(getattr(func, "name", "") + " " + _target_of(m, node)))

    def unguarded_routes(self, m: Module) -> Iterator[Finding]:
        """A route that changes data with no login check, in a file where most routes have one."""
        routes = [f for f in m.funcs.values() if f.routes]
        guarded = [f for f in routes if _has_auth(f)]
        if len(routes) < 3 or len(guarded) * 2 < len(routes):
            return
        for func in routes:
            verbs = " ".join(ast.unparse(d) for d in func.node.decorator_list)
            if func in guarded or not WRITE_VERBS.search(verbs) or OPEN_ROUTE.search(func.name + " ".join(func.routes)):
                continue
            yield self.make(m, func.node, "missing-auth", "Route changes data without a login check", "CWE-306", Severity.HIGH, Verdict.LIKELY,
                            f"{len(guarded)} of {len(routes)} routes in this file check who is calling. {func.name}() does not.",
                            "Anyone can call it without logging in.", "Add the same login check the other routes use, or note why it is public.")

    def flask_csrf(self) -> Iterator[Finding]:
        """A Flask app with cookie logins and form posts, and no CSRF protection anywhere."""
        text = "\n".join("\n".join(m.lines) for m in self.p.modules.values())
        if "flask" not in text or re.search(r"csrf|flask_wtf|samesite", text, re.I) or not re.search(r"\bsession\[|login_user\(|set_cookie\(", text):
            return
        for module in self.p.modules.values():
            for func in module.funcs.values():
                decorators = " ".join(ast.unparse(d) for d in func.node.decorator_list)
                body = ast.unparse(func.node)
                if func.routes and "POST" in decorators and "request.form" in body and not OPEN_ROUTE.search(func.name):
                    yield self.make(module, func.node, "csrf-missing", "CSRF protection is missing", "CWE-352", Severity.MEDIUM, Verdict.LIKELY,
                                    "The app logs people in with a cookie and accepts form posts, and no CSRF check exists in the project.",
                                    "Another website can submit this form as a logged-in visitor.", "Add Flask-WTF's CSRFProtect(app) and the token field in forms.")
                    return

    def secret(self, m: Module, node: ast.AST, name: str, extra: str = "") -> Finding:
        value = m.lines[node.lineno - 1] if node.lineno <= len(m.lines) else ""
        if re.search(r"(^|/)(seeds?|demo|fixtures?|samples?)(/|[^/]*\.py$)|(seed|demo)[^/]*\.py$", m.path, re.I) or re.match(r"(demo|test|sample|example|dummy)_", name, re.I) or "Literal[" in value:
            out = self.make(m, node, "hardcoded-secret", "Secret written in the code", "CWE-798", Severity.LOW, Verdict.DROPPED, f"'{name}' is demo or seed data.", "", "")
            out.code = _mask(out.code)
            return out
        out = self.make(m, node, "hardcoded-secret", "Secret written in the code", "CWE-798", Severity.HIGH, Verdict.CONFIRMED,
                        f"'{name}' is set to a fixed value{extra}.", "Anyone who can read the code has the secret, and changing it needs a new release.",
                        "Load it from the environment or a secret manager, and replace the exposed value.")
        out.category = Category.SECRET
        if SIGNING_NAME.search(name) or "signing key" in name:
            out.cwe = "CWE-321"
        out.code = _mask(out.code)
        return out

    @staticmethod
    def make(m: Module, node: ast.AST, rule: str, title: str, cwe: str, sev: Severity, verdict: Verdict, why: str, impact: str, fix: str) -> Finding:
        line = getattr(node, "lineno", 1)
        code = m.lines[line - 1].strip()[:200] if line <= len(m.lines) else ""
        return Finding(rule=f"py-{rule}", title=title, severity=sev, verdict=verdict, cwe=cwe, file=m.path, line=line, code=code,
                       why=why, impact=impact, fix=fix, engine="python-patterns")


def _walk(root: ast.AST, func: ast.AST | None) -> Iterator[tuple[ast.AST, ast.AST | None]]:
    stack: list[tuple[ast.AST, ast.AST | None]] = [(root, func)]
    while stack:
        node, owner = stack.pop()
        yield node, owner
        inner = node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else owner
        stack.extend((c, inner) for c in ast.iter_child_nodes(node))


def _target_of(m: Module, node: ast.AST) -> str:
    """Left side of the assignment or the return on the statement's own line."""
    line = m.lines[node.lineno - 1] if node.lineno <= len(m.lines) else ""
    return line.split("=")[0] if "=" in line else ""


def _full(m: Module, name: str) -> str:
    head, _, rest = name.partition(".")
    base = m.imports.get(head, head)
    return f"{base}.{rest}" if rest else base


def _is(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and type(node.value) is type(value) and node.value == value


def _text(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _fixed(node: ast.AST | None) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        return node.value.decode("latin-1")
    return _text(node)


def _secret_name(name: str) -> bool:
    return bool(SECRET_NAME.search(name)) and not NOT_SECRET_NAME.search(name)


def _mask(code: str) -> str:
    return re.sub(r"(['\"])([^'\"]{3})[^'\"]{2,}(['\"])(?!.*['\"])", r"\1\2***\3", code)


def _has_auth(func: Func) -> bool:
    marks = [d for d in decorator_names(func.node) if d.rpartition(".")[2] not in ("route", "get", "post", "put", "delete", "patch")]
    if any(AUTH_MARK.search(d) for d in marks):
        return True
    defaults = [*func.node.args.defaults, *[d for d in func.node.args.kw_defaults if d], *[a.annotation for a in func.node.args.args if a.annotation]]
    if any(AUTH_MARK.search(ast.unparse(d)) and "Depends" in ast.unparse(d) for d in defaults):
        return True
    decorators = " ".join(ast.unparse(d) for d in func.node.decorator_list)
    body = " ".join(ast.unparse(s) for s in func.node.body[:6])
    return "Depends" in decorators or bool(re.search(r"current_user|session\[|session\.get|request\.user|verify_token|is_authenticated|get_jwt|authorization", body, re.I))
