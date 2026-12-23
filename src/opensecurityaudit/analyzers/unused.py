"""Protection that is installed and never switched on. The package file looks safe, and the running application isn't."""

from __future__ import annotations

import re

from ..core.models import Confidence, Raw
from .common import Context, hit

GUARDS = {
    "helmet": "security headers", "express-rate-limit": "a request limit", "@fastify/rate-limit": "a request limit", "@fastify/helmet": "security headers", "@upstash/ratelimit": "a request limit", "rate-limiter-flexible": "a request limit", "koa-helmet": "security headers",
    "koa-ratelimit": "a request limit", "@nestjs/throttler": "a request limit", "csurf": "a cross-site request check", "csrf-csrf": "a cross-site request check", "express-mongo-sanitize": "a check on query operators", "hpp": "a check on repeated parameters",
    "slowapi": "a request limit", "flask-limiter": "a request limit", "flask-talisman": "security headers", "flask-seasurf": "a cross-site request check", "django-ratelimit": "a request limit", "django-axes": "a login limit", "fastapi-limiter": "a request limit", "secure": "security headers",
}
IMPORT_NAMES = {"django-axes": "axes", "django-ratelimit": "django_ratelimit"}


def scan(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    code = [f for f in ctx.repo.files.values() if f.text and not f.copied and f.suffix in (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx", ".py")]
    for file in ctx.repo.files.values():
        if file.text is None or file.copied or file.test or file.name not in ("package.json", "requirements.txt", "pyproject.toml"):
            continue
        folder = file.path.rpartition("/")[0]
        own = [f.text for f in code if not folder or f.path.startswith(folder + "/")]
        python = file.name != "package.json"
        for name, what in GUARDS.items():
            if name.startswith("@") and python or name == "secure" and not python:
                continue
            asked = re.compile(rf"^\s*{re.escape(name)}\s*(?:[=<>~!\[;#]|$)|['\"]{re.escape(name)}\s*(?:[=<>~!\[;][^'\"]*)?['\"]" if python else rf"\"{re.escape(name)}\"\s*:", re.I)
            line = next((n for n, row in enumerate(file.lines, 1) if asked.search(row)), 0)
            if not line or not own:
                continue
            word = IMPORT_NAMES.get(name, name.replace("-", "_")) if python else name
            used = re.compile(rf"\b{re.escape(word)}\b" if python else rf"['\"`]{re.escape(word)}(?:/[^'\"`]*)?['\"`]")
            if not any(used.search(text) for text in own):
                out.append(hit("api.unused-guard", file, line, f"{name} is installed for {what}, and no code here imports it.", conf=Confidence.MEDIUM, key=name))
    return out
