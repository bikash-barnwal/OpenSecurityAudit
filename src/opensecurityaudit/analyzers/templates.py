"""Server templates that print a value without escaping it."""

from __future__ import annotations

from ..core.models import Confidence, Raw
from ..engines import templates as base
from ..engines.python import convert
from .common import Context, hit


def scan(ctx: Context) -> list[Raw]:
    files = [ctx.repo.root / f.path for f in ctx.repo.own(*base.SUFFIXES)]
    out = []
    for item in base.scan(ctx.repo.root, files, set()):
        raw = convert(item)
        out.append(hit("inj.xss", item.file, item.line, raw.what, code=item.code, conf=Confidence.MEDIUM, engine="OpenSecurityAudit templates", engine_rule="raw-output", severity="medium"))
    return out
