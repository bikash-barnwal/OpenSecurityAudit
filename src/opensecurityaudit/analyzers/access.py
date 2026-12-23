"""Login, role and ownership checks, read from the route map."""

from __future__ import annotations

import re
from collections import defaultdict

from ..core.models import Confidence, Raw, Route
from .common import Context, hit

WRITES = {"POST", "PUT", "PATCH", "DELETE"}
OPEN = re.compile(r"log-?in|sign-?in|sign-?up|register|log-?out|sign-?out|health|ping|ready|status|webhook|callback|hook|forgot|reset|verify|refresh|token|contact|subscribe|newsletter|public|csrf|metrics|oauth|sso|captcha|track|analytics|otp|invite|session|login", re.I)
OWNER = re.compile(r"owner|tenant|\borg|organi[sz]ation|account_?id|created_?by|author|user_?id|userId|current_?user|currentUser|req\.user|request\.user|session|belongs|member|can[A-Z]\w+|assert\w*|authori[sz]e|require(Role|Admin|Owner|Staff)|role|permission|policy|ability|get_object_or_404\([^)]*user|\.user\b|actor|principal", re.I)
LOOKUP = re.compile(r"\.(findUnique|findUniqueOrThrow|findById|findByPk|findOne|findFirst|findByIdAndUpdate|findByIdAndDelete|findOneBy|destroy|delete|update|deleteOne|updateOne|get|filter_by|filter|get_or_404|query|execute|remove)\s*\(|get_object_or_404\(|\bSELECT\b.{1,200}\bWHERE\b", re.I | re.S)
ID_IN_PATH = re.compile(r"[:{<\[](?:\w+:)?(\w*(?:id|uuid|slug|key|number))[}>\]]?", re.I)
ROLE = re.compile(r"admin|role|permission|staff|superuser|rbac|acl|scope|operator|can[A-Z]|authori[sz]e", re.I)
DATA = re.compile(r"prisma|db\.|\.query\(|\.save\(|supabase|sql`|\.insert\(|\.update\(|\.delete\(|\.create\(|mongoose|repository|drizzle|collection\(", re.I)
CLIENT_ROLE = re.compile(r"\b(role|roles|isAdmin|is_admin|is_staff|is_superuser|permissions?|tenantId|tenant_id|ownerId|owner_id)\s*[:=]\s*(?:\(?await\s+)?(?:req(?:uest)?\.(?:body|query|json|form|args|data)\b|(?:body|data|payload|input|dto)(?:\.|\[['\"]|\.get\(['\"]))(role|roles|isAdmin|is_admin|is_staff|is_superuser|permissions?|tenantId|tenant_id|ownerId|owner_id)?")
SIGNUP = re.compile(r"\b(role|isAdmin|is_admin)\b\s*[,}]\s*[^;]{0,80}=\s*(?:await\s+)?req(?:uest)?\.(?:body|json)")


def scan(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    routes = [r for r in ctx.routes if not ctx.repo.files[r.file].test]
    middleware = _next_middleware(ctx)
    groups: dict[str, list[Route]] = defaultdict(list)
    for route in routes:
        groups[route.framework].append(route)
    for framework, group in groups.items():
        out += _missing(ctx, framework, group, middleware)
    for route in routes:
        body = ctx.bodies.get((route.file, route.line), "")
        out += _admin(ctx, route)
        out += _owner(ctx, route, body)
        out += _client_role(ctx, route, body)
    return out


def _next_middleware(ctx: Context) -> tuple[str, int] | None:
    for file in ctx.repo.named(r"(^|/)(middleware|proxy)\.(t|j)s$"):
        for number, row in enumerate(file.lines, 1):
            if re.search(r"auth|session|token|cookies\.get|getToken|clerk", row, re.I) and not row.lstrip().startswith(("import", "//", "*")):
                return file.path, number
    return None


def _missing(ctx: Context, framework: str, group: list[Route], middleware: tuple[str, int] | None) -> list[Raw]:
    guarded = [r for r in group if r.auth]
    bare = [r for r in group if not r.auth and "public" not in r.inputs and not OPEN.search(r.path + " " + r.symbol) and (WRITES & set(r.methods) or r.framework == "next.js server action")]
    if framework == "next.js server action":
        bare = [r for r in bare if DATA.search(ctx.bodies.get((r.file, r.line), ""))]
    if not bare:
        return []
    if framework.startswith("next.js") and middleware and (framework == "next.js" or not guarded):
        names = ", ".join(r.label for r in bare[:4])
        return [hit("auth.middleware-only", middleware[0], middleware[1], f"{len(bare)} handlers that change data, such as {names}, have no login check of their own. Only this middleware stands in front of them.",
                    repo=ctx.repo, conf=Confidence.MEDIUM, route=bare[0].label, key=framework, extra={"routes": [r.label for r in bare[:40]]})]
    rule = "auth.server-action" if framework == "next.js server action" else "auth.missing"
    if not guarded:
        first = bare[0]
        return [hit(rule, first.file, first.line, f"None of the {len(group)} {framework} routes has a login check that this audit can see, and {len(bare)} of them change data. {first.label} is the first.",
                    repo=ctx.repo, conf=Confidence.LOW, route=first.label, symbol=first.symbol, key=framework, extra={"routes": [r.label for r in bare[:40]]})]
    by_file = defaultdict(list)
    for route in group:
        by_file[route.file].append(route)
    out, unsure = [], []
    for route in bare:
        near = by_file[route.file]
        checked = [r for r in near if r.auth]
        strong = len(near) >= 3 and len(checked) * 2 >= len(near)
        share = f"{len(checked)} of {len(near)} routes in this file" if strong else f"{len(guarded)} of {len(group)} {framework} routes in the project"
        if not strong and len(guarded) * 2 < len(group):
            unsure.append(route)
            continue
        out.append(hit(rule, route.file, route.line, f"{share} check who is calling. {route.label} does not.", repo=ctx.repo, conf=Confidence.MEDIUM, route=route.label, symbol=route.symbol))
    if len(out) > 10:
        out = _per_file(out)
    if unsure:
        first = unsure[0]
        out.append(hit(rule, first.file, first.line, f"Only {len(guarded)} of {len(group)} {framework} routes check who is calling, and {len(unsure)} open ones change data. {first.label} is the first. Decide for each one whether it is meant to be public.",
                       repo=ctx.repo, conf=Confidence.LOW, route=first.label, symbol=first.symbol, key=framework, extra={"routes": [r.label for r in unsure[:40]]}))
    return out


def _per_file(found: list[Raw]) -> list[Raw]:
    """Many open routes are one question per file: is this whole file meant to be public?"""
    groups: dict[str, list[Raw]] = defaultdict(list)
    for raw in found:
        groups[raw.file].append(raw)
    out = []
    for rows in groups.values():
        first = rows[0]
        if len(rows) > 1:
            first.what = f"{first.what} The same holds for {len(rows) - 1} more in this file."
            first.extra = {**first.extra, "routes": [r.route for r in rows[:60]]}
        out.append(first)
    return out


def _admin(ctx: Context, route: Route) -> list[Raw]:
    if not re.search(r"(^|/)admin(/|$|-)", route.path, re.I) or OPEN.search(route.path.replace("admin", "")):
        return []
    marks = " ".join(route.auth)
    if ROLE.search(marks) or ROLE.search(re.sub(r"['\"`][^'\"`\n]*['\"`]", "", ctx.bodies.get((route.file, route.line), "").replace(route.path, "").replace(route.symbol or "\0", ""))):
        return []
    seen = f"Only {', '.join(route.auth[:2])} was seen, which proves a login but no role." if route.auth else "No login or role check was seen."
    return [hit("authz.admin-open", route.file, route.line, f"{route.label} is an admin route. {seen}", repo=ctx.repo, conf=Confidence.MEDIUM if route.auth else Confidence.LOW, route=route.label, symbol=route.symbol)]


def _owner(ctx: Context, route: Route, body: str) -> list[Raw]:
    found = ID_IN_PATH.search(route.path)
    if not found or not body or not route.auth or route.path.startswith("action:"):
        return []
    if any(ROLE.search(a) for a in route.auth):
        return []
    code = re.sub(r"//[^\n]*|#[^\n]*|/\*[\s\S]*?\*/", "", body)
    code = code.partition("\n")[2] if route.file.endswith(".py") else code
    for mark in route.auth:
        code = code.replace(mark, "")
    if not LOOKUP.search(code) or OWNER.search(re.sub(r"requireAuth|requireUser|requireLogin|login_required|authMiddleware", "", code)):
        return []
    return [hit("authz.object-owner", route.file, route.line, f"{route.label} looks a record up by '{found.group(1)}' from the address. The handler mentions no owner, tenant or role.", repo=ctx.repo, conf=Confidence.LOW, route=route.label, symbol=route.symbol)]


def _client_role(ctx: Context, route: Route, body: str) -> list[Raw]:
    m = CLIENT_ROLE.search(body) or SIGNUP.search(body)
    if not m or re.search(r"(where|filter)\s*[:(=]\s*\{?\s*$", body[max(0, m.start() - 30) : m.start()]):
        return []
    if any(ROLE.search(a) for a in route.auth):
        return []  # an administrator may set roles
    line = (route.handler_line or route.line) + body[: m.start()].count("\n")
    checked = re.search(r"(?:allowed|valid|public|assignable)_?\w*roles?|roles?\w*\.includes\(|\.enum\(|\brole\s*[!=]==?\s*['\"]", body, re.I)
    return [hit("authz.client-role", route.handler_file or route.file, line, f"{route.label} takes '{m.group(1)}' from the request." + (" The value is compared with something, so check whether an ordinary user can pass a powerful one." if checked else ""), repo=ctx.repo, conf=Confidence.LOW if checked else Confidence.MEDIUM, route=route.label, symbol=route.symbol, entry=f"The field '{m.group(1)}' in the request")]
