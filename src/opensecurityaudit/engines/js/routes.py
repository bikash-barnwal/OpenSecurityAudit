"""Finds HTTP routes in JavaScript and TypeScript, with the checks that run before each handler."""

from __future__ import annotations

import re

from tree_sitter import Node

from ...core.models import Route
from . import know
from .parse import FUNCTIONS, Module, Project, string, walk

NEXT_ROUTE = re.compile(r"(^|/)app/(.*/)?route\.(t|j)sx?$")
NEXT_API = re.compile(r"(^|/)pages/api/(.+)\.(t|j)sx?$")
NEST = {"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE", "All": "ANY"}


def routes(project: Project) -> tuple[list[Route], dict[tuple[str, int], str]]:
    """Routes, and the handler's text by (file, line) so that later checks can read it."""
    out: list[Route] = []
    bodies: dict[tuple[str, int], str] = {}
    for module in project.modules.values():
        for route, body in (*_next(module), *_calls(project, module), *_nest(module)):
            out.append(route)
            bodies[(route.file, route.line)] = body
    return out, bodies


def _next(m: Module) -> list[tuple[Route, str]]:
    out = []
    if NEXT_ROUTE.search(m.path):
        path = "/" + re.sub(r"\([^)]*\)/", "", m.path.partition("app/")[2].rpartition("/")[0] + "/").rstrip("/")
        for verb in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            node = m.exports.get(verb)
            if node is not None:
                out.append((Route(framework="next.js", methods=[verb], path=path, file=m.path, line=node.start_point[0] + 1, symbol=verb, auth=body_checks(m.text(node))), m.text(node)))
    elif hit := NEXT_API.search(m.path):
        node = m.exports.get("default")
        if node is not None:
            text = m.text(m.root)
            verbs = sorted(set(re.findall(r"req\.method\s*[!=]==?\s*['\"](\w+)", text)) | set(re.findall(r"case\s+['\"](GET|POST|PUT|PATCH|DELETE)['\"]", text)))
            out.append((Route(framework="next.js", methods=verbs or ["ANY"], path="/api/" + hit.group(2).removesuffix("/index"), file=m.path, line=node.start_point[0] + 1, symbol="handler", auth=body_checks(text)), text))
    if m.use_server:
        for name, node in m.exports.items():
            func = next((f for f in m.funcs.values() if f.name == name), None)
            if func is not None:
                out.append((Route(framework="next.js server action", methods=["POST"], path=f"action:{name}", file=m.path, line=func.line, symbol=name, auth=body_checks(m.text(func.node)), inputs=[m.text(p)[:40] for p in func.params][:8]), m.text(func.node)))
    return out


def body_checks(text: str) -> list[str]:
    """Calls or tests in the handler that look like a login or role check."""
    found = re.findall(r"\b(auth|getServerSession|getSession|currentUser|getUser|requireAuth|requireUser|requireRole|requireAdmin|verifyToken|verifySession|validateRequest|getToken|withAuth|assertCan\w*|assert(?:Staff|Admin|User)\w*|can[A-Z]\w+|ensure[A-Z]\w+|require[A-Z]\w+|authorize\w*|authenticate\w*|checkAuth\w*|check(?:Permission|Role|Access)\w*|verify(?:Jwt|JWT|Auth)\w*|jwtVerify|getAuth|isAuthenticated|isAdmin|unstable_getServerSession)\s*\(", text)
    found += re.findall(r"\b((?:req|request|ctx|c)\.(?:user|session|auth|userId|jwtVerify|isAuthenticated)|session\.user|locals\.user)\b", text)
    return sorted(set(found))[:5]


def _calls(project: Project, m: Module) -> list[tuple[Route, str]]:
    out: list[tuple[Route, str]] = []
    shared: list[tuple[int, str, str, str]] = []  # line, router, prefix, check
    text = m.source.decode("utf-8", "replace")
    if not re.search(r"\.(get|post|put|patch|delete|route|use|all)\s*\(", text):
        return out
    for node in walk(m.root):
        if node.type != "call_expression":
            continue
        callee = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if callee is None or callee.type != "member_expression" or args is None or args.type == "template_string":
            continue
        base, method = m.text(callee.child_by_field_name("object")), m.text(callee.child_by_field_name("property"))
        items = [a for a in args.named_children if a.type != "comment"]
        if not items or len(base) > 200:
            continue
        router = base.split(".")[0].split("(")[0]
        chained = re.search(r"\.route\(\s*['\"`]([^'\"`]+)", base)
        if not know.ROUTERS.search(router) and not chained:
            continue
        line = node.start_point[0] + 1
        if method == "use" or method == "addHook" or method == "register":
            for item in items:
                name = m.text(item)[:80]
                if item.type in ("identifier", "member_expression", "call_expression") and know.is_check(name):
                    shared.append((line, router, string(m, items[0]) or "", name))
            continue
        if method == "route" and items[0].type == "object":
            out += _fastify_object(m, items[0], line)
            continue
        if method not in know.VERBS:
            continue
        path = string(m, items[0]) if not chained else chained.group(1)
        if path is None or not chained and len(items) < 2 or not chained and not path.startswith(("/", "*")) and path != "":
            continue
        rest = items if chained else items[1:]
        if not _is_route(m, node, rest):
            continue
        checks, handler = _checks(m, rest)
        checks += [name for at, owner, prefix, name in shared if owner == router and at < line and path.startswith(prefix)]
        body, home, start = _handler_text(project, m, handler)
        checks += body_checks(body)
        verb = {"del": "DELETE", "all": "ANY"}.get(method, method.upper())
        name = m.text(handler) if handler is not None and handler.type in ("identifier", "member_expression") else ""
        out.append((Route(framework="express-style", methods=[verb], path=path or "/", file=m.path, line=line, symbol=name[:80], handler_file=home, handler_line=start, auth=list(dict.fromkeys(checks))[:6]), body))
    return out


def _is_route(m: Module, node: Node, rest: list[Node]) -> bool:
    """Tells `router.post('/orders', createOrder)` from a browser's `await api.post('/orders', data)`."""
    if not rest or rest[-1].type not in (*FUNCTIONS, "identifier", "member_expression", "call_expression", "array"):
        return False
    if any(r.type in FUNCTIONS or r.type == "call_expression" and any(c.type in FUNCTIONS for c in walk(r)) for r in rest):
        return True
    up = node.parent
    return up is not None and up.type in ("expression_statement", "member_expression") and not re.search(r"axios|from ['\"]react|vue['\"]|createApi|HttpClient", m.source.decode("utf-8", "replace")[:3000])


def _checks(m: Module, items: list[Node]) -> tuple[list[str], Node | None]:
    checks, handler = [], None
    for item in items:
        for part in item.named_children if item.type == "array" else [item]:
            if part.type == "object":  # fastify options
                hooks = re.findall(r"(?:preHandler|onRequest|preValidation|beforeHandler)\s*:\s*(\[[^\]]*\]|[\w.]+(?:\([^)]*\))?)", m.text(part))
                checks += [h[:60] for h in hooks if know.is_check(h.strip("[] "))]
                continue
            handler = part
            name = m.text(part)[:80]
            if part.type in ("identifier", "member_expression", "call_expression") and part is not items[-1] and know.is_check(name):
                checks.append(name)
    return checks, handler


def _handler_text(project: Project, m: Module, handler: Node | None) -> tuple[str, str, int]:
    """The function that answers, with its file and line."""
    if handler is None:
        return "", "", 0
    if handler.type in FUNCTIONS or handler.type == "call_expression":
        return m.text(handler), m.path, handler.start_point[0] + 1
    name = m.text(handler).rpartition(".")[2]
    local = next((f for f in m.funcs.values() if f.name == name), None)
    if local is None:
        base = m.text(handler).split(".")[0]
        if base in m.imports:
            target = project.resolve(m, m.imports[base][0])
            local = next((f for f in target.funcs.values() if f.name == name), None) if target else None
    return (local.module.text(local.node), local.module.path, local.line) if local else ("", "", 0)


def _fastify_object(m: Module, node: Node, line: int) -> list[tuple[Route, str]]:
    text = m.text(node)
    url = re.search(r"url\s*:\s*['\"`]([^'\"`]+)", text)
    verbs = re.findall(r"['\"](GET|POST|PUT|PATCH|DELETE)['\"]", text[:600])
    if not url:
        return []
    hooks = re.findall(r"(?:preHandler|onRequest|preValidation)\s*:\s*(\[[^\]]*\]|[\w.]+)", text)
    return [(Route(framework="fastify", methods=sorted(set(verbs)) or ["ANY"], path=url.group(1), file=m.path, line=line, auth=[h[:60] for h in hooks if know.is_check(h.strip("[] "))] + body_checks(text)), text)]


def _nest(m: Module) -> list[tuple[Route, str]]:
    out = []
    text = m.source.decode("utf-8", "replace")
    if "@Controller" not in text:
        return out
    for node in walk(m.root):
        if node.type not in ("class_declaration", "abstract_class_declaration"):
            continue
        head = _decorators(m, node) + (_decorators(m, node.parent) if node.parent is not None and node.parent.type == "export_statement" else "")
        base = re.search(r"@Controller\(\s*(?:\{[^}]*path\s*:\s*)?['\"`]?([^'\"`)}]*)", head)
        if not base:
            continue
        shared = re.findall(r"@(?:UseGuards|Roles|Auth\w*)\(([^)]*)", head)
        pending = ""
        for member in node.child_by_field_name("body").named_children:
            if member.type == "decorator":
                pending += m.text(member) + "\n"
                continue
            if member.type == "method_definition":
                pending += _decorators(m, member)
                for verb, path in re.findall(r"@(Get|Post|Put|Patch|Delete|All)\(\s*['\"`]?([^'\"`)]*)", pending):
                    guards = re.findall(r"@(?:UseGuards|Roles|Auth\w*|RequirePermissions?|Permissions?)\(([^)]*)", pending)
                    public = re.search(r"@(Public|SkipAuth|AllowAnonymous|IsPublic)\b", pending)
                    name = m.text(member.child_by_field_name("name"))
                    auth = [] if public else [g[:60] or "guard" for g in [*guards, *shared]] + body_checks(m.text(member))
                    full = "/" + "/".join(p.strip("/") for p in (base.group(1), path) if p.strip("/"))
                    out.append((Route(framework="nestjs", methods=[NEST[verb]], path=full, file=m.path, line=member.start_point[0] + 1, symbol=f"{m.text(node.child_by_field_name('name'))}.{name}", auth=auth, inputs=["public"] if public else []), m.text(member)))
            pending = ""
    return out


def _decorators(m: Module, node: Node) -> str:
    return "\n".join(m.text(c) for c in node.children if c.type == "decorator") + "\n"
