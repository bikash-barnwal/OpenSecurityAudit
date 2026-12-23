"""Finds HTTP routes in JavaScript and TypeScript, with the checks that run before each handler."""

from __future__ import annotations

import re

from tree_sitter import Node

from ...core.models import Route
from . import know, routers
from .checks import body_checks
from .parse import Module, Project

NEXT_ROUTE = re.compile(r"(^|/)app/(.*/)?route\.(t|j)sx?$")
NEXT_API = re.compile(r"(^|/)pages/api/(.+)\.(t|j)sx?$")
NEST = {"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE", "All": "ANY"}


def routes(project: Project) -> tuple[list[Route], dict[tuple[str, int], str], list[str]]:
    """Routes, the handler's text by (file, line) so that later checks can read it, and places that couldn't be read."""
    out: list[Route] = []
    bodies: dict[tuple[str, int], str] = {}
    for module in project.modules.values():
        for route, body in (*_next(module), *_fastify(module), *_nest(module)):
            out.append(route)
            bodies[(route.file, route.line)] = body
    called, unread = routers.routes(project)
    for route, body in called:
        out.append(route)
        bodies[(route.file, route.line)] = body
    return out, bodies, unread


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


def _fastify(m: Module) -> list[tuple[Route, str]]:
    """`fastify.route({ method, url, handler })`."""
    out = []
    for node in m.calls:
        callee, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if callee is not None and callee.type == "member_expression" and args is not None and args.named_children and args.named_children[0].type == "object" and m.text(callee.child_by_field_name("property")) == "route" and know.ROUTERS.search(m.text(callee.child_by_field_name("object"))):
            out += _fastify_object(m, args.named_children[0], node.start_point[0] + 1)
    return out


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
    for node in m.classes:
        if node.type == "class":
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
