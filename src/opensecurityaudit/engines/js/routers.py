"""Routes that are registered by a call, as in Express, Hono and Fastify, with every check that stands in front of them.

A project usually spreads this over many files: one adds the login check, one mounts the router, one holds the handler.
So the calls are collected first. Then each route asks its router, and the routers above it, what runs before it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from tree_sitter import Node

from ...core.models import Route
from . import know
from .checks import body_checks
from .parse import FUNCTIONS, Module, Project, string, walk

REFERENCE = ("identifier", "member_expression")
FRAMEWORKS = {"hono": "hono", "@hono/zod-openapi": "hono", "fastify": "fastify", "koa": "koa", "@koa/router": "koa", "express": "express", "elysia": "elysia"}
CREATED = re.compile(r"^new\s+(?:OpenAPI)?(?:Hono|Elysia|Router|KoaRouter)\b|^(?:express|fastify|Fastify|Router|express\.Router)\s*\(")
CLIENT = re.compile(r"axios|from ['\"]react|vue['\"]|createApi|HttpClient")
MAX_MOUNTS = 6

Key = tuple[str, int, str]  # file, start of the function that owns the router (0: the file), its name


@dataclass(slots=True)
class Use:
    at: int
    prefix: str
    name: str


@dataclass(slots=True)
class Mount:
    parent: Key
    at: int
    prefix: str
    checks: list[str]


@dataclass(slots=True)
class Entry:
    key: Key
    module: Module
    at: int
    line: int
    verb: str
    path: str
    items: list[Node]


@dataclass(slots=True)
class Map:
    uses: dict[Key, list[Use]] = field(default_factory=dict)
    entries: list[Entry] = field(default_factory=list)
    children: list[tuple[Mount, Module, Node]] = field(default_factory=list)
    above: dict[Key, list[Mount]] = field(default_factory=dict)
    unread: list[str] = field(default_factory=list)


def routes(project: Project) -> tuple[list[tuple[Route, str]], list[str]]:
    """Routes with the text of their handler, and the places that look like a route and couldn't be read."""
    found = Map()
    for module in project.modules.values():
        if re.search(rb"\.(get|post|put|patch|delete|route|use|all|register)\s*\(", module.source):
            _collect(module, found)
    keys = {e.key for e in found.entries} | set(found.uses) | {mount.parent for mount, _, _ in found.children}
    for mount, module, node in found.children:
        for key in _mounted(project, module, node, keys):
            if key != mount.parent:
                found.above.setdefault(key, []).append(mount)
    return [_route(project, found, entry) for entry in found.entries], found.unread


# ---- collecting -------------------------------------------------------------
def _collect(m: Module, found: Map) -> None:
    for node in m.calls:
        callee, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if callee is None or callee.type != "member_expression" or args is None or args.type == "template_string":
            continue
        word = callee.child_by_field_name("property")
        method = m.text(word)
        if method not in know.VERBS and method not in ("use", "addHook", "register", "route"):
            continue
        router = _router(m, callee.child_by_field_name("object"))
        items = [a for a in args.named_children if a.type != "comment"]
        if router is None or not items:
            continue
        key, chained = router
        at, line = word.start_byte, word.start_point[0] + 1
        if method in ("use", "addHook", "register") or method == "route" and len(items) > 1:
            _front(m, found, key, at, method, items)
        elif method in know.VERBS:
            path = chained if chained is not None else string(m, items[0])
            rest = items if chained is not None else items[1:]
            if not rest or chained is None and path and not path.startswith(("/", "*")):
                continue
            if path is None:  # a path that is worked out while the program runs, as in a loop over a list
                if items[0].type not in ("object", "array", *FUNCTIONS) and rest[-1].type in (*FUNCTIONS, *REFERENCE) and not CLIENT.search(m.text(m.root)[:3000]):
                    found.unread.append(f"{m.path}:{line}")
                continue
            if _is_route(m, node, rest):
                found.entries.append(Entry(key, m, at, line, {"del": "DELETE", "all": "ANY"}.get(method, method.upper()), path, rest))
            elif node.parent is not None and node.parent.type == "expression_statement" and not CLIENT.search(m.text(m.root)[:3000]):
                found.unread.append(f"{m.path}:{line}")


def _front(m: Module, found: Map, key: Key, at: int, method: str, items: list[Node]) -> None:
    """`use`, `route`, `register` and `addHook`: checks, other routers, or both in one call."""
    prefix = "" if method == "addHook" else string(m, items[0]) or ""
    if method == "register" and items[-1].type == "object":
        prefix = "".join(re.findall(r"\bprefix\s*:\s*['\"`]([^'\"`]*)", m.text(items[-1]))[:1])
    checks = []
    parts = [p for i in items for p in (i.named_children if i.type == "array" else [i])]
    for part in parts:
        if part.type not in (*REFERENCE, "call_expression", *FUNCTIONS):
            continue
        name = m.text(part)[:80]
        if part.type in FUNCTIONS:
            name = next(iter(body_checks(m.text(part))), "") if method in ("use", "addHook") else ""
        elif not know.is_check(name):
            name = ""
        if name:
            checks.append(name)
    for part in parts:
        if part.type in (*REFERENCE, "call_expression", *FUNCTIONS) and method != "addHook":
            found.children.append((Mount(key, at, prefix, checks), m, part))
    if method != "route":
        found.uses.setdefault(key, []).extend(Use(at, prefix, name) for name in checks)


def _router(m: Module, node: Node | None) -> tuple[Key, str | None] | None:
    """Which router a call belongs to, looking through a chain such as `new Hono().use(...).get(...)`."""
    chained = None
    while node is not None and node.type == "call_expression":
        callee, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if callee is None or callee.type != "member_expression":
            break
        if m.text(callee.child_by_field_name("property")) == "route" and args is not None and len(args.named_children) == 1 and chained is None:
            chained = string(m, args.named_children[0])
        node = callee.child_by_field_name("object")
    if node is None or node.end_byte - node.start_byte > 200:
        return None
    text = m.text(node)
    if node.type in ("new_expression", "call_expression"):
        if not CREATED.search(text):
            return None
        up = node.parent
        while up is not None and up.type in ("member_expression", "call_expression", "as_expression"):
            up = up.parent
        text = m.text(up.child_by_field_name("name")) if up is not None and up.type == "variable_declarator" else f"@{node.start_byte}"
    elif not (node.type == "identifier" and know.ROUTERS.search(text) or re.fullmatch(r"this\.(?:router|app)", text)):
        return None
    return (m.path, _owner(m, node, text), text), chained


def _owner(m: Module, node: Node, name: str) -> int:
    """The function in which this name was made. Two builders in one file often both call theirs `router`."""
    made = re.compile(rf"\b(?:const|let|var)\s+{re.escape(name)}\b")
    up = node.parent
    while up is not None:
        if up.type in FUNCTIONS:
            given = up.child_by_field_name("parameters") or up.child_by_field_name("parameter")
            if re.search(rf"(?<![\w.]){re.escape(name)}\b", m.text(given)) or made.search(m.source[up.start_byte : node.end_byte].decode("utf-8", "replace")):
                return up.start_byte
        up = up.parent
    return 0


def _is_route(m: Module, node: Node, rest: list[Node]) -> bool:
    """Tells `router.post('/orders', createOrder)` from a browser's `await api.post('/orders', data)`."""
    if rest[-1].type not in (*FUNCTIONS, *REFERENCE, "call_expression", "array", "spread_element"):
        return False
    if any(r.type in FUNCTIONS or r.type == "call_expression" and any(c.type in FUNCTIONS for c in walk(r)) for r in rest):
        return True
    up = node.parent
    return up is not None and up.type in ("expression_statement", "member_expression") and not CLIENT.search(m.source.decode("utf-8", "replace")[:3000])


# ---- mounting ---------------------------------------------------------------
def _define(project: Project, m: Module, name: str) -> tuple[Module, Node] | None:
    """Where a name gets its value: in this file or in the one it is imported from."""
    if name in m.imports:
        source, original = m.imports[name]
        target = project.resolve(m, source)
        if target is None:
            return None
        found = project.exported(target, "default" if original == "*" else original)
        if found is None:
            return None
        home, node = found
        node = node.child_by_field_name("name") if node.type == "export_specifier" else node
        return _define(project, home, home.text(node)) or (home, node) if node.type == "identifier" else (home, node)
    if name in m.values:
        return m, m.values[name]
    func = next((f for f in m.funcs.values() if f.name == name and not f.cls), None)
    return (m, func.node) if func else None


def _mounted(project: Project, m: Module, node: Node, keys: set[Key]) -> list[Key]:
    if node.type in FUNCTIONS:
        return [k for k in keys if k[0] == m.path and k[1] == node.start_byte]
    called = node.type == "call_expression"
    name = m.text(node.child_by_field_name("function") if called else node)
    if not re.fullmatch(r"\w+", name):
        return []
    if not called and (local := [k for k in keys if k[0] == m.path and k[2] == name]):
        return local
    made = _define(project, m, name)
    if made is None:
        return []
    home, value = made
    if value.type in FUNCTIONS:  # a builder that returns a router, or a plugin that gets one
        return [k for k in keys if k[0] == home.path and k[1] == value.start_byte]
    names = [n for n, v in home.values.items() if v.start_byte == value.start_byte and v.end_byte == value.end_byte]
    return [k for k in keys if k[0] == home.path and (k[2] in names or value.type == "identifier" and k[2] == home.text(value))]


def _covers(prefix: str, path: str) -> bool:
    """Whether a pattern such as `*`, `/api/*` or `/orgs/:id` stands in front of a path."""
    want = [p for p in prefix.split("/") if p and p != "*"]
    have = [p for p in path.split("/") if p]
    return len(want) <= len(have) and all(w == h or w.startswith(":") for w, h in zip(want, have, strict=False))


def _join(prefix: str, path: str) -> str:
    whole = "/".join(p.strip("/") for p in (prefix, path) if p.strip("/"))
    return "/" + whole if not whole.startswith("*") else whole


def _fronts(found: Map, key: Key, seen: tuple[Key, ...] = ()) -> list[tuple[str, list[str]]]:
    """Every way that leads to a router: the path in front of it, and the checks on that way."""
    out = []
    for mount in found.above.get(key, []):
        if mount.parent in seen or len(seen) >= MAX_MOUNTS:
            continue
        own = [u.name for u in found.uses.get(mount.parent, []) if u.at < mount.at and _covers(u.prefix, mount.prefix)]
        for prefix, checks in _fronts(found, mount.parent, (*seen, key)):
            out.append((_join(prefix, mount.prefix), [*checks, *own, *mount.checks]))
    return out or [("", [])]


# ---- the routes -------------------------------------------------------------
def _expand(project: Project, m: Module, items: list[Node], depth: int = 0) -> list[tuple[Module, Node]]:
    """Opens arrays and `...handlers`, also when they were built in another file."""
    out: list[tuple[Module, Node]] = []
    for item in items:
        if item.type == "array":
            out += _expand(project, m, item.named_children, depth)
            continue
        if item.type != "spread_element" or depth > 3 or not item.named_children:
            out.append((m, item))
            continue
        inner = item.named_children[0]
        made = (m, inner) if inner.type != "identifier" else _define(project, m, m.text(inner))
        if made is None:
            out.append((m, inner))
            continue
        home, value = made
        args = value.child_by_field_name("arguments") if value.type == "call_expression" else value if value.type == "array" else None
        parts = [a for a in args.named_children if a.type != "comment"] if args is not None else []
        out += _expand(project, home, parts, depth + 1) if parts else [(home, value)]
    return out


def _route(project: Project, found: Map, entry: Entry) -> tuple[Route, str]:
    checks: list[str] = []
    parts = _expand(project, entry.module, entry.items)
    m, handler = parts[-1]
    for home, part in parts:
        if part.type == "object":  # fastify options
            hooks = re.findall(r"(?:preHandler|onRequest|preValidation|beforeHandler)\s*:\s*(\[[^\]]*\]|[\w.]+(?:\([^)]*\))?)", home.text(part))
            checks += [h[:60] for h in hooks if know.is_check(h.strip("[] "))]
        elif part is not handler and part.type in (*REFERENCE, "call_expression") and know.is_check(name := home.text(part)[:80]):
            checks.append(name)
    checks += [u.name for u in found.uses.get(entry.key, []) if u.at < entry.at and _covers(u.prefix, entry.path)]
    fronts = _fronts(found, entry.key)
    checks += [c for c in fronts[0][1] if all(c in other for _, other in fronts)]  # only what stands on every way
    body, home, start = _handler_text(project, m, handler)
    checks += body_checks(body)
    given = entry.items[-1].named_children[0] if entry.items[-1].type == "spread_element" else entry.items[-1]
    symbol = entry.module.text(given)[:80] if given.type in REFERENCE else ""
    framework = next((label for source, _ in entry.module.imports.values() if (label := FRAMEWORKS.get(source))), "express-style")
    path = _join(fronts[0][0], entry.path) if fronts[0][0] else entry.path or "/"
    return Route(framework=framework, methods=[entry.verb], path=path, file=entry.module.path, line=entry.line, symbol=symbol, handler_file=home, handler_line=start, auth=list(dict.fromkeys(checks))[:6]), body


def _handler_text(project: Project, m: Module, handler: Node) -> tuple[str, str, int]:
    """The function that answers, with its file and line."""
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


def unread_note(places: list[str], known: int) -> str:
    share = f"{len(places)} calls look like a route and couldn't be read, next to {known} routes that were."
    return f"{share} Login checks on them are unknown: {', '.join(places[:8])}" + (f" and {len(places) - 8} more" if len(places) > 8 else "") + "."
