"""How names get their values in JavaScript: parameters, declarations and assignments."""

from __future__ import annotations

import re
from dataclasses import replace

from tree_sitter import Node

from . import know
from .parse import Func, Module, string, walk
from .values import Env, Origin, Taint, Val, join, merge_taints

# `selection.location = x` only fills a field. The page moves when the location of a window is set.
PAGE_ADDRESS = re.compile(r"^(?:[\w.]*(?:[wW]in|[wW]indow|[pP]opup|[fF]rame|[dD]ocument|[oO]pener|self|top|parent|globalThis)\.)?location(?:\.href)?$")


class Names:
    """Mixed into Flow."""

    # ---- parameters ---------------------------------------------------------
    def bind_param(self, func: Func, index: int, node: Node, env: Env, bound: Val | None) -> None:
        m = func.module
        pattern = node
        if node.type in ("required_parameter", "optional_parameter"):
            pattern = node.child_by_field_name("pattern") or node
            decorators = [m.text(c) for c in node.children if c.type == "decorator"]
            value = self.nest_param(decorators, m, node)
            if value is not None:
                self.bind(pattern, value, env)
                return
        if pattern.type == "assignment_pattern":
            pattern = pattern.child_by_field_name("left") or pattern
        if pattern.type == "rest_pattern":
            pattern = pattern.named_children[0]
        name = m.text(pattern)
        line = node.start_point[0] + 1
        if bound is not None:
            self.bind(pattern, bound, env)
            return
        if self.is_request(func, index, name, node):
            self.handlers.add(id(func))
            self.bind(pattern, Val(kind="request", ext=name if pattern.type == "identifier" else "req"), env)
            return
        if func.module.use_server and func.exported and not func.cls or self.inline_server(func):
            self.handlers.add(id(func))
            label = f"argument {name if pattern.type == 'identifier' else index + 1} of the server action"
            self.bind(pattern, Val((Taint(Origin("remote", label), ((m.path, line, label),), whole=True),)), env)
            return
        origin = Origin("param", name[:60], id(func), index)
        self.bind(pattern, Val((Taint(origin, ((m.path, line, f"parameter {name[:60]}"),)),)), env)

    @staticmethod
    def inline_server(func: Func) -> bool:
        body = func.body
        return bool(body is not None and body.type == "statement_block" and body.named_children and func.module.text(body.named_children[0]).strip("'\"; ") == "use server")

    def nest_param(self, decorators: list[str], m: Module, node: Node) -> Val | None:
        for deco in decorators:
            hit = re.match(r"@(Body|Query|Param|Headers|Cookies|UploadedFiles?|MessageBody|Args|RawBody)\b\s*(?:\(\s*(?:['\"](\w+)['\"])?)?", deco)
            if hit:
                self.handlers.add(id(self.func))
                whole = not hit.group(2)
                label = f"request {hit.group(1).lower()}" + (f" '{hit.group(2)}'" if hit.group(2) else "")
                neutral = know.ALL if re.search(r"Parse(Int|UUID|Float|Bool|Enum)Pipe", deco) else frozenset({"nosql"}) if hit.group(1) in ("Param", "Headers") else frozenset()
                if re.search(r":\s*number\b", m.text(node)):
                    neutral = know.ALL
                return Val((Taint(Origin("remote", label), ((m.path, node.start_point[0] + 1, label),), neutral, whole=whole),))
            if re.match(r"@(Req|Request|Ctx|Context)\b", deco):
                return Val(kind="request", ext="req")
            if re.match(r"@(Res|Response|Next|CurrentUser|User|Session|Ip|HostParam)\b", deco):
                return Val()
        return None

    def is_request(self, func: Func, index: int, name: str, node: Node) -> bool:
        text = func.module.text(node)
        if re.search(r":\s*(\w*Request|NextApiRequest|IncomingMessage|Context|\w+Context)\b(?!\w)", text) and index < 2 and not re.search(r"ExecutionContext|React", text):
            return True
        if id(func) in self.handlers and index == 0:
            return True
        if name.startswith("{") and index == 0 and re.search(r"\b(request|params|body|query|url)\b", name) and re.search(r"(^|/)(\+server|\+page\.server|route|loader|action)", func.module.path + func.name):
            return True
        return bool(know.REQUEST_NAMES.match(name)) and index < 2

    # ---- names --------------------------------------------------------------
    def declare(self, node: Node, env: Env) -> None:
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is None or value is None:
            return
        if name.type == "identifier" and self.module.text(name) in self.module.imports and self.func is None:
            return
        result = self.ev(value, env)
        text = self.module.text(name)
        if name.type == "identifier":
            env.alias[text] = self._mentions(value, text)
        self.bind(name, result, env, note=True)

    def _mentions(self, node: Node | None, own: str) -> set[str]:
        return {self.module.text(n) for n in walk(node) if n.type in ("identifier", "member_expression") and n.end_byte - n.start_byte < 80} - {own} if node is not None else set()

    def bind(self, pattern: Node, value: Val, env: Env, note: bool = False) -> None:
        kind = pattern.type
        m = self.module if self.func is None else self.func.module
        line = pattern.start_point[0] + 1
        if kind in ("identifier", "shorthand_property_identifier_pattern"):
            name = m.text(pattern)
            if note and value.taints:
                value = Val(tuple(t.step((m.path, line, f"stored in '{name}'")) for t in value.taints), value.fields, value.funcs, value.ext, value.text, value.kind)
            env.names[name] = value
        elif kind == "object_pattern":
            for part in pattern.named_children:
                if part.type == "shorthand_property_identifier_pattern":
                    self.bind(part, self.member(value, m.text(part), part, env), env, note)
                elif part.type == "pair_pattern":
                    self.bind(part.child_by_field_name("value"), self.member(value, m.text(part.child_by_field_name("key")).strip("'\""), part, env), env, note)
                elif part.type == "object_assignment_pattern":
                    left = part.child_by_field_name("left")
                    self.bind(left, self.member(value, m.text(left), part, env), env, note)
                elif part.type == "rest_pattern":
                    self.bind(part.named_children[0], value if value.kind != "request" else Val(), env, note)
        elif kind == "array_pattern":
            for part in pattern.named_children:
                self.bind(part, Val(value.all()), env, note)
        elif kind in ("assignment_pattern", "object_assignment_pattern"):
            self.bind(pattern.child_by_field_name("left"), value, env, note)
        elif kind == "rest_pattern" and pattern.named_children:
            self.bind(pattern.named_children[0], value, env, note)
        elif kind in ("lexical_declaration", "variable_declaration", "variable_declarator"):
            for part in pattern.named_children[:1]:
                self.bind(part.child_by_field_name("name") or part, value, env, note)

    # ---- assignments --------------------------------------------------------
    def ev_assignment_expression(self, node: Node, env: Env) -> Val:
        left, value = node.child_by_field_name("left"), self.ev(node.child_by_field_name("right"), env)
        return self.assign(node, left, value, env)

    def ev_augmented_assignment_expression(self, node: Node, env: Env) -> Val:
        left = node.child_by_field_name("left")
        value = self.ev(node.child_by_field_name("right"), env)
        old = self.ev(left, env)
        text = (old.text or next((t.embedded for t in old.taints if t.embedded), "\0")) + (value.text or next((t.embedded for t in value.taints if t.embedded), "\1"))
        both = Val(merge_taints(replace(t, embedded=text[:4000], whole=False) for t in (*old.all(), *value.all())), text=text if old.text is not None and value.text is not None else None)
        return self.assign(node, left, both, env)

    def assign(self, node: Node, left: Node, value: Val, env: Env) -> Val:
        text = self.module.text(left)
        if left.type == "identifier":
            owner = env.find(text) or env
            marked = Val(tuple(t.step((self.module.path, node.start_point[0] + 1, f"stored in '{text}'")) for t in value.taints), value.fields, value.funcs, value.ext, value.text, value.kind)
            owner.alias.setdefault(text, set()).update(self._mentions(node.child_by_field_name("right"), text))
            owner.names[text] = join(owner.names[text], marked) if text in owner.names and owner is not env and _branched(env, owner) else marked
            env.guards.pop(text, None)
        elif left.type in ("member_expression", "subscript_expression"):
            self.write_member(node, left, text, value, env)
        elif left.type in ("object_pattern", "array_pattern"):
            self.bind(left, value, env)
        return value

    def write_member(self, node: Node, left: Node, text: str, value: Val, env: Env) -> None:
        base = left.child_by_field_name("object")
        if re.search(r"\.(innerHTML|outerHTML)$", text):
            self.report("xss", node, text.rpartition(".")[2], value.all())
        elif PAGE_ADDRESS.match(text):
            self.report("redirect", node, text, [t for t in value.all() if not self.stays_here(t)])
        if left.type == "subscript_expression" and base is not None and base.type == "subscript_expression":
            keys = self.ev(base.child_by_field_name("index"), env).all()
            self.report("proto", node, "a nested write by key", keys)
        if base is not None and base.type == "this" and left.type == "member_expression":
            key = (self.ev_this(base, env).ext[6:], self.module.text(left.child_by_field_name("property")))
            if key[0] and (value.ext or value.funcs):
                self.members.setdefault(key, value)
        if base is not None and base.type == "identifier":
            owner = env.find(self.module.text(base))
            prop = self.module.text(left.child_by_field_name("property")) if left.type == "member_expression" else string(self.module, left.child_by_field_name("index")) or "*"
            if owner is not None:
                old = owner.names[self.module.text(base)]
                if old.kind != "request":
                    owner.names[self.module.text(base)] = Val(old.taints, {**(old.fields or {}), prop: value}, old.funcs, old.ext, None, old.kind)

    def ev_jsx_attribute(self, node: Node, env: Env) -> Val:
        for child in node.named_children[1:]:
            value = self.ev(child, env)
            if self.module.text(node.named_children[0]) == "dangerouslySetInnerHTML":
                self.report("xss", node, "dangerouslySetInnerHTML", value.all())
        return Val()


def _branched(env: Env, owner: Env) -> bool:
    at: Env | None = env
    while at is not None and at is not owner:
        if at.branch:
            return True
        at = at.parent
    return False
