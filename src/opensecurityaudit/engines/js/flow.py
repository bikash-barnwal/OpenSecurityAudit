"""Follows outside input through JavaScript and TypeScript, across functions and files.

Each function is read once with its parameters marked. Calls record which value goes into which parameter,
and `resolve` later walks back from an unsafe call to the request. That keeps large projects fast.
"""

from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass, replace

from tree_sitter import Node

from . import know
from .calls import Calls
from .guards import read_assertion, read_guards
from .parse import FUNCTIONS, Func, Module, Project, string, walk
from .values import Env, Hit, Origin, Taint, Val, join, merge_taints

BLOCKS = {"statement_block", "program", "class_body", "switch_body", "export_statement", "labeled_statement", "class_static_block"}
SKIP = {"comment", "import_statement", "type_alias_declaration", "interface_declaration", "empty_statement", "function_signature", "ambient_declaration", "enum_declaration"}
WRAP = {"parenthesized_expression", "await_expression", "as_expression", "satisfies_expression", "non_null_expression", "type_assertion", "yield_expression"}
MAX_CALL_DEPTH = 40


@dataclass(slots=True)
class Edge:
    value: Val
    file: str
    line: int


class Flow(Calls):
    def __init__(self, project: Project, budget_s: float = 120.0) -> None:
        self.p = project
        self.deadline = time.monotonic() + budget_s
        self.timed_out = False
        self.hits: dict[tuple, Hit] = {}
        self.edges: dict[tuple[int, int], dict[tuple[str, int], Edge]] = {}
        self.returns: dict[int, Val] = {}
        self.active: set[int] = set()
        self.done: set[int] = set()
        self.queue: deque[tuple[Func, Env, dict[int, Val]]] = deque()
        self.envs: dict[str, Env] = {}
        self.handlers: set[int] = set()
        self.schemas: dict[tuple[str, int], dict[str, Val]] = {}  # what a validator allows, by the handler behind it
        self.depth = 0
        self.module: Module | None = None
        self.func: Func | None = None
        self.members: dict[tuple[str, str], Val] = {}  # (class, field) -> value
        self.classes: dict[str, list[tuple[Module, Node]]] = {}
        for module in project.modules.values():
            for node in module.classes:
                if node.child_by_field_name("name") is not None:
                    self.classes.setdefault(module.text(node.child_by_field_name("name")), []).append((module, node))
        self._injected()
        self.uses_mongo = any(re.match(r"mongo(ose|db)$|@nestjs/mongoose|@typegoose", s) for s in project.packages)
        self.funcs_by_id = {id(f): f for m in project.modules.values() for f in m.funcs.values()}

    def _injected(self) -> None:
        """`constructor(private users: UsersService)`: the type names the class behind this.users."""
        for name, places in self.classes.items():
            for module, _ in places:
                for func in module.funcs.values():
                    if func.cls != name or func.name != "constructor":
                        continue
                    for param in func.params:
                        hit = re.match(r"(?:@\w+\([^)]*\)\s*)*(?:(?:private|public|protected|readonly)\s+)+(\w+)\s*:\s*(\w+)", module.text(param))
                        if hit and len(self.classes.get(hit.group(2), [])) == 1:
                            owner = self.classes[hit.group(2)][0][0]
                            self.members[(f"{module.path}#{name}", hit.group(1))] = Val(ext=f"\0inst:{owner.path}#{hit.group(2)}")

    # ---- driving ------------------------------------------------------------
    def run(self) -> None:
        for module in self.p.modules.values():
            self.module_env(module)
        while self.queue and not self.late():
            func, env, bound = self.queue.popleft()
            self.enter(func, env, bound)
        for module in self.p.modules.values():
            for func in module.funcs.values():
                if id(func) not in self.done and not self.late():
                    self.enter(func, self.envs[module.path], {})

    def late(self) -> bool:
        self.timed_out = self.timed_out or time.monotonic() > self.deadline
        return self.timed_out

    def module_env(self, module: Module) -> Env:
        if module.path in self.envs:
            return self.envs[module.path]
        env = self.envs[module.path] = Env()
        saved = self.module, self.func
        self.module, self.func = module, None
        try:
            self.block(module.root, env)
        except Exception as exc:
            self.p.failed.append(f"{module.path}: {type(exc).__name__}: {exc}"[:200])
        self.module, self.func = saved
        return env

    def enter(self, func: Func, env: Env, bound: dict[int, Val]) -> Val:
        """Reads a function body once. Gives back what it returns."""
        key = id(func)
        if key in self.returns:
            return self.returns[key]
        if key in self.active or self.depth > MAX_CALL_DEPTH or func.body is None or self.late():
            return Val()
        self.active.add(key)
        self.done.add(key)
        self.depth += 1
        saved = self.module, self.func, getattr(self, "out", None)
        self.module, self.func, self.out = func.module, func, []
        inner = Env(parent=env)
        try:
            for index, param in enumerate(func.params):
                self.bind_param(func, index, param, inner, bound.get(index))
            if func.body.type == "statement_block":
                self.block(func.body, inner)
            else:
                self.out.append(self.ev(func.body, inner))
            result = join(*self.out) if self.out else Val()
        except RecursionError:
            result = Val()
        except Exception as exc:  # one odd function must not end the scan; it is listed as a gap
            self.p.failed.append(f"{func.module.path}:{func.line}: {type(exc).__name__}: {exc}"[:200])
            result = Val()
        self.module, self.func, self.out = saved
        self.depth -= 1
        self.active.discard(key)
        self.returns[key] = result
        return result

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

    # ---- statements ---------------------------------------------------------
    def block(self, node: Node, env: Env) -> None:
        for child in node.named_children:
            if child.type in ("function_declaration", "generator_function_declaration") or child.type == "export_statement" and (child.child_by_field_name("declaration") or child).type == "function_declaration":
                inner = child.child_by_field_name("declaration") if child.type == "export_statement" else child
                func = self.module.funcs.get(inner.start_byte)
                if func:
                    env.names[func.name] = Val(funcs=(func,))
                    self.queue.append((func, env, {}))
        for child in node.named_children:
            self.stmt(child, env)

    def stmt(self, node: Node, env: Env) -> None:
        kind = node.type
        if kind in SKIP or kind in ("function_declaration", "generator_function_declaration"):
            return
        if kind == "expression_statement":
            self.ev(node.named_children[0], env) if node.named_children else None
            self.apply(read_assertion(self, node, env), env)
        elif kind in ("lexical_declaration", "variable_declaration"):
            for decl in node.named_children:
                if decl.type == "variable_declarator":
                    self.declare(decl, env)
        elif kind == "return_statement":
            value = self.ev(node.named_children[0], env) if node.named_children else Val()
            if self.func is not None:
                self.out.append(value)
        elif kind == "if_statement":
            self.if_stmt(node, env)
        elif kind in ("for_statement", "while_statement", "do_statement"):
            for name in ("initializer", "condition", "increment"):
                part = node.child_by_field_name(name)
                if part is not None:
                    self.stmt(part, env) if part.type.endswith(("declaration", "statement")) else self.ev(part, env)
            self.body(node.child_by_field_name("body"), env)
        elif kind == "for_in_statement":
            items = self.ev(node.child_by_field_name("right"), env)
            left = node.child_by_field_name("left")
            if left is not None:
                self.bind(left, Val(items.all()), env)
            self.body(node.child_by_field_name("body"), env)
        elif kind == "try_statement":
            for name in ("body", "handler", "finalizer"):
                part = node.child_by_field_name(name)
                if part is not None:
                    self.block(part.child_by_field_name("body") or part, env)
        elif kind == "switch_statement":
            self.ev(node.child_by_field_name("value"), env)
            for case in node.child_by_field_name("body").named_children:
                self.body(case, env)
        elif kind in BLOCKS:
            self.block(node, env) if kind != "export_statement" else self.export(node, env)
        elif kind in ("class_declaration", "abstract_class_declaration"):
            name = self.module.text(node.child_by_field_name("name"))
            env.names[name] = Val(ext=f"\0class:{self.module.path}#{name}")
            self.class_body(node, env)
        elif kind == "throw_statement":
            self.ev(node.named_children[0], env) if node.named_children else None
        elif node.is_named:
            for child in node.named_children:
                self.ev(child, env) if not child.type.endswith("statement") else self.stmt(child, env)

    def body(self, node: Node | None, env: Env) -> None:
        if node is None:
            return
        inner = Env(parent=env, branch=True)
        self.block(node, inner) if node.type in BLOCKS or node.type.startswith("switch_") else self.stmt(node, inner)

    def export(self, node: Node, env: Env) -> None:
        inner = node.child_by_field_name("declaration") or node.child_by_field_name("value")
        if inner is None:
            return
        if inner.type.endswith(("declaration", "statement")):
            self.stmt(inner, env)
        else:
            self.ev(inner, env)

    def class_body(self, node: Node, env: Env) -> None:
        for member in (node.child_by_field_name("body") or node).named_children:
            if member.type == "method_definition":
                func = self.module.funcs.get(member.start_byte)
                if func and func.name == "constructor":
                    self.enter(func, env, {})
                elif func:
                    self.queue.append((func, env, {}))
            elif member.type in ("public_field_definition", "field_definition"):
                value = member.child_by_field_name("value")
                if value is not None:
                    name = self.module.text(member.child_by_field_name("name") or member.child_by_field_name("property"))
                    cls = self.module.text(node.child_by_field_name("name"))
                    self.members[(f"{self.module.path}#{cls}", name)] = self.ev(value, env)

    def if_stmt(self, node: Node, env: Env) -> None:
        cond = node.child_by_field_name("condition")
        self.ev(cond, env)
        yes, no = node.child_by_field_name("consequence"), node.child_by_field_name("alternative")
        for part, truth in ((yes, True), (no, False)):
            if part is None:
                continue
            inner = Env(parent=env, branch=True)
            self.apply(read_guards(self, cond, truth, env), inner)
            target = part.named_children[0] if part.type == "else_clause" and part.named_children else part
            self.block(target, inner) if target.type == "statement_block" else self.stmt(target, inner)
        if yes is not None and leaves(yes):
            self.apply(read_guards(self, cond, False, env), env)
        elif no is not None and leaves(no):
            self.apply(read_guards(self, cond, True, env), env)

    @staticmethod
    def apply(found: list[tuple[str, frozenset[str], str]], env: Env) -> None:
        for name, classes, note in found:
            if note:
                env.notes[name] = note
            else:
                env.guards[name] = env.guards.get(name, frozenset()) | classes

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

    # ---- expressions --------------------------------------------------------
    def ev(self, node: Node | None, env: Env) -> Val:
        if node is None:
            return Val()
        method = getattr(self, f"ev_{node.type}", None)
        if method is not None:
            return method(node, env)
        if node.type in WRAP:
            inner = [c for c in node.named_children if c.type != "comment"]
            return self.ev(inner[0] if node.type != "type_assertion" else inner[-1], env) if inner else Val()
        if node.type in FUNCTIONS:
            func = self.module.funcs.get(node.start_byte)
            if func is None:
                return Val()
            self.queue.append((func, env, {}))
            return Val(funcs=(func,))
        values = [self.ev(c, env) for c in node.named_children if c.type not in ("comment", "type_annotation", "type_arguments")]
        return Val(merge_taints(t for v in values for t in v.all())) if node.type in ("sequence_expression", "spread_element") else Val()

    def ev_string(self, node: Node, env: Env) -> Val:
        return Val(text=self.module.text(node)[1:-1])

    def ev_number(self, node: Node, env: Env) -> Val:
        return Val()

    def ev_identifier(self, node: Node, env: Env) -> Val:
        name = self.module.text(node)
        owner = env.find(name)
        if owner is not None:
            return self.guarded(owner.names[name], name, env)
        if name in self.module.imports:
            return self.imported(self.module, *self.module.imports[name])
        return Val(ext=name)

    ev_shorthand_property_identifier = ev_identifier

    def ev_this(self, node: Node, env: Env) -> Val:
        cls = self.func.cls if self.func is not None else ""
        up = node.parent
        while not cls and up is not None:
            if up.type == "method_definition" and up.start_byte in self.module.funcs:
                cls = self.module.funcs[up.start_byte].cls
            up = up.parent
        return Val(ext=f"\0inst:{self.module.path}#{cls}") if cls else Val()

    def ev_true(self, node: Node, env: Env) -> Val:
        return Val(text="true")

    def ev_false(self, node: Node, env: Env) -> Val:
        return Val(text="false")

    def guarded(self, value: Val, text: str, env: Env) -> Val:
        if not value.taints and not value.fields:
            return value
        classes, note = env.guarded(text)
        if classes:
            value = value.clean(classes)
        return value.mark(guard=note) if note else value

    def imported(self, module: Module, source: str, name: str) -> Val:
        target = self.p.resolve(module, source)
        if target is None:
            package = source.removeprefix("node:")
            package = {"fs/promises": "fs.promises", "fs-extra": "fs", "graceful-fs": "fs", "lodash-es": "lodash", "mysql2/promise": "mysql2"}.get(package, package)
            return Val(ext=package if name in ("*", "default") else f"{package}.{name}")
        if name == "*":
            return Val(ext=f"\0module:{target.path}")
        found = self.p.exported(target, name)
        if found is None:
            return Val(ext=f"\0module:{target.path}") if name == "default" else Val()
        return self.exported_value(*found)

    def exported_value(self, module: Module, node: Node) -> Val:
        if node.type in FUNCTIONS and node.start_byte in module.funcs:
            return Val(funcs=(module.funcs[node.start_byte],))
        if node.type in ("class_declaration", "class", "abstract_class_declaration"):
            return Val(ext=f"\0class:{module.path}#{module.text(node.child_by_field_name('name'))}")
        env = self.module_env(module)
        if node.type == "new_expression":
            made = self.exported_value(module, node.child_by_field_name("constructor"))
            return Val(ext=made.ext.replace("\0class:", "\0inst:")) if made.ext.startswith("\0class:") else Val()
        if node.type in ("identifier", "shorthand_property_identifier", "export_specifier"):
            name = module.text(node.child_by_field_name("name") or node)
            if name in env.names:
                return env.names[name]
            if name in module.imports:
                return self.imported(module, *module.imports[name])
            func = next((f for f in module.funcs.values() if f.name == name and not f.cls), None)
            return Val(funcs=(func,)) if func else Val()
        parent = node.parent
        if parent is not None and parent.type == "variable_declarator":
            return env.names.get(module.text(parent.child_by_field_name("name")), Val())
        wrapped = [module.funcs[n.start_byte] for n in walk(node) if n.type in FUNCTIONS and n.start_byte in module.funcs][:1]
        return Val(funcs=tuple(wrapped))

    def ev_member_expression(self, node: Node, env: Env) -> Val:
        text = self.module.text(node).replace("?.", ".")
        base = self.ev(node.child_by_field_name("object"), env)
        prop = self.module.text(node.child_by_field_name("property"))
        if know.BROWSER_SOURCES.match(text):
            return Val((Taint(Origin("remote", f"the page address ({text})"), ((self.module.path, node.start_point[0] + 1, f"read from {text}"),), frozenset({"nosql"})),))
        value = self.member(base, prop, node, env)
        return self.guarded(value, text, env) if len(text) < 120 else value

    def member(self, base: Val, prop: str, node: Node, env: Env) -> Val:
        path, line = self.module.path, node.start_point[0] + 1
        if base.kind == "request":
            if prop in know.REQUEST_FIELDS:
                label = f"{base.ext or 'req'}.{prop}"
                neutral = frozenset({"nosql", "massassign", "proto"}) if prop == "valid" else frozenset({"nosql"}) if prop in know.PATH_PARAM_FIELDS else frozenset()
                if prop in ("ip", "path"):
                    return Val()
                return Val((Taint(Origin("remote", label), ((path, line, f"outside input arrives in {label}"),), neutral, whole=prop in ("body", "query", "json", "formData")),))
            if prop in ("request", "req", "raw"):
                return Val(kind="request", ext="req")
            return Val()
        if base.ext.startswith("\0module:") and base.ext[8:] in self.p.modules:
            target = self.p.modules[base.ext[8:]]
            found = self.p.exported(target, prop)
            return self.exported_value(*found) if found else Val()
        if base.ext.startswith("\0inst:"):
            key = base.ext[6:]
            if (key, prop) in self.members:
                return self.members[(key, prop)]
            path_of, _, cls = key.rpartition("#")
            home = self.p.modules.get(path_of)
            return Val(funcs=tuple(f for f in home.funcs.values() if f.cls == cls and f.name == prop)[:1]) if home else Val()
        if base.ext.startswith("\0class:"):
            path_of, _, cls = base.ext[7:].rpartition("#")
            home = self.p.modules.get(path_of)
            return Val(funcs=tuple(f for f in home.funcs.values() if f.cls == cls and f.name == prop)[:1]) if home else Val()
        if prop in ("length", "size", "mimetype", "encoding", "status", "ok"):
            return Val()
        if prop in ("pathname", "origin", "protocol", "port") and base.taints:
            base = base.clean(frozenset({"redirect", "ssrf"}))
        if prop in ("path", "filename", "destination") and re.search(r"\bfiles?(\[\w*\]|\.\w+)?$", self.module.text(node.child_by_field_name("object"))):
            base = base.clean(frozenset({"path", "cmd"}))  # multer makes these up itself
        if prop == "originalname":
            base = base.clean(frozenset({"path"}))  # multer already strips the folder part
        if base.fields is not None and prop in base.fields:
            return base.fields[prop]
        if base.taints:
            out = []
            for t in base.taints:
                origin = t.origin
                if origin.kind == "param" and not origin.field and prop not in know.CARRY_METHODS:
                    origin = replace(origin, field=prop, label=f"{origin.label}.{prop}")
                elif origin.kind == "remote" and origin.label.count(".") < 2 and " " not in origin.label and prop not in know.CARRY_METHODS:
                    origin = replace(origin, label=f"{origin.label}.{prop}")
                out.append(replace(t, origin=origin, whole=t.whole and prop in know.CARRY_METHODS))
            return Val(tuple(out), ext=base.ext and f"{base.ext}.{prop}")
        if base.kind == "schema":
            return Val(ext=f"\0schema.{prop}", fields=base.fields)
        return Val(ext=f"{base.ext}.{prop}" if base.ext and not base.ext.startswith("\0") else "")

    def ev_subscript_expression(self, node: Node, env: Env) -> Val:
        base = self.ev(node.child_by_field_name("object"), env)
        index = node.child_by_field_name("index")
        key = string(self.module, index)
        if key is not None:
            return self.member(base, key, node, env)
        self.ev(index, env)
        if base.kind == "request":
            return Val((Taint(Origin("remote", "a request field"), ((self.module.path, node.start_point[0] + 1, "outside input"),)),))
        return Val(base.all())  # picking from a fixed table by key gives a fixed value

    def ev_template_string(self, node: Node, env: Env) -> Val:
        text, taints, seen, prefix = "", [], False, ""
        for part in node.children:
            if part.type == "string_fragment" or part.type == "escape_sequence":
                text += self.module.text(part)
                prefix += "" if seen else self.module.text(part)
            elif part.type == "template_substitution" and part.named_children:
                value = self.ev(part.named_children[0], env)
                if value.text is not None:
                    text += value.text
                    prefix += "" if seen else value.text
                    continue
                found = value.all()
                for t in found:
                    taints.append((t, prefix if not seen else prefix + "\0"))
                text += "\1"
                if not found:
                    prefix += "\0"
                else:
                    seen = True
        if not taints:
            return Val(text=text if "\1" not in text else None)
        return Val(merge_taints(replace(t, prefix=(p + (t.prefix or "")) if p or t.prefix is not None else None, embedded=(text if len(text) < 4000 else text[:4000]) or t.embedded, whole=False, neutral=t.neutral | {"nosql", "massassign"}) for t, p in taints))

    def ev_binary_expression(self, node: Node, env: Env) -> Val:
        left, right = self.ev(node.child_by_field_name("left"), env), self.ev(node.child_by_field_name("right"), env)
        op = self.module.text(node.child_by_field_name("operator"))
        if op in ("||", "??", "&&"):
            return join(left, right)
        if op != "+":
            return Val()
        if left.text is not None and right.text is not None:
            return Val(text=left.text + right.text)
        ltext = left.text if left.text is not None else next((t.embedded for t in left.taints if t.embedded), "\1" if left.all() else "\0")
        rtext = right.text if right.text is not None else next((t.embedded for t in right.taints if t.embedded), "\1")
        text = (ltext + rtext)[:4000]
        out = [replace(t, embedded=text, whole=False, neutral=t.neutral | {"nosql", "massassign"}) for t in left.all()]
        out += [replace(t, embedded=text, whole=False, prefix=ltext + (t.prefix or ""), neutral=t.neutral | {"nosql", "massassign"}) for t in right.all()]
        return Val(merge_taints(out))

    def ev_unary_expression(self, node: Node, env: Env) -> Val:
        self.ev(node.child_by_field_name("argument"), env)
        return Val()

    def ev_ternary_expression(self, node: Node, env: Env) -> Val:
        cond = node.child_by_field_name("condition")
        self.ev(cond, env)
        out = []
        for name, truth in (("consequence", True), ("alternative", False)):
            inner = Env(parent=env, branch=True)
            self.apply(read_guards(self, cond, truth, env), inner)
            out.append(self.ev(node.child_by_field_name(name), inner))
        return join(*out)

    def ev_object(self, node: Node, env: Env) -> Val:
        out = self.object_value(node, env)
        role = (out.fields or {}).get("role")
        content = (out.fields or {}).get("content")
        if role is not None and role.text in ("system", "developer") and content is not None and content.all():
            line = node.start_point[0] + 1
            out.fields["content"] = Val(tuple(t.step((self.module.path, line, "placed in the system prompt")) for t in content.all()))
        return out

    def object_value(self, node: Node, env: Env) -> Val:
        fields: dict[str, Val] = {}
        spread: list[Taint] = []
        for part in node.named_children:
            if part.type == "pair":
                key = part.child_by_field_name("key")
                fields[self.module.text(key).strip("'\"")] = self.ev(part.child_by_field_name("value"), env)
            elif part.type == "shorthand_property_identifier":
                fields[self.module.text(part)] = self.ev(part, env)
            elif part.type == "spread_element":
                inner = self.ev(part.named_children[0], env)
                spread += inner.taints
                fields.update({k: v for k, v in (inner.fields or {}).items() if k not in fields})
            elif part.type == "method_definition":
                func = self.module.funcs.get(part.start_byte)
                if func:
                    self.queue.append((func, env, {}))
                    fields[func.name] = Val(funcs=(func,))
        return Val(tuple(spread), fields)

    def ev_array(self, node: Node, env: Env) -> Val:
        values = [self.ev(c, env) for c in node.named_children if c.type != "comment"]
        fixed = bool(values) and all(v.text is not None for v in values)
        return Val(merge_taints(t for v in values for t in v.all()), kind="list" if fixed else "", funcs=tuple(f for v in values for f in v.funcs)[:4])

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
        elif re.search(r"(^|\.)location(\.href)?$", text):
            self.report("redirect", node, text, value.all())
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


def leaves(node: Node) -> bool:
    """True when this branch always ends the function, the loop or the request."""
    if node.type in ("return_statement", "throw_statement", "continue_statement", "break_statement"):
        return True
    kids = [c for c in node.named_children if c.type != "comment"]
    if node.type in ("statement_block", "else_clause"):
        return bool(kids) and leaves(kids[-1])
    if node.type == "expression_statement" and kids:
        text = kids[0].text.decode("utf-8", "replace")
        return bool(re.match(r"(await\s+)?(process\.exit|notFound|redirect|reject|abort|error)\(", text))
    if node.type == "if_statement":
        yes, no = node.child_by_field_name("consequence"), node.child_by_field_name("alternative")
        return yes is not None and no is not None and leaves(yes) and leaves(no)
    return False
