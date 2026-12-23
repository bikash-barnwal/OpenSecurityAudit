"""Follows outside input through JavaScript and TypeScript, across functions and files.

Each function is read once with its parameters marked. Calls record which value goes into which parameter,
and `resolve` later walks back from an unsafe call to the request. That keeps large projects fast.
"""

from __future__ import annotations

import re
import time
from collections import deque

from tree_sitter import Node

from .bind import Names
from .calls import Calls
from .evaluate import Expressions
from .guards import read_assertion, read_guards
from .parse import Func, Module, Project
from .values import Edge, Env, Hit, Val, join

BLOCKS = {"statement_block", "program", "class_body", "switch_body", "export_statement", "labeled_statement", "class_static_block"}
SKIP = {"comment", "import_statement", "type_alias_declaration", "interface_declaration", "empty_statement", "function_signature", "ambient_declaration", "enum_declaration"}
MAX_CALL_DEPTH = 40


class Flow(Calls, Expressions, Names):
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
