"""What an expression in JavaScript is worth: which outside input it can hold."""

from __future__ import annotations

import re
from dataclasses import replace

from tree_sitter import Node

from . import know
from .guards import read_guards
from .parse import FUNCTIONS, Module, string, walk
from .values import opened, Env, Origin, Taint, Val, join, merge_taints

WRAP = {"parenthesized_expression", "await_expression", "as_expression", "satisfies_expression", "non_null_expression", "type_assertion", "yield_expression"}


class Expressions:
    """Mixed into Flow. One method for each kind of expression."""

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
                spread += opened(inner)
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
