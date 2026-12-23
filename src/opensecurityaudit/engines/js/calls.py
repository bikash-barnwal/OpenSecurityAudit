"""Calls in JavaScript: what they return, what they do with their arguments, and which of them are unsafe."""

from __future__ import annotations

import re
from dataclasses import replace

from tree_sitter import Node

from . import know
from .parse import string
from .values import Env, Hit, Origin, Taint, Val, join, merge_taints


class Calls:
    """Mixed into Flow. Holds everything that happens at a call."""

    # ---- reporting ----------------------------------------------------------
    def report(self, cls: str, node: Node, call: str, taints, **changes: str) -> None:
        line, end = node.start_point[0] + 1, node.end_point[0] + 1
        for t in taints:
            if cls in t.neutral or (self.module.use_client and t.origin.kind == "param"):
                continue
            if changes:
                t = replace(t, **{k: getattr(t, k) or v for k, v in changes.items()})
            t = t.step((self.module.path, line, f"reaches {call[:60]}"))
            key = (cls, self.module.path, line, t.origin)
            old = self.hits.get(key)
            if old is None or len(t.unseen + t.guard) < len(old.taint.unseen + old.taint.guard):
                self.hits[key] = Hit(cls, self.module.path, line, end, call[:80], self.func, t)

    # ---- calls --------------------------------------------------------------
    def ev_call_expression(self, node: Node, env: Env) -> Val:
        callee = node.child_by_field_name("function")
        arg_node = node.child_by_field_name("arguments")
        if arg_node is not None and arg_node.type == "template_string":
            return self.tagged(node, callee, arg_node, env)
        arg_nodes = [a for a in arg_node.named_children if a.type != "comment"] if arg_node is not None else []
        text = self.module.text(callee).replace("?.", ".") if callee is not None else ""
        if callee is not None and callee.type == "import":
            return self.dynamic_import(node, arg_nodes, env)
        if text == "require" and arg_nodes and (source := self.ev(arg_nodes[0], env).text) is not None:
            return self.imported(self.module, source, "*")
        base = Val()
        method = ""
        if callee is not None and callee.type == "member_expression":
            base = self.ev(callee.child_by_field_name("object"), env)
            method = self.module.text(callee.child_by_field_name("property"))
            target = self.member(base, method, callee, env)
        else:
            target = self.ev(callee, env)
        self.note_handlers(text, method, arg_nodes, env)
        args = [self.ev(a, env) for a in arg_nodes]
        name = target.ext if target.ext and not target.ext.startswith("\0") else (text if len(text) < 200 else method)
        self.sinks(node, name, text, method, base, args, arg_nodes)
        funcs = target.funcs or self.by_method(base, method, text)
        if funcs:
            return self.project_call(node, funcs, args, env, bool(target.funcs))
        return self.outside_call(node, name, text, method, base, args, arg_nodes, env)

    def ev_new_expression(self, node: Node, env: Env) -> Val:
        ctor = self.module.text(node.child_by_field_name("constructor"))
        arg_node = node.child_by_field_name("arguments")
        arg_nodes = [a for a in arg_node.named_children if a.type != "comment"] if arg_node is not None else []
        args = [self.ev(a, env) for a in arg_nodes]
        target = self.ev(node.child_by_field_name("constructor"), env)
        if target.ext.startswith("\0class:"):
            path_of, _, cls = target.ext[7:].rpartition("#")
            build = next((f for f in self.p.modules[path_of].funcs.values() if f.cls == cls and f.name == "constructor"), None)
            if build is not None:
                self.project_call(node, (build,), args, env, True)
            return Val(ext=target.ext.replace("\0class:", "\0inst:"))
        name = target.ext or ctor
        if name in know.CODE and args:
            self.report("code", node, f"new {ctor}", merge_taints(t for a in args for t in a.all()))
        if name == "RegExp" and args:
            self.report("regex", node, "new RegExp", args[0].all())
        if re.match(r"^[A-Z]", ctor) and args and any(t.whole for t in args[0].taints) and ctor not in ("URL", "URLSearchParams", "Date", "Error", "Response", "FormData", "Map", "Set", "Promise", "NextResponse", "Headers", "Request", "Blob"):
            self.report("massassign", node, f"new {ctor}", [t for t in args[0].taints if t.whole])
        if name in ("Date", "Uint8Array") or name.endswith("ObjectId"):
            return Val(tuple(replace(t, neutral=know.ALL) for a in args for t in a.all()))
        if ctor in ("Set", "Map", "Array") and args and args[0].kind == "list":
            return Val(kind="list")
        if ctor == "URL" and args:
            first = args[0]
            return Val(tuple(replace(t, whole=False) for t in first.all()) if first.all() else ())
        if ctor == "Promise" and args and args[0].funcs:
            return Val()
        return Val(merge_taints(t for a in args for t in a.all()) if ctor in know.CARRY else (), ext=f"{name}()")

    def tagged(self, node: Node, tag: Node | None, template: Node, env: Env) -> Val:
        value = self.ev_template_string(template, env)
        name = self.module.text(tag)
        if name in ("$", "execa", "zx.$") or name.endswith(".$"):
            return Val()  # zx, Bun and execa quote what is filled in
        if re.search(r"(sql|query|Raw|gql|graphql|css|styled|html)$|^styled", name, re.I):
            return Val(ext=f"{name}()") if name != "html" else value.clean(frozenset({"xss"}))
        return value

    def dynamic_import(self, node: Node, arg_nodes: list[Node], env: Env) -> Val:
        value = self.ev(arg_nodes[0], env) if arg_nodes else Val()
        if value.text is not None:
            return self.imported(self.module, value.text, "*")
        self.report("code", node, "import()", value.all())
        return Val()

    def note_schemas(self, arg_nodes: list[Node], env: Env) -> None:
        """`validator('json', Schema)` in front of a handler limits what `req.valid('json')` can give it."""
        found = {}
        for arg in arg_nodes:
            inner = arg.child_by_field_name("arguments") if arg.type == "call_expression" else None
            if inner is None or not re.search(r"valid", self.module.text(arg.child_by_field_name("function")), re.I) or len(inner.named_children) < 2:
                continue
            kind, schema = string(self.module, inner.named_children[0]), self.ev(inner.named_children[1], env)
            if kind and schema.kind == "schema" and schema.fields:
                found[kind] = schema
        for arg in arg_nodes if found else []:
            if arg.type in ("arrow_function", "function_expression"):
                self.schemas[(self.module.path, arg.start_byte)] = found

    def schema_in_front(self, node: Node, arg_nodes: list[Node]) -> Val | None:
        kind = string(self.module, arg_nodes[0]) if arg_nodes else None
        up = node.parent
        while up is not None and kind:
            if found := self.schemas.get((self.module.path, up.start_byte)):
                return found.get(kind)
            up = up.parent
        return None

    def note_handlers(self, text: str, method: str, arg_nodes: list[Node], env: Env) -> None:
        """Functions handed to a router get the request as their first argument."""
        base = text.rpartition(".")[0]
        method = method or (text if text == "createHandlers" else "")
        if method == "createHandlers" or method in know.VERBS:
            self.note_schemas(arg_nodes, env)
        if method == "createHandlers":  # Hono's factory: the same functions, bundled in another place
            self.handlers |= {id(f) for a in arg_nodes if (f := self.module.funcs.get(a.start_byte)) and a.type in ("arrow_function", "function_expression")}
            return
        if not (method in know.VERBS | {"use", "route", "param"} and know.ROUTERS.search(base) and arg_nodes):
            return
        first = arg_nodes[0].type
        if method in know.VERBS and first not in ("string", "template_string", "array", "regex", "identifier"):
            return
        for arg in arg_nodes[1 if method != "use" else 0 :]:
            for item in arg.named_children if arg.type == "array" else [arg]:
                func = self.module.funcs.get(item.start_byte) if item.type in ("arrow_function", "function_expression") else None
                if func is None and item.type in ("identifier", "member_expression", "call_expression"):
                    if item.type == "call_expression":  # asyncHandler(async (req, res) => ...)
                        inner = item.child_by_field_name("arguments")
                        for part in inner.named_children if inner is not None else []:
                            wrapped = self.module.funcs.get(part.start_byte)
                            if wrapped:
                                self.handlers.add(id(wrapped))
                        continue
                    for found in self.ev(item, env).funcs:
                        if id(found) not in self.done:
                            self.handlers.add(id(found))
                elif func is not None:
                    self.handlers.add(id(func))

    def by_method(self, base: Val, method: str, text: str) -> tuple:
        """`this.users.find(id)` or an object from a class in this project: match by method name when it is rare."""
        if not method or base.ext and not base.ext.startswith("\0") and "." not in base.ext and base.ext in know.CARRY:
            return ()
        found = self.p.methods.get(method, [])
        if not found or len(found) > 3 or method in know.CARRY_METHODS or method in ("log", "error", "info", "warn", "close", "connect", "init"):
            return ()
        owner = text.rpartition(".")[0].rpartition(".")[2].lower().removeprefix("_")
        if owner == "this" and self.func is not None and self.func.cls and any(f.cls == self.func.cls for f in found):
            return tuple(f for f in found if f.cls == self.func.cls and f.module is self.func.module)
        near = [f for f in found if owner and (f.cls.lower() == owner or owner in f.cls.lower() or f.cls.lower() in owner)]
        return tuple(near or (found if len(found) == 1 and re.search(r"service|repo|store|manager|client|controller|helper|util|dao|model|api|db", owner) else ()))

    def project_call(self, node: Node, funcs: tuple, args: list[Val], env: Env, certain: bool) -> Val:
        from .flow import Edge

        path, line = self.module.path, node.start_point[0] + 1
        out = []
        for func in funcs[:3]:
            for index, value in enumerate(args):
                if value.all():
                    self.edges.setdefault((id(func), index), {})[(path, line)] = Edge(value, path, line)
            result = self.enter(func, self.envs.get(func.module.path) or self.module_env(func.module), {})
            back: list[Taint] = []
            for t in result.all():
                if t.origin.kind == "param" and t.origin.func == id(func):
                    if t.origin.index < len(args):
                        source = args[t.origin.index]
                        source = source.get(t.origin.field) if t.origin.field else source
                        back += [replace(s, neutral=s.neutral | t.neutral, unseen=s.unseen or t.unseen, guard=s.guard or t.guard, embedded=t.embedded or s.embedded, prefix=t.prefix if t.prefix is not None else s.prefix, whole=s.whole and t.whole).step((path, line, f"through {func.name or 'a function'}()"))
                                 for s in (source.all() if not t.origin.field or source.taints or source.fields else ())]
                elif t.origin.kind != "param":
                    back.append(t)
            fields = None
            if result.fields and not back:
                fields = {k: v for k, v in result.fields.items() if not any(t.origin.kind == "param" for t in v.all())}
            out.append(Val(merge_taints(back), fields, result.funcs, result.ext, result.text if len(funcs) == 1 else None, result.kind))
        return join(*out) if out else Val()

    def outside_call(self, node: Node, name: str, text: str, method: str, base: Val, args: list[Val], arg_nodes: list[Node], env: Env) -> Val:
        path, line = self.module.path, node.start_point[0] + 1
        given = merge_taints(t for a in args for t in a.all())
        if base.kind == "schema" and method in ("parse", "parseAsync", "safeParse", "safeParseAsync", "validate", "validateAsync", "validateSync", "cast"):
            return self.checked_by_schema(base, given)
        if base.kind == "request" and method == "valid" and (schema := self.schema_in_front(node, arg_nodes)):
            return self.checked_by_schema(schema, self.member(base, method, node, env).all())
        if base.kind == "request" and method in know.REQUEST_FIELDS:
            return self.member(base, method, node, env)
        if re.search(r"(^|\.)(z|yup|Joi|joi|v|t|s)\.(object|strictObject|looseObject)$", text) and arg_nodes and arg_nodes[0].type == "object":
            return Val(kind="schema", fields=self.schema_fields(arg_nodes[0]))
        if base.kind == "schema":
            return base
        if name in know.ANY_CLEAN:
            return Val(tuple(replace(t, neutral=know.ALL) for t in given))
        if know.MODEL_CALL.search(text) or know.MODEL_CALL.search(name):
            label = f"answer of the AI model ({text[-60:]})"
            return Val((Taint(Origin("model", label), ((path, line, label),), frozenset({"nosql"})),))
        neutral: frozenset[str] = frozenset()
        for pattern, classes in know.CLEANERS:
            if pattern.search(name) or method and pattern.search(method):
                neutral |= classes
        if method in ("replace", "replaceAll") and arg_nodes and re.match(r"^/\[\^[^\]/'\"`;&|<>$ ]*\]\+?/[a-z]*g", self.module.text(arg_nodes[0])):
            neutral |= know.ALL  # only plain characters are left
        self.callbacks(method, base, args, env, name)
        if name in ("util.promisify", "promisify") and args:
            return args[0]
        if method in ("bind", "call", "apply") and base.ext:
            return base
        if name in ("next/headers.cookies", "next/headers.headers", "cookies", "headers") and not base.taints:
            return Val(kind="request", ext="req")
        if base.taints or base.fields:
            if method in know.CARRY_METHODS or neutral:
                pool = base.all() if method not in ("map", "flatMap", "reduce") else base.all()
                extra = given if method in ("concat", "push", "replace", "replaceAll", "append", "join") else ()
                return Val(tuple(replace(t, neutral=t.neutral | neutral) for t in merge_taints((*pool, *extra))), kind="", ext=base.ext and f"{base.ext}.{method}()")
            if know.LOOKUPS.match(method) and base.kind == "record":
                return Val(kind="record")
            return Val(tuple(replace(t, unseen=t.unseen or method[:40]) for t in base.all()))
        if know.LOOKUPS.match(method) or re.search(r"(^|\.)(fetch|axios)", name):
            return Val(kind="record", ext=f"{name}()")
        if neutral:
            return Val(tuple(replace(t, neutral=t.neutral | neutral) for t in given))
        if name in know.CARRY or name.rpartition(".")[2] in ("format", "join", "resolve") and name.startswith(("util.", "path.")):
            result = self.path_join(name, args) if name in ("path.join", "path.resolve") else given
            return Val(result, kind=args[0].kind if name in ("Object.values", "Array.from") and args else "")
        if name.endswith((".use", ".get", ".post")) and know.ROUTERS.search(name.rpartition(".")[0]):
            return Val(ext=f"{name}()")
        label = (method or name or "a function")[:40]
        return Val(tuple(replace(t, unseen=t.unseen or label) for t in given), ext=f"{name}()" if name else "")

    @staticmethod
    def path_join(name: str, args: list[Val]) -> tuple[Taint, ...]:
        out = []
        for i, a in enumerate(args):
            for t in a.all():
                if i and name == "path.join" and t.prefix is None:
                    t = replace(t, prefix="\0/")
                out.append(replace(t, whole=False))
        return merge_taints(out)

    def callbacks(self, method: str, base: Val, args: list[Val], env: Env, name: str) -> None:
        """items.forEach(x => ...) and promise.then(x => ...) hand the value on to the callback."""
        source = base.all()
        if not source or method not in ("map", "forEach", "filter", "find", "some", "every", "flatMap", "then", "reduce", "sort"):
            return
        for value in args:
            for func in value.funcs:
                if id(func) in self.done or id(func) in self.active:
                    continue
                index = 1 if method == "reduce" else 0
                self.queue = type(self.queue)(item for item in self.queue if item[0] is not func)
                self.enter(func, env, {index: Val(source)})

    def schema_fields(self, node: Node) -> dict[str, Val]:
        """Marks fields that the schema limits to numbers, ids or fixed choices."""
        out = {}
        for part in node.named_children:
            if part.type == "pair":
                rule = self.module.text(part.child_by_field_name("value"))
                strict_pattern = re.search(r"\.regex\(/\^(?![^/]*(\.\*|\.\+))[^/]*\$/", rule)
                out[self.module.text(part.child_by_field_name("key")).strip("'\"")] = Val(kind="safe" if know.SAFE_SCHEMA.search(rule) or strict_pattern else "text")
        return out

    @staticmethod
    def checked_by_schema(schema: Val, given: tuple[Taint, ...]) -> Val:
        base = frozenset({"nosql", "massassign"})
        fields = {}
        for key, rule in (schema.fields or {}).items():
            taints = tuple(replace(t, whole=False, neutral=t.neutral | (know.ALL if rule.kind == "safe" else base)) for t in given)
            fields[key] = Val(taints)
        inner = Val(tuple(replace(t, whole=False, neutral=t.neutral | base) for t in given) if not fields else (), fields or None)
        if inner.fields is not None:
            inner.fields = {**inner.fields, "data": Val(fields=dict(inner.fields)), "value": Val(fields=dict(inner.fields))}
        return inner

    # ---- unsafe calls -------------------------------------------------------
    def sinks(self, node: Node, name: str, text: str, method: str, base: Val, args: list[Val], arg_nodes: list[Node]) -> None:
        if not args:
            return
        first = args[0]
        taints = first.all()
        last = name.rpartition(".")[2]
        if name in know.CMD or name == "exec" and "child_process" in self.p.packages and "child_process.exec" in name:
            self.report("cmd", node, text, taints)
        elif name in know.CMD_FILE:
            shell = any((a.fields or {}).get("shell") is not None and "false" not in self.module.text(n) for a, n in zip(args, arg_nodes, strict=False))
            self.report("cmd", node, text, taints if not shell else merge_taints(t for a in args for t in a.all()))
            if not shell and len(args) > 1 and first.text and re.search(r"(^|/)(sh|bash|zsh|cmd(\.exe)?|powershell)$", first.text):
                self.report("cmd", node, text, args[1].all())
        elif name in know.CODE:
            self.report("code", node, text, taints)
        elif name in ("setTimeout", "setInterval") and arg_nodes[0].type in ("template_string", "binary_expression"):
            self.report("code", node, text, taints)
        elif know.HTTP_CLIENTS.match(name):
            target = first.fields.get("url") or first.fields.get("uri") or first.fields.get("host") or first.fields.get("hostname") if first.fields else first
            self.report("ssrf", node, text, [t for t in (target.all() if target else ()) if not self.fixed_host(t)])
        elif know.TEMPLATE.match(name):
            self.report("ssti", node, text, first.taints)
        elif name in know.DESER:
            self.report("deser", node, text, taints)
        elif re.search(r"libxmljs2?\.parseXml(String)?$|\.parseXmlString$", name) and len(arg_nodes) > 1 and ((args[1].fields or {}).get("noent") or Val()).text == "true":
            self.report("xxe", node, text, taints)
        elif know.MERGE.match(name) and len(args) > 1:
            self.report("proto", node, text, args[1].all())
        if method in know.FS_READ - know.FS_QUIET and re.match(r"^(fs|fs\.promises|fsp|promises)\.", name) or name in {f"fs.{m}" for m in know.FS_READ - know.FS_QUIET} | {f"fs.promises.{m}" for m in know.FS_READ - know.FS_QUIET}:
            self.report("path", node, text, taints)
        if name == "require" and taints:
            self.report("code", node, "require", taints)
        self.response_sinks(node, text, method, args, arg_nodes)
        self.data_sinks(node, name, text, method, base, args, arg_nodes)
        self.model_input(node, text, name, args)
        del last

    @staticmethod
    def fixed_host(t: Taint) -> bool:
        if t.prefix is None:
            return False
        return bool(re.match(r"https?://[^/\0]+/|\0", t.prefix)) or t.prefix.startswith("/")

    def response_sinks(self, node: Node, text: str, method: str, args: list[Val], arg_nodes: list[Node]) -> None:
        base = text.rpartition(".")[0]
        reply = re.search(r"(^|\.)(res|response|reply|ctx|c)(\.(status|type|code|set|header)\([^)]*\))*$", base)
        first = args[0]
        if method in ("sendFile", "sendfile", "download") and reply:
            rooted = len(arg_nodes) > 1 and re.search(r"\broot\s*:", self.module.text(arg_nodes[1]))
            if not rooted:
                self.report("path", node, text, first.all())
        elif method in ("send", "write", "end") and reply and not re.search(r"\.type\(\s*['\"](?!text/html|html)", base):
            for t in first.taints:
                if "<" in t.embedded:
                    self.report("xss", node, text, [t])
                elif t.origin.kind == "remote" and re.search(r"\.(query|params|body)\.", t.origin.label) and method == "send" and first.fields is None:
                    self.report("xss", node, text, [t], guard="Express sending it as HTML only when it is a string")
        elif method == "html" and (reply or re.search(r"\$\(|jquery", base, re.I)):
            self.report("xss", node, text, first.all())
        elif (method == "redirect" and (reply or base in ("NextResponse", "Response", "Astro"))) or text in ("redirect", "permanentRedirect", "sendRedirect"):
            target = args[-1] if len(args) > 1 and arg_nodes[0].type == "number" or text == "sendRedirect" else first
            self.report("redirect", node, text, [t for t in target.all() if not self.stays_here(t)])
        elif method in ("setHeader", "header", "set") and len(args) > 1 and (first.text or "").lower() == "location":
            self.report("redirect", node, text, [t for t in args[1].all() if not self.stays_here(t)])
        elif text in ("document.write", "document.writeln"):
            self.report("xss", node, text, first.all())
        elif method == "insertAdjacentHTML" and len(args) > 1:
            self.report("xss", node, text, args[1].all())
        elif text in ("window.open", "location.assign", "location.replace", "window.location.assign", "window.location.replace"):
            self.report("redirect", node, text, [t for t in first.all() if not self.stays_here(t)])

    @staticmethod
    def stays_here(t: Taint) -> bool:
        return t.prefix is not None and bool(re.match(r"/[^/\\\0]|https?://[^/\0]+/|\0|[?#]", t.prefix) or t.prefix == "/" and False)

    def data_sinks(self, node: Node, name: str, text: str, method: str, base: Val, args: list[Val], arg_nodes: list[Node]) -> None:
        first = args[0]
        owner = text.rpartition(".")[0]
        if method in know.SQL_ALWAYS or method == "literal" and re.search(r"sequelize", owner, re.I) or text in ("Prisma.raw", "sql.raw", "sql.unsafe"):
            self.report("sql", node, text, first.all())
        elif method in know.SQL_METHODS and not re.search(r"(^|\.)(Promise|_|async|lodash|app|router|\$|res|req|re|regex|\w*(Regex|Pattern|RegExp))$", owner, re.I):
            body = first
            if first.fields is not None:
                body = first.fields.get("text") or first.fields.get("sql") or first.fields.get("query") or Val()
            db = bool(know.DB_NAME.search(owner) or re.search(r"(pg|mysql|sqlite|sequelize|knex|typeorm|mssql|postgres|libsql|d1)", base.ext or "", re.I))
            found = [t for t in body.all() if t.embedded and know.SQL_TEXT.search(t.embedded.replace("\1", "x").replace("\0", "x")) or db and method in ("query", "execute", "raw", "prepare", "exec") and not t.embedded and first.fields is None]
            self.report("sql", node, text, found)
        if method in know.NOSQL_METHODS and self.uses_mongo and not re.search(r"\.(findUnique|findMany)$", text) and first.fields is not None or method in ("find", "findOne") and self.uses_mongo and any(t.whole for t in first.taints):
            self.report("nosql", node, text, [t for t in first.all() if t.origin.kind != "param" or t.whole])
            if first.fields and "$where" in first.fields:
                self.report("code", node, text, first.fields["$where"].all())
        if (method in know.WRITE_MODEL and not self.own_method(owner, method)) or text == "Object.assign":
            targets = args if text != "Object.assign" else args[1:]
            for value in targets:
                pool = list(value.taints)
                if value.fields and "data" in value.fields:
                    pool += value.fields["data"].taints
                self.report("massassign", node, text, [t for t in pool if t.whole and "massassign" not in t.neutral and re.search(r"body|json|argument|query|data", t.origin.label, re.I)])

    def own_method(self, owner: str, method: str) -> bool:
        """`this.contacts.create(dto)` calls this project's ContactsService, which is looked at by itself. `drafts.set(id, body)` is a Map."""
        last = owner.rpartition(".")[2].lower().removeprefix("_").removesuffix("service")
        if method == "set" and "(" not in owner:
            return True
        return len(last) > 2 and any(last in f.cls.lower() for f in self.p.methods.get(method, []))

    def model_input(self, node: Node, text: str, name: str, args: list[Val]) -> None:
        if not (know.MODEL_CALL.search(text) or know.MODEL_CALL.search(name) or re.search(r"(generateText|streamText|generateObject|streamObject)$", text)) or args[0].fields is None:
            return
        system = args[0].fields.get("system") or args[0].fields.get("systemInstruction") or args[0].fields.get("instructions")
        if system is not None:
            self.report("system", node, text, system.all())
        messages = args[0].fields.get("messages")
        if messages is not None:
            for t in messages.all():
                if any("system prompt" in s[2] for s in t.steps):
                    self.report("system", node, text, [t])
