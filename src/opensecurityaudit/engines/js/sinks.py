"""Unsafe calls in JavaScript: what must not get outside input."""

from __future__ import annotations

import re

from tree_sitter import Node

from . import know
from .values import opened, Taint, Val, merge_taints


class Sinks:
    """Mixed into Flow, through Calls."""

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
                pool = list(opened(value) if text == "Object.assign" else value.taints)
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
