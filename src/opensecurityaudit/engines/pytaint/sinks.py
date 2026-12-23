"""Unsafe calls in Python: what must not get outside input."""

from __future__ import annotations

import ast
import re

from . import knowledge as K
from .indexer import dotted
from .state import Args, Frame, Hit, State
from .values import UNSET, V, union


FIXED_HOST = re.compile(r"^(\x00|https?://[^/\x00]*\x00|[a-z][a-z0-9+.-]*://[^/\x00]+/)", re.I)
FIXED_PATH = re.compile(r"^/[^/\\\x00]")
SHELLS = frozenset(["sh", "bash", "/bin/sh", "/bin/bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe"])
HTML_FRAMEWORKS = ("flask", "bottle", "quart")


class Sinks:
    """Mixed into Engine, through CallMixin."""

    # ---- sinks --------------------------------------------------------------
    def check_sinks(self, node: ast.Call, qual: str, method: str, recv: V, args: Args, fr: Frame) -> None:
        sink = K.SINKS.get(qual)
        if sink is None and qual.startswith("pathlib."):
            sink = K.SINKS.get(f"pathlib.Path.{method}")
        if sink is None and method and qual not in self.p.funcs:
            sink = K.METHOD_SINKS.get(method)
            if sink is not None and method in ("read_text", "read_bytes", "write_text", "write_bytes") and not recv.typ.startswith("pathlib"):
                sink = None
        if sink is None:
            return
        for value in self.sink_values(sink, node, method, recv, args):
            self.record(sink.cls, node, qual or method, value, fr, sink.when)

    def check_xml(self, node: ast.Call, qual: str, method: str, args: Args, st: State, fr: Frame) -> None:
        """Only a parser explicitly told to resolve external entities counts."""
        if method == "setFeature" and len(args.pos) > 1 and isinstance(node.func, ast.Attribute):
            feature = ast.unparse(node.args[0]) + str(args.pos[0].const)
            name = dotted(node.func.value)
            if ("external_ges" in feature or "external-general" in feature) and args.pos[1].const and args.pos[1].const is not UNSET and name:
                st.env[name] = V(typ="@xxe")
        values = [*args.pos, *args.kw.values()]
        if method.lower() in ("parse", "parsestring", "fromstring", "xml", "iterparse") and any(v.typ == "@xxe" for v in values):
            self.record("xxe", node, qual or method, V(union(*values)), fr)

    def sink_values(self, sink: K.Sink, node: ast.Call, method: str, recv: V, args: Args) -> list[V]:
        values = args.pick(sink.args, recv)
        if sink.when == "shell":
            return self.shell_values(values, args)
        if sink.when == "yaml":
            loader = args.kwnodes.get("Loader") or (args.nodes[1] if len(args.nodes) > 1 else None)
            name = dotted(loader) if loader is not None else ""
            unsafe = loader is None or name.rsplit(".", 1)[-1] in ("Loader", "UnsafeLoader", "CLoader")
            return values if unsafe else []
        if sink.when == "html-response":
            kind = args.kw.get("content_type") or args.kw.get("mimetype") or args.kw.get("media_type")
            if kind is not None and not (isinstance(kind.const, str) and "html" in kind.const):
                return []
            return [v for v in values if v.fields is None]
        if sink.when == "aiohttp-html":
            kind = args.kw.get("content_type")
            return values if kind is not None and isinstance(kind.const, str) and "html" in kind.const else []
        if sink.when == "ldap3":
            return [v for v in values if (v.prefix or "").startswith("(")]
        if sink.when == "mongo":
            if self.mongo is None:
                self.mongo = any(K.MONGO.search(name) for m in self.p.modules.values() for name in m.imports.values())
            return values if self.mongo else []
        if sink.when == "upload-save":
            return values if any(o.kind == "remote" for o in recv.taint) else []
        return values

    @staticmethod
    def shell_values(values: list[V], args: Args) -> list[V]:
        shell = args.kw.get("shell")
        if shell is not None and shell.const is not False and shell.const is not None:
            return values
        out = []
        for value in values:
            if value.fields:
                items = list(value.fields.values())
                if len(items) > 2 and items[0].const in SHELLS and isinstance(items[1].const, str) and "c" in items[1].const.lower():
                    out.append(items[2])
                else:
                    out.append(items[0])
            elif not value.head():
                out.append(value)
        return out

    def record(self, cls: str, node: ast.expr | ast.stmt, api: str, value: V, fr: Frame, when: str = "") -> None:
        head = value.prefix or ""
        if cls in ("ssrf", "redirect") and (FIXED_HOST.match(head) or (cls == "redirect" and FIXED_PATH.match(head))):
            return
        for origin, taint in value.all_taint().items():
            if cls in taint.neutral:
                continue
            if when == "mongo" and (taint.embedded or not K.OBJECT_INPUT.search(origin.label)):
                continue
            if when == "sql-text" and taint.embedded != "sql" and not (origin.kind == "remote" and not taint.embedded):
                continue
            step = self.step(fr, node.lineno, f"reaches {api}()")
            func = fr.func.qual if fr.func else f"{fr.module.name}.<module>"
            key = (cls, fr.module.path, node.lineno, origin)
            if key not in self.hits:
                self.hits[key] = Hit(cls, fr.module.path, node.lineno, func, api, origin, taint.add(step))

    def check_view_return(self, node: ast.Return, value: V, fr: Frame) -> None:
        uses = {v.split(".")[0] for v in fr.module.imports.values()}
        if not uses & set(HTML_FRAMEWORKS):
            return
        if value.fields is not None:
            if not isinstance(node.value, ast.Tuple) or 0 not in value.fields:
                return
            value = value.fields[0]
            if value.fields is not None:
                return
        if value.typ:
            return
        self.record("xss", node, "the page returned by the view", value, fr)

    def note_template(self, node: ast.Call, qual: str, args: Args, fr: Frame) -> None:
        index = 1 if qual == "django.shortcuts.render" else 0
        if index >= len(args.pos) or not isinstance(args.pos[index].const, str):
            return
        variables = dict(args.kw)
        context = args.kw.get("context") or (args.pos[index + 1] if len(args.pos) > index + 1 else None)
        if context is not None and context.fields:
            variables |= {str(k): v for k, v in context.fields.items()}
        func = fr.func.qual if fr.func else ""
        for name, value in variables.items():
            for origin, taint in value.all_taint().items():
                if origin.kind == "remote" and "xss" not in taint.neutral:
                    self.template_vars.append((args.pos[index].const, name, origin, taint, fr.module.path, node.lineno, func))
