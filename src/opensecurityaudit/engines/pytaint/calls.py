"""Call evaluation: sources, sinks, sanitisers and calls into project code."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import knowledge as K
from .exprs import ExprMixin
from .indexer import Func, dotted
from .values import CLEAN_PREFIX, UNSET, V, neutralise, union

if TYPE_CHECKING:
    from .engine import Frame, State

STR_PROPAGATE = frozenset(
    ["get", "getlist", "getone", "getall", "get_list", "pop", "popitem", "items", "keys", "values", "strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize", "replace", "split", "rsplit", "splitlines", "partition", "rpartition", "encode", "decode", "format", "join", "copy", "read", "readline", "readlines", "setdefault", "casefold", "zfill", "ljust", "rjust", "center", "expandtabs", "translate", "swapcase", "json", "text", "to_dict", "as_posix", "resolve", "absolute", "joinpath", "with_suffix", "removeprefix", "removesuffix", "group", "groups", "groupdict", "getvalue", "get_json", "get_data", "dict", "model_dump", "first", "as_string", "absolute", "expanduser", "geturl", "_replace", "hex", "readinto", "data", "tolist"]
)
MUTATORS = frozenset(["append", "extend", "insert", "add", "update", "write", "appendleft", "setdefault"])
FIXED_HOST = re.compile(r"^(\x00|https?://[^/\x00]*\x00|[a-z][a-z0-9+.-]*://[^/\x00]+/)", re.I)
FIXED_PATH = re.compile(r"^/[^/\\\x00]")
SHELLS = frozenset(["sh", "bash", "/bin/sh", "/bin/bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe"])
COMMON_METHODS = frozenset(
    ["get", "set", "save", "delete", "update", "create", "run", "execute", "add", "remove", "close", "open", "read", "write", "send", "start", "stop", "find", "filter", "all", "first", "count", "list", "load", "dump", "parse", "format", "process", "handle", "call", "search", "query", "commit", "append", "render", "validate", "post", "put"]
)
RENDERERS = {"flask.render_template": 1, "quart.render_template": 1, "django.shortcuts.render": 2, "django.template.loader.render_to_string": 1}
HTML_FRAMEWORKS = ("flask", "bottle", "quart")


@dataclass(slots=True)
class Args:
    pos: list[V]
    kw: dict[str, V]
    nodes: list[ast.expr]
    kwnodes: dict[str, ast.expr]
    star: bool

    def pick(self, selectors: tuple[int | str, ...], recv: V) -> list[V]:
        out = []
        for sel in selectors:
            if sel == "self":
                out.append(recv)
            elif isinstance(sel, int) and sel < len(self.pos):
                out.append(self.pos[sel])
            elif isinstance(sel, str) and sel in self.kw:
                out.append(self.kw[sel])
        return out


class CallMixin(ExprMixin):
    def e_Call(self, node: ast.Call, st: State, fr: Frame) -> V:
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        recv = self.expr(node.func.value, st, fr) if method else V()
        qual = self.callee(node, recv, st, fr)
        args = Args(
            [self.expr(a, st, fr) for a in node.args],
            {k.arg: self.expr(k.value, st, fr) for k in node.keywords if k.arg},
            node.args, {k.arg: k.value for k in node.keywords if k.arg},
            any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords),
        )
        for k in node.keywords:
            if k.arg is None:
                args.kw["**"] = self.expr(k.value, st, fr)
        source = self.source_call(node, qual, method, recv, fr)
        if source is not None:
            return source
        self.check_sinks(node, qual, method, recv, args, fr)
        self.check_xml(node, qual, method, args, st, fr)
        if qual in RENDERERS:
            self.note_template(node, qual, args, fr)
            return V()
        func, bound = self.project_target(node, qual, method, recv, st)
        if func is not None:
            return self.call_project(node, func, bound, args, fr)
        if qual in self.p.classes:
            return self.construct(node, qual, args, fr)
        return self.library_call(node, qual, method, recv, args, st, fr)

    def callee(self, node: ast.Call, recv: V, st: State, fr: Frame) -> str:
        if isinstance(node.func, ast.Name):
            value = st.env.get(node.func.id)
            if value is not None:
                return value.ref
            return self.e_Name(node.func, st, fr).ref or node.func.id
        if not isinstance(node.func, ast.Attribute):
            return ""
        attr = node.func.attr
        if isinstance(node.func.value, ast.Call) and dotted(node.func.value.func) == "super" and fr.func and fr.func.cls:
            for base in fr.func.cls.bases:
                parent = self.find_class(self.resolve_name(fr.module, base))
                found = self.find_method(parent, attr) if parent else None
                if found:
                    return found.qual
            return ""
        if recv.ref:
            return self.follow_reexport(f"{recv.ref}.{attr}")
        if recv.typ and recv.typ[0] != "@":
            cls = self.find_class(recv.typ)
            found = self.find_method(cls, attr) if cls else None
            return found.qual if found else f"{recv.typ}.{attr}"
        return ""

    # ---- sources ------------------------------------------------------------
    def source_call(self, node: ast.Call, qual: str, method: str, recv: V, fr: Frame) -> V | None:
        if qual in K.SOURCE_CALLS and qual not in fr.module.funcs:
            kind, label = K.SOURCE_CALLS[qual]
            return self.remote(label, fr.module, node.lineno, kind)
        if recv.typ == "@request" and method in K.REQUEST_TAINTED:
            return self.request_attr(method, node.lineno, fr)
        if recv.typ == "@upload" and method == "read":
            return self.remote("uploaded file", fr.module, node.lineno)
        if method in K.SELF_SOURCES and recv.typ in self.p.classes and not self.find_method(self.p.classes[recv.typ], method):
            return self.remote(f"web request (self.{method})", fr.module, node.lineno)
        if method == "parse_args" and "reqparse" in recv.typ:
            return self.remote("web request (parse_args)", fr.module, node.lineno)
        if method == "parse_args" and "argparse" in recv.typ:
            return self.remote("command-line argument", fr.module, node.lineno, "cli")
        return None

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
        from .engine import Hit

        head = value.prefix or ""
        if cls in ("ssrf", "redirect") and (FIXED_HOST.match(head) or (cls == "redirect" and FIXED_PATH.match(head))):
            return
        for origin, taint in value.all_taint().items():
            if cls in taint.neutral:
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

    # ---- project calls ------------------------------------------------------
    def project_target(self, node: ast.Call, qual: str, method: str, recv: V, st: State) -> tuple[Func | None, bool]:
        func = self.p.funcs.get(qual)
        if qual in K.SANITISERS:  # trusted by name, also when the library itself is being scanned
            return None, False
        if func is not None:
            return func, func.is_method and bool(method)
        if not method or qual or recv.taint or recv.const is not UNSET or method in COMMON_METHODS or method.startswith("__"):
            return None, False
        named = self.by_method.get(method, [])  # receiver type unknown: accept a unique match
        return (named[0], True) if 1 <= len(named) <= 3 else (None, False)

    @property
    def by_method(self) -> dict[str, list[Func]]:
        cache = getattr(self, "_by_method", None)
        if cache is None:
            cache = {}
            for func in self.p.funcs.values():
                if func.cls is not None:
                    cache.setdefault(func.name, []).append(func)
            self._by_method = cache
        return cache

    def call_project(self, node: ast.Call, func: Func, bound: bool, args: Args, fr: Frame) -> V:
        self.called.add(func.qual)
        by_index = self.bind(func, bound, args)
        self.add_edges(node, func, by_index, fr)
        result = self.summary(func)
        return self.substitute(node, result, func, by_index, fr)

    @staticmethod
    def bind(func: Func, bound: bool, args: Args) -> dict[int, V]:
        offset = 1 if bound else 0
        positional = len(func.node.args.posonlyargs) + len(func.node.args.args)
        out: dict[int, V] = {}
        for i, value in enumerate(args.pos):
            index = i + offset
            out[index if index < positional else len(func.params)] = value
        for name, value in args.kw.items():
            if name in func.params:
                out[func.params.index(name)] = value
            else:
                out[len(func.params) + 1] = value
        return out

    def add_edges(self, node: ast.Call, func: Func, by_index: dict[int, V], fr: Frame) -> None:
        from .engine import Edge

        for index, value in by_index.items():
            if value.typ and value.typ != "@upload":
                self.param_types[(func.qual, index)].add(value.typ)
            for origin, taint in value.all_taint().items():
                step = self.step(fr, node.lineno, f"passed to {func.name}()")
                self.edges[(func.qual, index)].setdefault((origin, fr.module.path, node.lineno), Edge(origin, taint.add(step)))

    def substitute(self, node: ast.Call, result: V, func: Func, by_index: dict[int, V], fr: Frame, depth: int = 0) -> V:
        from .values import Taint, merge_taint

        taint: dict = {}
        for origin, t in result.taint.items():
            if origin.kind != "param" or origin.func != func.qual:
                merge_taint(taint, {origin: t})
                continue
            arg = by_index.get(origin.index)
            if arg is None:
                continue
            step = self.step(fr, node.lineno, f"returned from {func.name}()")
            for src, s in arg.all_taint().items():
                moved = Taint(s.neutral | t.neutral, s.steps, "sql" if "sql" in (s.embedded, t.embedded) else s.embedded or t.embedded, s.guard or t.guard)
                merge_taint(taint, {src: moved.add(step)})
        fields = result.fields
        if fields is not None and depth < 3:
            fields = {k: self.substitute(node, v, func, by_index, fr, depth + 1) for k, v in fields.items()}
        passthrough = result.taint and not any(t.embedded for t in result.taint.values())
        prefix = None if passthrough else result.prefix
        return V(taint, result.const, fields, result.typ, prefix, result.ref)

    def construct(self, node: ast.Call, qual: str, args: Args, fr: Frame) -> V:
        cls = self.p.classes[qual]
        init = self.find_method(cls, "__init__")
        if init is not None:
            self.call_project(node, init, True, args, fr)
            return V(typ=qual)
        out = V(typ=qual)
        if args.kw and "**" not in args.kw:
            out.fields = dict(args.kw)
        elif args.pos or args.kw:
            out.taint = union(*args.pos, *args.kw.values())
        return out

    # ---- library calls ------------------------------------------------------
    def library_call(self, node: ast.Call, qual: str, method: str, recv: V, args: Args, st: State, fr: Frame) -> V:
        everything = [*args.pos, *args.kw.values()]
        if qual in K.RESPONSE_CALLS:
            return V(self.remote("reply from another server", fr.module, node.lineno, "response").taint, typ="")
        if qual.startswith("lxml.") and qual.endswith("XMLParser"):
            loose = [args.kw.get(k, V()).const for k in ("resolve_entities", "load_dtd", "dtd_validation")]
            if any(v is True for v in loose) or args.kw.get("no_network", V()).const is False:
                return V(typ="@xxe")
        if qual == "re.compile" and args.pos:
            return V(typ="re.Pattern", fields={"@pattern": args.pos[0]})
        if qual == "re.sub" and len(args.pos) >= 3:
            strict = isinstance(args.pos[0].const, str) and re.match(r"^\[\^[^\]./<>'\"$;&|`]*\][+*]?$", args.pos[0].const.replace("\\.", "").replace("\\w", "w"))
            value = V(union(args.pos[1], args.pos[2]))
            return neutralise(value, K.ALL) if strict else value
        if qual in ("os.path.join", "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath"):
            taint = union(*everything)
            many = len(everything) > 1
            head = everything[0].head() if everything else None
            return V(self.embed(taint, "") if many else taint, typ="pathlib.Path" if "pathlib" in qual else "", prefix=head)
        if qual in K.PASS_THROUGH:
            out = V(union(*everything), prefix=everything[0].head() if everything and everything[0].taint else None)
            if qual in ("json.loads", "str", "dict") and everything:
                out.typ = ""
            if qual in ("list", "tuple", "dict", "copy.copy", "copy.deepcopy", "typing.cast") and everything and everything[-1].fields is not None:
                out.fields = everything[-1].fields
                out.taint = everything[-1].taint
            return neutralise(out, K.SANITISERS[qual]) if qual in K.SANITISERS else out
        if qual in K.SANITISERS:
            classes = K.SANITISERS[qual]
            return V() if classes == K.ALL else neutralise(V(union(*everything)), classes)
        if method:
            return self.method_call(node, qual, method, recv, args, st)
        if qual[:1].isupper() or qual.rpartition(".")[2][:1].isupper() or qual.rpartition(".")[2] in ("session",):
            return V(typ=qual)
        return V()

    def method_call(self, node: ast.Call, qual: str, method: str, recv: V, args: Args, st: State) -> V:
        everything = [*args.pos, *args.kw.values()]
        name = dotted(node.func.value) if isinstance(node.func, ast.Attribute) else ""
        if method in MUTATORS and name in st.env and everything:
            self.mutate(name, method, recv, args, st)
            return V()
        if method in K.CLEAN_METHODS:
            return V()
        if recv.typ.startswith("pathlib") and method in ("joinpath", "with_name", "relative_to"):
            return V(self.embed(union(recv, *everything), ""), typ=recv.typ, prefix=recv.prefix)
        if method == "format" and isinstance(recv.const, str):
            return self.template(recv.const, "{", *everything)
        if method == "join" and (isinstance(recv.const, str) or not recv.taint) and args.pos:
            inner = args.pos[0]
            if inner.fields:
                parts: list[V] = []
                for i, part in enumerate(inner.fields.values()):
                    parts += [recv, part] if i else [part]
                return self.concat(parts)
            return V(self.embed(union(*everything), ""))
        if method == "pop" and recv.fields is not None:
            return self.pop(name, recv, args, st)
        if method == "get" and recv.fields is not None and args.pos and isinstance(args.pos[0].const, str):
            return recv.fields.get(args.pos[0].const, args.pos[1] if len(args.pos) > 1 else V())
        if method == "get" and recv.typ == "" and not recv.taint and recv.fields is None and not recv.ref:
            return V()
        if recv.all_taint() and method in STR_PROPAGATE:
            if method == "replace" and args.pos and args.pos[0].const == "'":
                return neutralise(V(union(V(recv.all_taint()), *everything)), frozenset({"xpath"}))
            extra = everything if method in ("format", "join", "replace", "get", "pop", "setdefault") else []
            keep = recv.prefix if method in ("strip", "encode", "decode", "rstrip", "format") else None
            typ = recv.typ if recv.typ.startswith("pathlib") else ""
            return V(union(V(recv.all_taint()), *extra), typ=typ, prefix=keep)
        if isinstance(recv.const, str) and method in ("strip", "lower", "upper", "encode", "decode", "replace"):
            return recv if not everything else V(union(*everything), prefix=CLEAN_PREFIX)
        if qual and qual.rpartition(".")[2][:1].isupper():
            return V(typ=qual)
        if qual in ("requests.session",):
            return V(typ="requests.Session")
        return V()

    def mutate(self, name: str, method: str, recv: V, args: Args, st: State) -> None:
        from .values import merge_taint

        value = args.pos[-1] if args.pos else V(union(*args.kw.values()))
        if method == "append" and recv.fields is not None and list(recv.fields) == list(range(len(recv.fields))):
            st.env[name] = V(recv.taint, UNSET, {**recv.fields, len(recv.fields): value}, recv.typ)
            return
        if method == "update" and recv.fields is not None and value.fields is not None:
            st.env[name] = V(recv.taint, UNSET, {**recv.fields, **value.fields}, recv.typ)
            return
        merged = V(dict(recv.taint), UNSET, recv.fields, recv.typ)
        merge_taint(merged.taint, value.all_taint())
        st.env[name] = merged

    def pop(self, name: str, recv: V, args: Args, st: State) -> V:
        keys = list(recv.fields)
        key = args.pos[0].const if args.pos else (keys[-1] if keys else None)
        if key not in recv.fields:
            return V(recv.all_taint()) if key is UNSET else V()
        value = recv.fields[key]
        rest = {k: v for k, v in recv.fields.items() if k != key}
        if keys == list(range(len(keys))):
            rest = dict(enumerate(rest.values()))
        if name in st.env:
            st.env[name] = V(recv.taint, UNSET, rest, recv.typ)
        return value

