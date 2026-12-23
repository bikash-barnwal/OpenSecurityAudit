"""Calls into the standard library and other packages: what they give back."""

from __future__ import annotations

import ast
import re

from . import knowledge as K
from .indexer import dotted
from .state import Args, Frame, State
from .values import CLEAN_PREFIX, UNSET, V, neutralise, union


STR_PROPAGATE = frozenset(
    ["get", "getlist", "getone", "getall", "get_list", "pop", "popitem", "items", "keys", "values", "strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize", "replace", "split", "rsplit", "splitlines", "partition", "rpartition", "encode", "decode", "format", "join", "copy", "read", "readline", "readlines", "setdefault", "casefold", "zfill", "ljust", "rjust", "center", "expandtabs", "translate", "swapcase", "json", "text", "to_dict", "as_posix", "resolve", "absolute", "joinpath", "with_suffix", "removeprefix", "removesuffix", "group", "groups", "groupdict", "getvalue", "get_json", "get_data", "dict", "model_dump", "first", "as_string", "absolute", "expanduser", "geturl", "_replace", "hex", "readinto", "data", "tolist"]
)
MUTATORS = frozenset(["append", "extend", "insert", "add", "update", "write", "appendleft", "setdefault"])


class Library:
    """Mixed into Engine, through CallMixin."""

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
            if qual in ("str", "repr", "format"):
                return neutralise(out, frozenset({"nosql"}))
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
