"""Reads conditions: which values are safe when a check passes."""

from __future__ import annotations

import re

from tree_sitter import Node

from . import know
from .values import Env

Guard = tuple[str, frozenset[str], str]  # name, classes that are now safe, or a note when the effect isn't known
ADDRESS = frozenset({"ssrf", "redirect"})
NONE: frozenset[str] = frozenset()


def read_guards(flow, node: Node | None, truth: bool, env: Env) -> list[Guard]:
    if node is None:
        return []
    m = flow.module
    kind = node.type
    if kind == "parenthesized_expression":
        return read_guards(flow, node.named_children[0], truth, env) if node.named_children else []
    if kind == "unary_expression":
        op = m.text(node.child_by_field_name("operator"))
        return read_guards(flow, node.child_by_field_name("argument"), not truth, env) if op == "!" else []
    if kind == "await_expression":
        return read_guards(flow, node.named_children[0], truth, env)
    if kind == "binary_expression":
        return _binary(flow, node, truth, env)
    if kind == "call_expression":
        return _call(flow, node, truth, env)
    if kind in ("identifier", "member_expression") and truth:
        return _stored_result(flow, node, env)
    return []


def read_assertion(flow, statement: Node, env: Env) -> list[Guard]:
    """`await assertAllowedHost(url);` on its own line: it throws, or the value is fine. Its body has to show that it looks at the address."""
    node = statement.named_children[0] if statement.named_children else None
    if node is not None and node.type == "await_expression" and node.named_children:
        node = node.named_children[0]
    if node is None or node.type != "call_expression":
        return []
    callee, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
    if callee is None or args is None or not re.match(r"^(assert|ensure|require|validate|check|verify|guard|reject)[A-Z_]", flow.module.text(callee).rpartition(".")[2]):
        return []
    names = [flow.module.text(a) for a in args.named_children if a.type in ("identifier", "member_expression")]
    bodies = [f.module.text(f.node) for f in flow.ev(callee, env).funcs]
    proven = any(re.search(r"\bthrow\b", b) and re.search(r"hostname|\blookup\b|\bresolve[46]?\(|private|loopback|169\.254|allow_?(?:list|ed)|\begress", b, re.I) for b in bodies)
    return [g for n in names for g in _named(flow, n, ADDRESS, env)] if proven else []


def _binary(flow, node: Node, truth: bool, env: Env) -> list[Guard]:
    m = flow.module
    op = m.text(node.child_by_field_name("operator"))
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    if op in ("&&", "||"):
        both = truth if op == "&&" else not truth
        if not both and op == "&&":  # `if (p !== base && !p.startsWith(base + sep)) throw`: either way p is inside base
            one = re.match(r"([\w$.]+)\s*!==?\s*[\w$.]+$", m.text(left))
            inner = read_guards(flow, right, False, env)
            if one and any(name == one.group(1) and "path" in classes for name, classes, _ in inner):
                return inner
        return read_guards(flow, left, truth, env) + read_guards(flow, right, truth, env) if both else []
    if op in ("===", "==", "!==", "!="):
        same = truth == op.startswith("=")
        for one, other in ((left, right), (right, left)):
            text = m.text(one)
            if text.startswith("typeof ") and same and m.text(other).strip("'\"") in ("string", "number", "boolean"):
                safe = frozenset({"nosql"}) if "string" in m.text(other) else know.ALL
                return [(text[7:].strip("() "), safe, "")]
            if same and other.type in ("string", "number") and one.type in ("identifier", "member_expression", "subscript_expression"):
                return _named(flow, text, know.ALL, env)
            if one.type == "call_expression" and re.search(r"\.indexOf\($|\.indexOf\(", text) and m.text(other) == "-1":
                return _call(flow, one, not same, env)
            if same and re.search(r"\.(origin|host|hostname)$", text) and one.type == "member_expression":
                return _named(flow, text, ADDRESS, env)
    if op in (">", ">=", "<") and "indexOf(" in m.text(left):
        return _call(flow, left if left.type == "call_expression" else node, truth == (op != "<"), env) if left.type == "call_expression" else []
    return []


def _named(flow, text: str, classes: frozenset[str], env: Env) -> list[Guard]:
    """The value, and for addresses and derived values also the value it was worked out from."""
    text = text.replace("?.", ".")
    out: list[Guard] = [(text, classes, "")]
    base = text.split(".")[0]
    derived = re.search(r"\.(hostname|host|origin|protocol|pathname)$", text)
    if derived or text in _aliases(env):
        reach = classes & ADDRESS if derived else classes & (ADDRESS | {"path", "cmd", "ssti", "code", "sql"})
        if derived and text.endswith("protocol"):
            return [(text, classes, "")]
        for name in env.sources(base if derived else text):
            if name != text and re.fullmatch(r"[\w$.]+", name) and not re.fullmatch(r"URL|path|new|req|request|process.*", name):
                out.append((name, reach, ""))
        if derived:
            out.append((base, reach, ""))
    return out


def _aliases(env: Env) -> set[str]:
    out: set[str] = set()
    at: Env | None = env
    while at is not None:
        out |= at.alias.keys()
        at = at.parent
    return out


def _call(flow, node: Node, truth: bool, env: Env) -> list[Guard]:
    m = flow.module
    callee = node.child_by_field_name("function")
    args = [a for a in (node.child_by_field_name("arguments") or node).named_children if a.type != "comment"]
    if callee is None or not args:
        return []
    name = m.text(callee).replace("?.", ".")
    first = _plain(m.text(args[0]))
    method = name.rpartition(".")[2]
    owner = name.rpartition(".")[0]
    if method in ("includes", "has", "indexOf", "hasOwnProperty") or name in ("Object.hasOwn",):
        if name == "Object.hasOwn" or name.endswith("hasOwnProperty.call"):
            first = m.text(args[1]) if len(args) > 1 else first
        tainted_list = bool(flow.ev(callee.child_by_field_name("object"), env).all()) if callee.type == "member_expression" else False
        listed = know.LIST_NAME.search(owner.rpartition(".")[2]) or owner.startswith(("[", "new Set")) or _is_list(flow, callee, env)
        if truth and listed and not tainted_list and args[0].type not in ("string",):
            return _named(flow, first, know.ALL, env)
        if not truth and tainted_list and args[0].type == "string" and first.strip("'\"") == "/":
            return [(owner, frozenset({"path"}), "")]  # without a slash a name can't leave its folder
        if not truth and tainted_list and args[0].type == "string" and first.strip("'\"") in ("..", "../"):
            return [(owner, NONE, "a check for '..'")]
        return []
    if method == "test" and callee.type == "member_expression":
        pattern = _pattern(flow, callee.child_by_field_name("object"), env)
        if not truth:
            return [(first, NONE, "a pattern check")] if pattern else []
        strict = bool(re.match(r"^/\^(?!.*(\.\*|\.\+|\\S|\[\^))[\s\S]*\$/[a-z]*$", pattern or ""))
        return _named(flow, first, know.ALL, env) if strict else [(first, NONE, "a pattern check")]
    if method == "startsWith" and truth:
        arg = first
        if know.BASE_NAME.search(arg):
            return _named(flow, owner, frozenset({"path"}), env)
        text = arg.strip("'\"`")
        if re.match(r"https?://[^/]+/", text):
            return _named(flow, owner, ADDRESS, env)
        return [(owner, NONE, f"a check that it starts with {arg[:30]}")]
    if re.search(r"^(validator\.)?is(UUID|Uuid|Int|Numeric|Alphanumeric|Alpha|MongoId|Hexadecimal|Boolean|In|Date|ISO8601)$|^Number\.is(Integer|SafeInteger|Finite)$|(^|\.)isValid(ObjectId)?$|^uuidValidate$|^validate$", name) and truth:
        safe = know.ALL if method != "validate" else NONE
        return _named(flow, first, safe, env) if safe else [(first, NONE, f"{name}()")]
    if name in ("isNaN", "Number.isNaN") and not truth:
        return _named(flow, first, know.ALL, env)
    if method == "some" and truth and callee.type == "member_expression" and know.LIST_NAME.search(owner.rpartition(".")[2]):
        inner = m.text(args[0])
        out: list[Guard] = []
        for word in set(re.findall(r"[A-Za-z_$][\w$]*(?:\.[\w$]+)*", inner)):
            exact = re.search(rf"===\s*{re.escape(word)}\b|\b{re.escape(word)}\s*===", inner)
            if env.find(word.split(".")[0]) is not None:
                out += _named(flow, word, know.ALL, env) if exact else [(word, NONE, "a list check that isn't exact")]
        return out
    if truth and len(args) > 1 and re.match(r"^(is|in|one|has|includes)[A-Z_]?", method) and know.LIST_NAME.search(m.text(args[1]).rpartition(".")[2]) and args[1].type in ("identifier", "member_expression"):
        return _named(flow, first, know.ALL, env)
    if re.match(r"^(is|has|validate|check|verify|assert|ensure|can)[A-Z_]?\w*$", method) and truth:
        return [(m.text(a), NONE, f"{method[:40]}()") for a in args if a.type in ("identifier", "member_expression")]
    return []


def _plain(text: str) -> str:
    """`(x ?? '') as string` and `String(x)` are still about x."""
    text = re.sub(r"\s+as\s+[\w.<>\[\]| ]+$", "", text.strip())
    text = re.sub(r"^String\((.*)\)$", r"\1", text)
    text = re.sub(r"\s*(\?\?|\|\|)\s*(['\"][^'\"]*['\"]|null|undefined)$", "", text.strip("() "))
    text = re.sub(r"\.(toLowerCase|toUpperCase|trim|toString)\(\)?$", "", text)
    return text.replace("?.", ".").replace("!", "")


def _is_list(flow, callee: Node, env: Env) -> bool:
    return callee.type == "member_expression" and flow.ev(callee.child_by_field_name("object"), env).kind == "list"


def _pattern(flow, node: Node | None, env: Env) -> str:
    if node is None:
        return ""
    if node.type == "regex":
        return flow.module.text(node)
    at = env.find(flow.module.text(node))
    if at is not None:
        for line in flow.module.lines:
            if hit := re.search(rf"\b{re.escape(flow.module.text(node))}\s*=\s*(/\^?.*/[a-z]*)\s*;?\s*$", line[:400]):
                return hit.group(1)
        return "/?/"
    return ""


def _stored_result(flow, node: Node, env: Env) -> list[Guard]:
    """`const ok = LIST.includes(x); if (ok)` works like the check itself."""
    text = flow.module.text(node)
    for source in env.sources(text) - {text}:
        if re.search(r"(allow|permit|valid|safe)\w*\.(includes|has)$", source, re.I):
            names = [n for n in env.sources(text) if n != text and n != source and re.fullmatch(r"[\w$]+", n) and n not in source]
            return [(n, know.ALL, "") for n in names]
    return []
