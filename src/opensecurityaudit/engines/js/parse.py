"""Parses JavaScript and TypeScript and indexes functions, imports and exports."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte")
_JS = Language(tree_sitter_javascript.language())
_TS = Language(tree_sitter_typescript.language_typescript())
_TSX = Language(tree_sitter_typescript.language_tsx())
FUNCTIONS = {"function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function", "generator_function_declaration"}
CLASSES = {"class_declaration", "abstract_class_declaration", "class"}
SCRIPT = re.compile(r"<script\b[^>]{0,2000}>([\s\S]*?)(?:</script>|\Z)", re.I)
HEAD = r"\s*(?:(?://[^\n]*\n|/\*(?:[^*]|\*(?!/))*+\*/)\s*)*+"  # comments before the first line; written so that it can match in one way only
MAX_DEPTH = 220


@dataclass(slots=True, eq=False)
class Func:
    module: Module
    node: Node
    name: str
    params: list[Node]
    cls: str = ""
    exported: bool = False
    is_async: bool = False

    @property
    def line(self) -> int:
        return self.node.start_point[0] + 1

    @property
    def body(self) -> Node | None:
        return self.node.child_by_field_name("body")


@dataclass(slots=True, eq=False)
class Module:
    path: str
    source: bytes
    root: Node
    lines: list[str]
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)  # local name -> (module, exported name)
    exports: dict[str, Node] = field(default_factory=dict)
    star: list[str] = field(default_factory=list)
    funcs: dict[int, Func] = field(default_factory=dict)  # by start byte
    values: dict[str, Node] = field(default_factory=dict)  # names given a value at the top of the file
    calls: list[Node] = field(default_factory=list)
    classes: list[Node] = field(default_factory=list)
    use_server: bool = False
    use_client: bool = False
    broken: int = 0

    def text(self, node: Node | None) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8", "replace") if node is not None else ""

    def line(self, number: int) -> str:
        return self.lines[number - 1].strip()[:240] if 0 < number <= len(self.lines) else ""


def script_of(path: str, text: str) -> str:
    """Only the script part of a component file, with line numbers kept."""
    if not path.endswith((".vue", ".svelte")):
        return text
    out, at = [], 0
    for m in SCRIPT.finditer(text):
        out.append("\n" * text.count("\n", at, m.start(1)) + m.group(1))
        at = m.end(1)
    return "".join(out)


def parse(path: str, text: str) -> Module:
    text = script_of(path, text)
    source = text.encode("utf-8", "replace")
    language = _JS if path.endswith((".js", ".jsx", ".mjs", ".cjs")) else _TSX if path.endswith(".tsx") else _TS
    root = Parser(language).parse(source).root_node
    module = Module(path, source, root, text.split("\n"))
    head = text[:600]
    module.use_server = bool(re.match(HEAD + r"['\"]use server['\"]", head))
    module.use_client = bool(re.match(HEAD + r"['\"]use client['\"]", head))
    _index(module)
    return module


def walk(node: Node):
    """Every node below this one, without recursion."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def string(module: Module, node: Node | None) -> str | None:
    if node is None:
        return None
    if node.type == "string":
        return module.text(node)[1:-1]
    if node.type == "template_string" and not any(c.type == "template_substitution" for c in node.children):
        return module.text(node)[1:-1]
    return None


def _index(m: Module) -> None:
    for node in walk(m.root):
        kind = node.type
        if kind == "ERROR":
            m.broken += 1
        elif kind == "call_expression":
            m.calls.append(node)
        elif kind in CLASSES:
            m.classes.append(node)
        elif kind in FUNCTIONS:
            _function(m, node)
        elif kind == "import_statement":
            _import(m, node)
        elif kind == "export_statement":
            _export(m, node)
        elif kind == "variable_declarator":
            _require(m, node)
            _value(m, node)
        elif kind == "assignment_expression":
            _commonjs(m, node)


def _function(m: Module, node: Node) -> None:
    name = m.text(node.child_by_field_name("name"))
    parent = node.parent
    if not name and parent is not None:
        if parent.type == "variable_declarator":
            name = m.text(parent.child_by_field_name("name"))
        elif parent.type == "pair":
            name = m.text(parent.child_by_field_name("key")).strip("'\"")
        elif parent.type == "assignment_expression":
            name = m.text(parent.child_by_field_name("left")).rpartition(".")[2]
        elif parent.type in ("public_field_definition", "field_definition"):
            name = m.text(parent.child_by_field_name("name") or parent.child_by_field_name("property"))
        elif parent.type == "arguments" and parent.parent is not None and parent.parent.parent is not None and parent.parent.parent.type == "variable_declarator":
            name = m.text(parent.parent.parent.child_by_field_name("name"))  # const f = wrap(async () => {})
    cls = ""
    up = parent
    while up is not None and up.type not in FUNCTIONS:
        if up.type in ("class_declaration", "class"):
            cls = m.text(up.child_by_field_name("name"))
            break
        up = up.parent
    single = node.child_by_field_name("parameter")
    group = node.child_by_field_name("parameters")
    params = [single] if single is not None else [c for c in group.named_children if c.type != "comment"] if group is not None else []
    m.funcs[node.start_byte] = Func(m, node, name, params, cls, is_async=any(c.type == "async" for c in node.children[:3]))


def _import(m: Module, node: Node) -> None:
    source = string(m, node.child_by_field_name("source"))
    clause = next((c for c in node.named_children if c.type == "import_clause"), None)
    if source is None or clause is None:
        return
    for part in clause.named_children:
        if part.type == "identifier":
            m.imports[m.text(part)] = (source, "default")
        elif part.type == "namespace_import":
            m.imports[m.text(part.named_children[-1])] = (source, "*")
        elif part.type == "named_imports":
            for spec in part.named_children:
                name = m.text(spec.child_by_field_name("name"))
                m.imports[m.text(spec.child_by_field_name("alias")) or name] = (source, name)


def _export(m: Module, node: Node) -> None:
    source = string(m, node.child_by_field_name("source"))
    inner = node.child_by_field_name("declaration") or node.child_by_field_name("value")
    default = any(c.type == "default" for c in node.children)
    if source is not None and any(c.type == "*" for c in node.children):
        m.star.append(source)
    for clause in (c for c in node.named_children if c.type == "export_clause"):
        for spec in clause.named_children:
            name = m.text(spec.child_by_field_name("name"))
            alias = m.text(spec.child_by_field_name("alias")) or name
            if source is not None:
                m.imports[f"\0{alias}"] = (source, name)
            m.exports[alias] = spec
    if inner is None:
        return
    if default:
        m.exports["default"] = inner
    if inner.type in ("function_declaration", "class_declaration", "generator_function_declaration", "abstract_class_declaration"):
        m.exports[m.text(inner.child_by_field_name("name")) or "default"] = inner
    for decl in (c for c in inner.named_children if c.type == "variable_declarator"):
        value = decl.child_by_field_name("value")
        if value is not None:
            m.exports[m.text(decl.child_by_field_name("name"))] = value


def _value(m: Module, node: Node) -> None:
    name, value, up = node.child_by_field_name("name"), node.child_by_field_name("value"), node.parent.parent if node.parent is not None else None
    if name is not None and value is not None and name.type == "identifier" and up is not None and up.type in ("program", "export_statement"):
        m.values.setdefault(m.text(name), value)


def _require(m: Module, node: Node) -> None:
    value = node.child_by_field_name("value")
    name = node.child_by_field_name("name")
    member = ""
    if value is not None and value.type == "await_expression":
        value = value.named_children[0]
    if value is not None and value.type == "member_expression":
        member = m.text(value.child_by_field_name("property"))
        value = value.child_by_field_name("object")
    if value is None or name is None or value.type != "call_expression":
        return
    callee, args = m.text(value.child_by_field_name("function")), value.child_by_field_name("arguments")
    source = string(m, args.named_children[0]) if args is not None and args.named_children else None
    if callee not in ("require", "import") or source is None:
        return
    if name.type == "identifier":
        m.imports[m.text(name)] = (source, member or "*")
    elif name.type == "object_pattern":
        for part in name.named_children:
            if part.type == "shorthand_property_identifier_pattern":
                m.imports[m.text(part)] = (source, m.text(part))
            elif part.type == "pair_pattern":
                m.imports[m.text(part.child_by_field_name("value"))] = (source, m.text(part.child_by_field_name("key")))


def _commonjs(m: Module, node: Node) -> None:
    left, right = m.text(node.child_by_field_name("left")), node.child_by_field_name("right")
    if right is None:
        return
    if left == "module.exports":
        m.exports["default"] = right
        if right.type == "object":
            for part in right.named_children:
                if part.type == "shorthand_property_identifier":
                    m.exports[m.text(part)] = part
                elif part.type == "pair":
                    m.exports[m.text(part.child_by_field_name("key")).strip("'\"")] = part.child_by_field_name("value")
                elif part.type == "method_definition":
                    m.exports[m.text(part.child_by_field_name("name"))] = part
    elif left.startswith(("module.exports.", "exports.")):
        m.exports[left.rpartition(".")[2]] = right


class Project:
    def __init__(self, files: dict[str, str]) -> None:
        self.modules: dict[str, Module] = {}
        self.failed: list[str] = []
        for path, text in files.items():
            try:
                self.modules[path] = parse(path, text)
            except (ValueError, RecursionError) as exc:
                self.failed.append(f"{path}: {type(exc).__name__}")
        self.methods: dict[str, list[Func]] = {}
        for module in self.modules.values():
            exported = {n.start_byte for n in module.exports.values() if n is not None}
            for func in module.funcs.values():
                func.exported = func.node.start_byte in exported or func.name in module.exports
                if func.cls and func.name:
                    self.methods.setdefault(func.name, []).append(func)
        self.packages = {src for m in self.modules.values() for src, _ in m.imports.values()}

    def resolve(self, module: Module, source: str) -> Module | None:
        """The project file behind an import, or None for a package."""
        if source.startswith("."):
            bases = [posixpath.normpath(posixpath.join(posixpath.dirname(module.path), source))]
        elif source.startswith(("@/", "~/", "#/")):
            parts = module.path.split("/")
            roots = ["/".join(parts[:i]) for i in range(len(parts) - 1, -1, -1)]
            bases = [posixpath.normpath(posixpath.join(r, mid, source[2:])) for r in roots for mid in ("", "src", "app")]
        else:
            bases = [posixpath.join("src", source), source] if "/" in source else []
        for base in bases:
            stem = re.sub(r"\.(m|c)?js$", "", base)
            for option in (base, *(stem + s for s in SUFFIXES), *(f"{base}/index{s}" for s in SUFFIXES)):
                if option in self.modules:
                    return self.modules[option]
        return None

    def exported(self, module: Module, name: str, depth: int = 0) -> tuple[Module, Node] | None:
        """Follows re-exports to the node that defines a name."""
        if depth > 6:
            return None
        node = module.exports.get(name)
        if node is not None:
            if f"\0{name}" in module.imports:
                source, original = module.imports[f"\0{name}"]
                target = self.resolve(module, source)
                return self.exported(target, original, depth + 1) if target else None
            return module, node
        for source in module.star:
            target = self.resolve(module, source)
            if target and (found := self.exported(target, name, depth + 1)):
                return found
        return None
