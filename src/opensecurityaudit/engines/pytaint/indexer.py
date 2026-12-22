"""Parses a Python project and indexes modules, functions, classes and URL routes."""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path

from .knowledge import ROUTE_DECORATORS

MAX_DEPTH_SOURCE = 400_000  # bytes; larger files are generated code or data
DJANGO_CONVERTER = re.compile(r"<(?:(\w{1,40}):)?(\w{1,80})>")
DJANGO_REGEX_GROUP = re.compile(r"\(\?P<(\w{1,80})>((?:[^()\\]|\\.){1,200})\)")
SAFE_GROUP = re.compile(r"^(\\d|\[0-9\]|\[\\d\]|\[0-9a-f-?\]|\[\\w-\]|\[-\\w\]|\\w)[+*]?(\{\d+(,\d*)?\})?$")


@dataclass(slots=True)
class Func:
    qual: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    module: Module
    cls: Cls | None = None
    routes: list[str] = field(default_factory=list)
    params: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.node.name

    @property
    def is_method(self) -> bool:
        return self.cls is not None and "staticmethod" not in decorator_names(self.node)


@dataclass(slots=True)
class Cls:
    qual: str
    node: ast.ClassDef
    module: Module
    bases: list[str] = field(default_factory=list)
    methods: dict[str, Func] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class Module:
    name: str
    path: str  # relative to the project root
    tree: ast.Module
    lines: list[str]
    imports: dict[str, str] = field(default_factory=dict)
    funcs: dict[str, Func] = field(default_factory=dict)
    classes: dict[str, Cls] = field(default_factory=dict)


@dataclass
class Project:
    root: Path
    modules: dict[str, Module] = field(default_factory=dict)
    funcs: dict[str, Func] = field(default_factory=dict)
    classes: dict[str, Cls] = field(default_factory=dict)
    safe_url_params: set[str] = field(default_factory=set)
    url_params: set[str] = field(default_factory=set)
    skipped: list[tuple[str, str]] = field(default_factory=list)


def dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join([node.id, *reversed(parts)])


def decorator_names(node: ast.AST) -> list[str]:
    out = []
    for dec in getattr(node, "decorator_list", []):
        target = dec.func if isinstance(dec, ast.Call) else dec
        out.append(dotted(target))
    return out


def annotation_name(node: ast.AST | None) -> str:
    """Outermost useful type name: Optional[int] -> int, Annotated[str, X] -> str."""
    if node is None:
        return ""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.split("[")[0].strip()
    if isinstance(node, ast.BinOp):
        return annotation_name(node.left) if not _is_none(node.left) else annotation_name(node.right)
    if isinstance(node, ast.Subscript):
        outer = dotted(node.value).rsplit(".", 1)[-1]
        inner = node.slice.elts[0] if isinstance(node.slice, ast.Tuple) and node.slice.elts else node.slice
        if outer in ("Optional", "Annotated", "Union", "List", "list", "Sequence", "Set", "set", "tuple", "Tuple"):
            return annotation_name(inner)
        return outer
    return dotted(node)


def _is_none(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def module_name(rel: Path) -> str:
    parts = list(rel.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    if parts and parts[0] == "src" and len(parts) > 1:
        parts = parts[1:]
    return ".".join(parts) or "__init__"


def build(root: Path, files: list[Path]) -> Project:
    project = Project(root)
    for path in files:
        rel = path.relative_to(root)
        try:
            raw = path.read_bytes()
            if len(raw) > MAX_DEPTH_SOURCE:
                project.skipped.append((str(rel), "file is larger than 400 kB"))
                continue
            text = raw.decode("utf-8", "replace")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text)
            module = Module(module_name(rel), rel.as_posix(), tree, text.splitlines())
            _index_module(project, module)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
            project.skipped.append((str(rel), f"could not be parsed as Python 3 ({type(exc).__name__})"))
            continue
        project.modules[module.name] = module
        _collect_url_params(project, text)
    return project


def _collect_url_params(project: Project, text: str) -> None:
    if "path(" not in text and "url(" not in text and "route(" not in text:
        return
    for conv, name in DJANGO_CONVERTER.findall(text):
        (project.safe_url_params if conv in ("int", "uuid", "slug", "float") else project.url_params).add(name)
    for name, pattern in DJANGO_REGEX_GROUP.findall(text):
        (project.safe_url_params if SAFE_GROUP.match(pattern) else project.url_params).add(name)


def _index_module(project: Project, module: Module) -> None:
    package = module.name if module.path.endswith("__init__.py") else module.name.rpartition(".")[0]
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                module.imports[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parent = package.split(".") if package else []
                parent = parent[: len(parent) - (node.level - 1)] if node.level > 1 else parent
                base = ".".join([*parent, *([base] if base else [])])
            for alias in node.names:
                module.imports[alias.asname or alias.name] = f"{base}.{alias.name}" if base else alias.name
    _index_body(project, module, module.tree.body, module.name, None)


def _index_body(project: Project, module: Module, body: list[ast.stmt], prefix: str, cls: Cls | None) -> None:
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func = Func(f"{prefix}.{node.name}", node, module, cls)
            args = node.args
            func.params = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
            func.routes = _routes(node)
            if func.qual in project.funcs:
                func.qual = f"{func.qual}@{node.lineno}"
            project.funcs[func.qual] = func
            if cls is not None:
                cls.methods.setdefault(node.name, func)
            else:
                module.funcs.setdefault(node.name, func)
            _index_body(project, module, node.body, f"{func.qual}.<locals>", None)
        elif isinstance(node, ast.ClassDef):
            entry = Cls(f"{prefix}.{node.name}", node, module, [dotted(b) for b in node.bases])
            for stmt in node.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    entry.annotations[stmt.target.id] = annotation_name(stmt.annotation)
            project.classes[entry.qual] = entry
            module.classes.setdefault(node.name, entry)
            _index_body(project, module, node.body, entry.qual, entry)
        elif isinstance(node, (ast.If, ast.Try, ast.With)):
            inner = [*node.body, *getattr(node, "orelse", []), *getattr(node, "finalbody", [])]
            for handler in getattr(node, "handlers", []):
                inner.extend(handler.body)
            _index_body(project, module, inner, prefix, cls)


def _routes(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    out = []
    for dec in node.decorator_list:
        if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
            continue
        if dec.func.attr not in ROUTE_DECORATORS:
            continue
        first = dec.args[0] if dec.args else next((k.value for k in dec.keywords if k.arg in ("path", "rule")), None)
        text = first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else ""
        if text.startswith("/") or text == "" or dec.func.attr in ("route", "websocket"):
            out.append(text)
    return out
