"""Django keeps its routes in urls.py, apart from the views. This joins the two and reads the checks on both."""

from __future__ import annotations

import ast
import re

from ..core.models import Route
from .pytaint.indexer import Cls, Module, Project, decorator_names, dotted
from .python_guards import AUTH_MARK, Guards

CALLS = ("path", "re_path", "url")
CHECKED_BASE = re.compile(r"LoginRequired|PermissionRequired|UserPassesTest|StaffRequired|SuperuserRequired|AccessMixin")
REST_BASE = re.compile(r"APIView|ViewSet|GenericAPI|(List|Create|Retrieve|Update|Destroy)\w*API")
OPEN_PERMISSION = re.compile(r"\bAllowAny\b|IsAuthenticatedOrReadOnly|DjangoModelPermissionsOrAnonReadOnly")
HANDLERS = ("get", "post", "put", "patch", "delete")
ACTIONS = {"list": "GET", "retrieve": "GET", "create": "POST", "update": "PUT", "partial_update": "PATCH", "destroy": "DELETE"}
WRITING_BASE = {"CreateView": ["POST"], "UpdateView": ["POST"], "DeleteView": ["POST"], "FormView": ["POST"], "CreateAPIView": ["POST"], "UpdateAPIView": ["PUT"], "DestroyAPIView": ["DELETE"], "ModelViewSet": ["GET", "POST", "PUT", "DELETE"]}
DEPTH = 5


class Urls:
    def __init__(self, project: Project, guards: Guards) -> None:
        self.p, self.guards = project, guards
        self.bodies: dict[tuple[str, int], str] = {}
        settings = [text for m in project.modules.values() if "settings" in m.path for text in ("\n".join(m.lines),)]
        self.all_views = any("LoginRequiredMiddleware" in text for text in settings)
        default = " ".join(m.group(1) for text in settings for m in re.finditer(r"DEFAULT_PERMISSION_CLASSES['\"]\s*:\s*[(\[]([^)\]]{0,400})", text))
        self.rest_default = bool(default) and not OPEN_PERMISSION.search(default)

    def routes(self) -> list[Route]:
        tables = {m.name: self._table(m) for m in self.p.modules.values() if "urlpatterns" in "".join(m.lines) or "router.register(" in "".join(m.lines)}
        joined = {name for table in tables.values() for _, view, _ in table if isinstance(view, str) for name in [self._home(view, tables)] if name}
        out: list[Route] = []
        for name in tables:
            if name not in joined:
                self._walk(name, "/", [], tables, out, DEPTH)
        return out

    def _home(self, name: str, tables: dict) -> str:
        return name if name in tables else next((t for t in tables if t.endswith("." + name) or name.endswith("." + t)), "")

    def _walk(self, name: str, prefix: str, marks: list[str], tables: dict, out: list[Route], depth: int) -> None:
        for path, view, extra in tables.get(name, []):
            full = re.sub(r"/{2,}", "/", prefix + path)
            if isinstance(view, str):
                if depth:
                    self._walk(self._home(view, tables), full, [*marks, *extra], tables, out, depth - 1)
                continue
            route = self._view(self.p.modules[name], view, full, [*marks, *extra])
            if route:
                out.append(route)

    def _table(self, module: Module) -> list[tuple[str, str | ast.expr, list[str]]]:
        """Each line of urls.py: the address, the view (or the name of another urls.py) and checks wrapped around it."""
        rows: list[tuple[str, str | ast.expr, list[str]]] = []
        for node in ast.walk(module.tree):
            if not isinstance(node, ast.Call) or len(node.args) < 2 or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
                continue
            name = dotted(node.func).rpartition(".")[2]
            if name not in CALLS and name != "register":
                continue
            path, view, marks = node.args[0].value.strip("^$"), node.args[1], []
            while isinstance(view, ast.Call) and view.args and dotted(view.func).rpartition(".")[2] not in ("include", "as_view"):
                wrapper = dotted(view.func)
                if AUTH_MARK.search(wrapper):
                    marks.append(wrapper)
                view = view.args[0]
            if isinstance(view, ast.Call) and dotted(view.func).rpartition(".")[2] == "include":
                inner = view.args[0] if view.args else None
                if isinstance(inner, ast.Constant) and isinstance(inner.value, str):
                    rows.append((path, inner.value, marks))
                continue
            rows.append((path, view.func.value if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute) else view, marks))
        return rows

    def _view(self, module: Module, view: ast.expr, path: str, marks: list[str]) -> Route | None:
        full = self.guards.full(module, dotted(view))
        func, cls = self.p.funcs.get(full), self.p.classes.get(full)
        if func:
            rest = "api_view" in " ".join(decorator_names(func.node))
            node, methods, seen = func.node, _methods(func.node), self.guards.marks(func)
            where, name, inputs = func.module, func.name, [p for p in func.params if p != "request"]
        elif cls:
            rest = any(REST_BASE.search(b) for b in cls.bases)
            node, methods, seen = cls.node, _class_methods(cls), self._class_marks(cls)
            where, name, inputs = cls.module, cls.node.name, []
        else:
            return None
        body = "\n".join(where.lines[node.lineno - 1 : node.end_lineno])
        opened = OPEN_PERMISSION.search(body)
        if self.all_views and "login_not_required" not in body:
            seen = [*seen, "LoginRequiredMiddleware"]
        if rest and self.rest_default and not opened:
            seen = [*seen, "DEFAULT_PERMISSION_CLASSES"]
        self.bodies[(where.path, node.lineno)] = body
        return Route(framework="django", methods=methods, path=path, file=where.path, line=node.lineno, symbol=name, auth=list(dict.fromkeys([*marks, *seen])), inputs=inputs[:12])

    def _class_marks(self, cls: Cls, depth: int = 3) -> list[str]:
        out = [b for b in cls.bases if CHECKED_BASE.search(b)]
        for stmt in cls.node.body:
            if isinstance(stmt, ast.Assign) and dotted(stmt.targets[0]) == "permission_classes" and not OPEN_PERMISSION.search(ast.unparse(stmt.value)) and re.search(r"\w", ast.unparse(stmt.value)):
                out.append(f"permission_classes {ast.unparse(stmt.value)}")
        for deco in [d for n in (cls.node, *(f.node for f in cls.methods.values())) for d in n.decorator_list]:
            text = ast.unparse(deco)
            if "method_decorator" in text and AUTH_MARK.search(text.partition("(")[2]):
                out.append(text[:80])
        for name, method in cls.methods.items():
            if name in (*HANDLERS, *ACTIONS, "dispatch", "get_queryset", "get_object", "has_permission") and not out:
                out += self.guards.marks(method)
        for base in cls.bases if depth and not out else []:
            parent = self.p.classes.get(self.guards.full(cls.module, base))
            if parent and parent is not cls:
                out += self._class_marks(parent, depth - 1)
        return out


def _methods(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    text = " ".join(ast.unparse(d) for d in node.decorator_list)
    named = [verb for verb in ("GET", "POST", "PUT", "PATCH", "DELETE") if f"'{verb}'" in text or f"require_{verb}" in text]
    if named:
        return named
    body = ast.unparse(node)
    found = [verb for verb in ("POST", "PUT", "PATCH", "DELETE") if f"'{verb}'" in body or f"request.{verb}" in body]
    return ["GET", *found] if found else ["ANY"]


def _class_methods(cls: Cls) -> list[str]:
    out = [name.upper() for name in HANDLERS if name in cls.methods] + [verb for name, verb in ACTIONS.items() if name in cls.methods]
    for base in cls.bases:
        for name, verbs in WRITING_BASE.items():
            if base.endswith(name):
                out += verbs
    return sorted(set(out)) or ["ANY"]
