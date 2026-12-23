"""Works out which Python routes check the caller: on the route, its router, its app or the code that joins them."""

from __future__ import annotations

import ast
import re
from collections import defaultdict

from .pytaint.indexer import Func, Module, Project, decorator_names, dotted

AUTH_MARK = re.compile(r"(login|auth|permission|jwt|token_required|token_auth|require|protected|admin|current_user|get_user|verify|role|principal|access|session)", re.I)
VERBS = ("route", "get", "post", "put", "delete", "patch", "options", "head", "websocket", "api_route")
DATABASE = re.compile(r"^(get|create|make|new)?_?((async|a?sync|db|sql|database|read|write)_?)*(session|db|sessionlocal|session_?maker)(_?(dep|dependency|local|factory|maker))?$", re.I)
NOT_A_LOGIN = re.compile(r"(^|\.)require_(POST|GET|safe|http_methods|json|content_type)", re.I)
OPTIONAL = re.compile(r"optional|maybe|or_none|if_any|try_", re.I)
REFUSES = re.compile(r"\b40[13]\b|HTTP_40[13]|\bUnauthorized\b|\bForbidden\b|PermissionDenied")
SENDS_AWAY = re.compile(r"\babort\(|\bredirect\(|unauthorized\(", re.I)
IN_BODY = re.compile(r"current_user|session\[|session\.get|request\.user|verify_token|is_authenticated|get_jwt|authorization", re.I)
BUILDERS = ("APIRouter", "FastAPI", "Blueprint", "Flask", "Router")
DEPTH = 4
Key = tuple[str, str]  # module, variable


class Guards:
    def __init__(self, project: Project) -> None:
        self.p = project
        self.aliases: dict[str, tuple[Module, ast.expr]] = {}
        self.own: dict[Key, list[str]] = defaultdict(list)
        self.parents: dict[Key, list[tuple[Key, list[str]]]] = defaultdict(list)
        self.everywhere: list[str] = []
        self._known: dict[int, list[str]] = {}
        for module in project.modules.values():
            self._aliases(module)
        for module in project.modules.values():
            self._routers(module)

    def marks(self, func: Func) -> list[str]:
        """The checks a request passes before this route runs; empty when none was seen."""
        key = id(func.node)
        if key not in self._known:
            self._known[key] = list(dict.fromkeys([*self._on_route(func), *self._on_routers(func), *self.everywhere]))
        return self._known[key]

    def _aliases(self, module: Module) -> None:
        """`CurrentUser = Annotated[User, Depends(get_current_user)]`"""
        for node in module.tree.body:
            target, value = (node.targets[0], node.value) if isinstance(node, ast.Assign) else (getattr(node, "target", None), getattr(node, "value", None))
            if isinstance(target, ast.Name) and isinstance(value, ast.Subscript) and dotted(value.value).endswith("Annotated"):
                self.aliases[f"{module.name}.{target.id}"] = (module, value)

    def _routers(self, module: Module) -> None:
        text = "\n".join(module.lines)
        if not any(word in text for word in ("APIRouter(", "FastAPI(", "include_router(", "register_blueprint(", "before_request", "before_app_request")):
            return
        for node in ast.walk(module.tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and dotted(node.value.func).rpartition(".")[2] in BUILDERS:
                for target in node.targets:
                    self.own[(module.name, dotted(target))] += self._listed(node.value, module)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for name in decorator_names(node):
                    owner, _, hook = name.rpartition(".")
                    if hook in ("before_request", "before_app_request") and _turns_away(node):
                        self._hook(module, owner, hook, node.name)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self._joined(module, node, node.func)

    def _joined(self, module: Module, node: ast.Call, func: ast.Attribute) -> None:
        owner, first = dotted(func.value), dotted(node.args[0]) if node.args else ""
        if not first:
            return
        if func.attr in ("include_router", "register_blueprint"):
            self.parents[self._key(module, first)].append((self._key(module, owner), self._listed(node, module)))
        elif func.attr in ("before_request", "before_app_request"):
            found = self._function(module, first)
            if found and _turns_away(found.node):
                self._hook(module, owner, func.attr, first)

    def _hook(self, module: Module, owner: str, hook: str, name: str) -> None:
        key = self._key(module, owner)
        mark = f"{name} before every request"
        blueprint = any(key[1] == target and "Blueprint(" in line for target, line in _assigned(self.p.modules.get(key[0])))
        if hook == "before_app_request" or not blueprint:
            self.everywhere.append(mark)
        else:
            self.own[key].append(mark)

    def _on_route(self, func: Func) -> list[str]:
        module, node = func.module, func.node
        out = [d for d in decorator_names(node) if AUTH_MARK.search(d) and not NOT_A_LOGIN.search(d) and d.rpartition(".")[2] not in VERBS]
        for deco in node.decorator_list:
            if isinstance(deco, ast.Call):
                out += self._listed(deco, module)
        args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        for value in (*node.args.defaults, *node.args.kw_defaults, *(a.annotation for a in args)):
            if value is not None:
                out += self._depends(value, module)
        if not out and IN_BODY.search(" ".join(ast.unparse(s) for s in node.body[:6])):
            out.append("a check in the function")
        return out

    def _on_routers(self, func: Func) -> list[str]:
        out: list[str] = []
        for deco in func.node.decorator_list:
            target = deco.func if isinstance(deco, ast.Call) else deco
            if isinstance(target, ast.Attribute) and target.attr in VERBS and dotted(target.value):
                out += self._router(self._key(func.module, dotted(target.value)), DEPTH)
        return out

    def _router(self, key: Key, depth: int) -> list[str]:
        """Checks on this router, and those of every place it is joined to. One open way in means no check."""
        own = self.own.get(key, [])
        if own or not depth or not self.parents.get(key):
            return own
        ways = [[*marks, *self._router(parent, depth - 1)] for parent, marks in self.parents[key] if parent != key]
        return ways[0] if ways and all(ways) else []

    def _listed(self, call: ast.Call, module: Module) -> list[str]:
        return [mark for word in call.keywords if word.arg == "dependencies" for mark in self._depends(word.value, module)]

    def _depends(self, value: ast.expr, module: Module, depth: int = DEPTH) -> list[str]:
        """Names of the checks inside `Depends(...)`, following aliases made with Annotated."""
        out = []
        for node in ast.walk(value):
            if isinstance(node, ast.Call) and dotted(node.func).rpartition(".")[2] in ("Depends", "Security") and node.args:
                target = node.args[0].func if isinstance(node.args[0], ast.Call) else node.args[0]
                name = dotted(target)
                if name and self._refuses(module, name, depth):
                    out.append(name)
            elif isinstance(node, (ast.Name, ast.Attribute)) and depth:
                alias = self.aliases.get(self.full(module, dotted(node)))
                if alias and alias[1] is not value:
                    out += self._depends(alias[1], alias[0], depth - 1)
        return out

    def _refuses(self, module: Module, name: str, depth: int) -> bool:
        """Does this dependency look at who is calling? A database session has the word session too."""
        short = name.rpartition(".")[2]
        if OPTIONAL.search(short):
            return False  # lets a visitor without a login through
        if AUTH_MARK.search(short) and not DATABASE.match(short):
            return True
        found = self._function(module, name)
        if not found or not depth:
            return False
        node = found.node
        if REFUSES.search(ast.unparse(node)):
            return True
        inner = [v for v in (*node.args.defaults, *node.args.kw_defaults, *(a.annotation for a in (*node.args.args, *node.args.kwonlyargs))) if v is not None]
        return any(self._depends(v, found.module, depth - 1) for v in inner)

    def _function(self, module: Module, name: str) -> Func | None:
        return self.p.funcs.get(self.full(module, name))

    def full(self, module: Module, name: str) -> str:
        first, dot, rest = name.partition(".")
        return module.imports.get(first, f"{module.name}.{first}") + dot + rest if first else ""

    def _key(self, module: Module, name: str) -> Key:
        """The module and variable a router was made in. A package may pass it on from another file."""
        full = self.full(module, name)
        for _ in range(DEPTH):
            home, _, variable = full.rpartition(".")
            if home not in self.p.modules or variable not in self.p.modules[home].imports:
                return home, variable
            full = self.p.modules[home].imports[variable]
        return home, variable


def _turns_away(node: ast.AST) -> bool:
    """Loading the user is not a check; refusing or redirecting a visitor is."""
    body = ast.unparse(node)
    return bool(REFUSES.search(body) or SENDS_AWAY.search(body)) and bool(AUTH_MARK.search(body))


def _assigned(module: Module | None) -> list[tuple[str, str]]:
    return [] if module is None else [(line.partition("=")[0].strip(), line) for line in module.lines if "=" in line]
