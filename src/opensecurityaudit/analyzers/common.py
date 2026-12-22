"""Shared helpers for analyzers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from ..core.models import Confidence, Inventory, Raw, Route, Validation
from ..discover.walk import File, Repo


@dataclass
class Context:
    """What earlier steps found out. Analyzers read it and never change it."""

    repo: Repo
    inventory: Inventory
    routes: list[Route] = field(default_factory=list)
    bodies: dict[tuple[str, int], str] = field(default_factory=dict)
    js: Any = None  # engines.js.parse.Project
    py: Any = None  # engines.pytaint.indexer.Project
    packages: set[str] = field(default_factory=set)
    gaps: list[str] = field(default_factory=list)
    cache: dict[str, Any] = field(default_factory=dict)

    def js_modules(self, tests: bool = False):
        if self.js is None:
            return []
        return [m for m in self.js.modules.values() if tests or not self.repo.files[m.path].test]


def hit(rule: str, file: File | str, line: int, what: str, *, sure: bool = True, conf: Confidence | None = None, repo: Repo | None = None, **more: Any) -> Raw:
    path = file if isinstance(file, str) else file.path
    code = more.pop("code", None)
    if code is None:
        rows = file.lines if isinstance(file, File) else (repo.files[path].lines if repo and path in repo.files else [])
        code = rows[line - 1].strip()[:240] if 0 < line <= len(rows) else ""
    confidence = conf or (Confidence.HIGH if sure else Confidence.MEDIUM)
    validation = more.pop("validation", None) or (Validation.STRONG if confidence is Confidence.HIGH else Validation.POTENTIAL)
    return Raw(rule=rule, file=path, line=line, what=what, code=code, confidence=confidence, validation=validation, engine=more.pop("engine", "opensecurityaudit rules"), engine_rule=more.pop("engine_rule", rule), **more)


def line_at(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def search(file: File, pattern: str, flags: int = 0):
    """Matches with their line numbers. Long lines are cut, so that no pattern can run for minutes."""
    rx = re.compile(pattern, flags)
    text = "\n".join(row[:3000] for row in file.lines) if any(len(row) > 3000 for row in file.lines) else file.text or ""
    for m in rx.finditer(text):
        yield line_at(text, m.start()), m


class LineDict(dict):
    line: int = 1


class _Loader(yaml.SafeLoader):
    pass


def _map(loader: _Loader, node: yaml.MappingNode) -> LineDict:
    loader.flatten_mapping(node)
    out = LineDict()
    out.line = node.start_mark.line + 1
    lines = {}
    for key, value in node.value:
        name = loader.construct_object(key, deep=True)
        try:
            out[name] = loader.construct_object(value, deep=True)
        except TypeError:
            continue
        lines[name] = key.start_mark.line + 1
    out.lines = lines  # type: ignore[attr-defined]
    return out


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _map)
_Loader.add_multi_constructor("!", lambda loader, suffix, node: _tagged(loader, suffix, node))
_Loader.yaml_implicit_resolvers = {k: [(t, r) for t, r in v if t != "tag:yaml.org,2002:bool" and t != "tag:yaml.org,2002:timestamp"] for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()}


def _tagged(loader: _Loader, suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return f"!{suffix} {node.value}"
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return _map(loader, node)


def load_yaml(text: str, limit: int = 40) -> list[Any]:
    """Every document, with line numbers. Refuses files whose aliases would grow without end."""
    if text.count("*") > 2000 and text.count("&") > 20:
        raise yaml.YAMLError("too many aliases")
    if len(re.findall(r"^\s*(?:-\s+)?[\w.-]*:?\s*&\w+\s*\[?\s*\*", text, re.M)) > 5:
        raise yaml.YAMLError("nested aliases")
    out = []
    for doc in yaml.load_all(text, Loader=_Loader):
        out.append(doc)
        if len(out) >= limit:
            break
    return out


def yes(value: Any) -> bool:
    return str(value).strip().lower() in ("true", "yes", "on", "1")


def no(value: Any) -> bool:
    return str(value).strip().lower() in ("false", "no", "off", "0")


def at(node: Any, key: str = "") -> int:
    return getattr(node, "lines", {}).get(key) or getattr(node, "line", 1)


def items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [] if value is None else [value]
