"""CloudFormation, SAM and Serverless Framework files, read into resources."""

from __future__ import annotations

import json
import re
from typing import Any

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .aws import NOT_A_VALUE, SECRET_KEY, Resource, check
from .common import at, hit, items, yes


def template(file: File, doc: dict[str, Any]) -> list[Raw]:
    values = {str(k): v["Default"] for k, v in (doc.get("Parameters") or {}).items() if isinstance(v, dict) and "Default" in v} if isinstance(doc.get("Parameters"), dict) else {}
    out = [hit("infra.secret-literal", file, _line(file, doc["Parameters"], name), f"Parameter '{name}' has a password as its default value.", conf=Confidence.MEDIUM, key=name, code=f"{name}: ***")
           for name, value in values.items() if SECRET_KEY.search(name) and isinstance(value, str) and len(value) > 3 and not NOT_A_VALUE.search(value)]
    shared = ((doc.get("Globals") or {}).get("Function") or {}) if isinstance(doc.get("Globals"), dict) else {}
    return out + check(_resources(file, doc.get("Resources"), values, shared if isinstance(shared, dict) else {}))


def _line(file: File, holder: Any, name: str) -> int:
    if hasattr(holder, "line"):
        return at(holder, name)
    return next((n for n, row in enumerate(file.lines, 1) if f'"{name}"' in row and ":" in row), 1)


def _resources(file: File, found: Any, values: dict[str, Any], shared: dict[str, Any] | None = None) -> list[Resource]:
    out = []
    for name, res in (found or {}).items() if isinstance(found, dict) else ():
        props = res.get("Properties") if isinstance(res, dict) else None
        if not isinstance(props, dict):
            continue
        kind = str(res.get("Type", ""))
        if kind == "AWS::Serverless::Function" and shared:
            props = _under(shared, props)
        filled = _fill(props, values)
        out.append(Resource(kind, str(name), filled, file, _line(file, found, str(name)), lambda path, p=props: _deep(p, path)))
    return out


def _under(shared: dict[str, Any], props: dict[str, Any]) -> dict[str, Any]:
    new = type(props)()
    new.update({**shared, **props})
    if hasattr(props, "line"):
        new.line, new.lines = props.line, props.lines  # type: ignore[attr-defined]
    return new


def _deep(props: Any, path: str) -> int:
    line = 0
    for part in path.split("."):
        node = next((x for x in items(props) if isinstance(x, dict) and part in x), None)
        if node is None:
            break
        line, props = getattr(node, "lines", {}).get(part) or line, node[part]
    return line


def _fill(value: Any, values: dict[str, Any], depth: int = 0) -> Any:
    """`!Ref Name` becomes the default of that parameter, if it has one."""
    if depth > 30:
        return value
    if isinstance(value, dict):
        if len(value) == 1 and value.get("Ref") in values:
            return values[value["Ref"]]
        new = type(value)()
        new.update({k: _fill(v, values, depth + 1) for k, v in value.items()})
        if hasattr(value, "line"):
            new.line, new.lines = value.line, getattr(value, "lines", {})  # type: ignore[attr-defined]
        return new
    if isinstance(value, list):
        return [_fill(v, values, depth + 1) for v in value]
    if isinstance(value, str) and value.startswith("!Ref "):
        return values.get(value[5:].strip(), value)
    return value


def serverless(file: File, doc: dict[str, Any]) -> list[Raw]:
    """serverless.yml describes functions in its own words. `url: true` and an event without an authorizer are open to everyone."""
    found: list[Resource] = []
    provider = doc["provider"] if isinstance(doc.get("provider"), dict) else {}

    def add(kind: str, name: str, props: dict[str, Any], line: int) -> None:
        found.append(Resource(kind, name, props, file, line))

    role = ((provider.get("iam") or {}).get("role") or {}) if isinstance(provider.get("iam"), dict) else {}
    statements = (role.get("statements") if isinstance(role, dict) else None) or provider.get("iamRoleStatements")
    if statements:
        add("serverless::role", "the role of all functions", {"PolicyDocument": {"Statement": statements}}, getattr(items(statements)[0], "line", 1))
    if isinstance(provider.get("environment"), dict):
        add("serverless::provider", "provider", {"Environment": {"Variables": provider["environment"]}}, at(provider, "environment"))
    functions: Any = doc.get("functions")
    for group in items(functions):
        for name, spec in group.items() if isinstance(group, dict) else ():
            if not isinstance(spec, dict):
                continue
            here = at(spec)
            if isinstance(spec.get("environment"), dict):
                add("serverless::function", str(name), {"Environment": {"Variables": spec["environment"]}}, at(spec, "environment"))
            url = spec.get("url")
            if yes(url) or isinstance(url, dict) and "authorizer" not in url:
                add("AWS::Lambda::Url", str(name), {"AuthType": "NONE"}, at(spec, "url"))
            for event in items(spec.get("events")):
                for kind in ("http", "httpApi"):
                    target = event.get(kind) if isinstance(event, dict) else None
                    if target and not (isinstance(target, dict) and (target.get("authorizer") or target.get("private"))) and not (kind == "httpApi" and isinstance(provider.get("httpApi"), dict) and provider["httpApi"].get("authorizers") and not isinstance(target, dict)):
                        path = target.get("path", "?") if isinstance(target, dict) else str(target)
                        add("serverless::http", f"{name} ({path})", {}, at(event, kind) or here)
    extra = doc.get("resources")
    for part in items(extra):
        if isinstance(part, dict):
            found += _resources(file, part.get("Resources"), {})
    return check(found)


def from_json(file: File) -> dict[str, Any]:
    try:
        data = json.loads(file.text or "")
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def is_serverless(file: File) -> bool:
    return bool(re.fullmatch(r"serverless([.-][\w.-]+)?\.ya?ml", file.name.lower()))
