"""Reads package files without installing anything."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterator

import yaml

from ..core.models import Component
from ..core.text import tidy
from ..discover.walk import File, Repo

LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "Cargo.lock", "Gemfile.lock", "composer.lock", "gradle.lockfile", "packages.lock.json", "go.mod", "pom.xml", "bun.lock"}


def components(repo: Repo) -> tuple[list[Component], list[str], list[str]]:
    """The packages, what was read in part, and the files that gave nothing."""
    out: dict[tuple, Component] = {}
    gaps: list[str] = []
    unread: list[str] = []
    for file in repo.files.values():
        if file.text is None or file.copied or file.test and file.name != "package-lock.json":
            if file.name in LOCKS and file.text is None:
                unread.append(file.path)
                gaps.append(f"{file.path}: too large to read, so its packages are missing.")
            continue
        try:
            for c in _read(file):
                out.setdefault((c.ecosystem, c.name, c.version, c.file), c)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError, yaml.YAMLError, tomllib.TOMLDecodeError) as exc:
            unread.append(file.path)
            gaps.append(f"{file.path}: this package file could not be read ({type(exc).__name__}).")
        if file.note and file.name in LOCKS:
            gaps.append(f"{file.path}: {file.note}, so its package list is incomplete.")
    return list(out.values()), gaps, unread


def part(**data) -> Component:
    """One package. Values of the wrong kind or an absurd length come from hostile files, and must not hide the packages next to them."""
    for name in ("name", "version", "integrity"):
        value = data.get(name) or ""
        data[name] = tidy(value if isinstance(value, str) else json.dumps(value))[:300]
    return Component(**data)


def _entries(value) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _read(file: File) -> Iterator[Component]:
    name = file.name
    if re.match(r"(requirements|constraints).*\.(txt|in)$", name) or re.search(r"(^|/)requirements/[^/]+\.txt$", file.path):
        yield from _requirements(file)
    elif name in ("poetry.lock", "uv.lock", "pdm.lock"):
        for p in _entries(tomllib.loads(file.text).get("package")):
            if "version" in p and isinstance(p.get("name"), str) and not (isinstance(p.get("source"), dict) and {"virtual", "editable"} & p["source"].keys()):
                yield part(ecosystem="PyPI", name=pypi(p["name"]), version=str(p["version"]), file=file.path, line=_at(file, f'name = "{p["name"]}"'), integrity=_toml_hash(p))
    elif name == "Pipfile.lock":
        data = json.loads(file.text)
        for group in ("default", "develop"):
            for key, p in data.get(group, {}).items():
                if isinstance(p, dict) and str(p.get("version", "")).startswith("=="):
                    yield part(ecosystem="PyPI", name=pypi(key), version=p["version"][2:], file=file.path, line=_at(file, f'"{key}"'), dev=group == "develop", integrity=str(p.get("hashes") or "").strip("['").partition("'")[0])
    elif name in ("package-lock.json", "npm-shrinkwrap.json"):
        yield from _npm(file)
    elif name == "yarn.lock":
        yield from _yarn(file)
    elif name == "pnpm-lock.yaml":
        yield from _pnpm(file)
    elif name == "bun.lock":
        for m in re.finditer(r'^[ \t]*"[^"]+":\s*\["((?:@[^/"]+/)?[^@"]+)@(\d[^"]*)"(?:[^\]]*"(sha512-[^"]+)")?', file.text, re.M):
            yield part(ecosystem="npm", name=m.group(1), version=m.group(2), file=file.path, line=file.text.count("\n", 0, m.start()) + 1, integrity=m.group(3) or "")
    elif name == "go.mod":
        body = re.sub(r"//(?!\s*indirect)[^\n]*", "", file.text)
        for m in re.finditer(r"^[ \t]*(?:require\s+)?([\w.-]+\.[\w.-]+/[^\s]+|[\w-]+\.[\w.]+)\s+(v\d[^\s]*)(\s*//\s*indirect)?", body, re.M):
            yield part(ecosystem="Go", name=m.group(1), version=m.group(2)[1:], file=file.path, line=file.text.count("\n", 0, m.start(1)) + 1, direct=not m.group(3))
    elif name == "Cargo.lock":
        for p in _entries(tomllib.loads(file.text).get("package")):
            if p.get("source") and p.get("name") and p.get("version"):
                yield part(ecosystem="crates.io", name=p["name"], version=p["version"], file=file.path, line=_at(file, f'name = "{p["name"]}"'), integrity=p.get("checksum", ""))
    elif name == "Gemfile.lock":
        for m in re.finditer(r"^    ([\w.-]+) \((\d[^)]*)\)$", file.text, re.M):
            yield part(ecosystem="RubyGems", name=m.group(1), version=re.sub(r"-(x86|arm|aarch|java|universal|x64).*", "", m.group(2)), file=file.path, line=file.text.count("\n", 0, m.start()) + 1)
    elif name == "composer.lock":
        data = json.loads(file.text)
        for group in ("packages", "packages-dev"):
            for p in _entries(data.get(group)):
                if not isinstance(p.get("name"), str) or not p.get("version"):
                    continue
                dist = p["dist"] if isinstance(p.get("dist"), dict) else {}
                yield part(ecosystem="Packagist", name=p["name"].lower(), version=str(p["version"]).lstrip("v"), file=file.path, line=_at(file, f'"name": "{p["name"]}"'), dev=group.endswith("dev"), integrity=dist.get("shasum"))
    elif name == "packages.lock.json":
        for deps in json.loads(file.text).get("dependencies", {}).values():
            for key, p in deps.items():
                if isinstance(p, dict) and p.get("resolved"):
                    yield part(ecosystem="NuGet", name=key, version=p["resolved"], file=file.path, line=_at(file, f'"{key}"'), direct=p.get("type") == "Direct", integrity=p.get("contentHash", ""))
    elif file.suffix in (".csproj", ".fsproj", ".props"):
        for m in re.finditer(r'<Package(?:Reference|Version)\s+Include="([^"]+)"\s+Version="(\d[^"]*)"', file.text):
            yield part(ecosystem="NuGet", name=m.group(1), version=m.group(2), file=file.path, line=file.text.count("\n", 0, m.start()) + 1, direct=True)
    elif name == "gradle.lockfile":
        for m in re.finditer(r"^([\w.-]+:[\w.-]+):([^=\s]+)=", file.text, re.M):
            yield part(ecosystem="Maven", name=m.group(1), version=m.group(2), file=file.path, line=file.text.count("\n", 0, m.start()) + 1)
    elif name in ("build.gradle", "build.gradle.kts"):
        for m in re.finditer(r"""^[ \t]*(\w*[iI]mplementation|api|compileOnly|runtimeOnly)[\s(]+['"]([\w.-]+:[\w.-]+):(\d[\w.-]*)['"]""", file.text, re.M):
            yield part(ecosystem="Maven", name=m.group(2), version=m.group(3), file=file.path, line=file.text.count("\n", 0, m.start(2)) + 1, direct=True, dev=m.group(1).startswith("test"))
    elif name == "pom.xml":
        yield from _pom(file)


def _at(file: File, text: str) -> int:
    spot = file.text.find(text)
    return file.text.count("\n", 0, spot) + 1 if spot >= 0 else 1


def _toml_hash(package: dict) -> str:
    files = package.get("files") or package.get("wheels") or ([package["sdist"]] if isinstance(package.get("sdist"), dict) else [])
    return str(files[0].get("hash", "")) if files and isinstance(files[0], dict) else ""


def _requirements(file: File) -> Iterator[Component]:
    for number, row in enumerate(file.lines, 1):
        if m := re.match(r"^[ \t]*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*===?\s*([\w.!+-]+)", row):
            near = " ".join(file.lines[number - 1 : number + 3])
            yield part(ecosystem="PyPI", name=pypi(m.group(1)), version=m.group(2), file=file.path, line=number, direct=True, integrity=(re.search(r"--hash=(sha256:\w+)", near) or ["", ""])[1])


def _alias(name, version) -> tuple[str, str]:
    """`"angular-1.8": "npm:angular@1.8.2"` is the package angular under another name."""
    name, version = str(name), str(version)
    if version.startswith("npm:"):
        real, _, exact = version[4:].rpartition("@")
        return (real, exact) if real else (name, version)
    return name, version


def _npm(file: File) -> Iterator[Component]:
    data = json.loads(file.text)
    where: dict[str, int] = {}
    for number, row in enumerate(file.lines, 1):
        if m := re.match(r'^[ \t]*"([^"]+)":\s*\{', row):
            where.setdefault(m.group(1), number)
    if isinstance(data.get("packages"), dict):
        root = data["packages"].get("", {}) if isinstance(data["packages"].get(""), dict) else {}
        direct = {*(root.get("dependencies") or {}), *(root.get("devDependencies") or {}), *(root.get("optionalDependencies") or {})}
        for path, p in data["packages"].items():
            if not path or not isinstance(p, dict) or p.get("link") or "node_modules/" not in path or not p.get("version"):
                continue
            name, version = _alias(p.get("name") or path.rpartition("node_modules/")[2], p["version"])
            yield part(ecosystem="npm", name=name, version=version, file=file.path, line=where.get(path, 1), direct=name in direct, dev=bool(p.get("dev")), integrity=p.get("integrity", ""))
        return
    stack = [(data.get("dependencies") or {}, True)]
    while stack:
        deps, top = stack.pop()
        for name, p in deps.items():
            if isinstance(p, dict) and p.get("version"):
                real, version = _alias(name, p["version"])
                yield part(ecosystem="npm", name=real, version=version, file=file.path, line=where.get(name, 1), direct=None if top else False, dev=bool(p.get("dev")), integrity=p.get("integrity", ""))
                stack.append((p.get("dependencies") or {}, False))


def _yarn(file: File) -> Iterator[Component]:
    name, line = "", 0
    for number, row in enumerate(file.lines, 1):
        if row and not row[0].isspace() and row.rstrip().endswith(":") and not row.startswith("#"):
            head = row.strip().rstrip(":").strip('"').split(",")[0].strip().strip('"')
            m = re.match(r"^((?:@[^/@]+/)?[^@]+)@(?:npm:)?", head)
            name, line = (m.group(1) if m and "workspace:" not in head else ""), number
            alias = re.search(r"@npm:((?:@[^/@]+/)?[^@\s]+)@", head)
            name = alias.group(1) if alias and name else name
        elif name and (m := re.match(r'^\s+version:?\s+"?([^"\s]+)"?', row)):
            block = "\n".join(file.lines[number : number + 12]).split("\n\n")[0]
            found = re.search(r"integrity\s+(\S+)|checksum:\s*(\S+)", block)
            yield part(ecosystem="npm", name=name, version=m.group(1), file=file.path, line=line, integrity=(found.group(1) or found.group(2)) if found else "")
            name = ""


def _pnpm(file: File) -> Iterator[Component]:
    data = yaml.load(file.text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) or {}
    for key, p in (data.get("packages") or {}).items():
        m = re.match(r"^/?((?:@[^/@]+/)?[^@/]+)[@/](\d[^(_/]*)", str(key))
        if m:
            p = p if isinstance(p, dict) else {}
            how = p["resolution"] if isinstance(p.get("resolution"), dict) else {}
            yield part(ecosystem="npm", name=m.group(1), version=m.group(2), file=file.path, line=_at(file, str(key)), dev=bool(p.get("dev")), integrity=how.get("integrity"))


def _pom(file: File) -> Iterator[Component]:
    text = re.sub(r"<!--[\s\S]*?-->", lambda m: "\n" * m.group().count("\n"), file.text)
    props = dict(re.findall(r"<([\w.-]+)>([^<>\s]+)</\1>", "".join(re.findall(r"<properties>([\s\S]*?)</properties>", text))))
    for m in re.finditer(r"<dependency>([\s\S]*?)</dependency>", text):
        block = m.group(1)
        got = {k: (re.search(rf"<{k}>\s*([^<\s]+)\s*</{k}>", block) or ["", ""])[1] for k in ("groupId", "artifactId", "version", "scope")}
        version = re.sub(r"\$\{([\w.-]+)\}", lambda v: props.get(v.group(1), ""), got["version"])
        if got["groupId"] and got["artifactId"] and version[:1].isdigit():
            yield part(ecosystem="Maven", name=f"{got['groupId']}:{got['artifactId']}", version=version, file=file.path, line=text.count("\n", 0, m.start()) + 1, direct=True, dev=got["scope"] == "test")
