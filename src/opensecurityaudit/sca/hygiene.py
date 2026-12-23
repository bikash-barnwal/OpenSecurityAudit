"""How the project fetches its packages: pinned or not, from where, and what runs during install."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from ..analyzers.common import Context, hit, line_at, search
from ..core.models import Component, Confidence, Raw, Severity
from ..discover.walk import File

HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "npm.pkg.github.com", "registry.npmmirror.com", "npm.jsr.io", "codeload.github.com", "github.com", "pypi.org", "files.pythonhosted.org", "download.pytorch.org", "rubygems.org", "index.rubygems.org", "repo.packagist.org", "api.github.com", "static.crates.io", "crates.io", "proxy.golang.org"}
LOCKS = {"package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lock", "bun.lockb"), "Cargo.toml": ("Cargo.lock",), "composer.json": ("composer.lock",), "Gemfile": ("Gemfile.lock",), "go.mod": ("go.sum",), "Pipfile": ("Pipfile.lock",)}
INSTALL = ("preinstall", "install", "postinstall")
HARMLESS = re.compile(r"^(husky( install)?|patch-package|prisma generate|npx prisma generate|electron-builder install-app-deps|ngcc|nuxt prepare|nuxi prepare|svelte-kit sync|node-gyp rebuild|lefthook install|is-ci \|\| husky.*|npm run build|tsc|yarn build|only-allow \w+|npx only-allow \w+)$")
POPULAR = {
    "npm": "react react-dom lodash express axios chalk commander debug moment webpack typescript eslint jest next vue angular jquery uuid dotenv mongoose sequelize jsonwebtoken bcrypt cors request async bluebird underscore socket.io passport nodemon prettier rxjs redux puppeteer playwright cross-env electron discord.js ethers web3 tailwindcss postcss autoprefixer vite rollup esbuild body-parser cookie-parser winston validator crypto-js cheerio node-fetch colors",
    "PyPI": "requests numpy pandas django flask fastapi pydantic urllib3 boto3 setuptools cryptography pillow scipy matplotlib tensorflow torch scikit-learn sqlalchemy beautifulsoup4 selenium pytest click jinja2 pyyaml colorama python-dateutil certifi openai anthropic langchain transformers psycopg2 redis celery paramiko pyjwt aiohttp httpx uvicorn gunicorn",
}


def scan(ctx: Context, parts: list[Component]) -> list[Raw]:
    out: list[Raw] = []
    for file in ctx.repo.files.values():
        if file.text is None or file.copied or file.test:
            continue
        if file.name == "package.json":
            out += _package_json(ctx, file)
        elif re.match(r"requirements[\w.-]*\.(txt|in)$", file.name) or re.search(r"(^|/)requirements/[^/]+\.txt$", file.path):
            out += _requirements(file)
        elif file.name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "poetry.lock", "uv.lock", "Gemfile.lock"):
            out += _lock_hosts(ctx, file)
        elif file.name in ("pip.conf", "pyproject.toml", "Pipfile", ".npmrc", "setup.cfg"):
            out += _indexes(file)
        out += _no_lock(ctx, file)
    return out + _lookalikes(ctx, parts) + _no_hash(ctx, parts)


def _no_lock(ctx: Context, file: File) -> list[Raw]:
    locks = LOCKS.get(file.name)
    if not locks:
        return []
    folder = file.path.rpartition("/")[0]
    while True:  # a workspace keeps one lockfile at its root
        if any((f"{folder}/{lock}" if folder else lock) in ctx.repo.files for lock in locks):
            return []
        if not folder:
            break
        folder = folder.rpartition("/")[0]
    if file.name == "package.json" and '"dependencies"' not in file.text and '"devDependencies"' not in file.text or file.name == "go.mod" and "require" not in file.text or file.name == "Cargo.toml" and "[dependencies" not in file.text:
        return []
    library = file.name == "package.json" and '"private"' not in file.text and re.search(r'"(main|exports|module)"\s*:', file.text)
    return [hit("dep.no-lockfile", file, 1, f"{file.name} has dependencies, and none of {', '.join(locks[:3])} is in the repository.", severity=Severity.INFO if library else None)]


def _package_json(ctx: Context, file: File) -> list[Raw]:
    try:
        data = json.loads(file.text)
    except ValueError:
        ctx.gaps.append(f"{file.path}: not valid JSON.")
        return []
    if not isinstance(data, dict):
        return []
    out: list[Raw] = []
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    for name in INSTALL:
        command = scripts.get(name)
        if isinstance(command, str) and not HARMLESS.match(command.strip()):
            risky = re.search(r"\b(curl|wget|base64|eval|powershell|bash -c|sh -c)\b|https?://|node -e", command)
            out.append(hit("dep.install-script", file, _at(file, f'"{name}"'), f"'{name}' runs: {command[:160]}", severity=Severity.HIGH if risky else Severity.LOW, conf=Confidence.HIGH if risky else Confidence.MEDIUM, key=name))
    for group in ("dependencies", "optionalDependencies", "devDependencies"):
        for name, spec in _dict(data.get(group)).items():
            if not isinstance(spec, str):
                continue
            line = _at(file, f'"{name}"')
            if re.match(r"(git\+|git:|github:|https?://|[\w-]+/[\w.-]+(#|$))", spec) and not re.search(r"#[0-9a-f]{40}$", spec):
                out.append(hit("dep.vcs-source", file, line, f"{name} is fetched from {spec[:100]}, which isn't fixed to one commit.", key=name))
            elif spec in ("*", "latest", "x", ">=0.0.0", "next", ""):
                out.append(hit("dep.unpinned", file, line, f"{name} accepts any version ('{spec}').", key=name))
    return out


def _requirements(file: File) -> list[Raw]:
    out, loose = [], []
    for number, row in enumerate(file.lines, 1):
        text = row.split(" #")[0].strip()
        if not text or text.startswith("#"):
            continue
        if re.match(r"--extra-index-url", text):
            out.append(hit("dep.confusion", file, number, "pip looks in both indexes and takes the highest version, so a public package can replace a private one.", key="extra-index"))
        elif re.match(r"--trusted-host", text):
            out.append(hit("crypto.tls-off", file, number, "pip skips the certificate check for this host."))
        elif m := re.search(r"(?:git\+|https?://)\S+", text):
            if not re.search(r"@[0-9a-f]{40}\b|#sha256=|--hash", text):
                out.append(hit("dep.vcs-source", file, number, f"Fetched from {m.group()[:100]}, which isn't fixed to one commit or hash."))
        elif not text.startswith("-") and not re.search(r"===?|--hash", text) and re.match(r"[A-Za-z0-9]", text):
            loose.append((number, re.split(r"[<>=!~;\[ ]", text)[0]))
    if loose and file.name.endswith(".txt"):
        names = ", ".join(n for _, n in loose[:8]) + (f" and {len(loose) - 8} more" if len(loose) > 8 else "")
        out.append(hit("dep.unpinned", file, loose[0][0], f"{len(loose)} {'package has' if len(loose) == 1 else 'packages have'} no fixed version: {names}.", key="requirements"))
    return out


def _lock_hosts(ctx: Context, file: File) -> list[Raw]:
    known = HOSTS | ctx.cache.setdefault("registries", _registries(ctx))
    seen: dict[str, tuple[int, str]] = {}
    for line, m in search(file, r"""(?:"resolved":\s*"|resolved\s+"|tarball:\s*|url\s*=\s*"|remote:\s*|registry\s*=\s*")((?:git\+)?(?:https?|ssh)://[^"\s,}]+)"""):
        address = m.group(1).removeprefix("git+")
        host = urlsplit(address).hostname or ""
        if address.startswith("http://") or host not in known and not host.endswith((".pkg.dev", ".amazonaws.com", ".jfrog.io", ".azure.com", ".visualstudio.com", ".githubusercontent.com")):
            seen.setdefault(host, (line, address))
    out = []
    for host, (line, address) in list(seen.items())[:10]:
        plain = " over an unencrypted connection" if address.startswith("http://") else ""
        out.append(hit("dep.lock-host", file, line, f"A package is downloaded from {host}{plain}, which is neither a public registry nor one that the project configures.", conf=Confidence.MEDIUM, key=host))
    return out


def _registries(ctx: Context) -> set[str]:
    out = set()
    for file in ctx.repo.named(r"(^|/)(\.npmrc|\.yarnrc(\.yml)?|pip\.conf|pyproject\.toml|Pipfile|bunfig\.toml)$"):
        out |= {urlsplit(m.group()).hostname or "" for m in re.finditer(r"https://[^\s\"']+", file.text) if re.search(r"registry|index|url|source", file.text[max(0, m.start() - 60) : m.start()], re.I)}
    return out


def _indexes(file: File) -> list[Raw]:
    out = []
    for line, _ in search(file, r"^[ \t]*extra-index-url\s*=", re.M):
        out.append(hit("dep.confusion", file, line, "pip looks in both indexes and takes the highest version, so a public package can replace a private one.", key="extra-index"))
    if file.name == ".npmrc":
        for line, _ in search(file, r"^[ \t]*strict-ssl\s*=\s*false", re.M):
            out.append(hit("crypto.tls-off", file, line, "npm skips the certificate check for package downloads."))
    return out


def _lookalikes(ctx: Context, parts: list[Component]) -> list[Raw]:
    """Names one typing mistake away from a very popular package, and only for direct dependencies."""
    out = []
    declared: dict[tuple[str, str], tuple[File, int]] = {}
    for file in ctx.repo.files.values():
        if file.name == "package.json" and file.text and not file.copied and not file.test:
            for m in re.finditer(r'^[ \t]*"([\w.-]+)"\s*:\s*"[\^~]?\d', file.text, re.M):
                declared.setdefault(("npm", m.group(1)), (file, line_at(file.text, m.start(1))))
    for p in parts:
        if p.ecosystem == "PyPI" and p.direct and p.file in ctx.repo.files:
            declared.setdefault(("PyPI", p.name), (ctx.repo.files[p.file], p.line))
    for (eco, name), (file, line) in declared.items():
        popular = set(POPULAR[eco].split())
        if name in popular or len(name) < 5:
            continue
        near = next((p for p in popular if len(p) >= 5 and _swapped(name, p)), "")
        if near:
            out.append(hit("dep.lookalike", file, line, f"'{name}' is one typing mistake away from the popular package '{near}'.", conf=Confidence.LOW, key=name))
    return out


def _swapped(a: str, b: str) -> bool:
    """Two neighbouring letters swapped, one doubled or dropped letter, or a look-alike character."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]:
            return True
        return len(diff) == 1 and {a[diff[0]], b[diff[0]]} in ({"l", "1"}, {"o", "0"}, {"i", "l"}, {"i", "1"}, {"s", "5"}, {"-", "_"})
    long, short = (a, b) if len(a) > len(b) else (b, a)
    return any(long[:i] + long[i + 1 :] == short and (long[i] == long[i - 1] if i else False) for i in range(len(long)))


def _no_hash(ctx: Context, parts: list[Component]) -> list[Raw]:
    out = []
    for path in sorted({p.file for p in parts if p.file.endswith(("package-lock.json", "yarn.lock", "poetry.lock", "uv.lock", "pnpm-lock.yaml"))}):
        rows = [p for p in parts if p.file == path]
        bare = [p for p in rows if not p.integrity]
        if bare and len(bare) < len(rows) and len(rows) > 3:  # a file with no hashes at all is an old format, not a changed line
            names = ", ".join(p.name for p in bare[:6])
            out.append(hit("dep.lock-hash", path, bare[0].line, f"{len(bare)} of {len(rows)} entries have no hash, while the others do: {names}.", repo=ctx.repo, conf=Confidence.MEDIUM, key="hash"))
    return out


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _at(file: File, text: str) -> int:
    spot = file.text.find(text)
    return line_at(file.text, spot) if spot >= 0 else 1
