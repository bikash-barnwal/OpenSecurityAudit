"""Reads the repository once, safely, and keeps what it read. Every analyzer works on these same bytes."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from ..core.text import line as safe_line

EXCLUDED = {"node_modules", ".venv", "venv", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages", "bower_components", ".gradle", ".terraform", ".next", ".nuxt", ".turbo", ".parcel-cache", ".svelte-kit", "coverage", ".cache"}
GIT_DIRS = {".git", ".hg", ".svn"}
COPIED = re.compile(r"(^|/)(vendor|vendors|third_party|thirdparty|dist|build|out|public/(js|lib|vendor|plugins)|static/(\w+/)?(vendor|vendors|lib|libs|plugins)|assets/(vendor|plugins|lib))/", re.I)
MINIFIED = re.compile(r"(\.min\.|\.bundle\.|-min\.|\.chunk\.)|(^|/)(jquery|bootstrap|angular|d3|three)([.-][\w.-]*)?\.js$", re.I)
TESTS = re.compile(r"(^|/)(tests?|__tests__|__mocks__|specs?|e2e|cypress|fixtures|mocks?|testdata)/|(^|/)(tests?|test_[^/]*|[^/]*_tests?|conftest|[^/]*[._-](test|spec|stories))\.\w+$", re.I)
SAMPLES = re.compile(r"(^|/)(testing|examples?|samples?|benchmarks?|demos?|docs?)/", re.I)
SOURCE = re.compile(r"(^|/)(src|apps?|pages|server|api|internal|pkg|lib|controllers|routes|handlers|views|services|modules|features|com|org|net|io)/", re.I)
OWN_WORDS = {".java", ".kt", ".cs", ".py", ".ts", ".tsx", ".rb", ".go"}  # languages where src/vendor/ is about vendors and not a copied library
MAX_TEXT = 1_500_000
SETTINGS = {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".xml", ".tf", ".md", ".txt", ".lock", ""}
PROGRAM = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x00asm")  # how a compiled program starts
LONG, PIECE, STEP, PIECES = 3000, 3000, 2700, 60  # long lines are searched in pieces that overlap
LANGUAGES = {
    ".py": "Python", ".pyi": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".vue": "Vue", ".svelte": "Svelte", ".go": "Go", ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin", ".cs": "C#", ".rb": "Ruby", ".php": "PHP", ".rs": "Rust", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".hpp": "C++",
    ".swift": "Swift", ".m": "Objective-C", ".scala": "Scala", ".sol": "Solidity", ".dart": "Dart", ".ex": "Elixir", ".exs": "Elixir", ".pl": "Perl", ".lua": "Lua", ".r": "R", ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".ps1": "PowerShell", ".bat": "Batch",
    ".sql": "SQL", ".tf": "Terraform", ".tfvars": "Terraform", ".html": "HTML", ".htm": "HTML", ".graphql": "GraphQL", ".gql": "GraphQL", ".proto": "Protobuf", ".rules": "Firebase rules",
}
CODE = {k for k, v in LANGUAGES.items() if v not in ("HTML", "SQL", "Batch", "Shell", "Terraform")}


@dataclass(slots=True)
class File:
    path: str  # with forward slashes, from the repository root
    size: int
    sha256: str = ""
    binary: bool = False
    text: str | None = None  # None: too large or binary, see note
    note: str = ""
    copied: bool = False  # vendored, built or minified: not this project's own source
    test: bool = False
    sample: bool = False
    _rows: list[str] | None = field(default=None, repr=False, compare=False)
    _short: str | None = field(default=None, repr=False, compare=False)
    _folded: str | None = field(default=None, repr=False, compare=False)

    @property
    def name(self) -> str:
        return self.path.rpartition("/")[2]

    @property
    def suffix(self) -> str:
        return os.path.splitext(self.name)[1].lower()

    @property
    def lines(self) -> list[str]:
        if self._rows is None:
            self._rows = (self.text or "").split("\n")
        return self._rows

    @property
    def searchable(self) -> str:
        """The text with very long lines cut, so that no pattern can run for minutes on one hostile line."""
        if self._short is None:
            text = self.text or ""
            self._short = "\n".join(row[:LONG] for row in self.lines) if len(text) > LONG and any(len(row) > LONG for row in self.lines) else text
        return self._short

    def pieces(self) -> list[tuple[int, str]]:
        """What `searchable` leaves out, as short overlapping pieces with their line number."""
        if len(self.searchable) == len(self.text or ""):
            return []
        cut = [(n, row) for n, row in enumerate(self.lines, 1) if len(row) > LONG]
        return [(n, row[at : at + PIECE]) for n, row in cut for at in range(STEP, len(row) - (PIECE - STEP), STEP)][: PIECES + 1]

    @property
    def folded(self) -> str:
        """Without upper case, for a quick look whether a word is there at all."""
        if self._folded is None:
            self._folded = self.searchable.casefold()
        return self._folded


@dataclass
class Limits:
    max_files: int = 40_000
    max_bytes: int = 1_000_000_000
    max_file: int = 25_000_000
    max_depth: int = 60


@dataclass(slots=True)
class Repo:
    root: Path
    files: dict[str, File] = field(default_factory=dict)
    symlinks: list[tuple[str, str, bool]] = field(default_factory=list)  # path, where it points, leaves the repository
    skipped: list[str] = field(default_factory=list)
    excluded: Counter[str] = field(default_factory=Counter)
    git_dir: str = ""  # "folder", "file" or ""
    bytes_total: int = 0
    truncated: bool = False

    def own(self, *suffixes: str, tests: bool = False) -> list[File]:
        """This project's own text files."""
        return [f for f in self.files.values() if f.text is not None and not f.copied and (tests or not f.test) and (not suffixes or f.suffix in suffixes)]

    def named(self, pattern: str) -> list[File]:
        rx = re.compile(pattern)
        return [f for f in self.files.values() if f.text is not None and rx.search(f.path)]

    def line(self, path: str, number: int) -> str:
        file = self.files.get(path)
        rows = file.lines if file else []
        return rows[number - 1] if 0 < number <= len(rows) else ""


def role(path: str, suffix: str) -> tuple[bool, bool, bool]:
    """(copied, test, sample). A folder name alone isn't enough: com/example/demo and app/docs are often the real program."""
    if MINIFIED.search(path):
        return True, False, False
    if re.search(r"(^|/)src/main/(java|kotlin|scala|groovy)/", path):
        return False, False, False
    copied, sample = COPIED.search(path), SAMPLES.search(path)
    if copied and suffix in OWN_WORDS:
        before, word = path[: copied.start() + 1], copied.group().strip("/").lower()
        inside = SOURCE.search(before) if word.startswith("vendor") else re.search(r"(^|/)src/", before)
        if inside and "." not in path[copied.end() :].rpartition("/")[0].partition("/")[0]:  # vendor/github.com/… is copied
            copied = None
    return bool(copied), bool(TESTS.search(path)), bool(sample) and not SOURCE.search(path[: sample.start() + 1])


def read(root: Path, limits: Limits | None = None) -> Repo:
    lim = limits or Limits()
    repo = Repo(root)
    stack: list[tuple[str, int]] = [("", 0)]
    while stack:
        rel, depth = stack.pop()
        if depth > lim.max_depth:
            repo.skipped.append(f"{safe_line(rel)}: deeper than {lim.max_depth} folders")
            continue
        try:
            entries = sorted(os.scandir(root / rel), key=lambda e: e.name)
        except OSError as exc:
            repo.skipped.append(f"{safe_line(rel)}: {exc.strerror}")
            continue
        for entry in entries:
            path = f"{rel}/{entry.name}" if rel else entry.name
            if entry.is_symlink():
                _link(repo, root, path)
            elif entry.is_dir(follow_symlinks=False):
                if entry.name in GIT_DIRS:
                    if not rel and entry.name == ".git":
                        repo.git_dir = "folder"
                elif entry.name in EXCLUDED:
                    repo.excluded[path] += 1
                else:
                    stack.append((path, depth + 1))
            elif entry.name == ".git":
                repo.git_dir = repo.git_dir or "file"
            else:
                _file(repo, root, path, lim)
    if not any(f.suffix in CODE and not (f.copied or f.test or f.sample) for f in repo.files.values()):
        for file in repo.files.values():
            file.sample = False  # nothing but samples here, so they are what the person wants to have checked
    for file in repo.files.values():
        file.test = file.test or file.sample
    return repo


def _link(repo: Repo, root: Path, path: str) -> None:
    goal = os.readlink(root / path)
    inside = os.path.normpath(os.path.join(root, os.path.dirname(path), goal))
    repo.symlinks.append((path, goal, os.path.commonpath([str(root), inside]) != str(root)))


def _file(repo: Repo, root: Path, path: str, lim: Limits) -> None:
    if len(repo.files) >= lim.max_files or repo.bytes_total >= lim.max_bytes:
        repo.truncated = True
        repo.excluded["(past the size limit)"] += 1
        return
    try:
        fd = os.open(root / path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        repo.skipped.append(f"{safe_line(path)}: {exc.strerror}")
        return
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            repo.skipped.append(f"{safe_line(path)}: not a regular file")
            return
        file = File(path, info.st_size)
        file.copied, file.test, file.sample = role(path, file.suffix)
        digest = hashlib.sha256()
        chunks: list[bytes] = []
        with os.fdopen(os.dup(fd), "rb") as fh:
            read_bytes = 0
            while chunk := fh.read(1_048_576):
                read_bytes += len(chunk)
                digest.update(chunk)
                if read_bytes <= max(MAX_TEXT, 1_048_576) + 1_048_576:
                    chunks.append(chunk)
                if read_bytes > lim.max_file:
                    file.note = "read in part: larger than the file limit"
                    break
        data = b"".join(chunks)
    except OSError as exc:
        repo.skipped.append(f"{safe_line(path)}: {exc.strerror}")
        return
    finally:
        os.close(fd)
    file.sha256 = digest.hexdigest()
    repo.bytes_total += read_bytes  # not the size on paper: an empty file of 1 GB would use up the limit
    _decode(file, data)
    if not file.copied and len(file.pieces()) > PIECES:
        file.note = "; ".join(filter(None, [file.note, "very long lines were searched in part"]))
    if file.note:
        repo.skipped.append(f"{safe_line(path)}: {file.note}")
    repo.files[path] = file


def _decode(file: File, data: bytes) -> None:
    head = data[:8192]
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        file.text = data[:MAX_TEXT].decode("utf-16", "replace")
        return
    if b"\0" in head:
        program = file.suffix not in LANGUAGES and head.startswith(PROGRAM)
        if program or file.suffix not in LANGUAGES and file.suffix not in SETTINGS or data.count(b"\0") > len(data) // 3 + 8:
            file.binary = True
            file.note = "named like code, but not text. It wasn't read" if file.suffix in CODE else file.note
            return
        file.note = "holds NUL characters, which hide a file from many tools. They were read as spaces"
        data = data.replace(b"\0", b" ")
    if len(data) > MAX_TEXT:
        file.note = "; ".join(filter(None, [file.note, f"only the first {MAX_TEXT // 1000} kB were analysed"]))
        data = data[:MAX_TEXT]
    file.text = data.decode("utf-8", "replace").replace("\r\n", "\n")
    if not file.copied and file.suffix in (".js", ".mjs", ".cjs", ".css") and len(data) > 20_000 and len(data) / (data.count(b"\n") + 1) > 400:
        file.copied = True  # minified without saying so


def tree_digest(root: Path) -> str:
    """Covers names, kinds, sizes and contents. In dependency folders, .git and files above the read limit it uses size and change time, to stay fast."""
    digest = hashlib.sha256()
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs.sort()
        rel = os.path.relpath(folder, root)
        deep = not any(part in EXCLUDED | GIT_DIRS for part in rel.split(os.sep))
        for name in sorted(names) + [d for d in dirs if os.path.islink(os.path.join(folder, d))]:
            path = os.path.join(folder, name)
            info = os.lstat(path)
            digest.update(os.fsencode(os.path.join(rel, name)) + b"\0" + f"{info.st_mode}:{info.st_size}".encode())
            if stat.S_ISLNK(info.st_mode):
                digest.update(os.fsencode(os.readlink(path)))
            elif not deep or not stat.S_ISREG(info.st_mode) or info.st_size > Limits.max_file:
                digest.update(f"{info.st_mtime_ns}:{info.st_ctime_ns}".encode())
            else:
                try:
                    with open(path, "rb") as fh:
                        digest.update(hashlib.file_digest(fh, "sha256").digest())
                except OSError:
                    digest.update(b"unreadable")
        digest.update("\0".join(dirs).encode("utf-8", "surrogateescape"))
    return digest.hexdigest()
