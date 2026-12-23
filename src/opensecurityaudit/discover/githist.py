"""Looks for secrets in old commits. Reads Git objects with a library, never with the git program, so hooks and settings can't run."""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

from ..core.text import line as safe

MAX_COMMITS, MAX_BLOBS, MAX_BLOB, BUDGET_S = 5000, 60_000, 1_000_000, 120


def scan(root: Path, look) -> tuple[list[tuple], str]:
    """look(path, text) gives secret hits. Returns (commit, path, hit) and a plain status line."""
    from dulwich.diff_tree import tree_changes
    from dulwich.objects import S_ISGITLINK
    from dulwich.repo import Repo as GitRepo

    if not (root / ".git").is_dir() or (root / ".git").is_symlink():
        return [], "skipped: .git is not a plain folder"
    if (root / ".git/objects/info/alternates").exists():
        return [], "skipped: the repository borrows objects from another folder"
    started, seen, hits, commits = time.monotonic(), set(), [], 0
    try:
        repo = GitRepo(str(root))
    except Exception as exc:  # a damaged or hostile repository must not end the scan
        return [], f"failed: {type(exc).__name__}"
    try:
        heads = {sha for ref, sha in repo.refs.as_dict().items() if ref != b"HEAD"} | ({repo.head()} if _has_head(repo) else set())
        heads = {h for h in heads if h in repo.object_store and repo[h].type_name in (b"commit", b"tag")}
        if not heads:
            return [], "inspected: no commits"
        for entry in repo.get_walker(include=sorted(_commit(repo, h) for h in heads), max_entries=MAX_COMMITS):
            commits += 1
            commit = entry.commit
            parent = repo[commit.parents[0]].tree if commit.parents and commit.parents[0] in repo.object_store else None
            for change in tree_changes(repo.object_store, parent, commit.tree):
                new = change.new
                if new is None or new.sha is None or new.sha in seen or S_ISGITLINK(new.mode):
                    continue
                seen.add(new.sha)
                if len(seen) > MAX_BLOBS or time.monotonic() - started > BUDGET_S:
                    return hits, f"partial: stopped at {commits} commits and {len(seen)} files (limit reached)"
                kind, raw = repo.object_store.get_raw(new.sha)
                if len(raw) > MAX_BLOB or b"\0" in raw[:4096]:
                    continue
                path = safe(new.path.decode("utf-8", "replace"), 300)
                hits += [(commit.id.decode()[:12], path, hit) for hit in look(path, raw.decode("utf-8", "replace"))]
    except Exception as exc:
        return hits, f"partial: stopped after {commits} commits ({type(exc).__name__})"
    finally:
        repo.close()
    limit = " (commit limit reached)" if commits >= MAX_COMMITS else ""
    return hits, f"inspected: {commits} commits, {len(seen)} file versions{limit}"


def _has_head(repo) -> bool:
    try:
        repo.head()
        return True
    except KeyError:
        return False


def _commit(repo, sha: bytes) -> bytes:
    obj = repo[sha]
    for _ in range(5):
        if obj.type_name != b"tag":
            return obj.id
        obj = repo[obj.object[1]]
    return obj.id


def _small(path: Path, limit: int) -> str:
    """A pipe with the name of a Git file would block the scan for ever."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fh:
        return fh.read(limit).decode("utf-8", "replace") if stat.S_ISREG(os.fstat(fd).st_mode) else ""


def revision(root: Path) -> str:
    """The commit that is checked out, read from plain files."""
    git = root / ".git"
    try:
        head = _small(git / "HEAD", 4096).strip()[:300]
        if not head.startswith("ref: "):
            return head if len(head) == 40 and head.isalnum() else ""
        ref = head[5:]
        if ".." in ref or ref.startswith("/"):
            return ""
        loose = git / ref
        if loose.is_file() and not loose.is_symlink():
            return _small(loose, 4096).strip()[:40]
        for row in _small(git / "packed-refs", 20_000_000).splitlines():
            if row.endswith(" " + ref):
                return row[:40]
    except OSError:
        return ""
    return ""
