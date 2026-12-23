"""Runs the optional scanners on a clean copy of the files, inside the sandbox.

The copy has file names that this module makes up. So no settings file, ignore list or hostile file name from the repository
reaches a scanner, and each result is mapped back to the real file.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from ..analyzers.common import Context
from ..core.models import Confidence, CoverageStatus, Raw, Severity, TraceStep, Validation
from ..core.text import line as safe
from ..discover.walk import File

MAX_OUTPUT = 200_000_000
FLOW = {".go": "Go", ".java": "Java", ".php": "PHP", ".rb": "Ruby", ".cs": "C#"}
BANDIT = {  # checks that add something to the built-in Python engine
    "B102": "inj.code", "B202": "file.tar-extract", "B301": "inj.deser", "B302": "inj.deser", "B304": "crypto.weak-cipher", "B305": "crypto.weak-cipher", "B306": "file.temp-race", "B307": "inj.code", "B314": "inj.xxe", "B313": "inj.xxe",
    "B320": "inj.xxe", "B324": "", "B413": "", "B501": "crypto.tls-off", "B502": "proxy.weak-tls", "B505": "crypto.short-key", "B506": "inj.deser", "B507": "crypto.tls-off", "B602": "inj.cmd", "B605": "inj.cmd", "B608": "inj.sql", "B614": "ai.unsafe-model-load", "B701": "client.raw-html", "B702": "client.raw-html", "B703": "client.raw-html",
}
ALONE = {"B202", "B304", "B305", "B501", "B502", "B505", "B507", "B614"}  # reported without a second engine agreeing
ZIZMOR = {"template-injection": "ci.injection", "dangerous-triggers": "ci.risky-trigger", "unpinned-uses": "ci.unpinned-action", "excessive-permissions": "ci.wide-token", "overprovisioned-secrets": "ci.secret-dump", "self-hosted-runner": "ci.self-hosted", "artipacked": "ci.scanner", "cache-poisoning": "ci.scanner", "github-env": "ci.scanner", "insecure-commands": "ci.scanner",
          "bot-conditions": "ci.scanner", "unsound-contains": "ci.scanner", "impostor-commit": "ci.scanner", "known-vulnerable-actions": "ci.scanner", "secrets-inherit": "ci.scanner", "hardcoded-container-credentials": "infra.secret-literal", "unredacted-secrets": "ci.secret-dump", "use-trusted-publishing": "", "ref-confusion": "ci.scanner", "ref-version-mismatch": "", "archived-uses": "ci.scanner", "obfuscation": "ci.scanner"}


@dataclass(slots=True)
class Result:
    status: CoverageStatus
    note: str
    files: int = 0
    found: list[Raw] = field(default_factory=list)


def copy(files: list[File], folder: Path, name: Callable[[int, File], str]) -> dict[str, File]:
    back = {}
    for index, file in enumerate(files):
        rel = name(index, file)
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(re.sub(r"(zizmor|nosec|nosem|noopengrep)", lambda m: m.group()[:-1] + "_", file.text or "", flags=re.I), "utf-8", newline="\n")  # same length, so lines and columns stay
        back[str(path)] = file
    return back


def execute(command: list[str], folder: Path, seconds: float, good: tuple[int, ...]) -> tuple[dict | list | None, str]:
    out, err = folder / "out.json", folder / "err.txt"
    with out.open("wb") as o, err.open("wb") as e:
        try:
            done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=o, stderr=e, cwd=folder, timeout=max(seconds, 1), check=False)
        except subprocess.TimeoutExpired:
            return None, "timed out"
        except OSError as exc:
            return None, f"could not start ({exc.strerror})"
    tail = safe(err.read_text("utf-8", "replace")[-600:], 300)
    if done.returncode not in good:
        return None, f"ended with code {done.returncode}: {tail}"
    if out.stat().st_size > MAX_OUTPUT:
        return None, "gave more output than the limit"
    try:
        return json.loads(out.read_bytes()), ""
    except ValueError:
        return None, f"gave output that isn't JSON: {tail}"


def _failed(why: str, files: int) -> Result:
    return Result(CoverageStatus.TIMED_OUT if why == "timed out" else CoverageStatus.FAILED, why, files)


def flow(ctx: Context, scratch: Path, seconds: float, binary: str) -> Result:
    files = ctx.repo.own(*FLOW)
    if not files:
        left = sum(f.suffix in FLOW for f in ctx.repo.files.values())
        return Result(CoverageStatus.SKIPPED, f"All {left} Go, Java, PHP, Ruby or C# files look like tests, samples or copied libraries." if left else "No Go, Java, PHP, Ruby or C# files.")
    from ..rules.build import rules

    folder = scratch / "flow"
    back = copy(files, folder / "src", lambda i, f: f"{i // 1000}/f{i:06d}{f.suffix}")
    (folder / "rules.json").write_text(json.dumps(rules()), "utf-8")
    program = shutil.which(binary) or binary
    command = [program, "scan", "--metrics=off", "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--x-ignore-semgrepignore-files", "--json", "--quiet", "--timeout", "20", "--timeout-threshold", "0", "--max-target-bytes", "0", "--jobs", "4", "--config", str(folder / "rules.json"), str(folder / "src")]
    data, why = execute(command, folder, seconds, (0, 1, 2))
    if not isinstance(data, dict):
        return _failed(why, len(files))
    fatal = next((e for e in data.get("errors", []) if e.get("level") == "error" and not e.get("path") and not e.get("rule_id")), None)
    if fatal:  # the engine itself stopped, so an empty list of results means nothing
        return _failed(safe(f"stopped before it finished: {' '.join(str(fatal.get('message', '')).split())}", 300), len(files))
    found = []
    for item in data.get("results", []):
        file = back.get(item["path"])
        if file is None:
            continue
        meta = item["extra"]["metadata"]
        line, medium = item["start"]["line"], meta.get("confidence") == "medium"
        found.append(Raw(
            rule=meta["rule"], file=file.path, line=line, end_line=item["end"]["line"], code=file.lines[line - 1].strip()[:240], what=item["extra"]["message"] + (", and no check was seen on the way inside this function." if not medium else "."),
            entry="" if medium else "Request input read in the same function", trace=_trace(item, back), confidence=Confidence.MEDIUM, validation=Validation.POTENTIAL, engine=binary, engine_rule=item["check_id"].rpartition("tmp.")[2],
        ))
    problems = [e for e in data.get("errors", []) if e.get("level") == "error" or "Timeout" in str(e.get("type"))]
    note = f"{len(problems)} files or rules had errors, so they were only checked in part." if problems else "Follows values inside one function, not across files."
    return Result(CoverageStatus.PARTIAL, note, len(files), found)


def _trace(item: dict, back: dict[str, File]) -> list[TraceStep]:
    line = item["start"]["line"]
    file = back[item["path"]]
    row = file.lines[line - 1].strip()[:200]
    return [TraceStep(file=file.path, line=line, note="the value reaches the unsafe call here", code=row)]


def bandit(ctx: Context, scratch: Path, seconds: float, binary: str = "bandit") -> Result:
    files = ctx.repo.own(".py")
    if not files:
        return Result(CoverageStatus.SKIPPED, "No Python files.")
    folder = scratch / "bandit"
    back = copy(files, folder / "src", lambda i, f: f"{i // 1000}/f{i:06d}.py")
    command = [shutil.which(binary) or binary, "-r", str(folder / "src"), "-f", "json", "--ignore-nosec", "-q", "-t", ",".join(k for k, v in BANDIT.items() if v)]
    data, why = execute(command, folder, seconds, (0, 1))
    if not isinstance(data, dict):
        return _failed(why, len(files))
    found = []
    for item in data.get("results", []):
        file, rule = back.get(item["filename"]), BANDIT.get(item["test_id"])
        if file is None or not rule:
            continue
        line = item["line_number"]
        found.append(Raw(
            rule=rule, file=file.path, line=line, code=file.lines[line - 1].strip()[:240], what=safe(item["issue_text"], 300), confidence=Confidence.MEDIUM if item["issue_confidence"] == "HIGH" else Confidence.LOW,
            validation=Validation.POTENTIAL, engine="bandit", engine_rule=item["test_id"], extra={} if item["test_id"] in ALONE else {"second_opinion": True},
        ))
    errors = data.get("errors", [])
    return Result(CoverageStatus.PARTIAL if errors else CoverageStatus.FINDINGS if found else CoverageStatus.CLEAN, f"{len(errors)} files could not be parsed." if errors else "Used as a second opinion.", len(files), found)


def zizmor(ctx: Context, scratch: Path, seconds: float, binary: str = "zizmor") -> Result:
    files = [f for f in ctx.repo.named(r"^\.github/workflows/[^/]+\.ya?ml$|(^|/)action\.ya?ml$") if not f.copied]
    if not files:
        return Result(CoverageStatus.SKIPPED, "No GitHub workflows.")
    folder = scratch / "zizmor"
    back = copy(files, folder / "src", lambda i, f: f"a{i}/action.yml" if re.search(r"(^|/)action\.ya?ml$", f.path) else f".github/workflows/w{i}.yml")
    command = [shutil.which(binary) or binary, "--offline", "--no-config", "--format", "json-v1", "--no-exit-codes", "--no-progress", "--persona", "regular", *back]
    data, why = execute(command, folder, seconds, (0,))
    if not isinstance(data, list):
        return _failed(why, len(files))
    found = []
    for item in data:
        rule = ZIZMOR.get(item["ident"], "ci.scanner")
        place = next((p for p in item["locations"] if p["symbolic"]["kind"] == "Primary"), item["locations"][0] if item["locations"] else None)
        if not rule or not place:
            continue
        given = place["symbolic"]["key"].get("Local", {})
        file = back.get(str(given.get("verbatim_path") or given.get("given_path", "")))
        if file is None:
            continue
        line = place["concrete"]["location"]["start_point"]["row"] + 1
        if item["ident"] == "unpinned-uses" and re.search(r"uses:\s*['\"]?(actions|github)/", file.lines[line - 1]):
            continue  # GitHub's own actions: listed by the built-in check as a lesser matter
        level = item["determinations"]["severity"].lower()
        inside = re.findall(r"\$\{\{\s*(.*?)\s*\}\}", file.lines[line - 1]) if rule == "ci.injection" else []
        own_branch = bool(inside) and all(re.fullmatch(r"github\.(event\.pull_request\.base\.ref|base_ref)", x) for x in inside)
        found.append(Raw(
            rule=rule, file=file.path, line=line, code=file.lines[line - 1].strip()[:240], what=safe(f"{item['desc']}: {place['symbolic']['annotation']}", 300) + (". The value names a branch of this repository, so only someone who can create branches here controls it." if own_branch else ""), severity=Severity.LOW if own_branch else None if rule != "ci.scanner" else {"high": Severity.HIGH, "medium": Severity.MEDIUM}.get(level, Severity.LOW),
            confidence=Confidence(item["determinations"]["confidence"].lower()) if item["determinations"]["confidence"].lower() in ("low", "medium", "high") else Confidence.LOW, validation=Validation.POTENTIAL, engine="zizmor", engine_rule=item["ident"], key=item["ident"] if rule == "ci.scanner" else "",
            extra={"second_opinion": True} if item["ident"] == "excessive-permissions" else {},
        ))
    return Result(CoverageStatus.FINDINGS if found else CoverageStatus.CLEAN, "Offline checks only.", len(files), found)
