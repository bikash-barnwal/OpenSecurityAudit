"""CI/CD files: GitHub Actions in depth, and the most dangerous patterns in GitLab, Jenkins, CircleCI and Azure."""

from __future__ import annotations

import re
from typing import Any

import yaml

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .common import Context, at, hit, items, load_yaml, search

LOW, MEDIUM = Confidence.LOW, Confidence.MEDIUM
UNTRUSTED = re.compile(
    r"\$\{\{[^}]*\b(github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|discussion_comment|head_commit|workflow_run)\.(?:title|body|message|head_branch|head\.ref|head\.label|head\.repo\.default_branch|author\.(?:name|email)|head_commit\.(?:message|author\.\w+)|display_title)"
    r"|github\.event\.(?:pages|commits)[^}]*(?:page_name|message|email|name)|github\.head_ref|github\.event\.inputs\.\w+|inputs\.\w+)[^}]*\}\}")
OWNERS = {"actions", "github"}  # GitHub's own


def scan(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for file in ctx.repo.files.values():
        if file.text is None or file.copied:
            continue
        if re.search(r"(^|/)\.(github|gitea|forgejo)/workflows/[^/]+\.ya?ml$", file.path) or re.search(r"(^|/)action\.ya?ml$", file.name):
            out += _github(ctx, file)
        elif re.search(r"(^|/)\.gitlab-ci\.ya?ml$", file.path):
            out += _gitlab(ctx, file)
        elif file.name in ("Jenkinsfile",) or file.suffix == ".jenkinsfile":
            for number, _ in search(file, r"\bsh\s*(?:\(\s*)?\"[^\"\n]*\$\{?(?:params\.|env\.(?:CHANGE_TITLE|CHANGE_BRANCH|BRANCH_NAME|ghprb\w+))"):
                out.append(hit("ci.injection", file, number, "A parameter or branch name is filled into the shell text by Groovy before the shell sees it.", conf=MEDIUM))
        elif file.path.endswith("azure-pipelines.yml"):
            for number, _ in search(file, r"(?:script|bash|powershell|pwsh)\s*:[^\n]*\$\((?:System\.PullRequest\.SourceBranch|Build\.SourceBranchName|Build\.SourceVersionMessage)\)"):
                out.append(hit("ci.injection", file, number, "A branch name or commit message is filled into the script.", conf=MEDIUM))
        elif file.path.endswith(".circleci/config.yml"):
            for number, _ in search(file, r"<<\s*pipeline\.(?:git\.branch|parameters\.\w+|trigger_parameters[^>]*)\s*>>"):
                if re.search(r"run|command", "\n".join(file.lines[max(0, number - 4) : number])):
                    out.append(hit("ci.injection", file, number, "A pipeline value is filled into the command text.", conf=LOW))
    return out


def _github(ctx: Context, file: File) -> list[Raw]:
    try:
        docs = load_yaml(file.text)
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        ctx.gaps.append(f"{file.path}: this workflow could not be read ({type(exc).__name__}).")
        return []
    doc = docs[0] if docs and isinstance(docs[0], dict) else {}
    if "runs" in doc:
        jobs: dict[str, Any] = {"(action)": doc["runs"] if isinstance(doc["runs"], dict) else {}}
        triggers: set[str] = {"action"}
    else:
        jobs = {k: v for k, v in (doc.get("jobs") or {}).items() if isinstance(v, dict)} if isinstance(doc.get("jobs"), dict) else {}
        raw = doc.get("on", doc.get(True, {}))
        triggers = set(raw) if isinstance(raw, dict) else set(map(str, items(raw)))
    outsider = triggers & {"pull_request_target", "workflow_run", "issue_comment", "issues", "discussion", "discussion_comment", "fork"}
    out: list[Raw] = []
    top = doc.get("permissions")
    if top == "write-all":
        out.append(hit("ci.wide-token", file, at(doc, "permissions"), "Every job gets write access to everything."))
    elif top is None and triggers != {"action"} and not all("permissions" in j for j in jobs.values()):
        out.append(hit("ci.wide-token", file, at(doc, "jobs"), "No permissions are set, so the token gets the repository's default, which is write access in older repositories.", conf=LOW, severity="low"))
    for number, _ in search(file, r"^[ \t]*(?:aws-access-key-id|AWS_ACCESS_KEY_ID)\s*:\s*['\"]?\$\{\{\s*secrets\.", re.M):
        out.append(hit("ci.long-lived-key", file, number, "This workflow uses an AWS access key from the secrets. Such a key doesn't expire.", conf=MEDIUM))
        break
    for name, job in jobs.items():
        if job.get("permissions") == "write-all":
            out.append(hit("ci.wide-token", file, at(job, "permissions"), f"Job '{name}' gets write access to everything.", key=name))
        if job.get("secrets") == "inherit":
            out.append(hit("ci.secret-dump", file, at(job, "secrets"), f"Job '{name}' hands every secret to the workflow it calls.", conf=MEDIUM, severity="medium", key=name))
        runner = str(job.get("runs-on", ""))
        if "self-hosted" in runner and triggers & {"pull_request", "pull_request_target", "issue_comment"}:
            out.append(hit("ci.self-hosted", file, at(job, "runs-on"), f"Job '{name}' runs on your own machine when a pull request arrives.", conf=MEDIUM, key=name))
        if isinstance(job.get("uses"), str):
            out += _action(file, job["uses"], at(job, "uses"))
        for step in items(job.get("steps")):
            if isinstance(step, dict):
                out += _step(file, name, step, triggers, outsider)
    return out


def _step(file: File, job: str, step: dict[str, Any], triggers: set[str], outsider: set[str]) -> list[Raw]:
    out: list[Raw] = []
    uses, args = str(step.get("uses", "")), step.get("with") if isinstance(step.get("with"), dict) else {}
    if uses:
        out += _action(file, uses, at(step, "uses"))
    if uses.startswith("actions/checkout"):
        ref = str(args.get("ref", "")) + str(args.get("repository", ""))
        if "pull_request_target" in triggers and re.search(r"head\.(sha|ref)|head_ref|refs/pull|merge_commit", ref) or triggers & {"issue_comment", "workflow_run"} and re.search(r"head|refs/pull", ref):
            out.append(hit("ci.untrusted-checkout", file, at(args, "ref"), f"Job '{job}' runs on {', '.join(sorted(outsider))} with the repository's secrets, and checks out the pull request's code.", key=job))
    if "workflow_run" in triggers and re.search(r"download-artifact", uses):
        out.append(hit("ci.untrusted-artifact", file, at(step, "uses"), f"Job '{job}' takes files from the run that triggered it. A pull request may have made them.", conf=MEDIUM, key=job))
    script = step.get("run")
    places = [("run", script)] if isinstance(script, str) else []
    if uses.startswith("actions/github-script") and isinstance(args.get("script"), str):
        places.append(("script", args["script"]))
    for key, text in places:
        start = at(step, key) if key == "run" else at(args, key)
        for m in UNTRUSTED.finditer(text):
            what = m.group(1)
            manual = what.startswith(("inputs.", "github.event.inputs"))
            if manual and "action" not in triggers and not triggers & {"workflow_call", "workflow_dispatch"}:
                continue
            line = next((n for n in range(start, min(start + 200, len(file.lines) + 1)) if what in file.lines[n - 1]), start)
            out.append(hit("ci.injection", file, line, f"'{what}' is filled into the script before the shell reads it.", conf=LOW if manual else None, severity="low" if manual else None, key=f"{job}/{what}", entry=what))
        if re.search(r"toJSON\(\s*secrets\s*\)", text):
            out.append(hit("ci.secret-dump", file, start, "The script gets every secret of the repository. The 2026 npm worms added workflows like this.", key=job))
        if re.search(r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b", text):
            out.append(hit("mal.download-run", file, start, "The step downloads a script and runs it at once.", conf=MEDIUM, key=job))
    env = step.get("env") if isinstance(step.get("env"), dict) else {}
    if any(re.search(r"toJSON\(\s*secrets\s*\)", str(v)) for v in (*env.values(), *args.values())):
        out.append(hit("ci.secret-dump", file, at(step), "The step gets every secret of the repository.", key=job))
    return out


def _action(file: File, uses: str, line: int) -> list[Raw]:
    if uses.startswith(("./", "docker://")) or "@" not in uses:
        return []
    name, _, ref = uses.partition("@")
    ref = ref.split()[0] if ref else ""
    if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", ref):
        return []
    if name.split("/")[0] in OWNERS:
        return []
    branch = ref in ("main", "master", "latest", "dev", "develop")
    return [hit("ci.unpinned-action", file, line, f"'{name}' is taken at '{ref}', which its owner can move at any time.", conf=None if branch else MEDIUM, key=name)]


def _gitlab(ctx: Context, file: File) -> list[Raw]:
    out: list[Raw] = []
    try:
        docs = load_yaml(file.text)
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        ctx.gaps.append(f"{file.path}: this pipeline could not be read ({type(exc).__name__}).")
        return []
    doc = docs[-1] if docs and isinstance(docs[-1], dict) else {}
    for item in items(doc.get("include")):
        remote = item.get("remote") if isinstance(item, dict) else item if isinstance(item, str) and item.startswith("http") else None
        if remote and not (isinstance(item, dict) and item.get("integrity")):
            out.append(hit("ci.remote-include", file, at(item) if isinstance(item, dict) else at(doc, "include"), "The pipeline loads a file from an address without an integrity hash.", key=str(remote)[:120]))
        if isinstance(item, dict) and item.get("project") and not re.fullmatch(r"[0-9a-f]{40}", str(item.get("ref", ""))):
            out.append(hit("ci.remote-include", file, at(item), f"The pipeline loads a file from project '{item['project']}' at a ref that can move.", conf=LOW, severity="low", key=str(item["project"])))
    for number, _ in search(file, r"^[ \t]*-\s+.*(?:eval|sh\s+-c|bash\s+-c)[^\n]*\$\{?CI_(?:MERGE_REQUEST_TITLE|MERGE_REQUEST_DESCRIPTION|COMMIT_MESSAGE|COMMIT_TITLE|COMMIT_REF_NAME|MERGE_REQUEST_SOURCE_BRANCH_NAME)", re.M):
        out.append(hit("ci.injection", file, number, "Text that a contributor controls is run by a second shell.", conf=MEDIUM))
    return out
