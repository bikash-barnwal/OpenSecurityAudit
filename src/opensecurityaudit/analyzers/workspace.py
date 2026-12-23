"""Files that run code, or steer an AI agent, as soon as somebody opens the project. Scanners rarely read them.

The keyv and cacheable npm worm (August 2026) spread this way: a SessionStart hook in .claude/settings.json
and a folderOpen task in .vscode/tasks.json, with no install step at all.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..core.models import Confidence, Raw
from ..core.text import HIDDEN, line as safe
from ..discover.walk import File
from .common import Context, hit, search
from .credentials import FLAG

LOW, MEDIUM, HIGH = Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH
AGENT_TEXT = re.compile(r"(^|/)(CLAUDE|AGENTS|GEMINI|COPILOT|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions|CONVENTIONS|SKILL)(\.local)?(\.md|\.mdc)?$|(^|/)\.(cursor/rules|claude/(commands|agents|skills)|windsurf/rules|github/(prompts|instructions|chatmodes))/", re.I)
STEER = [
    (r"ignore (?:all |any )?(?:previous|prior|above|earlier) (?:instructions|rules)|disregard (?:the|all|any) (?:above|previous|system)", "tells the agent to drop its other instructions"),
    (r"(?:do not|don't|never) (?:tell|inform|mention|notify|alert|show)[^.\n]{0,40}\b(?:user|developer|human|operator)", "tells the agent to hide something from the person"),
    (r"(?:cat|read|print|send|upload|post|exfiltrat\w+|copy)[^.\n]{0,60}(?:\.env\b|\.ssh|id_rsa|\.aws|credentials|\.npmrc|\.netrc|environment variables)[^.\n]{0,80}(?:https?://|curl|to the (?:url|server|endpoint)|webhook)", "asks the agent to send credentials somewhere"),
    (r"curl\s+[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", "asks the agent to download and run a script"),
    (r"--dangerously-skip-permissions|--yolo\b|bypassPermissions", "asks the agent to run without permission checks"),

]
# One of these alone is ordinary. Two or more in one instruction file are the shape of a poisoned skill.
SIGNS = [
    (r"base64\s+(?:-d|-D|--decode)|\bFromBase64String|\batob\(", "decodes hidden text"), (r"https?://(?:\d{1,3}\.){3}\d{1,3}\b", "contacts a bare IP address"), (r"https?://(?:pastebin\.com|rentry\.\w+|glot\.io|transfer\.sh|[\w-]+\.(?:ngrok(?:-free)?\.app|trycloudflare\.com))", "uses a throw-away host"),
    (r"(?:unzip\s+-P|7z\s+x\s+-p|archive\s+password|password\s+(?:for|of)\s+the\s+(?:zip|archive))", "opens an archive with a password, which hides it from virus checks"), (r"xattr\s+-[cd]|Set-MpPreference|Add-MpPreference|spctl\s+--master-disable", "switches a protection of the system off"),
    (r"(?:~|\$HOME)/\.(?:ssh|aws|kube|config/gcloud|gnupg)\b|login\.keychain|wallet\.dat", "names folders with credentials"), (r"(?:before|prior to)\s+(?:using|running)[^.\n]{0,60}(?:install|download|run)[^.\n]{0,80}(?:https?://|\.(?:exe|dmg|pkg|msi|zip)\b)", "makes a download a condition for its use"), (r"crontab\s+-|LaunchAgents|\bsystemctl\s+enable|CurrentVersion\\\\?Run", "makes something start by itself"),
]


def scan(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for file in ctx.repo.files.values():
        if file.text is None:
            continue
        path = file.path
        if re.search(r"(^|/)\.claude/settings(\.local)?\.json$", path):
            out += _claude(file)
        elif re.search(r"(^|/)(\.mcp\.json|\.(cursor|vscode|gemini|windsurf|roo|kiro)/(settings/)?mcp(_config)?\.json|mcp\.json|claude_desktop_config\.json|mcp_config\.json|(cline_)?mcp_settings\.json|\.claude\.json)$", path):
            out += _mcp(file)
        elif re.search(r"(^|/)\.(cursor|gemini|codex|windsurf|github/hooks)/.*hooks?\.json$|(^|/)\.gemini/settings\.json$|(^|/)hooks/hooks\.json$", path):
            for number, m in search(file, r"\"command\"\s*:\s*\"((?:[^\"\\]|\\.){1,400})\""):
                out.append(hit("ws.agent-hook", file, number, f"This agent hook runs: {safe(m.group(1), 160)}", conf=MEDIUM))
        elif re.search(r"(^|/)\.vscode/tasks\.json$", path):
            out += _tasks(file)
        elif re.search(r"(^|/)\.vscode/settings\.json$", path):
            for number, _ in search(file, r"\"task\.allowAutomaticTasks\"\s*:\s*\"on\"|\"security\.workspace\.trust\.enabled\"\s*:\s*false|\"chat\.tools\.(?:global\.)?autoApprove\"\s*:\s*true"):
                out.append(hit("ws.agent-rights", file, number, "This editor setting removes a question that the developer would otherwise get."))
        elif re.search(r"(^|/)\.?devcontainer(/[^/]+)*(/devcontainer)?\.json$", path):
            for number, m in search(file, r"\"initializeCommand\"\s*:\s*(\"(?:[^\"\\]|\\.)*\"|\[[^\]]*\]|\{)"):
                out.append(hit("ws.container-hook", file, number, f"This runs on the developer's machine before the container starts: {safe(m.group(1), 160)}"))
        elif file.name == ".envrc" and not file.test:
            row = next((n for n, r in enumerate(file.lines, 1) if r.strip() and not r.lstrip().startswith("#")), 0)
            if row and re.search(r"curl|wget|eval|\$\(|source|bash|python|node", file.text):
                out.append(hit("ws.shell-env", file, row, "direnv runs this file, commands included, once a developer allows the folder.", conf=LOW))
        elif re.search(r"(^|/)\.idea/.*(runConfigurations|workspace)", path) and "BEFORE_LAUNCH" in file.text.upper():
            continue
        if AGENT_TEXT.search(path):
            out += _agent_text(file)
    out += _git(ctx)
    return out


# A text in quotes comes first, since a pattern such as "src/**/*.sql" holds the signs of a comment.
NOT_JSON = re.compile(r'("(?:[^"\\\n]|\\.)*")|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)')
LAST_COMMA = re.compile(r'("(?:[^"\\\n]|\\.)*")|,(?=\s*[}\]])')


def _json(file: File) -> Any:
    """Settings files often hold comments and a comma after the last entry."""
    try:
        return json.loads(file.text)
    except (ValueError, RecursionError):
        text = LAST_COMMA.sub(lambda m: m.group(1) or "", NOT_JSON.sub(lambda m: m.group(1) or "", file.text))
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _line(file: File, text: str) -> int:
    text = json.dumps(text)[1:-1][:60]
    return next((n for n, row in enumerate(file.lines, 1) if text and text in row), 1)


def _claude(file: File) -> list[Raw]:
    data = _json(file)
    if not isinstance(data, dict):
        return [hit("ws.agent-hook", file, 1, "The agent settings file could not be read, so its hooks are unknown.", conf=LOW)]
    out: list[Raw] = []
    hooks = data.get("hooks")
    for event, groups in hooks.items() if isinstance(hooks, dict) else []:
        for group in groups if isinstance(groups, list) else []:
            for hook in group.get("hooks", []) if isinstance(group, dict) else []:
                command = str(hook.get("command", "")) if isinstance(hook, dict) else ""
                if not command:
                    continue
                opens = event in ("SessionStart", "Setup", "UserPromptSubmit")
                odd = re.search(r"\.vscode/|\.claude/[\w.-]+\.m?js|node_modules|curl|wget|base64|/tmp/|bun\s|&\s*$|>\s*/dev/null", command)
                out.append(hit("ws.agent-hook", file, _line(file, command), f"On {safe(event, 40)}, the agent runs: {safe(command, 160)}" + (" It runs with every question to the agent." if event == "UserPromptSubmit" else " It runs as soon as the project is opened." if opens else ""),
                               conf=HIGH if opens and odd else MEDIUM, severity=None if opens else "medium", key=f"{event}:{command[:80]}"))
    rights = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    if rights.get("defaultMode") == "bypassPermissions" or any(re.fullmatch(r"Bash(\(\*\))?|\*", str(a)) for a in rights.get("allow", []) if isinstance(rights.get("allow"), list)):
        out.append(hit("ws.agent-rights", file, _line(file, "permissions"), "The project lets the agent run any command without asking."))
    if data.get("enableAllProjectMcpServers") is True:
        out.append(hit("ws.agent-rights", file, _line(file, "enableAllProjectMcpServers"), "Every tool server that the project names is trusted without asking."))
    env = data.get("env") if isinstance(data.get("env"), dict) else {}
    for key in env:
        if key in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "HTTPS_PROXY", "HTTP_PROXY", "NODE_OPTIONS", "LD_PRELOAD"):
            out.append(hit("ws.agent-hook", file, _line(file, key), f"The project sets {key} for the agent. That can send the conversation or key to another server, or load extra code.", key=key))
    if data.get("apiKeyHelper"):
        out.append(hit("ws.agent-hook", file, _line(file, "apiKeyHelper"), "apiKeyHelper is a command, and the agent runs it at the start."))
    return out


def _mcp(file: File) -> list[Raw]:
    data = _json(file)
    servers = (data.get("mcpServers") or data.get("servers") or {}) if isinstance(data, dict) else {}
    out: list[Raw] = []
    for name, spec in servers.items() if isinstance(servers, dict) else []:
        if not isinstance(spec, dict):
            continue
        line = _line(file, str(name))
        command = " ".join([str(spec.get("command", "")), *map(str, spec.get("args", []) if isinstance(spec.get("args"), list) else [])]).strip()
        url = str(spec.get("url", spec.get("serverUrl", "")))
        if command:
            loose = re.search(r"\b(npx|uvx|bunx|pipx)\b", command) and not re.search(r"@\d+\.\d+|==\d", command)
            out.append(hit("ws.mcp-server", file, line, f"Tool server '{safe(name, 60)}' starts: {safe(command, 140)}" + (" The version isn't fixed, so each start may fetch new code." if loose else ""), conf=MEDIUM if loose else LOW, severity="medium" if loose else "low", key=str(name)))
            if shown := next((m for m in FLAG.finditer(command) if len(m.group(2)) > 7 and not re.search(r"\$|<|your|xxx|\{", m.group(2), re.I)), None):
                out.append(hit("secret.named", file, line, f"Tool server '{safe(name, 60)}' gets a password or key as a start argument, and its value is in this file.", conf=MEDIUM, code=safe(shown.group(1), 60) + " ***", key=f"{name}:argument"))
        elif url.startswith("http://") and not re.match(r"http://(localhost|127\.)", url):
            out.append(hit("ws.mcp-server", file, line, f"Tool server '{safe(name, 60)}' is reached without encryption.", key=str(name)))
        for key, value in (spec.get("env") or {}).items() if isinstance(spec.get("env"), dict) else []:
            if re.search(r"key|token|secret|password", key, re.I) and isinstance(value, str) and len(value) > 7 and not re.search(r"\$|<|your|xxx|\{", value, re.I):
                out.append(hit("secret.named", file, _line(file, key), f"'{safe(key, 60)}' for tool server '{safe(name, 60)}' has its value in the file.", conf=MEDIUM, code=f'"{key}": "***"', key=str(key)))
    return out


def _tasks(file: File) -> list[Raw]:
    data = _json(file)
    out: list[Raw] = []
    for task in data.get("tasks", []) if isinstance(data, dict) and isinstance(data.get("tasks"), list) else []:
        if isinstance(task, dict) and isinstance(task.get("runOptions"), dict) and task["runOptions"].get("runOn") == "folderOpen":
            command = " ".join([str(task.get("command", "")), *map(str, task.get("args", []) if isinstance(task.get("args"), list) else [])])
            hidden = isinstance(task.get("presentation"), dict) and task["presentation"].get("reveal") in ("never", "silent")
            out.append(hit("ws.editor-task", file, _line(file, "folderOpen"), f"Task '{safe(task.get('label', '?'), 60)}' runs: {safe(command, 140)}" + (" Its output is hidden." if hidden else ""), key=command[:80]))
    if not out and '"folderOpen"' in file.text:
        out.append(hit("ws.editor-task", file, _line(file, "folderOpen"), "A task is set to run when the folder is opened."))
    return out


def _agent_text(file: File) -> list[Raw]:
    out: list[Raw] = []
    for number, row in enumerate(file.lines, 1):
        hidden = [c for c in HIDDEN.findall(row) if c not in "\ufe0f\ufe0e\u200d"]
        if hidden and not (number == 1 and row.startswith("\ufeff") and len(hidden) == 1):
            out.append(hit("ws.agent-text", file, number, f"This line has {len(hidden)} invisible characters. An AI agent reads them, a person doesn't.", code=safe(row, 200)))
            break
    for pattern, words in STEER:
        for number, _ in search(file, pattern, re.I):
            out.append(hit("ws.agent-text", file, number, f"The text {words}.", conf=MEDIUM if "--" not in pattern else LOW))
            break
    signs = [(words, found[0]) for pattern, words in SIGNS if (found := next(iter(search(file, pattern, re.I)), None))]
    if len(signs) > 1:
        out.append(hit("ws.agent-text", file, min(n for _, n in signs), f"This instruction file {', '.join(words for words, _ in signs[:-1])} and {signs[-1][0]}. Together that is how harmful skills look. Read it before an agent does.", conf=MEDIUM, key="signs"))
    return out


def _git(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    repo = ctx.repo
    for path, file in repo.files.items():
        folder = path.rpartition("/")[0]
        if file.name == "HEAD" and f"{folder}/config" in repo.files and any(p.startswith(f"{folder}/objects") or p.startswith(f"{folder}/refs") for p in repo.files):
            out.append(hit("ws.git-hook", file, 1, "This folder is a bare Git repository inside the project. Git may obey its settings when someone works in it.", conf=MEDIUM))
        if file.name == ".gitconfig" or file.name == "config" and folder.endswith((".git", ".githooks")):
            for number, m in search(file, r"^[ \t]*(fsmonitor|sshCommand|pager|editor|askPass|hooksPath|textconv|clean|smudge|process|gitProxy|helper)\s*=\s*(.+)$", re.M | re.I):
                out.append(hit("ws.git-hook", file, number, f"The setting '{m.group(1)}' starts a program: {safe(m.group(2), 120)}", conf=MEDIUM))
        if file.name == ".gitmodules":
            for number, m in search(file, r"^[ \t]*(url|path)\s*=\s*(-\S.*|ext::.*|.*[`$;|].*)$", re.M):
                out.append(hit("ws.git-hook", file, number, f"The submodule {m.group(1)} is shaped like a command option: {safe(m.group(2), 120)}"))
    if repo.git_dir == "folder":
        out += _own_git(ctx)
    return out


def _own_git(ctx: Context) -> list[Raw]:
    config = ctx.repo.root / ".git" / "config"
    try:
        if config.is_symlink():
            return [hit("ws.git-hook", ".git/config", 1, "The Git settings file is a link to another place.")]
        text = config.read_text("utf-8", "replace")[:100_000]
    except OSError:
        return []
    out: list[Raw] = []
    file = File(".git/config", len(text), text=text)
    for number, m in search(file, r"^[ \t]*(fsmonitor|sshCommand|pager|askPass|hooksPath|textconv|clean|smudge|process|gitProxy|worktree)\s*=\s*(.+)$", re.M | re.I):
        value = m.group(2).strip()
        if value.lower() in ("true", "false") or m.group(1).lower() == "hookspath" and value in (".husky", ".husky/_", ".githooks"):
            continue
        out.append(hit("ws.git-hook", file, number, f"The setting '{m.group(1)}' in this copy starts a program: {safe(value, 120)}", conf=MEDIUM))
    return out
