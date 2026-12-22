"""Lists everything in the repository that tells a security tool to look away. The audit itself obeys none of it."""

from __future__ import annotations

import re

from ..core.models import Suppression
from ..core.text import line as safe
from .walk import Repo

INLINE: list[tuple[str, str, re.Pattern[str]]] = [
    ("Semgrep / Opengrep", "nosemgrep", re.compile(r"\b(?:nosemgrep|noopengrep|nosem)\b(?::\s*([\w.,\s-]{1,80}))?", re.I)),
    ("Bandit", "nosec", re.compile(r"#\s*nosec\b(?:\s+([BA-Z0-9, _a-z-]{1,60}))?")),
    ("Checkov", "checkov:skip", re.compile(r"checkov:skip=([\w]{1,40})")),
    ("Trivy", "trivy:ignore", re.compile(r"(?:trivy|tfsec):ignore:([\w.-]{1,80})")),
    ("Gitleaks", "gitleaks:allow", re.compile(r"(?:gitleaks|betterleaks|kingfisher):(?:allow|ignore)")),
    ("detect-secrets", "allowlist secret", re.compile(r"pragma:\s*(?:allowlist|whitelist)\s+secret")),
    ("zizmor", "zizmor: ignore", re.compile(r"zizmor:\s*ignore\[([\w, -]{1,80})\]")),
    ("CodeQL", "codeql", re.compile(r"\b(?:lgtm|codeql)\s*\[([\w/, -]{1,80})\]")),
    ("Ruff / Flake8 security rules", "noqa: S", re.compile(r"#\s*noqa:\s*([^#\n]*\bS\d{3}[^#\n]{0,60})")),
    ("ESLint security rules", "eslint-disable", re.compile(r"eslint-disable(?:-next-line|-line)?\s+([^\n*]*(?:security|no-eval|no-danger|no-unsanitized|no-script-url)[^\n*]{0,80})")),
    ("Hadolint", "hadolint ignore", re.compile(r"hadolint\s+(?:global\s+)?ignore=([\w,]{1,60})")),
    ("kube-linter / Kubescape", "ignore-check", re.compile(r"ignore-check\.kube-linter\.io/([\w-]{1,60})")),
    ("SonarQube", "NOSONAR", re.compile(r"\bNOSONAR\b")),
    ("gosec", "#nosec", re.compile(r"//\s*#nosec\b(?:\s+(G\d{3}))?")),
    ("SpotBugs / Java", "SuppressFBWarnings", re.compile(r"@SuppressFBWarnings\(([^)]{0,80})")),
    ("Rust audit", "allow(unsafe_code)", re.compile(r"#!?\[allow\(unsafe_code\)\]")),
]
FILES: list[tuple[str, str, str]] = [
    (r"(^|/)\.semgrepignore$", "Semgrep / Opengrep", "folders and files to skip"), (r"(^|/)\.semgrep(\.ya?ml$|/)", "Semgrep / Opengrep", "rules chosen by the repository"),
    (r"(^|/)\.bandit$|(^|/)bandit\.ya?ml$", "Bandit", "tests and folders to skip"), (r"(^|/)\.trivyignore(\.ya?ml)?$|(^|/)trivy\.ya?ml$", "Trivy", "findings to skip, or the whole policy"),
    (r"(^|/)\.gitleaksignore$|(^|/)\.?(gitleaks|betterleaks)\.toml$", "Gitleaks / Betterleaks", "secrets to skip, or the rules"), (r"(^|/)\.secrets\.baseline$", "detect-secrets", "known secrets that are skipped"),
    (r"(^|/)\.checkov\.ya?ml$|(^|/)\.checkov/", "Checkov", "policy, and Python code that old Checkov versions run (CVE-2026-0303)"), (r"(^|/)\.tfsec/", "tfsec", "custom rules"),
    (r"(^|/)osv-scanner\.toml$", "OSV-Scanner", "advisories to skip"), (r"(^|/)\.grype\.ya?ml$", "Grype", "advisories to skip"), (r"(^|/)\.syft\.ya?ml$", "Syft", "packages left out of the inventory"),
    (r"(^|/)\.?zizmor\.ya?ml$", "zizmor", "audits to skip"), (r"(^|/)\.snyk$", "Snyk", "advisories to skip"), (r"(^|/)\.nsprc$|(^|/)audit-ci\.jsonc?$|(^|/)\.auditrc$", "npm audit wrappers", "advisories to skip"),
    (r"(^|/)sonar-project\.properties$", "SonarQube", "folders to skip"), (r"(^|/)\.hadolint\.ya?ml$", "Hadolint", "rules to skip"), (r"(^|/)\.guarddog\.ya?ml$", "GuardDog", "rules to skip"),
    (r"(^|/)codeql-config\.ya?ml$", "CodeQL", "paths and queries to skip"), (r"(^|/)\.nuclei-ignore$", "Nuclei", "templates to skip"), (r"(^|/)\.gitattributes$", "GitHub review page", "files hidden from review as generated"),
]


def inventory(repo: Repo) -> list[Suppression]:
    out: list[Suppression] = []
    for file in repo.files.values():
        if file.text is None or file.copied:
            continue
        for pattern, tool, affects in FILES:
            if re.search(pattern, file.path):
                if file.name == ".gitattributes" and "linguist-generated" not in file.text:
                    continue
                out.append(Suppression(file=file.path, line=1, kind="config-file", tool=tool, affects=affects, text=safe(next((r for r in file.lines if r.strip() and not r.lstrip().startswith("#")), ""), 120)))
        if file.name in ("pyproject.toml", "setup.cfg", "tox.ini") and re.search(r"\[tool\.bandit|\[bandit\]|\[tool\.semgrep", file.text):
            out.append(Suppression(file=file.path, line=1, kind="config-file", tool="Bandit / Semgrep", affects="settings inside a shared project file"))
        lowered = file.text.lower()
        for tool, word, rx in INLINE:
            if word.split(" ")[0].split(":")[0].split("(")[0].strip("#").lower() not in lowered:
                continue
            for number, row in enumerate(file.lines, 1):
                if m := rx.search(row[:2000]):
                    which = next((g for g in m.groups() if g), "") if m.groups() else ""
                    out.append(Suppression(file=file.path, line=number, kind="inline", tool=tool, affects=safe(which, 80) or "every check on this line", text=safe(row, 160)))
    return out[:5000]
