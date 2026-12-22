"""Every tool named in the plan, with its true state here."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Tool:
    name: str
    package: str  # name on PyPI, or empty
    binary: str
    state: str  # Implemented, Optional, Not implemented, Rejected
    purpose: str
    licence: str
    note: str = ""


TOOLS = [
    Tool("semgrep", "semgrep", "semgrep", "Optional", "Runs this project's own data-flow rules for Go, Java, PHP, Ruby and C#", "LGPL-2.1", "Only the engine is used. No Semgrep rules, account or cloud service."),
    Tool("opengrep", "", "opengrep", "Optional", "Drop-in replacement for semgrep, used first when it is installed and pinned", "LGPL-2.1", "Not tested by this project: only semgrep was run in the tests."),
    Tool("bandit", "bandit", "bandit", "Optional", "Second opinion on Python", "Apache-2.0"),
    Tool("zizmor", "zizmor", "zizmor", "Optional", "Second opinion on GitHub workflows", "MIT"),
    Tool("CodeQL", "", "codeql", "Not implemented", "Deep flow analysis", "Proprietary terms", "Free use is limited to open source and research, so a private codebase needs a licence. It also builds the project, which runs its code."),
    Tool("Joern", "", "joern", "Not implemented", "Code property graph", "Apache-2.0"),
    Tool("Trivy", "", "trivy", "Not implemented", "Images, packages, cloud files", "Apache-2.0", "Releases v0.69.4 to v0.69.6 were compromised in March 2026. Package and cloud checks here are built in instead."),
    Tool("OSV-Scanner", "", "osv-scanner", "Not implemented", "Package flaws", "Apache-2.0", "Replaced by the built-in matcher on the same advisory format."),
    Tool("Grype and Syft", "", "grype", "Not implemented", "Package flaws and inventory", "Apache-2.0"),
    Tool("Checkov", "", "checkov", "Not implemented", "Cloud files", "Apache-2.0", "Versions before 3.2.532 run Python code from the scanned repository (CVE-2026-0303)."),
    Tool("Betterleaks and Gitleaks", "", "gitleaks", "Not implemented", "Secrets", "MIT", "Replaced by the built-in secret check."),
    Tool("GuardDog", "", "guarddog", "Not implemented", "Malware rules", "Apache-2.0", "Replaced by built-in signs and the OpenSSF list of hostile packages."),
    Tool("OWASP ZAP", "", "zap.sh", "Not implemented", "Web scanning of a running app", "Apache-2.0", "The active profiles use a small built-in client, so that every request passes the scope gate."),
    Tool("Nuclei", "", "nuclei", "Not implemented", "Template scanning", "MIT", "Unsafe on hostile templates before 3.10.0 (CVE-2026-76802)."),
    Tool("Schemathesis", "", "schemathesis", "Not implemented", "API tests from a schema", "MIT"),
    Tool("Frida, MobSF, Ghidra", "", "frida", "Not implemented", "Mobile and binary analysis", "Various"),
]
BY_NAME = {t.name: t for t in TOOLS}
ADAPTERS = ("opengrep", "semgrep", "bandit", "zizmor")
