"""The canonical records. Everything that is reported passes through these types."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "1.0.0"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Validation(StrEnum):
    RUNTIME = "Confirmed by authorized runtime test"
    FIXTURE = "Confirmed by isolated fixture test"
    STRONG = "Supported by strong code evidence"
    POTENTIAL = "Potential vulnerability"
    INDICATOR = "Suspicious indicator"
    UNVERIFIED = "Unverified"
    FALSE_POSITIVE = "False positive"
    NOT_APPLICABLE = "Not applicable"


class Domain(StrEnum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    INJECTION = "injection"
    API = "api"
    CLIENT = "client-side"
    PROXY = "proxy-cache"
    INPUT = "input-validation"
    SECRETS = "secrets"
    DATABASE = "database"
    FILES = "files"
    CRYPTO = "cryptography"
    SUPPLY_CHAIN = "supply-chain"
    MALWARE = "malware-indicators"
    INFRASTRUCTURE = "infrastructure"
    CICD = "ci-cd"
    LOGIC = "business-logic"
    FAIL_OPEN = "fail-open"
    AI = "ai-llm"
    NATIVE = "native-code"
    MOBILE_DESKTOP = "mobile-desktop"
    LOGGING = "logging-privacy"
    SUPPRESSION = "suppression"
    WORKSPACE = "workspace-autorun"  # not in the original plan: files that run code when a repository is opened


class CoverageStatus(StrEnum):
    FINDINGS = "CompletedWithFindings"
    CLEAN = "CompletedNoFindings"
    PARTIAL = "Partial"
    UNSUPPORTED = "Unsupported"
    SKIPPED = "SkippedByPolicy"
    EXCLUDED = "Excluded"
    FAILED = "Failed"
    TIMED_OUT = "TimedOut"
    NOT_RUN = "NotRun"


class Provenance(StrEnum):
    STATIC = "static_proven"
    CONFIG = "config_inferred"
    RUNTIME = "runtime_confirmed"
    OPERATOR = "operator_supplied"
    ASSUMPTION = "unverified_assumption"


class TraceStep(Strict):
    file: str
    line: int
    note: str
    code: str = ""


class Raw(BaseModel):
    """What an engine or analyzer hands over, before enrichment."""

    rule: str
    file: str
    line: int
    end_line: int = 0
    code: str = ""
    what: str
    symbol: str = ""
    route: str = ""
    entry: str = ""
    trace: list[TraceStep] = Field(default_factory=list)
    severity: Severity | None = None
    confidence: Confidence | None = None
    validation: Validation | None = None
    cwe: str = ""
    key: str = ""  # extra identity for the fingerprint, such as a purl or a resource address
    engine: str = "opensecurityaudit"
    engine_rule: str = ""
    extra: dict[str, Any] = Field(default_factory=dict)
    dropped: str = ""  # why this was looked at and ruled out


class Source(Strict):
    engine: str
    rule: str
    version: str = ""


class Evidence(Strict):
    id: str
    kind: Literal["code", "trace", "scanner", "advisory", "runtime"]
    summary: str
    sha256: str
    path: str = ""


class Finding(Strict):
    id: str = ""
    fingerprint: str
    rule: str
    title: str
    summary: str
    domain: Domain
    subcategory: str = ""
    severity: Severity
    severity_rationale: str
    cvss_vector: str = ""
    cvss_score: float | None = None
    epss: float | None = None
    epss_date: str = ""
    kev: bool = False
    confidence: Confidence
    validation: Validation
    cwe: str = ""
    cwe_version: str = ""
    owasp: list[str] = Field(default_factory=list)
    asvs: list[str] = Field(default_factory=list)
    sources: list[Source]
    file: str
    line: int
    end_line: int
    symbol: str = ""
    route: str = ""
    file_digest: str = ""
    code: str = ""
    entry_point: str
    prerequisites: str
    trace: list[TraceStep] = Field(default_factory=list)
    missing_control: str
    exploitation: str
    impact: str
    test_method: str
    expected: str
    observed: str
    evidence: list[Evidence] = Field(default_factory=list)
    investigate: str
    benign: str
    limitations: str
    first_seen: str = ""
    last_seen: str = ""
    extra: dict[str, Any] = Field(default_factory=dict)


class CoverageRow(Strict):
    kind: Literal["domain", "language", "adapter", "stage"]
    name: str
    status: CoverageStatus
    explanation: str = ""
    files: int = 0
    rules: int = 0
    version: str = ""


class Suppression(Strict):
    file: str
    line: int
    kind: str
    tool: str
    affects: str
    honoured: bool = False
    text: str = ""


class Route(Strict):
    framework: str
    methods: list[str]
    path: str
    file: str
    line: int
    symbol: str = ""
    handler_file: str = ""  # when the function that answers is somewhere else
    handler_line: int = 0
    auth: list[str] = Field(default_factory=list)
    inputs: list[str] = Field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{'/'.join(self.methods) or 'ANY'} {self.path}"


class Component(Strict):
    ecosystem: str
    name: str
    version: str
    file: str
    line: int = 1
    direct: bool | None = None
    dev: bool = False
    integrity: str = ""

    @property
    def purl(self) -> str:
        from urllib.parse import quote

        kind = {"PyPI": "pypi", "npm": "npm", "Go": "golang", "crates.io": "cargo", "RubyGems": "gem", "Packagist": "composer", "Maven": "maven", "NuGet": "nuget"}[self.ecosystem]
        name = self.name.replace(":", "/") if kind == "maven" else self.name
        return f"pkg:{kind}/{quote(name, safe='/')}@{quote(self.version, safe='')}"


class Edge(Strict):
    source: str
    target: str
    provenance: Provenance
    note: str = ""


class Node(Strict):
    id: str
    type: str
    label: str
    file: str = ""
    line: int = 0


class AttackPath(Strict):
    id: str
    title: str
    nodes: list[str]
    edges: list[Edge]
    findings: list[str]
    entry: str
    privilege: str
    impact: str
    assumptions: list[str]
    demonstrated: bool = False


class Inventory(Strict):
    files_total: int = 0
    bytes_total: int = 0
    languages: dict[str, int] = Field(default_factory=dict)
    frameworks: list[str] = Field(default_factory=list)
    package_managers: list[str] = Field(default_factory=list)
    artefacts: dict[str, list[str]] = Field(default_factory=dict)
    data_stores: list[str] = Field(default_factory=list)
    ai: list[str] = Field(default_factory=list)
    external_services: list[str] = Field(default_factory=list)
    routes: list[Route] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)
    symlinks: list[str] = Field(default_factory=list)
    facts: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)


class RuntimeCheck(Strict):
    name: str
    target: str
    result: Literal["pass", "fail", "inconclusive", "blocked", "skipped"]
    detail: str
    requests: int = 0


class Runtime(Strict):
    executed: bool = False
    profile: str = ""
    scope_hash: str = ""
    checks: list[RuntimeCheck] = Field(default_factory=list)
    gate_log: list[dict[str, Any]] = Field(default_factory=list)


class ScanMetadata(Strict):
    schema_version: str = SCHEMA_VERSION
    scan_id: str
    auditor_version: str
    started_at: str
    finished_at: str = ""
    seconds: float = 0.0
    target: str
    profile: str
    revision: str = ""
    tree_digest: str = ""
    tree_digest_after: str = ""
    target_unchanged: bool | None = None
    ruleset_version: str = ""
    ruleset_rules: int = 0
    sandbox: dict[str, Any] = Field(default_factory=dict)
    tools: list[dict[str, Any]] = Field(default_factory=list)
    advisories: dict[str, Any] = Field(default_factory=dict)
    standards: dict[str, str] = Field(default_factory=dict)
    options: dict[str, Any] = Field(default_factory=dict)
    failures: list[str] = Field(default_factory=list)
    platform: str = ""
    git_history: str = "skipped"


class ScanResult(Strict):
    metadata: ScanMetadata
    inventory: Inventory
    findings: list[Finding] = Field(default_factory=list)
    ruled_out: list[dict[str, Any]] = Field(default_factory=list)
    coverage: list[CoverageRow] = Field(default_factory=list)
    suppressions: list[Suppression] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    nodes: list[Node] = Field(default_factory=list)
    edges: list[Edge] = Field(default_factory=list)
    paths: list[AttackPath] = Field(default_factory=list)
    runtime: Runtime = Field(default_factory=Runtime)
    review_queue: list[str] = Field(default_factory=list)
