"""The fixed words used in every report: severity, confidence, domain and more."""

from __future__ import annotations

from enum import StrEnum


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
