"""Shared result types."""

from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class Verdict(StrEnum):
    CONFIRMED = "confirmed"  # the unsafe path is proven in the code
    LIKELY = "likely"  # a real weakness, but it depends on how the code is used
    DROPPED = "dropped"  # looked at and rejected, with the reason kept


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Category(StrEnum):
    SECURITY = "security"
    SECRET = "secret"
    DEPENDENCY = "dependency"
    BUG = "bug"


class TraceStep(BaseModel):
    model_config = ConfigDict(frozen=True)

    file: str
    line: int
    note: str
    code: str = ""


class Finding(BaseModel):
    rule: str
    title: str
    category: Category = Category.SECURITY
    severity: Severity
    verdict: Verdict
    cwe: str = ""
    file: str
    line: int
    code: str = ""
    why: str  # why this is believed to be real (or why it was dropped)
    impact: str = ""
    fix: str = ""
    trace: list[TraceStep] = Field(default_factory=list)
    engine: str
    ai_note: str = ""

    @property
    def fingerprint(self) -> str:
        """Stable across line shifts: rule + file + code text."""
        raw = f"{self.rule}|{self.file}|{' '.join(self.code.split())}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


class Coverage(BaseModel):
    files_total: int = 0
    files_read: dict[str, int] = Field(default_factory=dict)
    skipped: list[str] = Field(default_factory=list)
    not_checked: list[str] = Field(default_factory=list)


class Report(BaseModel):
    target: str
    commit: str = ""
    seconds: float = 0.0
    findings: list[Finding] = Field(default_factory=list)
    dropped: list[Finding] = Field(default_factory=list)
    coverage: Coverage = Field(default_factory=Coverage)


class ApiResponse(BaseModel, Generic[T]):
    status_code: int
    prompt_msg: str
    data: T | None = None


Json = dict[str, Any]
