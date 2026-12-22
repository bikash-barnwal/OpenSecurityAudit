"""Decisions that a person made about earlier findings. They live outside the audited repository and can expire."""

from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field, ValidationError

from .core.models import Finding, Strict, Validation
from .core.text import line


class Disposition(Strict):
    fingerprint: str = Field(min_length=16, max_length=64)
    status: Literal["false-positive", "accepted-risk", "not-applicable", "confirmed"]
    reason: str = Field(min_length=5, max_length=1000)
    owner: str = Field(min_length=1, max_length=120)
    expires: date


class DispositionFile(Strict):
    version: Literal[1]
    findings: list[Disposition] = Field(max_length=5000)


def load(path: Path) -> list[Disposition]:
    try:
        return DispositionFile.model_validate(yaml.safe_load(path.read_text("utf-8"))).findings
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise ValueError(f"{path.name} can't be used: {line(str(exc), 400)}") from exc


def apply(items: list[Finding], choices: list[Disposition]) -> list[str]:
    """Marks findings. Nothing is removed, so a wrong decision stays visible."""
    marks, notes, today = {c.fingerprint: c for c in choices}, [], datetime.now(UTC).date()
    for item in items:
        choice = marks.get(item.fingerprint)
        if not choice:
            continue
        if choice.expires < today:
            notes.append(f"{item.id}: the decision '{choice.status}' by {choice.owner} ended on {choice.expires}. Look at it again.")
            continue
        item.extra["disposition"] = choice.model_dump(mode="json")
        if choice.status == "false-positive":
            item.validation = Validation.FALSE_POSITIVE
        elif choice.status == "not-applicable":
            item.validation = Validation.NOT_APPLICABLE
    return notes
