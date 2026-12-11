from __future__ import annotations

from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def penalty(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 3,
            Severity.MEDIUM: 8,
            Severity.HIGH: 20,
            Severity.CRITICAL: 40,
        }[self]


class Category(StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    DATA_EXFIL = "data_exfiltration"
    CODE_EXEC = "code_execution"
    DESTRUCTIVE_FS = "destructive_filesystem"
    SPEC_QUALITY = "spec_quality"
    CONTEXT_HYGIENE = "context_hygiene"


class Finding(BaseModel):
    """A single security or quality issue detected in a Skill."""

    rule_id: str
    title: str
    severity: Severity
    category: Category
    file_path: str
    line: int | None = None
    snippet: str | None = None
    message: str
    remediation: str


class SkillAuditResult(BaseModel):
    """Audit outcome for a single Skill."""

    skill_name: str
    root_dir: Path
    estimated_tokens: int
    asset_count: int
    score: int = Field(ge=0, le=100)
    grade: str
    findings: list[Finding] = Field(default_factory=list)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)


class AuditSummary(BaseModel):
    """Aggregated audit results across one or more Skills."""

    target: str
    total_skills: int
    average_score: float
    severity_counts: dict[str, int] = Field(default_factory=dict)
    grade_distribution: dict[str, int] = Field(default_factory=dict)
    results: list[SkillAuditResult] = Field(default_factory=list)
    cross_skill_findings: list[Finding] = Field(default_factory=list)
