from __future__ import annotations

from abc import ABC, abstractmethod

from skillguard.models.finding import Category, Finding, Severity
from skillguard.models.skill import SkillPackage


def line_number_at(text: str, char_index: int) -> int:
    """Convert a 0-based character offset to a 1-based line number."""
    return text.count("\n", 0, max(0, char_index)) + 1


def snippet_at_line(text: str, line_no: int, max_len: int = 140) -> str:
    """Extract a clean single-line snippet for reporting."""
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        snippet = lines[line_no - 1].strip()
        if len(snippet) > max_len:
            return snippet[: max_len - 3] + "..."
        return snippet
    return ""


class BaseRule(ABC):
    """Plugin interface for single-Skill static audit rules."""

    rule_id: str
    title: str
    severity: Severity
    category: Category

    @abstractmethod
    def check(self, skill: SkillPackage) -> list[Finding]:
        """Inspect a SkillPackage and return zero or more Findings."""


class BaseCrossSkillRule(ABC):
    """Plugin interface for rules that analyze relationships across multiple Skills."""

    rule_id: str
    title: str
    severity: Severity
    category: Category

    @abstractmethod
    def check_all(self, skills: list[SkillPackage]) -> list[Finding]:
        """Analyze a collection of SkillPackages and return cross-skill Findings."""
