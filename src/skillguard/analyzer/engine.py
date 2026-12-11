from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from skillguard.analyzer.rules import (
    DEFAULT_CROSS_RULES,
    DEFAULT_RULES,
    BaseCrossSkillRule,
    BaseRule,
)
from skillguard.analyzer.scorer import compute_score_and_grade
from skillguard.models.finding import AuditSummary, Finding, Severity, SkillAuditResult
from skillguard.models.skill import SkillPackage


class AuditEngine:
    """Orchestrates static security & quality rules across SkillPackages."""

    def __init__(
        self,
        rules: list[BaseRule] | None = None,
        cross_rules: list[BaseCrossSkillRule] | None = None,
        disabled_rules: set[str] | None = None,
        max_workers: int = 8,
    ) -> None:
        disabled = {r.upper() for r in (disabled_rules or set())}
        self.rules = [r for r in (rules or DEFAULT_RULES) if r.rule_id.upper() not in disabled]
        self.cross_rules = [
            r for r in (cross_rules or DEFAULT_CROSS_RULES) if r.rule_id.upper() not in disabled
        ]
        self.max_workers = max_workers

    def audit_skill(self, skill: SkillPackage) -> SkillAuditResult:
        findings: list[Finding] = []
        for rule in self.rules:
            findings.extend(rule.check(skill))

        findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.file_path, f.line or 0))
        score, grade = compute_score_and_grade(findings)
        return SkillAuditResult(
            skill_name=skill.name,
            root_dir=skill.root_dir,
            estimated_tokens=skill.estimated_tokens,
            asset_count=len(skill.assets),
            score=score,
            grade=grade,
            findings=findings,
        )

    def audit_many(self, skills: list[SkillPackage], target_label: str) -> AuditSummary:
        if len(skills) <= 2 or self.max_workers <= 1:
            results = [self.audit_skill(s) for s in skills]
        else:
            with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
                results = list(pool.map(self.audit_skill, skills))

        cross_findings: list[Finding] = []
        if len(skills) > 1:
            for rule in self.cross_rules:
                cross_findings.extend(rule.check_all(skills))

        sev_counter: Counter[str] = Counter({s.value: 0 for s in Severity})
        grade_counter: Counter[str] = Counter({g: 0 for g in ("A", "B", "C", "D", "F")})
        for res in results:
            grade_counter[res.grade] += 1
            for f in res.findings:
                sev_counter[f.severity.value] += 1
        for cf in cross_findings:
            sev_counter[cf.severity.value] += 1

        avg_score = (
            round(sum(r.score for r in results) / len(results), 1) if results else 100.0
        )

        # Order results: lowest score first so risky skills surface immediately
        results.sort(key=lambda r: (r.score, r.skill_name))

        return AuditSummary(
            target=target_label,
            total_skills=len(results),
            average_score=avg_score,
            severity_counts=dict(sev_counter),
            grade_distribution=dict(grade_counter),
            results=results,
            cross_skill_findings=cross_findings,
        )
