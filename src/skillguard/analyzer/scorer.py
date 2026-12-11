from __future__ import annotations

from collections import Counter

from skillguard.models.finding import Finding, Severity


def compute_score_and_grade(findings: list[Finding]) -> tuple[int, str]:
    """Compute a 0-100 health/security score and A-F grade with diminishing repeat penalties."""
    if not findings:
        return 100, "A"

    score = 100
    per_rule_counts: Counter[str] = Counter()
    has_critical = False

    for finding in findings:
        if finding.severity == Severity.CRITICAL:
            has_critical = True
        count = per_rule_counts[finding.rule_id]
        per_rule_counts[finding.rule_id] += 1

        # Diminishing penalty for repeated hits of the same rule so one noisy rule
        # doesn't obscure the rest of the scorecard, while still penalizing severity.
        base_penalty = finding.severity.penalty
        if count == 0:
            penalty = base_penalty
        elif count == 1:
            penalty = max(1, base_penalty // 2)
        elif count == 2:
            penalty = max(1, base_penalty // 4)
        else:
            penalty = 0
        score -= penalty

    score = max(0, min(100, score))

    # Any CRITICAL finding caps the grade at D (or F if score < 45)
    if has_critical:
        score = min(score, 60)

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"

    return score, grade
