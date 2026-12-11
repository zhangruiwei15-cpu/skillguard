from __future__ import annotations

import json
from typing import Any

from skillguard import __version__
from skillguard.models.finding import AuditSummary, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def build_sarif_report(summary: AuditSummary) -> str:
    """Serialize an AuditSummary into SARIF v2.1.0 JSON for GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results_list: list[dict[str, Any]] = []

    for skill_res in summary.results:
        for finding in skill_res.findings:
            if finding.rule_id not in rules_map:
                rules_map[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.title.replace(" ", ""),
                    "shortDescription": {"text": finding.title},
                    "help": {"text": finding.remediation},
                    "properties": {"tags": ["security", "agent-skill", finding.category.value]},
                }

            uri = f"{skill_res.skill_name}/{finding.file_path}"
            location: dict[str, Any] = {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                }
            }
            if finding.line is not None:
                location["physicalLocation"]["region"] = {"startLine": finding.line}

            results_list.append(
                {
                    "ruleId": finding.rule_id,
                    "level": _SARIF_LEVEL.get(finding.severity, "warning"),
                    "message": {"text": finding.message},
                    "locations": [location],
                    "properties": {
                        "severity": finding.severity.value,
                        "skill": skill_res.skill_name,
                        "remediation": finding.remediation,
                    },
                }
            )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SkillGuard",
                        "version": __version__,
                        "informationUri": "https://github.com/zhangruiwei15-cpu/skillguard",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results_list,
            }
        ],
    }
    return json.dumps(sarif_doc, ensure_ascii=False, indent=2)
