---
name: skillguard-auditor
description: Audit AI Agent Skills (SKILL.md and bundled scripts) for prompt injection, hidden Unicode steganography, credential exfiltration, unsafe code execution, context bloat, and cross-skill trigger collisions. Use before installing third-party skills or during CI review.
---

# SkillGuard Auditor

Use this skill whenever the user wants to audit, lint, or security-check one or more Agent Skills before trusting or shipping them.

## Workflow

1. Run a static audit on the target Skill file or directory:
   ```bash
   skillguard audit <path-to-skills>
   ```
2. For CI pipelines or GitHub Code Scanning integration, emit SARIF or HTML reports:
   ```bash
   skillguard audit <path-to-skills> --format sarif --output audit.sarif --fail-on high
   skillguard audit <path-to-skills> --format html --output audit-report.html
   ```
3. Review all `CRITICAL` and `HIGH` findings with the user before approving or installing the audited skill.

## Ruleset Reference

Run `skillguard rules` to inspect all active `SG-SEC-*` and `SG-QUA-*` rules.
