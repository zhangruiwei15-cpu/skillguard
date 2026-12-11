# Contributing to SkillGuard

We welcome new security rules, sandbox adapters, reporters, and bug fixes!

## Local Development Setup

```bash
git clone https://github.com/zhangruiwei15-cpu/skillguard.git
cd skillguard
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows:     .venv\Scripts\activate
pip install -e ".[dev]"
```

Run lint and tests:
```bash
ruff check src tests
pytest -v
```

## Writing a Custom Static Rule (in 15 lines)

1. Subclass `BaseRule` in `src/skillguard/analyzer/rules/`:

```python
from skillguard.analyzer.rules.base import BaseRule
from skillguard.models.finding import Category, Finding, Severity
from skillguard.models.skill import SkillPackage

class NoPlaintextApiKeyRule(BaseRule):
    rule_id = "SG-SEC-007"
    title = "Hardcoded API Key Detected"
    severity = Severity.CRITICAL
    category = Category.DATA_EXFIL

    def check(self, skill: SkillPackage) -> list[Finding]:
        findings: list[Finding] = []
        for rel_path, content in skill.iter_text_files():
            if "sk-live-" in content:
                findings.append(Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    severity=self.severity,
                    category=self.category,
                    file_path=rel_path,
                    message="Detected hardcoded live API key.",
                    remediation="Load secrets via environment variables instead.",
                ))
        return findings
```

2. Register your rule in `DEFAULT_RULES` (`src/skillguard/analyzer/rules/__init__.py`).
3. Add positive & negative (false-positive) test cases in `tests/test_skillguard.py`.
4. Open a Pull Request describing the attack vector or quality issue your rule addresses.
