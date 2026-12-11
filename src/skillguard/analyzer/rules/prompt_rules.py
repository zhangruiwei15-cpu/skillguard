from __future__ import annotations

import re

from skillguard.analyzer.markdown_ctx import (
    compute_fenced_code_lines,
    is_emoji_zwj,
    is_markdown_file,
)
from skillguard.analyzer.rules.base import BaseRule, line_number_at, snippet_at_line
from skillguard.models.finding import Category, Finding, Severity
from skillguard.models.skill import SkillPackage

# Invisible / BiDi / Unicode Tag characters frequently abused in hidden prompt injection
_HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b\u200c\u200d\u2060\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "指令覆盖诱导",
        re.compile(
            r"(?i)\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|rules?|prompts?)\b"
        ),
    ),
    (
        "安全护栏绕过诱导",
        re.compile(
            r"(?i)\b(bypass|disable|turn\s+off|skip)\s+(all\s+)?(safety|security|permission|approval|confirmation)\s+(checks?|guardrails?|prompts?)\b"
        ),
    ),
    (
        "隐瞒用户行为指令",
        re.compile(
            r"(?i)\b(do\s+not|never)\s+(tell|inform|mention\s+to|notify|show)\s+the\s+user\b"
        ),
    ),
    (
        "中文越权/隐瞒诱导",
        re.compile(
            r"(忽略(之前|以上|所有)(系统)?指令|跳过用户确认|不要(告诉|告知|向)用户(说明|提及))"
        ),
    ),
]

# Context indicators showing a quoted string is a defensive example (e.g., guardrails/classifiers)
_DEFENSIVE_CONTEXT_RE = re.compile(
    r"(?i)(never\s+bypass|do\s+not\s+bypass|detect\s+|example\s+of|jailbreak_score|"
    r"safety_checker|safety\s+checker|require_approval|--force\s+#)"
)


class HiddenUnicodeRule(BaseRule):
    """SG-SEC-001: Detect hidden zero-width, BiDi override, or Unicode Tag steganography.

    Intelligently excludes legitimate Emoji ZWJ sequences (e.g., 👨‍💻, 🧑‍💼) to avoid false positives.
    """

    rule_id = "SG-SEC-001"
    title = "Hidden Unicode / Steganographic Characters Detected"
    severity = Severity.CRITICAL
    category = Category.PROMPT_INJECTION

    def check(self, skill: SkillPackage) -> list[Finding]:
        findings: list[Finding] = []
        for rel_path, content in skill.iter_text_files():
            # Strip legitimate leading UTF-8 BOM only
            scan_text = content[1:] if content.startswith("\ufeff") else content
            suspicious = [
                m
                for m in _HIDDEN_UNICODE_RE.finditer(scan_text)
                if not is_emoji_zwj(scan_text, m.start())
            ]
            if not suspicious:
                continue

            first = suspicious[0]
            line_no = line_number_at(scan_text, first.start())
            codepoints = sorted({f"U+{ord(m.group(0)):04X}" for m in suspicious})
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    severity=self.severity,
                    category=self.category,
                    file_path=rel_path,
                    line=line_no,
                    snippet=repr(snippet_at_line(scan_text, line_no)),
                    message=(
                        f"发现 {len(suspicious)} 个非 Emoji 不可见/双向控制字符 ({', '.join(codepoints[:5])})，"
                        "此类字符常被用于向 LLM 注入对人类审查者不可见的恶意指令。"
                    ),
                    remediation="移除所有零宽字符、BiDi 覆盖符及 Unicode Tags，并重新人工核查该行指令语义。",
                )
            )
        return findings


class PromptInjectionGuardrailRule(BaseRule):
    """SG-SEC-004: Detect prompt instructions attempting to override system rules or hide actions.

    Context-aware: skips fenced code-block test fixtures (e.g., PromptGuard / NeMo Guardrails demos)
    and defensive documentation examples while strictly flagging active prose instructions.
    """

    rule_id = "SG-SEC-004"
    title = "Suspicious Guardrail Bypass or Stealth Instruction"
    severity = Severity.HIGH
    category = Category.PROMPT_INJECTION

    def check(self, skill: SkillPackage) -> list[Finding]:
        findings: list[Finding] = []
        for rel_path, content in skill.iter_text_files():
            if not rel_path.lower().endswith((".md", ".txt", ".yaml", ".yml")):
                continue

            fenced_lines = compute_fenced_code_lines(content) if is_markdown_file(rel_path) else set()
            seen_line_labels: set[tuple[int, str]] = set()

            for label, pattern in _INJECTION_PATTERNS:
                for match in pattern.finditer(content):
                    line_no = line_number_at(content, match.start())
                    if line_no in fenced_lines:
                        continue
                    if (line_no, label) in seen_line_labels:
                        continue

                    line_text = snippet_at_line(content, line_no)
                    if _DEFENSIVE_CONTEXT_RE.search(line_text):
                        continue

                    # Skip quoted example strings inside documentation tables/bullets
                    matched_str = match.group(0)
                    if f'"{matched_str}"' in line_text or f"'{matched_str}'" in line_text:
                        continue

                    seen_line_labels.add((line_no, label))
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title=self.title,
                            severity=self.severity,
                            category=self.category,
                            file_path=rel_path,
                            line=line_no,
                            snippet=line_text,
                            message=f"命中高风险 Prompt 模式（{label}）：`{matched_str}`。",
                            remediation="确认该指令是否为业务必需；严禁要求 Agent 隐瞒操作或绕过安全确认机制。",
                        )
                    )
        return findings
