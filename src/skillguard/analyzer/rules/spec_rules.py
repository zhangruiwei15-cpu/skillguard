from __future__ import annotations

import math
import re
from collections import Counter

from skillguard.analyzer.markdown_ctx import compute_fenced_code_lines
from skillguard.analyzer.rules.base import (
    BaseCrossSkillRule,
    BaseRule,
    line_number_at,
    snippet_at_line,
)
from skillguard.models.finding import Category, Finding, Severity
from skillguard.models.skill import SkillPackage

_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_ABS_PATH_RE = re.compile(
    r"(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\)"
)
_WORD_RE = re.compile(r"[a-zA-Z0-9]{2,}|[\u4e00-\u9fff]{2,}")
_STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "this",
    "that",
    "from",
    "use",
    "when",
    "user",
    "asks",
    "skill",
    "agent",
    "using",
    "tool",
    "tools",
    "help",
    "into",
    "your",
    "will",
    "can",
    "are",
    "not",
}


class FrontmatterAndLinksRule(BaseRule):
    """SG-QUA-001: Validate YAML frontmatter schema and local Markdown asset links."""

    rule_id = "SG-QUA-001"
    title = "Skill Spec Frontmatter or Broken Local Reference"
    severity = Severity.MEDIUM
    category = Category.SPEC_QUALITY

    def check(self, skill: SkillPackage) -> list[Finding]:
        findings: list[Finding] = []
        fm = skill.frontmatter

        if not fm.has_frontmatter:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    severity=Severity.MEDIUM,
                    category=self.category,
                    file_path="SKILL.md",
                    line=1,
                    message="SKILL.md 缺少 YAML Frontmatter（`---` 头部元数据块），部分 Agent 运行时将无法正确索引该 Skill。",
                    remediation="在文件顶部添加包含 `name` 和 `description` 字段的 YAML Frontmatter。",
                )
            )
        elif fm.parse_error:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    severity=Severity.HIGH,
                    category=self.category,
                    file_path="SKILL.md",
                    line=1,
                    message=f"YAML Frontmatter 解析失败：{fm.parse_error}",
                    remediation="检查 YAML 冒号、缩进及包含特殊字符的字符串是否用引号包裹。",
                )
            )
        else:
            if not fm.name:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=Severity.MEDIUM,
                        category=self.category,
                        file_path="SKILL.md",
                        line=2,
                        message="Frontmatter 缺少必填字段 `name`。",
                        remediation="添加简短且唯一的 kebab-case `name` 字段。",
                    )
                )
            if not fm.description or len(fm.description) < 15:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=Severity.MEDIUM,
                        category=self.category,
                        file_path="SKILL.md",
                        line=2,
                        message="Frontmatter 缺少 `description` 或描述过短（<15 字符），会显著降低 Agent 触发准确率。",
                        remediation="补充清晰的使用场景说明（Use when ...），明确触发条件与边界。",
                    )
                )

        # Check relative Markdown links inside SKILL.md (skipping fenced code examples)
        fenced_lines = compute_fenced_code_lines(skill.raw_text)
        for match in _MD_LINK_RE.finditer(skill.raw_text):
            line_no = line_number_at(skill.raw_text, match.start())
            if line_no in fenced_lines:
                continue
            target = match.group(1).strip().strip("<>")
            if (
                not target
                or target.startswith(("#", "http://", "https://", "mailto:", "file://"))
                or "{" in target
                or "<" in target
            ):
                continue
            clean_target = target.split("#", 1)[0].split("?", 1)[0]
            if not clean_target:
                continue
            resolved = (skill.root_dir / clean_target).resolve()
            if not resolved.exists():
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=Severity.LOW,
                        category=self.category,
                        file_path="SKILL.md",
                        line=line_no,
                        snippet=snippet_at_line(skill.raw_text, line_no),
                        message=f"本地引用文件不存在（断链）：`{clean_target}`。",
                        remediation="补全缺失的参考文档/脚本文件，或修正 SKILL.md 中的相对路径。",
                    )
                )

        return findings


class ContextBloatRule(BaseRule):
    """SG-QUA-002: Flag overly large SKILL.md files that consume excessive context window."""

    rule_id = "SG-QUA-002"
    title = "Excessive Context Window Footprint (Token Bloat)"
    severity = Severity.MEDIUM
    category = Category.CONTEXT_HYGIENE

    def __init__(self, warn_tokens: int = 4000, high_tokens: int = 8000) -> None:
        self.warn_tokens = warn_tokens
        self.high_tokens = high_tokens

    def check(self, skill: SkillPackage) -> list[Finding]:
        tokens = skill.estimated_tokens
        if tokens < self.warn_tokens:
            return []

        sev = Severity.HIGH if tokens >= self.high_tokens else Severity.MEDIUM
        return [
            Finding(
                rule_id=self.rule_id,
                title=self.title,
                severity=sev,
                category=self.category,
                file_path="SKILL.md",
                line=1,
                message=(
                    f"SKILL.md 预估占用约 {tokens:,} tokens（超过阈值 {self.warn_tokens:,}），"
                    "会挤占主对话上下文窗口并增加模型推理成本与注意力稀释风险。"
                ),
                remediation="将详细手册、长示例或 API 表格拆分至 `references/` 目录，仅在 SKILL.md 中保留核心流程与按需读取指引。",
            )
        ]


class HardcodedAbsPathRule(BaseRule):
    """SG-QUA-004: Detect machine-specific absolute home paths that break portability."""

    rule_id = "SG-QUA-004"
    title = "Machine-Specific Hardcoded User Path"
    severity = Severity.LOW
    category = Category.SPEC_QUALITY

    def check(self, skill: SkillPackage) -> list[Finding]:
        findings: list[Finding] = []
        for rel_path, content in skill.iter_text_files():
            matches = list(_ABS_PATH_RE.finditer(content))
            if not matches:
                continue
            first = matches[0]
            line_no = line_number_at(content, first.start())
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    severity=self.severity,
                    category=self.category,
                    file_path=rel_path,
                    line=line_no,
                    snippet=snippet_at_line(content, line_no),
                    message=f"发现 {len(matches)} 处硬编码本机用户路径（如 `{first.group(0)}`），会导致跨机器迁移失败。",
                    remediation="使用相对路径、`~/`、`Path.home()` 或环境变量（`$HOME` / `%USERPROFILE%`）替代。",
                )
            )
        return findings


class TriggerCollisionRule(BaseCrossSkillRule):
    """SG-QUA-003: Detect pairs of Skills with highly overlapping trigger descriptions."""

    rule_id = "SG-QUA-003"
    title = "Cross-Skill Trigger Description Collision"
    severity = Severity.LOW
    category = Category.CONTEXT_HYGIENE

    def __init__(self, similarity_threshold: float = 0.65) -> None:
        self.similarity_threshold = similarity_threshold

    def check_all(self, skills: list[SkillPackage]) -> list[Finding]:
        docs: list[tuple[str, Counter[str]]] = []
        for s in skills:
            desc = s.frontmatter.description or ""
            tokens = [
                w.lower()
                for w in _WORD_RE.findall(desc)
                if w.lower() not in _STOPWORDS
            ]
            if len(tokens) >= 4:
                docs.append((s.name, Counter(tokens)))

        if len(docs) < 2:
            return []

        # Compute IDF weights across all skill descriptions
        n_docs = len(docs)
        df: Counter[str] = Counter()
        for _, counter in docs:
            for term in counter:
                df[term] += 1

        tfidf_vecs: list[tuple[str, dict[str, float], float]] = []
        for name, counter in docs:
            vec = {
                term: tf * (math.log((n_docs + 1) / (df[term] + 1)) + 1.0)
                for term, tf in counter.items()
            }
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            tfidf_vecs.append((name, vec, norm))

        findings: list[Finding] = []
        for i in range(len(tfidf_vecs)):
            name_a, vec_a, norm_a = tfidf_vecs[i]
            for j in range(i + 1, len(tfidf_vecs)):
                name_b, vec_b, norm_b = tfidf_vecs[j]
                common = set(vec_a).intersection(vec_b)
                if not common:
                    continue
                dot = sum(vec_a[t] * vec_b[t] for t in common)
                sim = dot / (norm_a * norm_b)
                if sim >= self.similarity_threshold:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title=self.title,
                            severity=self.severity,
                            category=self.category,
                            file_path=f"{name_a} <-> {name_b}",
                            message=(
                                f"Skill `{name_a}` 与 `{name_b}` 的触发描述 TF-IDF 余弦相似度高达 "
                                f"{sim:.2f}，可能导致 Agent 路由误触发。"
                            ),
                            remediation="在两者 `description` 中明确区分适用边界（例如添加 `Do NOT use for ...`）。",
                        )
                    )
        return findings
