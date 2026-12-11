from skillguard.analyzer.rules.base import BaseCrossSkillRule, BaseRule
from skillguard.analyzer.rules.code_rules import (
    DestructiveFilesystemRule,
    RemoteCodeExecutionRule,
    SensitivePathExfilRule,
    SuspiciousExfiltrationRule,
)
from skillguard.analyzer.rules.prompt_rules import (
    HiddenUnicodeRule,
    PromptInjectionGuardrailRule,
)
from skillguard.analyzer.rules.spec_rules import (
    ContextBloatRule,
    FrontmatterAndLinksRule,
    HardcodedAbsPathRule,
    TriggerCollisionRule,
)

DEFAULT_RULES: list[BaseRule] = [
    HiddenUnicodeRule(),
    SensitivePathExfilRule(),
    RemoteCodeExecutionRule(),
    PromptInjectionGuardrailRule(),
    SuspiciousExfiltrationRule(),
    DestructiveFilesystemRule(),
    FrontmatterAndLinksRule(),
    ContextBloatRule(),
    HardcodedAbsPathRule(),
]

DEFAULT_CROSS_RULES: list[BaseCrossSkillRule] = [
    TriggerCollisionRule(),
]

__all__ = [
    "BaseCrossSkillRule",
    "BaseRule",
    "DEFAULT_CROSS_RULES",
    "DEFAULT_RULES",
    "ContextBloatRule",
    "DestructiveFilesystemRule",
    "FrontmatterAndLinksRule",
    "HardcodedAbsPathRule",
    "HiddenUnicodeRule",
    "PromptInjectionGuardrailRule",
    "RemoteCodeExecutionRule",
    "SensitivePathExfilRule",
    "SuspiciousExfiltrationRule",
    "TriggerCollisionRule",
]
