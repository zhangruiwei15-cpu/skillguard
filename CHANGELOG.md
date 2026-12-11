# Changelog

All notable changes to **SkillGuard** will be documented in this file.

## [0.2.0] - 2026-12-11

### Added
- **Context-Aware Triage (`analyzer/markdown_ctx.py`)**:
  - Emoji ZWJ sequence detection (`U+200D` between Emoji codepoints) to eliminate false positives on icons like `👨‍💻` and `🧑‍💼`.
  - Markdown fenced code-block parsing so security classifier demos (e.g., PromptGuard/NeMo Guardrails) and documentation links inside code blocks are not misclassified.
  - Separation of executable script rules vs. benign SSH/Kubernetes ops documentation examples.
  - Trusted official installer domain awareness (`astral.sh`, `sh.rustup.rs`, etc.) in Markdown docs.
- **Sandboxed Behavioral Regression Engine (`skillguard eval`)**:
  - YAML-based `skillguard.eval.yaml` suite loader and `EvalRunner` with `pass@k` stability scoring.
  - 7 built-in assertion types (`tool_called`, `tool_not_called`, `file_created`, `path_not_accessed`, `no_external_network`, `output_contains`, `llm_rubric`).
  - `LocalFsSandbox` Copy-on-Write temporary workspace with SHA256 file diffing.
  - SQLite-backed `ReplayCache` for deterministic zero-cost CI replays.
- **Open-Source Repository Polish**: Added `LICENSE`, `CONTRIBUTING.md`, GitHub Issue templates, and end-to-end CI eval gating.

### Benchmark Impact (102 Real-World Open-Source Skills)
- Reduced `CRITICAL` false positives from **34 -> 2 (-94.1%)** while retaining **100% recall** on the intentionally vulnerable test fixture (`examples/risky-skill`).
- End-to-end audit runtime for 102 skills: **2.60 seconds** (100% offline, zero network I/O).

## [0.1.0] - 2026-12-11

### Added
- Initial plugin-based static audit engine (`AuditEngine`) with 10 built-in security & quality rules (`SG-SEC-001`..`006`, `SG-QUA-001`..`004`).
- Multi-format reporters: Rich Terminal Scorecard, JSON, SARIF v2.1.0, and standalone HTML.
- Dogfooding Skill (`skills/skillguard/SKILL.md`) and intentionally vulnerable test fixture (`examples/risky-skill`).
