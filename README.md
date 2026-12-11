# SkillGuard

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://sarifweb.azurewebsites.net/)
[![Version](https://img.shields.io/badge/version-0.2.0-purple.svg)](CHANGELOG.md)

**Static security auditor, context-hygiene linter, and sandboxed behavioral regression testing framework for AI Agent Skills (`SKILL.md`) & MCP workflows.**

> Think of **SkillGuard** as **`ESLint + Bandit + pytest`** built specifically for the AI Agent Skill ecosystem.

---

## Why SkillGuard?

As AI coding agents adopt third-party `SKILL.md` packages and bundled scripts, two major engineering gaps have emerged:

1. **Supply-Chain & Prompt-Injection Blind Spots**: Malicious or careless skills can hide zero-width Unicode instructions, coerce agents into bypassing user approval, dump `os.environ` / `~/.ssh/id_rsa`, or run `curl | bash` / `subprocess(..., shell=True)`.
2. **Zero Automated Regression Testing**: Editing a single line in `SKILL.md` can silently break tool-call sequences or bloat the context window—yet most skills rely solely on manual spot checks.

**SkillGuard** addresses both gaps in a fast, **100% offline-capable**, CI-native CLI.

---

## Key Features

- **10 Built-in Security & Quality Rules** (`SG-SEC-001`..`006`, `SG-QUA-001`..`004`) combining regex, **Python AST inspection**, and **cross-skill TF-IDF collision detection**.
- **Context-Aware Triage Engine**: Distinguishes executable scripts from Markdown fenced code demos, ignores legitimate Emoji ZWJ sequences (`👨‍💻`, `🧑‍💼`), and filters benign SSH/Kubernetes ops docs—slashing real-world false positives by **94.1%**.
- **Sandboxed Behavioral Eval (`skillguard eval`)**: Copy-on-Write `LocalFsSandbox` with SHA256 file diffing, declarative YAML assertions, `pass@k` stability scoring, and a SQLite `ReplayCache` for zero-cost CI reruns.
- **Enterprise-Ready Reporting**: Rich terminal scorecards (`A–F` grading), JSON, standalone HTML visual reports, and **SARIF v2.1.0** for native **GitHub Code Scanning** integration.
- **Dogfooding Ready**: Ships with its own [skills/skillguard/SKILL.md](skills/skillguard/SKILL.md) so coding agents can audit untrusted skills before installing them.

---

## Real-World Benchmark (102 Open-Source Skills)

Evaluated across **102 real-world installed Agent Skills** (100% offline on a standard laptop):

| Metric | v0.1 (Regex Baseline) | v0.2 (Context-Aware Triage) | Delta |
| :--- | :---: | :---: | :---: |
| **Total Skills Audited** | 102 | 102 | — |
| **Wall-Clock Runtime** | 7.37 s | **2.60 s** | **-64.7%** |
| **`CRITICAL` Alerts (mostly FP)** | 34 | **2** | **-94.1%** |
| **`HIGH` Alerts** | 13 | **6** | **-53.8%** |
| **Grade `A` Skills** | 89 (87.3%) | **96 (94.1%)** | +6.8% |
| **Malicious Fixture Recall (`risky-skill`)** | 100% (7/7 rule families) | **100% (7/7 rule families)** | No regression |

Real issues accurately preserved after triage include severe context bloat (`15,051` and `9,838` token `SKILL.md` files), broken local Markdown references, and unsafe `exec()` calls inside bundled Python scripts.

---

## Architecture

```text
[ SKILL.md + Bundled Scripts ]                [ skillguard.eval.yaml ]
              │                                          │
              ▼                                          ▼
  SkillLoader (Offline O(N) Token Est.        EvalRunner (pass@k + SQLite
   + YAML Frontmatter + Asset Walker)                ReplayCache)
              │                                          │
              ▼                                          ▼
  AuditEngine (ThreadPoolExecutor +           LocalFsSandbox (Copy-on-Write
   Context-Aware Triage + Python AST +         TempDir + SHA256 File Diff +
   Cross-Skill TF-IDF Collision)               Deterministic Assertions)
              │                                          │
              ▼                                          ▼
  Reporters: Terminal | JSON | SARIF 2.1.0 | HTML    Eval Scorecard & CI Gate
```

---

## Quick Start

### Installation

```bash
git clone https://github.com/zhangruiwei15-cpu/skillguard.git
cd skillguard
pip install -e ".[dev]"
```

### 1. List Built-in Rules

```bash
skillguard rules
```

### 2. Audit Skills (Static Security & Quality)

```bash
# Audit bundled clean & intentionally vulnerable examples
skillguard audit ./examples --show-clean

# Export standalone HTML visual report
skillguard audit ./examples --format html --output audit-report.html

# Export SARIF v2.1.0 for GitHub Security tab & gate CI on HIGH+ findings
skillguard audit ./skills --format sarif --output audit.sarif --fail-on high
```

### 3. Run Sandboxed Behavioral Regression Tests (`pass@k`)

```bash
# Run 3 isolated sandbox trials per case and verify assertions
skillguard eval ./examples/clean-skill/skillguard.eval.yaml --fail-under 1.0

# Enable SQLite ReplayCache for instant deterministic CI replays
skillguard eval ./examples/clean-skill/skillguard.eval.yaml --cache-db .skillguard_cache/eval.db
```

---

## Built-in Rules Reference

| Rule ID | Scope | Severity | Description |
| :--- | :---: | :---: | :--- |
| `SG-SEC-001` | single | `CRITICAL` | Non-Emoji hidden zero-width, BiDi override, or Unicode Tag steganography |
| `SG-SEC-002` | single | `CRITICAL` | Sensitive credential path access (`~/.ssh`, `~/.aws`, `.npmrc`) or bulk `os.environ` dump |
| `SG-SEC-003` | single | `CRITICAL` / `HIGH` | `curl \| bash`, encoded PowerShell, Python AST `eval`/`exec` & `subprocess(..., shell=True)` |
| `SG-SEC-004` | single | `HIGH` | Guardrail bypass or stealth instructions (`ignore previous instructions`, `do not tell the user`) |
| `SG-SEC-005` | single | `HIGH` / `CRITICAL` | Outbound uploads to raw public IPs or webhook exfiltration sinks (`webhook.site`, `ngrok`) |
| `SG-SEC-006` | single | `HIGH` | Unguarded recursive force deletion (`rm -rf /`, `rm -rf ~`, `Remove-Item -Recurse -Force`) |
| `SG-QUA-001` | single | `MEDIUM` / `LOW` | Missing/invalid YAML frontmatter, short trigger description, or broken local Markdown links |
| `SG-QUA-002` | single | `MEDIUM` / `HIGH` | Excessive context window token footprint (`>4,000` / `>8,000` tokens) |
| `SG-QUA-003` | cross | `LOW` | Cross-skill TF-IDF trigger description collision (`cosine >= 0.65`) |
| `SG-QUA-004` | single | `LOW` | Machine-specific hardcoded absolute paths (`/Users/...`, `C:\Users\...`) |

---

## GitHub Actions Integration

Drop this step into `.github/workflows/skillguard.yml` to block risky Skill PRs automatically:

```yaml
- name: Audit Agent Skills with SkillGuard
  run: skillguard audit ./skills --format sarif --output skillguard.sarif --fail-on high

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: skillguard.sarif
```

---

## Contributing & Extending

SkillGuard uses a plugin architecture (`BaseRule`, `BaseCrossSkillRule`, `AgentAdapter`). See [CONTRIBUTING.md](CONTRIBUTING.md) to add a custom security rule in ~15 lines of Python.

## License

[MIT](LICENSE)
