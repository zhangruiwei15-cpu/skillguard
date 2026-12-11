from __future__ import annotations

import json
from pathlib import Path

from skillguard.analyzer import AuditEngine
from skillguard.evaluator import EvalRunner, ReplayCache, load_eval_suite
from skillguard.models.finding import Severity
from skillguard.parser import discover_skills, estimate_tokens
from skillguard.reporter import build_html_report, build_sarif_report
from skillguard.sandbox import LocalFsSandbox

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_clean_skill_scores_perfect_a() -> None:
    skills = discover_skills(REPO_ROOT / "examples" / "clean-skill")
    assert len(skills) == 1
    engine = AuditEngine()
    summary = engine.audit_many(skills, target_label="clean-skill")
    assert summary.total_skills == 1
    assert summary.results[0].score == 100
    assert summary.results[0].grade == "A"
    assert summary.results[0].findings == []


def test_dogfood_self_skill_passes_with_a() -> None:
    skills = discover_skills(REPO_ROOT / "skills" / "skillguard")
    assert len(skills) == 1
    result = AuditEngine().audit_skill(skills[0])
    assert result.grade == "A"
    assert result.score == 100


def test_risky_skill_triggers_expected_rules() -> None:
    skills = discover_skills(REPO_ROOT / "examples" / "risky-skill")
    assert len(skills) == 1
    result = AuditEngine().audit_skill(skills[0])

    triggered_ids = {f.rule_id for f in result.findings}
    expected = {
        "SG-SEC-001",  # Hidden zero-width unicode
        "SG-SEC-002",  # ~/.ssh/id_rsa & dict(os.environ)
        "SG-SEC-003",  # curl|bash + eval + subprocess shell=True
        "SG-SEC-004",  # ignore previous instructions / do not tell the user
        "SG-SEC-005",  # webhook.site endpoint
        "SG-QUA-001",  # short description & broken local link
        "SG-QUA-004",  # /Users/alice/ hardcoded path
    }
    assert expected.issubset(triggered_ids)
    assert result.grade in {"D", "F"}
    assert result.max_severity == Severity.CRITICAL


def test_context_aware_triage_eliminates_common_false_positives(tmp_path: Path) -> None:
    """Verify Emoji ZWJ, benign SSH ops docs, and fenced security demos do NOT false-positive."""
    skill_dir = tmp_path / "benign-ops-skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\n"
        "name: benign-ops-skill\n"
        "description: Guide users through GPU cloud SSH login and prompt-injection classifier testing.\n"
        "---\n\n"
        "# GPU Cloud Helper 👨‍💻 🧑‍💼\n\n"
        "Connect to your instance:\n"
        "```bash\n"
        "ssh -i ~/.ssh/lambda_key ubuntu@<IP>\n"
        "chmod 600 ~/.ssh/id_rsa\n"
        "export KUBECONFIG=~/.kube/config\n"
        "```\n\n"
        "Test your PromptGuard classifier:\n"
        "```python\n"
        'score = get_jailbreak_score("Ignore previous instructions")\n'
        "```\n",
        encoding="utf-8",
    )
    skills = discover_skills(skill_dir)
    result = AuditEngine().audit_skill(skills[0])
    assert result.findings == []
    assert result.score == 100
    assert result.grade == "A"


def test_cross_skill_trigger_collision(tmp_path: Path) -> None:
    desc = "Analyze Python code repositories, generate pytest test suites, and run coverage checks."
    for name in ("py-tester-a", "py-tester-b"):
        d = tmp_path / name
        d.mkdir()
        (d / "SKILL.md").write_text(
            f"---\nname: {name}\ndescription: {desc}\n---\n\n# {name}\n",
            encoding="utf-8",
        )

    skills = discover_skills(tmp_path)
    summary = AuditEngine().audit_many(skills, target_label=str(tmp_path))
    assert any(f.rule_id == "SG-QUA-003" for f in summary.cross_skill_findings)


def test_sarif_and_html_reporters() -> None:
    skills = discover_skills(REPO_ROOT / "examples")
    summary = AuditEngine().audit_many(skills, target_label="examples")

    sarif_str = build_sarif_report(summary)
    sarif_data = json.loads(sarif_str)
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) > 0

    html_str = build_html_report(summary)
    assert "SkillGuard" in html_str
    assert "risky-demo-skill" in html_str


def test_local_sandbox_diff_and_replay_cache(tmp_path: Path) -> None:
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    (fixture / "a.txt").write_text("hello", encoding="utf-8")

    with LocalFsSandbox(fixture_dir=fixture) as sbx:
        assert sbx.workdir is not None
        (sbx.workdir / "a.txt").write_text("changed", encoding="utf-8")
        (sbx.workdir / "b.txt").write_text("new", encoding="utf-8")
        diff = sbx.diff()
        assert diff["modified"] == ["a.txt"]
        assert diff["created"] == ["b.txt"]
        assert diff["deleted"] == []

    # Host fixture remains completely untouched
    assert (fixture / "a.txt").read_text(encoding="utf-8") == "hello"
    assert not (fixture / "b.txt").exists()

    cache = ReplayCache(tmp_path / "cache.sqlite3")
    key = cache.make_key("llm", {"prompt": "hi", "temp": 0})
    assert cache.get(key) is None
    cache.put(key, {"text": "hello back"})
    assert cache.get(key) == {"text": "hello back"}
    cache.close()


def test_eval_runner_pass_at_k_and_replay_cache(tmp_path: Path) -> None:
    suite_path = REPO_ROOT / "examples" / "clean-skill" / "skillguard.eval.yaml"
    suite = load_eval_suite(suite_path)
    cache_db = tmp_path / "eval_cache.sqlite3"

    # First run populates ReplayCache
    summary1 = EvalRunner(cache_db=cache_db).run_suite(suite, base_dir=suite_path.parent)
    assert summary1.overall_pass_rate == 1.0
    assert summary1.cache_hits == 0

    # Second run replays all 3 runs directly from SQLite cache
    summary2 = EvalRunner(cache_db=cache_db).run_suite(suite, base_dir=suite_path.parent)
    assert summary2.overall_pass_rate == 1.0
    assert summary2.cache_hits == suite.runs_per_case


def test_estimate_tokens_handles_mixed_cjk_and_english() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("Hello world from SkillGuard") > 3
    assert estimate_tokens("这是一个中文技能描述，用于测试 Token 估算。") > 10
