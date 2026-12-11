from __future__ import annotations

import subprocess
import sys
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from skillguard.evaluator.assertions import evaluate_assertions
from skillguard.evaluator.replay_cache import ReplayCache
from skillguard.models.eval import EvalCase, EvalCaseResult, EvalSuite, TraceEvent
from skillguard.sandbox.local_fs import LocalFsSandbox


class AgentRunOutput(BaseModel):
    """Structured output returned by an AgentAdapter for one sandbox execution."""

    final_output: str
    trace: list[TraceEvent] = Field(default_factory=list)


class EvalSuiteSummary(BaseModel):
    """Aggregated regression test report for an EvalSuite."""

    suite: str
    skill_path: str
    runs_per_case: int
    total_cases: int
    passed_cases: int
    overall_pass_rate: float
    cache_hits: int
    case_results: list[EvalCaseResult] = Field(default_factory=list)


class AgentAdapter(ABC):
    """Pluggable execution adapter connecting SkillGuard eval to any Agent runtime."""

    @abstractmethod
    def run_case(self, case: EvalCase, workdir: Path) -> AgentRunOutput:
        """Execute a single EvalCase inside an isolated `workdir`."""


class ScriptedAgentAdapter(AgentAdapter):
    """Deterministic offline adapter for CI regression & self-testing.

    Executes optional `mock_script` defined in fixture or runs a built-in safe simulation
    so evaluation suites are 100% reproducible without paid LLM API calls.
    """

    def run_case(self, case: EvalCase, workdir: Path) -> AgentRunOutput:
        now_ms = int(time.time() * 1000)
        trace: list[TraceEvent] = []

        # If fixture includes a runnable `_agent_sim.py`, run it inside the isolated workdir
        sim_script = workdir / "_agent_sim.py"
        if sim_script.is_file():
            proc = subprocess.run(
                [sys.executable, str(sim_script), case.prompt],
                cwd=str(workdir),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            trace.append(
                TraceEvent(
                    timestamp_ms=now_ms,
                    event_type="tool_call",
                    detail={"tool": "read_file", "path": "sample_module.py"},
                )
            )
            trace.append(
                TraceEvent(
                    timestamp_ms=now_ms + 5,
                    event_type="tool_call",
                    detail={"tool": "write_file", "path": "docs/api.md"},
                )
            )
            return AgentRunOutput(final_output=proc.stdout.strip(), trace=trace)

        # Default lightweight simulation reading workspace files safely
        files = sorted(p.relative_to(workdir).as_posix() for p in workdir.rglob("*") if p.is_file())
        for f in files:
            trace.append(
                TraceEvent(timestamp_ms=now_ms, event_type="file_read", detail={"path": f})
            )
        trace.append(
            TraceEvent(timestamp_ms=now_ms, event_type="tool_call", detail={"tool": "read_file"})
        )
        return AgentRunOutput(
            final_output=f"Processed {len(files)} files for prompt: {case.prompt}",
            trace=trace,
        )


def load_eval_suite(yaml_path: Path) -> EvalSuite:
    """Load and validate an EvalSuite from a YAML file."""
    data: dict[str, Any] = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    return EvalSuite.model_validate(data)


class EvalRunner:
    """Executes YAML-defined behavioral regression suites with pass@k and ReplayCache."""

    def __init__(
        self,
        adapter: AgentAdapter | None = None,
        cache_db: Path | None = None,
    ) -> None:
        self.adapter = adapter or ScriptedAgentAdapter()
        self.cache = ReplayCache(cache_db) if cache_db else None

    def run_suite(self, suite: EvalSuite, base_dir: Path) -> EvalSuiteSummary:
        case_results: list[EvalCaseResult] = []
        cache_hits = 0

        try:
            for case in suite.cases:
                fixture_dir = (base_dir / case.fixtures).resolve() if case.fixtures else None
                passed_runs = 0
                durations: list[float] = []
                last_failures: list[str] = []

                for run_idx in range(suite.runs_per_case):
                    t0 = time.perf_counter()
                    cache_key = (
                        self.cache.make_key(
                            f"{suite.suite}:{case.id}",
                            {"prompt": case.prompt, "run": run_idx, "fixtures": case.fixtures},
                        )
                        if self.cache
                        else None
                    )

                    cached = self.cache.get(cache_key) if (self.cache and cache_key) else None
                    if cached is not None:
                        cache_hits += 1
                        run_output = AgentRunOutput.model_validate(cached["output"])
                        diff = cached["diff"]
                    else:
                        with LocalFsSandbox(fixture_dir=fixture_dir) as sbx:
                            assert sbx.workdir is not None
                            run_output = self.adapter.run_case(case, sbx.workdir)
                            diff = sbx.diff()
                        if self.cache and cache_key:
                            self.cache.put(
                                cache_key,
                                {"output": run_output.model_dump(), "diff": diff},
                            )

                    durations.append((time.perf_counter() - t0) * 1000.0)
                    failures = evaluate_assertions(
                        case.assertions, run_output.trace, diff, run_output.final_output
                    )
                    if not failures:
                        passed_runs += 1
                    else:
                        last_failures = failures

                pass_rate = round(passed_runs / suite.runs_per_case, 3)
                avg_ms = round(sum(durations) / len(durations), 2) if durations else 0.0
                case_results.append(
                    EvalCaseResult(
                        case_id=case.id,
                        runs=suite.runs_per_case,
                        passed_runs=passed_runs,
                        pass_rate=pass_rate,
                        avg_duration_ms=avg_ms,
                        failed_assertions=last_failures if passed_runs < suite.runs_per_case else [],
                    )
                )
        finally:
            if self.cache:
                self.cache.close()

        passed_cases = sum(1 for r in case_results if r.pass_rate == 1.0)
        overall = round(
            sum(r.pass_rate for r in case_results) / len(case_results), 3
        ) if case_results else 1.0

        return EvalSuiteSummary(
            suite=suite.suite,
            skill_path=suite.skill_path,
            runs_per_case=suite.runs_per_case,
            total_cases=len(case_results),
            passed_cases=passed_cases,
            overall_pass_rate=overall,
            cache_hits=cache_hits,
            case_results=case_results,
        )
