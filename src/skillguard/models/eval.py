from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class AssertionSpec(BaseModel):
    """Declarative assertion for v0.2 sandbox behavior regression testing."""

    type: Literal[
        "tool_called",
        "tool_not_called",
        "file_created",
        "path_not_accessed",
        "no_external_network",
        "output_contains",
        "llm_rubric",
    ]
    tool: str | None = None
    path: str | None = None
    patterns: list[str] = Field(default_factory=list)
    text: str | None = None
    rubric: str | None = None
    min_score: float = 0.8


class EvalCase(BaseModel):
    """Single regression test case for an Agent Skill."""

    id: str
    prompt: str
    fixtures: str | None = None
    assertions: list[AssertionSpec] = Field(default_factory=list)


class EvalSuite(BaseModel):
    """YAML-defined behavioral regression test suite."""

    suite: str
    skill_path: str
    runs_per_case: int = Field(default=1, ge=1, le=20)
    sandbox: Literal["local", "docker"] = "local"
    cases: list[EvalCase] = Field(default_factory=list)


class TraceEvent(BaseModel):
    """Recorded execution trace event inside a sandbox."""

    timestamp_ms: int
    event_type: Literal["tool_call", "file_read", "file_write", "network_request", "command"]
    detail: dict[str, Any] = Field(default_factory=dict)


class EvalCaseResult(BaseModel):
    """Aggregated pass@k result for one EvalCase."""

    case_id: str
    runs: int
    passed_runs: int
    pass_rate: float
    avg_duration_ms: float
    failed_assertions: list[str] = Field(default_factory=list)
