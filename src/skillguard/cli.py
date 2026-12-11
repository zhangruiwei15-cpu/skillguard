from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from skillguard import __version__
from skillguard.analyzer import AuditEngine
from skillguard.analyzer.rules import DEFAULT_CROSS_RULES, DEFAULT_RULES
from skillguard.evaluator import EvalRunner, load_eval_suite
from skillguard.models.finding import Severity
from skillguard.parser import discover_skills
from skillguard.reporter import build_html_report, build_sarif_report, render_terminal_report

app = typer.Typer(
    name="skillguard",
    help="Static security auditor, quality linter & sandbox eval framework for AI Agent Skills.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def version() -> None:
    """Show SkillGuard version."""
    console.print(f"SkillGuard v{__version__}")


@app.command()
def rules() -> None:
    """List all built-in security & quality audit rules."""
    table = Table(title="Built-in SkillGuard Rules")
    table.add_column("Rule ID", style="bold cyan", no_wrap=True)
    table.add_column("Scope", justify="center")
    table.add_column("Severity", justify="center")
    table.add_column("Category")
    table.add_column("Title")

    for r in DEFAULT_RULES:
        table.add_row(r.rule_id, "single", r.severity.value.upper(), r.category.value, r.title)
    for cr in DEFAULT_CROSS_RULES:
        table.add_row(cr.rule_id, "cross", cr.severity.value.upper(), cr.category.value, cr.title)

    console.print(table)


@app.command()
def audit(
    target: Path = typer.Argument(
        ...,
        exists=True,
        help="Path to a SKILL.md file, a single Skill directory, or a root folder of Skills.",
    ),
    format: str = typer.Option(
        "terminal",
        "--format",
        "-f",
        help="Output format: terminal | json | sarif | html",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write report to a file path (optional for json/sarif/html).",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Exit with code 1 if any finding meets/exceeds severity: low | medium | high | critical",
    ),
    disable: list[str] = typer.Option(
        [],
        "--disable",
        help="Rule IDs to disable (repeatable), e.g. --disable SG-QUA-004",
    ),
    show_clean: bool = typer.Option(
        False,
        "--show-clean",
        help="Show 100-score skills in terminal table even when scanning many skills.",
    ),
) -> None:
    """Run static security & quality audit against one or more Agent Skills."""
    skills = discover_skills(target)
    if not skills:
        console.print(f"[yellow]未在 {target} 下发现任何 SKILL.md 文件。[/yellow]")
        raise typer.Exit(code=0)

    engine = AuditEngine(disabled_rules=set(disable))
    summary = engine.audit_many(skills, target_label=str(target.resolve()))

    fmt = format.lower().strip()
    if fmt == "terminal":
        render_terminal_report(summary, console=console, show_clean=show_clean)
    elif fmt == "json":
        payload = summary.model_dump_json(indent=2)
        _emit_output(payload, output)
    elif fmt == "sarif":
        payload = build_sarif_report(summary)
        _emit_output(payload, output)
    elif fmt == "html":
        payload = build_html_report(summary)
        _emit_output(payload, output)
    else:
        console.print(f"[red]Unsupported format: {format}[/red]")
        raise typer.Exit(code=2)

    if fail_on:
        try:
            threshold = Severity(fail_on.lower())
        except ValueError:
            console.print(f"[red]Invalid --fail-on severity: {fail_on}[/red]")
            raise typer.Exit(code=2) from None

        all_findings = [f for r in summary.results for f in r.findings] + summary.cross_skill_findings
        if any(f.severity.rank >= threshold.rank for f in all_findings):
            raise typer.Exit(code=1)


@app.command(name="eval")
def run_eval(
    suite_file: Path = typer.Argument(
        ...,
        exists=True,
        help="Path to a skillguard.eval.yaml behavioral regression test suite.",
    ),
    cache_db: Path | None = typer.Option(
        None,
        "--cache-db",
        help="Optional SQLite ReplayCache path for deterministic fast re-runs.",
    ),
    format: str = typer.Option(
        "terminal",
        "--format",
        "-f",
        help="Output format: terminal | json",
    ),
    fail_under: float = typer.Option(
        1.0,
        "--fail-under",
        help="Fail with exit code 1 if overall pass rate is below this threshold (0.0-1.0).",
    ),
) -> None:
    """Run sandboxed behavioral regression tests (pass@k) for an Agent Skill."""
    suite = load_eval_suite(suite_file)
    runner = EvalRunner(cache_db=cache_db)
    summary = runner.run_suite(suite, base_dir=suite_file.resolve().parent)

    if format.lower().strip() == "json":
        typer.echo(summary.model_dump_json(indent=2))
    else:
        console.print(
            Panel(
                f"[bold]Suite:[/bold] {summary.suite}   "
                f"[bold]Pass Rate:[/bold] {summary.overall_pass_rate * 100:.1f}%   "
                f"[bold]Runs/Case:[/bold] {summary.runs_per_case}   "
                f"[bold]Replay Cache Hits:[/bold] {summary.cache_hits}",
                title="SkillGuard Sandbox Behavioral Eval",
                border_style="green" if summary.overall_pass_rate >= fail_under else "red",
            )
        )
        table = Table(title="Eval Case Results")
        table.add_column("Case ID", style="bold")
        table.add_column("Passed", justify="center")
        table.add_column("pass@k", justify="right")
        table.add_column("Avg Time (ms)", justify="right")
        table.add_column("Failures")
        for c in summary.case_results:
            color = "green" if c.pass_rate == 1.0 else "red"
            table.add_row(
                c.case_id,
                f"[{color}]{c.passed_runs}/{c.runs}[/{color}]",
                f"[{color}]{c.pass_rate * 100:.1f}%[/{color}]",
                f"{c.avg_duration_ms:.1f}",
                "; ".join(c.failed_assertions) if c.failed_assertions else "-",
            )
        console.print(table)

    if summary.overall_pass_rate < fail_under:
        raise typer.Exit(code=1)


def _emit_output(content: str, output: Path | None) -> None:
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(content, encoding="utf-8")
        console.print(f"[green]Report written to {output.resolve()}[/green]")
    else:
        typer.echo(content)


if __name__ == "__main__":
    app()
