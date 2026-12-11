from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from skillguard.models.finding import AuditSummary, Severity

_SEV_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_GRADE_STYLE = {
    "A": "bold green",
    "B": "green",
    "C": "yellow",
    "D": "bold orange3",
    "F": "bold red",
}


def render_terminal_report(
    summary: AuditSummary,
    console: Console | None = None,
    show_clean: bool = False,
) -> None:
    """Render a structured colorized audit summary to the terminal."""
    out = console or Console()

    sev = summary.severity_counts
    header_text = (
        f"[bold]Target:[/bold] {summary.target}\n"
        f"[bold]Skills Audited:[/bold] {summary.total_skills}   "
        f"[bold]Avg Score:[/bold] {summary.average_score}/100\n"
        f"[bold]Findings:[/bold] "
        f"[red]CRITICAL {sev.get('critical', 0)}[/red] | "
        f"[red]HIGH {sev.get('high', 0)}[/red] | "
        f"[yellow]MEDIUM {sev.get('medium', 0)}[/yellow] | "
        f"[cyan]LOW {sev.get('low', 0)}[/cyan]"
    )
    out.print(Panel(header_text, title="SkillGuard Security & Quality Audit", border_style="blue"))

    # Overview table
    table = Table(title="Skill Scorecard (sorted by risk)", show_lines=False)
    table.add_column("Skill", style="bold", no_wrap=True)
    table.add_column("Grade", justify="center")
    table.add_column("Score", justify="right")
    table.add_column("Tokens", justify="right")
    table.add_column("Assets", justify="right")
    table.add_column("Findings", justify="right")

    for res in summary.results:
        if not show_clean and not res.findings and summary.total_skills > 15:
            continue
        grade_style = _GRADE_STYLE.get(res.grade, "white")
        table.add_row(
            res.skill_name,
            f"[{grade_style}]{res.grade}[/{grade_style}]",
            str(res.score),
            f"{res.estimated_tokens:,}",
            str(res.asset_count),
            str(len(res.findings)),
        )

    out.print(table)
    if not show_clean and summary.total_skills > 15:
        clean_cnt = sum(1 for r in summary.results if not r.findings)
        if clean_cnt:
            out.print(f"[dim]已折叠 {clean_cnt} 个 100 分无风险 Skill（使用 --show-clean 显示全部）。[/dim]\n")

    # Detailed findings
    for res in summary.results:
        if not res.findings:
            continue
        out.print(f"\n[bold underline]{res.skill_name}[/bold underline] [dim]({res.root_dir})[/dim]")
        for f in res.findings:
            style = _SEV_STYLE.get(f.severity, "white")
            loc = f"{f.file_path}:{f.line}" if f.line else f.file_path
            out.print(
                f"  [{style}] {f.severity.value.upper():8s} [/{style}] "
                f"[bold]{f.rule_id}[/bold] {loc} — {f.message}"
            )
            if f.snippet:
                out.print(f"    [dim]> {f.snippet}[/dim]")
            out.print(f"    [green]Fix:[/green] {f.remediation}")

    if summary.cross_skill_findings:
        out.print("\n[bold underline]Cross-Skill Findings[/bold underline]")
        for cf in summary.cross_skill_findings:
            out.print(f"  [cyan]{cf.rule_id}[/cyan] {cf.file_path} — {cf.message}")
            out.print(f"    [green]Fix:[/green] {cf.remediation}")
