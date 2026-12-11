from __future__ import annotations

from datetime import UTC, datetime

from jinja2 import Template

from skillguard.models.finding import AuditSummary

_HTML_TEMPLATE = Template(
    """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>SkillGuard Audit Report</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; }
  body { margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:var(--bg); color:var(--text); padding:24px; line-height:1.5; }
  .container { max-width:1120px; margin:0 auto; }
  h1 { margin:0 0 8px; font-size:26px; }
  .meta { color:var(--muted); font-size:13px; margin-bottom:20px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:12px; margin-bottom:24px; }
  .stat { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }
  .stat .label { font-size:12px; color:var(--muted); text-transform:uppercase; }
  .stat .val { font-size:24px; font-weight:700; margin-top:4px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px; margin-bottom:16px; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:600; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:700; text-transform:uppercase; }
  .sev-critical { background:#991b1b; color:#fecaca; }
  .sev-high { background:#7f1d1d; color:#fca5a5; }
  .sev-medium { background:#78350f; color:#fde68a; }
  .sev-low { background:#164e63; color:#a5f3fc; }
  .grade-A { color:#4ade80; font-weight:700; }
  .grade-B { color:#86efac; font-weight:700; }
  .grade-C { color:#facc15; font-weight:700; }
  .grade-D { color:#fb923c; font-weight:700; }
  .grade-F { color:#f87171; font-weight:700; }
  .finding { border-left:3px solid #475569; padding:8px 12px; margin:10px 0; background:#0f172a; border-radius:6px; }
  .snippet { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; color:#cbd5e1; background:#1e293b; padding:6px 8px; border-radius:4px; overflow-x:auto; margin:6px 0; }
  .fix { color:#86efac; font-size:13px; }
</style>
</head>
<body>
<div class="container">
  <h1>SkillGuard 安全与质量审计报告</h1>
  <div class="meta">Target: {{ summary.target }} | Generated: {{ generated_at }}</div>

  <div class="grid">
    <div class="stat"><div class="label">Skills Audited</div><div class="val">{{ summary.total_skills }}</div></div>
    <div class="stat"><div class="label">Average Score</div><div class="val">{{ summary.average_score }}</div></div>
    <div class="stat"><div class="label">Critical</div><div class="val" style="color:#f87171">{{ summary.severity_counts.get('critical', 0) }}</div></div>
    <div class="stat"><div class="label">High</div><div class="val" style="color:#fb923c">{{ summary.severity_counts.get('high', 0) }}</div></div>
    <div class="stat"><div class="label">Medium</div><div class="val" style="color:#facc15">{{ summary.severity_counts.get('medium', 0) }}</div></div>
    <div class="stat"><div class="label">Low</div><div class="val" style="color:#38bdf8">{{ summary.severity_counts.get('low', 0) }}</div></div>
  </div>

  <div class="card">
    <h2 style="margin-top:0;font-size:18px;">Scorecard 总览</h2>
    <table>
      <thead><tr><th>Skill</th><th>Grade</th><th>Score</th><th>Est. Tokens</th><th>Assets</th><th>Findings</th></tr></thead>
      <tbody>
      {% for r in summary.results %}
        <tr>
          <td><strong>{{ r.skill_name }}</strong></td>
          <td class="grade-{{ r.grade }}">{{ r.grade }}</td>
          <td>{{ r.score }}</td>
          <td>{{ "{:,}".format(r.estimated_tokens) }}</td>
          <td>{{ r.asset_count }}</td>
          <td>{{ r.findings | length }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>

  {% for r in summary.results if r.findings %}
  <div class="card">
    <h3 style="margin-top:0;">{{ r.skill_name }} <span class="grade-{{ r.grade }}">[{{ r.grade }} / {{ r.score }}]</span></h3>
    {% for f in r.findings %}
    <div class="finding">
      <span class="badge sev-{{ f.severity.value }}">{{ f.severity.value }}</span>
      <strong>{{ f.rule_id }}</strong>
      <code>{{ f.file_path }}{% if f.line %}:{{ f.line }}{% endif %}</code>
      <p style="margin:6px 0;">{{ f.message }}</p>
      {% if f.snippet %}<div class="snippet">{{ f.snippet }}</div>{% endif %}
      <div class="fix">建议修复：{{ f.remediation }}</div>
    </div>
    {% endfor %}
  </div>
  {% endfor %}

  {% if summary.cross_skill_findings %}
  <div class="card">
    <h3 style="margin-top:0;">跨 Skill 触发冲突告警</h3>
    {% for cf in summary.cross_skill_findings %}
    <div class="finding">
      <span class="badge sev-{{ cf.severity.value }}">{{ cf.severity.value }}</span>
      <strong>{{ cf.rule_id }}</strong> <code>{{ cf.file_path }}</code>
      <p style="margin:6px 0;">{{ cf.message }}</p>
      <div class="fix">建议修复：{{ cf.remediation }}</div>
    </div>
    {% endfor %}
  </div>
  {% endif %}
</div>
</body>
</html>
"""
)


def build_html_report(summary: AuditSummary) -> str:
    """Render a standalone, dependency-free HTML audit report."""
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    return _HTML_TEMPLATE.render(summary=summary, generated_at=generated_at)
