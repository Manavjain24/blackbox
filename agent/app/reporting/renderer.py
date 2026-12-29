"""Machine-readable JSON and readable, autoescaped HTML incident reports."""
from jinja2 import Environment, select_autoescape

from app.contracts import IncidentReport

_ENV = Environment(autoescape=select_autoescape(["html", "xml"], default_for_string=True))
_TEMPLATE = _ENV.from_string("""<!doctype html>
{% macro steps(items) %}<ol>{% for step in items %}<li>{{ step.instruction }}
{% if step.command %}<pre>{{ step.command }}</pre>{% endif %}</li>{% endfor %}</ol>{% endmacro %}
{% macro bullets(items) %}<ul>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ul>
{% endmacro %}
{% set plan = report.remediation %}
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ report.title }}</title><style>
body { font: 16px/1.55 system-ui, sans-serif; color: #1c2430; background: #fff;
       max-width: 60rem; margin: 0 auto; padding: 2rem 1.25rem; }
h1 { margin: 0 0 .25rem; } h2 { margin-top: 2.25rem; border-bottom: 1px solid #d5dae1; }
h3 { margin: 1.5rem 0 .25rem; } li { margin: .3rem 0; overflow-wrap: anywhere; }
.gate { border: 2px solid #b45309; background: #fff7ed; padding: 1rem 1.25rem; margin: 1.5rem 0; }
.gate.none { border-color: #64748b; background: #f8fafc; } .gate p { margin: .25rem 0; }
table { border-collapse: collapse; width: 100%; } .wide { overflow-x: auto; }
th, td { border: 1px solid #d5dae1; padding: .5rem .6rem; text-align: left; vertical-align: top; }
th { background: #f1f4f8; } .sign td { height: 2.25rem; }
pre { background: #f1f4f8; padding: .6rem .8rem; margin: .4rem 0; white-space: pre-wrap;
      overflow-wrap: anywhere; } .muted { color: #55606e; }
</style></head><body>
<h1>{{ report.title }}</h1>
<p>Status: {{ report.status.value }} | Severity: {{ report.severity.value }}</p>
{% if plan %}<div class="gate"><p><strong>Waiting for human approval</strong></p>
{% else %}<div class="gate none"><p><strong>No change proposed</strong></p>{% endif %}
<p>{{ report.approval.reason }}</p>
<p>Changes applied by the agent: none.</p></div>
<h2>What happened?</h2><p>{{ report.what_happened }}</p>
<h2>What was affected?</h2><p>{{ report.affected }}</p>
<p>Started at: {{ report.started_at or 'unknown' }}</p>
<p>Blast radius: {{ report.blast_radius }}</p>
<p>Severity rationale: {{ report.severity_reason }}</p>
<h2>Diagnosis</h2>
<p>Root cause: {{ report.root_cause or 'Undetermined' }}</p>
{% if report.diagnosis != report.root_cause %}<p>{{ report.diagnosis }}</p>{% endif %}
<p>Confirmed root cause: {{ 'yes' if report.confirmed_root_cause else 'no' }}</p>
<p>Confidence: {{ '%.0f'|format(report.confidence * 100) }}%</p>
<p>{{ report.inference }}</p>
<h2>Causal chain</h2>
<ol>{% for step in report.causal_chain %}<li>{{ step }}</li>{% endfor %}</ol>
{% if plan %}
<h2>Recommended fix</h2>
<p><strong>{{ plan.summary }}</strong></p>
<div class="wide"><table><tr><th>Target</th><th>Value now</th><th>Proposed value</th></tr>
<tr><td>{{ plan.target }}</td><td>{{ plan.current_value }}</td>
<td>{{ plan.proposed_value }}</td></tr></table></div>
<h3>Options considered</h3>
<div class="wide"><table><tr><th>Option</th><th>Trade-off</th><th>Recommended</th></tr>
{% for item in plan.options %}<tr><td>{{ item.summary }}</td><td>{{ item.trade_off }}</td>
<td>{{ 'Yes' if item.id == plan.selected_option else 'No' }}</td></tr>{% endfor %}</table></div>
<p class="muted">{% if plan.selected_by == 'model' %}The model chose this option. Its reason, which
has not been checked: {% else %}Chosen by the standard rule. {% endif %}
{{ plan.selection_reason }}</p>
<h3>Before approving</h3>{{ steps(plan.preconditions) }}
<h3>Steps for a human to carry out after approval</h3>{{ steps(plan.steps) }}
<h2>Risks</h2>
<div class="wide"><table><tr><th>Level</th><th>Risk</th><th>Mitigation</th></tr>
{% for item in plan.risks %}<tr><td>{{ item.level.value }}</td><td>{{ item.risk }}</td>
<td>{{ item.mitigation }}</td></tr>{% endfor %}</table></div>
<h2>Impact</h2>{{ bullets(plan.impact) }}
<h2>Validation</h2><p>How to tell that the fix worked:</p>
<ol>{% for item in plan.validation %}<li>{{ item.check }}<br>Expected: {{ item.expected }}
{% if item.query %}<pre>{{ item.query }}</pre>{% endif %}</li>{% endfor %}</ol>
<h2>Rollback</h2><p>Roll back if any of these happens:</p>{{ bullets(plan.rollback_triggers) }}
<p>How to roll back:</p>{{ steps(plan.rollback_steps) }}
<h2>Approval decision</h2>
<p>To be completed by a human. The agent cannot approve or carry out its own proposal.</p>
<table class="sign"><tr><th>Approve or reject</th><td></td></tr><tr><th>Name</th><td></td></tr>
<tr><th>Date and time</th><td></td></tr><tr><th>Conditions</th><td></td></tr></table>
{% endif %}
<h2>Human next steps</h2>{{ bullets(report.human_next_steps) }}
<h2>Observed evidence</h2>
<ul>{% for item in report.evidence %}
<li><code>{{ item.id }}</code> {{ item.category.value }}: {{ item.summary }}</li>{% endfor %}</ul>
<h2>Alternative causes rejected</h2>{% if report.rejected_alternatives %}
{{ bullets(report.rejected_alternatives) }}{% else %}<p>None recorded.</p>{% endif %}
<h2>Missing evidence</h2>{{ bullets(report.missing_evidence) }}
</body></html>""")


def render_json(report: IncidentReport) -> str:
    """Serialize the complete structured report as JSON."""
    return report.model_dump_json(indent=2)


def render_html(report: IncidentReport) -> str:
    """Render a readable HTML report, escaping all evidence and model text."""
    return _TEMPLATE.render(report=report)
