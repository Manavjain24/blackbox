"""Machine-readable JSON and readable, autoescaped HTML incident reports."""
from jinja2 import Environment, select_autoescape

from app.contracts import IncidentReport

_ENV = Environment(autoescape=select_autoescape(["html", "xml"]))
_TEMPLATE = _ENV.from_string("""<!doctype html>
<html><head><meta charset="utf-8"><title>{{ report.title }}</title></head><body>
<h1>{{ report.title }}</h1>
<p>Status: {{ report.status.value }} | Severity: {{ report.severity.value }}</p>
<p>Severity rationale: {{ report.severity_reason }}</p>
<h2>What happened?</h2><p>{{ report.what_happened }}</p>
<h2>What was affected?</h2><p>{{ report.affected }}</p>
<p>Started at: {{ report.started_at or 'unknown' }}</p>
<p>Blast radius: {{ report.blast_radius }}</p>
<h2>Diagnosis</h2><p>{{ report.diagnosis }}</p>
<p>Root cause: {{ report.root_cause or 'Undetermined' }}</p>
<p>Confirmed root cause: {{ report.confirmed_root_cause }}</p>
<p>Confidence: {{ '%.0f'|format(report.confidence * 100) }}%</p>
<h2>Causal chain</h2>
<ol>{% for step in report.causal_chain %}<li>{{ step }}</li>{% endfor %}</ol>
<h2>Observed evidence</h2>
<ul>{% for item in report.evidence %}
<li><code>{{ item.id }}</code> — {{ item.category.value }}: {{ item.summary }}</li>{% endfor %}</ul>
<h2>Inference</h2><p>{{ report.inference }}</p>
<h2>Alternative causes rejected</h2>
<ul>{% for item in report.rejected_alternatives %}<li>{{ item }}</li>{% endfor %}</ul>
<h2>Missing evidence</h2>
<ul>{% for item in report.missing_evidence %}<li>{{ item }}</li>{% endfor %}</ul>
<h2>Human next steps</h2>
<ul>{% for item in report.human_next_steps %}<li>{{ item }}</li>{% endfor %}</ul>
</body></html>""")


def render_json(report: IncidentReport) -> str:
    """Serialize the complete structured report as JSON."""
    return report.model_dump_json(indent=2)


def render_html(report: IncidentReport) -> str:
    """Render a readable HTML report, escaping all evidence and model text."""
    return _TEMPLATE.render(report=report)
