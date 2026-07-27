from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from jinja2 import Template

HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>CyberRecon Report</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 20px; color: #222; }
    h1, h2, h3 { color: #0f4c81; }
    table { border-collapse: collapse; width: 100%; margin-bottom: 24px; }
    th, td { border: 1px solid #ccc; padding: 8px 10px; text-align: left; }
    th { background: #f3f7fb; }
    .section { margin-bottom: 24px; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 14px; background: #0f4c81; color: white; font-size: 0.9em; }
    ul { margin: 0; padding-left: 20px; }
    .metadata { margin-bottom: 8px; }
    .code { font-family: monospace; background: #f7f7f7; padding: 4px 8px; border-radius: 4px; }
  </style>
</head>
<body>
  <h1>CyberRecon Executive Report</h1>
  <p>Generated: {{ generated_at }}</p>

  <div class="section">
    <h2>Executive Summary</h2>
    <table>
      <tr><th>Target</th><td>{{ report.target }}</td></tr>
      <tr><th>URL</th><td>{{ report.url }}</td></tr>
      <tr><th>Status</th><td>{{ report.http.status }}</td></tr>
      <tr><th>Risk Level</th><td>{{ report.risk.risk_level }}</td></tr>
      <tr><th>Total Risk Score</th><td>{{ report.risk.total_score }}</td></tr>
      <tr><th>OWASP</th><td>{{ report.owasp | join(", ") }}</td></tr>
      <tr><th>MITRE</th><td>{{ report.mitre | join(", ") }}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Asset Summary</h2>
    <table>
      <tr><th>Host</th><td>{{ report.asset_summary.host }}</td></tr>
      <tr><th>IPs</th><td>{{ report.asset_summary.ip | join(", ") }}</td></tr>
      <tr><th>Open Ports</th><td>{{ report.asset_summary.open_ports | join(", ") }}</td></tr>
      <tr><th>Technologies</th><td>{{ report.asset_summary.technologies | join(", ") }}</td></tr>
      <tr><th>Risk Rating</th><td>{{ report.asset_summary.risk }}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Recommendations</h2>
    {% if report.recommendations %}
      <ul>
        {% for item in report.recommendations %}
          <li>{{ item }}</li>
        {% endfor %}
      </ul>
    {% else %}
      <p>No recommendations available.</p>
    {% endif %}
  </div>

  <div class="section">
    <h2>Findings</h2>
    {% if report.findings %}
      <table>
        <tr><th>Title</th><th>Severity</th><th>Risk Score</th><th>Category</th></tr>
        {% for finding in report.findings %}
          <tr>
            <td>{{ finding.title }}</td>
            <td>{{ finding.severity }}</td>
            <td>{{ finding.risk_score }}</td>
            <td>{{ finding.category }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No findings recorded.</p>
    {% endif %}
  </div>

  <div class="section">
    <h2>Services and Open Ports</h2>
    {% if report.ports %}
      <table>
        <tr><th>Port</th><th>Status</th><th>Service</th><th>Version</th><th>Risk</th></tr>
        {% for port in report.ports %}
          <tr>
            <td>{{ port.port }}</td>
            <td>{{ port.status }}</td>
            <td>{{ port.service_info.service }}</td>
            <td>{{ port.service_info.version or "-" }}</td>
            <td>{{ port.service_info.risk_level }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No open ports detected.</p>
    {% endif %}
  </div>

  <div class="section">
    <h2>Technology Stack</h2>
    {% if report.technologies %}
      <table>
        <tr><th>Name</th><th>Category</th><th>Confidence</th></tr>
        {% for tech in report.technologies %}
          <tr>
            <td>{{ tech.name }}</td>
            <td>{{ tech.category }}</td>
            <td>{{ tech.confidence }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No technology indicators discovered.</p>
    {% endif %}
  </div>
</body>
</html>
"""


def save_html_report(report: Dict[str, Any], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = Template(HTML_TEMPLATE).render(
        report=report,
        generated_at=datetime.utcnow().isoformat() + "Z",
    )
    with output_path.open("w", encoding="utf-8") as handle:
        handle.write(rendered)
    return output_path
