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

  {% if report.historical and report.historical.available %}
  <div class="section">
    <h2>Historical Security Analysis</h2>
    <table>
      <tr><th>Current Risk</th><td>{{ report.historical.current_scan.risk_score }}</td></tr>
      <tr><th>Previous Risk</th><td>{{ report.historical.previous_scan.risk_score }}</td></tr>
      <tr><th>Risk Delta</th><td>{{ report.historical.risk_trend.delta }}</td></tr>
      <tr><th>Trend</th><td>{{ report.historical.risk_trend.trend }}</td></tr>
      <tr><th>New Findings</th><td>{{ report.historical.new_findings_count }}</td></tr>
      <tr><th>Resolved Findings</th><td>{{ report.historical.resolved_findings_count }}</td></tr>
      <tr><th>Persistent Findings</th><td>{{ report.historical.persistent_findings_count }}</td></tr>
    </table>
  </div>
  {% endif %}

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

  <div class="section">
    <h2>Meta Tags</h2>
    <table>
      <tr><th>Generator</th><td>{{ report.web_analysis.meta.generator or "-" }}</td></tr>
      <tr><th>Author</th><td>{{ report.web_analysis.meta.author or "-" }}</td></tr>
      <tr><th>Robots</th><td>{{ report.web_analysis.meta.robots or "-" }}</td></tr>
      <tr><th>Viewport</th><td>{{ report.web_analysis.meta.viewport or "-" }}</td></tr>
      <tr><th>Description</th><td>{{ report.web_analysis.meta.description or "-" }}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Cookies</h2>
    {% if report.web_analysis.cookies.cookies %}
      <table>
        <tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Domain</th><th>Path</th></tr>
        {% for cookie in report.web_analysis.cookies.cookies %}
          <tr>
            <td>{{ cookie.name }}</td>
            <td>{{ "✓" if cookie.secure else "✗" }}</td>
            <td>{{ "✓" if cookie.http_only else "✗" }}</td>
            <td>{{ cookie.same_site or "-" }}</td>
            <td>{{ cookie.domain or "-" }}</td>
            <td>{{ cookie.path }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No cookies observed.</p>
    {% endif %}
  </div>

  <div class="section">
    <h2>Content-Security-Policy</h2>
    {% if report.web_analysis.csp.present %}
      <table>
        {% for name, values in report.web_analysis.csp.directives.items() %}
          <tr><th>{{ name }}</th><td>{{ values | join(" ") }}</td></tr>
        {% endfor %}
      </table>
      {% if report.web_analysis.csp.issues %}
        <p><strong>Issues:</strong></p>
        <ul>
          {% for issue in report.web_analysis.csp.issues %}
            <li>{{ issue }}</li>
          {% endfor %}
        </ul>
      {% endif %}
    {% else %}
      <p>No Content-Security-Policy header present.</p>
    {% endif %}
  </div>

  <div class="section">
    <h2>CORS Configuration</h2>
    <table>
      <tr><th>Access-Control-Allow-Origin</th><td>{{ report.web_analysis.cors.access_control_allow_origin or "-" }}</td></tr>
      <tr><th>Access-Control-Allow-Headers</th><td>{{ report.web_analysis.cors.access_control_allow_headers or "-" }}</td></tr>
      <tr><th>Access-Control-Allow-Methods</th><td>{{ report.web_analysis.cors.access_control_allow_methods or "-" }}</td></tr>
      <tr><th>Allow-Credentials</th><td>{{ report.web_analysis.cors.access_control_allow_credentials }}</td></tr>
      <tr><th>Reflects Arbitrary Origin</th><td>{{ report.web_analysis.cors.reflects_arbitrary_origin }}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Redirect Chain</h2>
    {% if report.web_analysis.redirects.chain %}
      <table>
        <tr><th>#</th><th>URL</th><th>Status</th></tr>
        {% for hop in report.web_analysis.redirects.chain %}
          <tr>
            <td>{{ loop.index }}</td>
            <td>{{ hop.url }}</td>
            <td>{{ hop.status_code }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No redirects observed.</p>
    {% endif %}
  </div>

  <div class="section">
    <h2>Forms &amp; Login Pages</h2>
    {% if report.web_analysis.forms.forms %}
      <table>
        <tr><th>Method</th><th>Action</th><th>Inputs</th><th>Password Field</th><th>Login Form</th></tr>
        {% for form in report.web_analysis.forms.forms %}
          <tr>
            <td>{{ form.method }}</td>
            <td>{{ form.action }}</td>
            <td>{{ form.input_count }}</td>
            <td>{{ "✓" if form.has_password_field else "✗" }}</td>
            <td>{{ "✓" if form.is_login_form else "✗" }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No forms discovered.</p>
    {% endif %}
    {% if report.web_analysis.forms.login_pages %}
      <p><strong>Discovered login endpoints:</strong></p>
      <ul>
        {% for page in report.web_analysis.forms.login_pages %}
          <li>{{ page.path }} ({{ page.status_code }})</li>
        {% endfor %}
      </ul>
    {% endif %}
  </div>

  <div class="section">
    <h2>HTML Comments</h2>
    {% if report.web_analysis.html_comments.comments %}
      <table>
        <tr><th>Comment</th><th>Flagged</th><th>Keywords</th></tr>
        {% for comment in report.web_analysis.html_comments.comments %}
          <tr>
            <td class="code">{{ comment.text }}</td>
            <td>{{ "✓" if comment.flagged else "-" }}</td>
            <td>{{ comment.keywords | join(", ") }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No HTML comments found.</p>
    {% endif %}
  </div>

  <div class="section">
    <h2>JavaScript</h2>
    <table>
      <tr><th>Inline Scripts</th><td>{{ report.web_analysis.javascript.inline_count }}</td></tr>
      <tr><th>External Scripts</th><td>{{ (report.web_analysis.javascript.internal | default([]) | length) + (report.web_analysis.javascript.external | default([]) | length) }}</td></tr>
      <tr><th>Minified</th><td>{{ report.web_analysis.javascript.minified_count }}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Assets &amp; External Domains</h2>
    <table>
      <tr><th>CSS</th><td>{{ report.web_analysis.assets.assets.css | default([]) | length }}</td></tr>
      <tr><th>JS</th><td>{{ report.web_analysis.assets.assets.js | default([]) | length }}</td></tr>
      <tr><th>Images</th><td>{{ report.web_analysis.assets.assets.images | default([]) | length }}</td></tr>
      <tr><th>Fonts</th><td>{{ report.web_analysis.assets.assets.fonts | default([]) | length }}</td></tr>
      <tr><th>External Domains</th><td>{{ report.web_analysis.assets.external_domains | default([]) | join(", ") }}</td></tr>
      <tr><th>Known Services</th><td>{{ report.web_analysis.assets.known_services | default([]) | join(", ") }}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Favicon</h2>
    <table>
      <tr><th>Found</th><td>{{ report.web_analysis.favicon.found }}</td></tr>
      <tr><th>URL</th><td>{{ report.web_analysis.favicon.url or "-" }}</td></tr>
      <tr><th>Size</th><td>{{ report.web_analysis.favicon.size_bytes or "-" }}</td></tr>
      <tr><th>mmh3 Hash</th><td>{{ report.web_analysis.favicon.mmh3_hash if report.web_analysis.favicon.mmh3_hash is not none else "-" }}</td></tr>
      <tr><th>SHA-256</th><td>{{ report.web_analysis.favicon.sha256 or "-" }}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Robots &amp; Sitemap</h2>
    <table>
      <tr><th>robots.txt found</th><td>{{ report.robots.found }}</td></tr>
      <tr><th>Disallowed paths</th><td>{{ report.robots.disallow | default([]) | length }}</td></tr>
      <tr><th>sitemap.xml found</th><td>{{ report.sitemap.found }}</td></tr>
      <tr><th>URLs in sitemap</th><td>{{ report.sitemap.urls | default([]) | length }}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Secret Discovery</h2>
    <table>
      <tr><th>Critical</th><td>{{ report.secret_discovery_summary.Critical | default(0) }}</td></tr>
      <tr><th>High</th><td>{{ report.secret_discovery_summary.High | default(0) }}</td></tr>
      <tr><th>Medium</th><td>{{ report.secret_discovery_summary.Medium | default(0) }}</td></tr>
      <tr><th>Low</th><td>{{ report.secret_discovery_summary.Low | default(0) }}</td></tr>
    </table>

    <h3>Sensitive Files</h3>
    {% set accessible_sensitive = report.secret_discovery.sensitive_files.files | default([]) | selectattr("accessible") | list %}
    {% if accessible_sensitive %}
      <table>
        <tr><th>Path</th><th>Status</th><th>URL</th></tr>
        {% for file in accessible_sensitive %}
          <tr><td>{{ file.path }}</td><td>{{ file.status_code }}</td><td>{{ file.url }}</td></tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No accessible sensitive files found.</p>
    {% endif %}

    <h3>Backup Files</h3>
    {% set accessible_backups = report.secret_discovery.backups.files | default([]) | selectattr("accessible") | list %}
    {% if accessible_backups %}
      <table>
        <tr><th>Path</th><th>Status</th><th>URL</th></tr>
        {% for file in accessible_backups %}
          <tr><td>{{ file.path }}</td><td>{{ file.status_code }}</td><td>{{ file.url }}</td></tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No accessible backup files found.</p>
    {% endif %}

    <h3>Git Exposure</h3>
    <table>
      <tr><th>Exposed</th><td>{{ report.secret_discovery.git_exposure.exposed | default(false) }}</td></tr>
    </table>

    <h3>Directory Listing</h3>
    {% set listed_dirs = report.secret_discovery.directory_listing.directories | default([]) | selectattr("listing_detected") | list %}
    {% if listed_dirs %}
      <table>
        <tr><th>Path</th><th>URL</th></tr>
        {% for dir in listed_dirs %}
          <tr><td>{{ dir.path }}</td><td>{{ dir.url }}</td></tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No directory listings detected.</p>
    {% endif %}

    <h3>Possible Secrets &amp; Environment Variables</h3>
    {% if report.secret_discovery.secrets.matches %}
      <table>
        <tr><th>Kind</th><th>Masked Value</th><th>Confidence</th><th>Source</th></tr>
        {% for match in report.secret_discovery.secrets.matches %}
          <tr>
            <td>{{ match.kind }}</td>
            <td class="code">{{ match.masked_value }}</td>
            <td>{{ match.confidence }}</td>
            <td>{{ match.source }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No possible secrets or environment variable exposure detected.</p>
    {% endif %}
  </div>

  <div class="section">
    <h2>API Discovery</h2>
    <table>
      <tr><th>Accessible Endpoints</th><td>{{ report.api.endpoints | default([]) | selectattr("accessible") | list | length }}</td></tr>
      <tr><th>API Risk Score</th><td>{{ report.api.risk.total_risk_score | default(0) }}</td></tr>
    </table>

    <h3>Discovered Endpoints</h3>
    {% set accessible_endpoints = report.api.endpoints | default([]) | selectattr("accessible") | list %}
    {% if accessible_endpoints %}
      <table>
        <tr><th>Path</th><th>Status</th><th>Content-Type</th></tr>
        {% for endpoint in accessible_endpoints %}
          <tr>
            <td>{{ endpoint.path }}</td>
            <td>{{ endpoint.status_code }}</td>
            <td>{{ endpoint.content_type or "-" }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No API endpoints accessible.</p>
    {% endif %}

    <h3>Swagger / OpenAPI</h3>
    {% if report.api.swagger.found %}
      <table>
        <tr><th>URL</th><td>{{ report.api.swagger.url }}</td></tr>
        <tr><th>API Name</th><td>{{ report.api.swagger.api_name or "-" }}</td></tr>
        <tr><th>Version</th><td>{{ report.api.swagger.api_version or "-" }}</td></tr>
        <tr><th>Endpoint Count</th><td>{{ report.api.swagger.endpoint_count }}</td></tr>
        <tr><th>Authentication</th><td>{{ report.api.swagger.authentication | default([]) | join(", ") or "-" }}</td></tr>
      </table>
    {% else %}
      <p>No Swagger/OpenAPI specification found.</p>
    {% endif %}

    <h3>GraphQL</h3>
    {% if report.api.graphql.detected %}
      <table>
        <tr><th>Endpoint</th><th>HTTP Method</th><th>Content-Type</th><th>Introspection Enabled</th></tr>
        {% for endpoint in report.api.graphql.endpoints | default([]) %}
          <tr>
            <td>{{ endpoint.path }}</td>
            <td>{{ endpoint.http_method }}</td>
            <td>{{ endpoint.content_type or "-" }}</td>
            <td>{{ "✓" if endpoint.introspection_enabled else "✗" }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No GraphQL endpoint detected.</p>
    {% endif %}

    <h3>HTTP Methods (REST)</h3>
    {% set methods_found = report.api.rest.endpoints | default([]) | selectattr("methods") | list %}
    {% if methods_found %}
      <table>
        <tr><th>Path</th><th>Allowed Methods</th></tr>
        {% for endpoint in methods_found %}
          <tr><td>{{ endpoint.path }}</td><td>{{ endpoint.methods | join(", ") }}</td></tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No HTTP method information discovered (no Allow header returned).</p>
    {% endif %}

    <h3>Authentication</h3>
    <table>
      <tr><th>Detected Mechanisms</th><td>{{ report.api.authentication.mechanisms | default([]) | join(", ") or "None detected" }}</td></tr>
      <tr><th>Protected Endpoints (401/403)</th><td>{{ report.api.authentication.protected_endpoint_count | default(0) }}</td></tr>
    </table>

    <h3>Rate Limiting</h3>
    <table>
      <tr><th>Rate Limit Headers Present</th><td>{{ report.api.rate_limit.rate_limit_headers_present | default(false) }}</td></tr>
    </table>

    <h3>JSON Response Shape</h3>
    {% if report.api.json_schema.schemas %}
      <table>
        <tr><th>Path</th><th>Root Type</th><th>Field Count</th><th>Nested Objects</th></tr>
        {% for schema in report.api.json_schema.schemas %}
          <tr>
            <td>{{ schema.path }}</td>
            <td>{{ schema.root_type }}</td>
            <td>{{ schema.field_count }}</td>
            <td>{{ schema.nested_object_count }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No JSON responses analyzed.</p>
    {% endif %}
  </div>

  <div class="section">
    <h2>CMS &amp; Framework Fingerprint</h2>
    <table>
      <tr><th>Fingerprint Risk Score</th><td>{{ report.tech_fingerprint.risk.total_risk_score | default(0) }}</td></tr>
    </table>

    <h3>CMS</h3>
    {% if report.tech_fingerprint.cms.detected %}
      <table>
        <tr><th>Name</th><td>{{ report.tech_fingerprint.cms.detected }}</td></tr>
        <tr><th>Version</th><td>{{ report.tech_fingerprint.cms.version or "Unknown" }}</td></tr>
        <tr><th>Version Status</th><td>{{ report.tech_fingerprint.cms.version_status or "-" }}</td></tr>
        <tr><th>Confidence</th><td>{{ report.tech_fingerprint.cms.confidence }}%</td></tr>
      </table>
    {% else %}
      <p>No CMS detected.</p>
    {% endif %}

    <h3>Backend Framework</h3>
    {% if report.tech_fingerprint.backend.detected %}
      <table>
        <tr><th>Name</th><td>{{ report.tech_fingerprint.backend.detected }}</td></tr>
        <tr><th>Version</th><td>{{ report.tech_fingerprint.backend.version or "Unknown" }}</td></tr>
        <tr><th>Version Status</th><td>{{ report.tech_fingerprint.backend.version_status or "-" }}</td></tr>
        <tr><th>Confidence</th><td>{{ report.tech_fingerprint.backend.confidence }}%</td></tr>
      </table>
    {% else %}
      <p>No backend framework detected.</p>
    {% endif %}

    <h3>Frontend Frameworks/Libraries</h3>
    {% if report.tech_fingerprint.frontend.detected %}
      <table>
        <tr><th>Name</th><th>Version</th><th>Confidence</th></tr>
        {% for item in report.tech_fingerprint.frontend.detected %}
          <tr>
            <td>{{ item.name }}</td>
            <td>{{ item.version or "-" }}</td>
            <td>{{ item.confidence }}%</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No frontend framework/library detected.</p>
    {% endif %}

    <h3>Web Server &amp; CDN</h3>
    <table>
      <tr><th>Server</th><td>{{ report.tech_fingerprint.server.name if report.tech_fingerprint.server else "Unknown" }}</td></tr>
      <tr><th>Server Version</th><td>{{ report.tech_fingerprint.server.version if report.tech_fingerprint.server else "-" }}</td></tr>
      <tr><th>CDN / Reverse Proxy</th><td>{{ report.tech_fingerprint.cdn | default([]) | map(attribute="name") | join(", ") or "None detected" }}</td></tr>
    </table>

    <h3>Programming Language</h3>
    <table>
      <tr><th>Detected</th><td>{{ report.tech_fingerprint.language.detected or "Unknown" }}</td></tr>
      <tr><th>Confidence</th><td>{{ report.tech_fingerprint.language.confidence | default(0) }}%</td></tr>
    </table>

    <h3>WAF</h3>
    {% if report.tech_fingerprint.waf.detected %}
      <table>
        <tr><th>Name</th><th>Confidence</th></tr>
        {% for item in report.tech_fingerprint.waf.detected %}
          <tr><td>{{ item.name }}</td><td>{{ item.confidence }}%</td></tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No WAF detected.</p>
    {% endif %}

    <h3>Database Fingerprint</h3>
    <table>
      <tr><th>Detected from Errors</th><td>{{ report.tech_fingerprint.database.detected_from_errors | default([]) | join(", ") or "None" }}</td></tr>
      <tr><th>Inferred (low confidence)</th><td>{{ report.tech_fingerprint.database.inferred or "-" }}</td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Authentication &amp; Session Security</h2>
    <table>
      <tr><th>Login Page</th><td>{{ report.authentication.summary.login_page }}</td></tr>
      <tr><th>Session</th><td>{{ report.authentication.summary.session }}</td></tr>
      <tr><th>JWT</th><td>{{ report.authentication.summary.jwt }}</td></tr>
      <tr><th>CSRF</th><td>{{ report.authentication.summary.csrf }}</td></tr>
      <tr><th>MFA</th><td>{{ report.authentication.summary.mfa }}</td></tr>
      <tr><th>Auth/Session Risk Score</th><td>{{ report.authentication.risk.total_risk_score | default(0) }}</td></tr>
    </table>

    <h3>Authentication Endpoint Discovery</h3>
    {% set accessible_auth_endpoints = report.authentication.discovery.endpoints | default([]) | selectattr("accessible") | list %}
    {% if accessible_auth_endpoints %}
      <table>
        <tr><th>Path</th><th>Category</th><th>Status</th></tr>
        {% for endpoint in accessible_auth_endpoints %}
          <tr>
            <td>{{ endpoint.path }}</td>
            <td>{{ endpoint.category }}</td>
            <td>{{ endpoint.status_code }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No authentication-related endpoints accessible.</p>
    {% endif %}

    <h3>Login Forms</h3>
    {% if report.authentication.login_forms.forms %}
      <table>
        <tr><th>Page</th><th>Method</th><th>Action</th><th>Username Field</th><th>Password Field</th><th>Remember Me</th><th>CSRF Token</th></tr>
        {% for form in report.authentication.login_forms.forms %}
          <tr>
            <td>{{ form.page_url }}</td>
            <td>{{ form.method }}</td>
            <td>{{ form.action }}</td>
            <td>{{ form.username_field or "-" }}</td>
            <td>{{ form.password_field or "-" }}</td>
            <td>{{ "✓" if form.remember_me else "✗" }}</td>
            <td>{{ "✓" if form.has_csrf_token else "✗" }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No login forms discovered.</p>
    {% endif %}

    <h3>Session Cookies</h3>
    {% if report.authentication.session.cookies %}
      <table>
        <tr><th>Name</th><th>Session Cookie</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Persistence</th></tr>
        {% for cookie in report.authentication.session.cookies %}
          <tr>
            <td>{{ cookie.name }}</td>
            <td>{{ "✓" if cookie.is_session_cookie else "✗" }}</td>
            <td>{{ "✓" if cookie.secure else "✗" }}</td>
            <td>{{ "✓" if cookie.http_only else "✗" }}</td>
            <td>{{ cookie.same_site or "-" }}</td>
            <td>{{ cookie.persistence }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No cookies observed.</p>
    {% endif %}
    <table>
      <tr><th>Detected Authentication Methods</th><td>{{ report.authentication.session.auth_methods | default([]) | join(", ") or "None detected" }}</td></tr>
    </table>

    <h3>JWT Analysis</h3>
    {% if report.authentication.jwt.detected %}
      <table>
        <tr><th>Token</th><th>Algorithm</th><th>Claims</th><th>Expiration</th><th>Issuer</th><th>Audience</th></tr>
        {% for token in report.authentication.jwt.tokens %}
          <tr>
            <td class="code">{{ token.masked_token }}</td>
            <td>{{ token.algorithm or "-" }}</td>
            <td>{{ token.claims | join(", ") }}</td>
            <td>{{ token.expiration or "-" }}</td>
            <td>{{ token.issuer or "-" }}</td>
            <td>{{ token.audience or "-" }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No JWT detected.</p>
    {% endif %}

    <h3>CSRF Protection</h3>
    <table>
      <tr><th>Protected</th><td>{{ report.authentication.csrf.protected }}</td></tr>
      <tr><th>Hidden Token Forms</th><td>{{ report.authentication.csrf.hidden_token_forms | default([]) | length }}</td></tr>
      <tr><th>Anti-CSRF Meta Tag</th><td>{{ report.authentication.csrf.meta_csrf_token_present }}</td></tr>
      <tr><th>Anti-CSRF Header Hint</th><td>{{ report.authentication.csrf.anti_csrf_header_hint }}</td></tr>
    </table>

    <h3>MFA Indicators</h3>
    <table>
      <tr><th>Detected Methods</th><td>{{ report.authentication.mfa.detected_methods | default([]) | join(", ") or "None" }}</td></tr>
    </table>

    <h3>Password Policy (Passive)</h3>
    <table>
      <tr><th>Minimum Length</th><td>{{ report.authentication.password_policy.minimum_length or "Unknown" }}</td></tr>
      <tr><th>Uppercase Required</th><td>{{ report.authentication.password_policy.uppercase_required }}</td></tr>
      <tr><th>Special Character Required</th><td>{{ report.authentication.password_policy.special_character_required }}</td></tr>
      <tr><th>Number Required</th><td>{{ report.authentication.password_policy.number_required }}</td></tr>
    </table>
  </div>

  {% set mitre = report.decision_engine.mitre_mappings if report.decision_engine else [] %}
  {% set mitre_summary = report.decision_engine.mitre_tactic_summary if report.decision_engine else {} %}
  <div class="section">
    <h2>MITRE ATT&amp;CK</h2>
    <h3>Overview</h3>
    {% if mitre_summary %}
      <table>
        <tr><th>Tactic</th><th>Findings</th></tr>
        {% for tactic, count in mitre_summary.items() %}
          <tr><td>{{ tactic }}</td><td>{{ count }}</td></tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No MITRE ATT&amp;CK mappings.</p>
    {% endif %}

    <h3>Technique Mappings</h3>
    {% if mitre %}
      <table>
        <tr><th>Finding</th><th>Tactic</th><th>Technique</th><th>ID</th><th>Confidence</th></tr>
        {% for mapping in mitre %}
          <tr>
            <td>{{ mapping.finding_type }}</td>
            <td>{{ mapping.tactic }}</td>
            <td>{{ mapping.technique }}</td>
            <td>{{ mapping.technique_id }}</td>
            <td>{{ (mapping.confidence * 100) | round | int }}% ({{ mapping.confidence_label }})</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No technique mappings.</p>
    {% endif %}
  </div>

  {% set owasp_mappings = report.decision_engine.owasp_mappings if report.decision_engine else [] %}
  {% set owasp_summary = report.decision_engine.owasp_category_summary if report.decision_engine else {} %}
  {% set owasp_coverage = report.decision_engine.owasp_coverage if report.decision_engine else {} %}
  <div class="section">
    <h2>OWASP Top 10 Analysis</h2>
    {% if owasp_coverage %}
      <p>Coverage: {{ owasp_coverage.categories_found }} / {{ owasp_coverage.total_categories }} categories</p>
    {% endif %}
    {% if owasp_summary %}
      <table>
        <tr><th>Category</th><th>Findings</th></tr>
        {% for category, count in owasp_summary.items() %}
          <tr><td>{{ category }}</td><td>{{ count }}</td></tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No OWASP Top 10 mappings.</p>
    {% endif %}

    <h3>Finding Mappings</h3>
    {% if owasp_mappings %}
      <table>
        <tr><th>Finding</th><th>Category</th><th>Confidence</th><th>Evidence</th><th>Source</th></tr>
        {% for mapping in owasp_mappings %}
          <tr>
            <td>{{ mapping.finding_type }}</td>
            <td>{{ mapping.category_id }} - {{ mapping.category_name }}</td>
            <td>{{ (mapping.confidence * 100) | round | int }}% ({{ mapping.confidence_label }})</td>
            <td>{{ mapping.evidence }}</td>
            <td>{{ mapping.source }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No finding mappings.</p>
    {% endif %}
  </div>

  {% set recommendations = report.decision_engine.recommendations if report.decision_engine else [] %}
  {% set recommendation_groups = report.decision_engine.recommendation_groups if report.decision_engine else {} %}
  <div class="section">
    <h2>Recommendations</h2>
    {% if recommendation_groups %}
      <table>
        <tr><th>Category</th><th>Recommendations</th></tr>
        {% for category, count in recommendation_groups.items() %}
          <tr><td>{{ category }}</td><td>{{ count }}</td></tr>
        {% endfor %}
      </table>
    {% endif %}
    {% if recommendations %}
      <table>
        <tr>
          <th>Priority</th><th>Recommendation</th><th>Reason</th><th>OWASP</th>
          <th>MITRE</th><th>Impact</th><th>Effort</th><th>Score</th>
        </tr>
        {% for rec in recommendations %}
          <tr>
            <td>{{ rec.priority }}</td>
            <td>{{ rec.title }}<br />{{ rec.remediation }}</td>
            <td>{{ rec.evidence | join(" + ") }}</td>
            <td>{{ rec.owasp | join(", ") or "-" }}</td>
            <td>{{ rec.mitre | join(", ") or "-" }}</td>
            <td>{{ rec.impact }}</td>
            <td>{{ rec.effort }}</td>
            <td>{{ rec.score }}</td>
          </tr>
        {% endfor %}
      </table>
    {% else %}
      <p>No recommendations.</p>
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
