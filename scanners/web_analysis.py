from __future__ import annotations

from typing import Any, Dict, List

from analyzers.asset_analyzer import AssetAnalyzer
from analyzers.cookie_analyzer import CookieAnalyzer
from analyzers.cors_analyzer import CORSAnalyzer
from analyzers.csp_analyzer import CSPAnalyzer
from analyzers.favicon_analyzer import FaviconAnalyzer
from analyzers.form_analyzer import FormAnalyzer
from analyzers.html_comment_analyzer import HTMLCommentAnalyzer
from analyzers.javascript_analyzer import JavaScriptAnalyzer
from analyzers.redirect_analyzer import RedirectAnalyzer
from analyzers.tech_detector import extract_meta_info

_EMPTY_SUB_REPORT: Dict[str, Any] = {
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}

# Fully-shaped placeholder used when modules.web_analysis is disabled. Every sub-report
# mirrors its real analyzer's return shape (empty lists/None, not bare {}) so templates
# doing chained attribute access (e.g. Jinja's report.web_analysis.assets.assets.css)
# never hit a missing-key UndefinedError partway through the chain.
EMPTY_WEB_ANALYSIS_REPORT: Dict[str, Any] = {
    "javascript": {
        "inline_count": 0,
        "inline_bytes": 0,
        "internal": [],
        "external": [],
        "minified_count": 0,
        **_EMPTY_SUB_REPORT,
    },
    "html_comments": {"comments": [], "flagged_count": 0, **_EMPTY_SUB_REPORT},
    "meta": {"generator": None, "author": None, "robots": None, "viewport": None, "description": None},
    "forms": {"forms": [], "login_forms_count": 0, "login_pages": [], **_EMPTY_SUB_REPORT},
    "cookies": {"cookies": [], **_EMPTY_SUB_REPORT},
    "cors": {
        "access_control_allow_origin": None,
        "access_control_allow_headers": None,
        "access_control_allow_methods": None,
        "access_control_allow_credentials": False,
        "reflects_arbitrary_origin": False,
        "probe_error": None,
        **_EMPTY_SUB_REPORT,
    },
    "csp": {"present": False, "directives": {}, "issues": [], **_EMPTY_SUB_REPORT},
    "redirects": {
        "chain": [],
        "hops": 0,
        "starts_http": False,
        "ends_https": False,
        **_EMPTY_SUB_REPORT,
    },
    "assets": {
        "assets": {"css": [], "js": [], "images": [], "fonts": []},
        "external_domains": [],
        "known_services": [],
        **_EMPTY_SUB_REPORT,
    },
    "favicon": {
        "found": False,
        "url": None,
        "size_bytes": None,
        "mmh3_hash": None,
        "sha256": None,
        **_EMPTY_SUB_REPORT,
    },
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}


class WebAnalysisEngine:
    """Orchestrates the Ders 15 "Advanced Web Analysis" sub-analyzers into one report.

    Runs JS/comment/form/cookie/CORS/CSP/redirect/asset/favicon analysis plus meta-tag
    extraction, and folds every sub-analyzer's raw findings + risk score into a single
    payload shaped like the other analyzers (top-level summary + "decision_payload").
    """

    def __init__(self, client, threads: int = 10) -> None:
        self.javascript_analyzer = JavaScriptAnalyzer(client, threads=threads)
        self.comment_analyzer = HTMLCommentAnalyzer()
        self.form_analyzer = FormAnalyzer(client, threads=threads)
        self.cookie_analyzer = CookieAnalyzer()
        self.cors_analyzer = CORSAnalyzer(client)
        self.csp_analyzer = CSPAnalyzer()
        self.redirect_analyzer = RedirectAnalyzer()
        self.asset_analyzer = AssetAnalyzer()
        self.favicon_analyzer = FaviconAnalyzer(client)

    def analyze(self, soup, base_url: str, response) -> Dict[str, Any]:
        headers = dict(response.headers)

        javascript = self.javascript_analyzer.analyze(soup, base_url)
        html_comments = self.comment_analyzer.analyze(soup)
        meta = extract_meta_info(soup)
        forms = self.form_analyzer.analyze(soup, base_url)
        cookies = self.cookie_analyzer.analyze(response)
        cors = self.cors_analyzer.analyze(base_url, headers)
        csp = self.csp_analyzer.analyze(headers)
        redirects = self.redirect_analyzer.analyze(response)
        assets = self.asset_analyzer.analyze(soup, base_url)
        favicon = self.favicon_analyzer.analyze(soup, base_url)

        sub_reports = [
            javascript,
            html_comments,
            forms,
            cookies,
            cors,
            csp,
            redirects,
            assets,
            favicon,
        ]

        findings: List[Dict[str, Any]] = []
        recommendations: List[str] = []
        total_risk_score = 0
        for report in sub_reports:
            total_risk_score += report.get("total_risk_score", 0)
            findings.extend(report.get("decision_payload", {}).get("findings", []))
            recommendations.extend(report.get("recommendations", []))

        return {
            "javascript": javascript,
            "html_comments": html_comments,
            "meta": meta,
            "forms": forms,
            "cookies": cookies,
            "cors": cors,
            "csp": csp,
            "redirects": redirects,
            "assets": assets,
            "favicon": favicon,
            "total_risk_score": total_risk_score,
            "recommendations": list(dict.fromkeys(recommendations)),
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
