from __future__ import annotations

import json

from reporting.renderers.base_renderer import BaseRenderer
from reporting.report_model import Report


class JSONRenderer(BaseRenderer):
    """Ders 37 item 3 - the unified Report Model as JSON, for API/dashboard/CI-CD
    consumers. Distinct from reporting.json_report.save_json_report (the pre-Ders-37
    deep per-module technical dump) - pass `include_raw=True` if a consumer wants that
    level of detail folded in under `raw`."""

    extension = "json"

    def __init__(self, include_raw: bool = False) -> None:
        self.include_raw = include_raw

    def render(self, report: Report) -> str:
        return json.dumps(
            report.to_dict(include_raw=self.include_raw), indent=2, ensure_ascii=False, default=str
        )
