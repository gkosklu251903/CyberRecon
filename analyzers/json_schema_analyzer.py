from __future__ import annotations

import json
from typing import Any, Dict, List, Optional


class JSONSchemaAnalyzer:
    """Infers a lightweight shape (root type, field count, nesting) from JSON API responses.

    Purely descriptive - it doesn't raise findings or contribute to the risk score.
    """

    def analyze(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        schemas: List[Dict[str, Any]] = []
        for endpoint in endpoints:
            if not endpoint.get("is_json") or not endpoint.get("body"):
                continue
            schema = self._describe(endpoint["path"], endpoint["body"])
            if schema:
                schemas.append(schema)

        return {
            "schemas": schemas,
            "total_risk_score": 0,
            "recommendations": [],
            "decision_payload": {"findings": [], "total_risk_score": 0},
        }

    def _describe(self, path: str, body: str) -> Optional[Dict[str, Any]]:
        try:
            data = json.loads(body)
        except ValueError:
            return None

        if isinstance(data, dict):
            root_type, field_count, sample = "object", len(data), data
        elif isinstance(data, list):
            first = data[0] if data else None
            root_type = "array"
            field_count = len(data)
            sample = first if isinstance(first, dict) else {}
        else:
            root_type, field_count, sample = type(data).__name__, 0, {}

        return {
            "path": path,
            "root_type": root_type,
            "field_count": field_count,
            "nested_object_count": self._count_nested(sample),
        }

    def _count_nested(self, value: Any) -> int:
        count = 0
        if isinstance(value, dict):
            items = value.values()
        elif isinstance(value, list):
            items = value
        else:
            return 0
        for item in items:
            if isinstance(item, (dict, list)):
                count += 1 + self._count_nested(item)
        return count
