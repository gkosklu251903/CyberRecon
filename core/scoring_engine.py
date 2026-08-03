from __future__ import annotations

from typing import Any, Dict, Set


class ScoringEngine:
    """Computes the 0-100 dashboard scores (Ders 22 items 6-8): Attack Surface (how much
    of the target is reachable/probeable), Exposure (how much of that is already publicly
    documented/leaked), and Security (the inverse headline score)."""

    def attack_surface_score(self, reports: Dict[str, Any]) -> int:
        open_ports = [
            port for port in reports.get("ports", {}).get("ports", []) if port.get("status") == "OPEN"
        ]
        api_endpoints = reports.get("api_discovery", {}).get("discovery", {}).get("endpoints", [])
        login_present = bool(reports.get("auth_session", {}).get("discovery", {}).get("login_found"))
        secrets_found = bool(reports.get("secret_discovery", {}).get("secrets", {}).get("matches"))
        technologies = reports.get("technology", {}).get("technologies", [])

        score = (
            min(30, len(open_ports) * 5)
            + min(20, len(api_endpoints) * 4)
            + (15 if login_present else 0)
            + (15 if secrets_found else 0)
            + min(20, len(technologies) * 4)
        )
        return min(100, score)

    def exposure_score(self, reports: Dict[str, Any], conditions: Set[str]) -> int:
        swagger_found = bool(reports.get("api_discovery", {}).get("swagger", {}).get("found"))
        graphql_introspection = "graphql_introspection_enabled" in conditions
        git_exposed = bool(reports.get("secret_discovery", {}).get("git_exposure", {}).get("exposed"))
        directory_listing = bool(
            reports.get("secret_discovery", {}).get("directory_listing", {}).get("directories")
        )
        secrets_count = len(reports.get("secret_discovery", {}).get("secrets", {}).get("matches", []))

        score = (
            (25 if swagger_found else 0)
            + (20 if graphql_introspection else 0)
            + (25 if git_exposed else 0)
            + (15 if directory_listing else 0)
            + min(15, secrets_count * 5)
        )
        return min(100, score)

    def security_score(self, overall_score: int, attack_surface: int, exposure: int) -> int:
        weighted = 0.5 * overall_score + 0.3 * attack_surface + 0.2 * exposure
        return max(0, min(100, round(100 - weighted)))
