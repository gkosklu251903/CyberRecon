from __future__ import annotations

import concurrent.futures
from typing import Any, Dict, List
from urllib.parse import urljoin

# Each candidate path is tagged with the authentication concern it represents so the
# orchestrator can answer "is there a login page / logout / recovery flow" (item 12,
# Authentication Summary) without re-parsing paths itself.
AUTH_PATHS: Dict[str, str] = {
    "/login": "login",
    "/signin": "login",
    "/auth": "login",
    "/register": "registration",
    "/signup": "registration",
    "/logout": "logout",
    "/signout": "logout",
    "/forgot-password": "recovery",
    "/reset-password": "recovery",
    "/change-password": "recovery",
    "/recover-account": "recovery",
    "/profile": "account",
    "/account": "account",
}

ACCESSIBLE_STATUS_CODES = {200, 301, 302, 401, 403}


class AuthDiscovery:
    """Probes common authentication-related endpoints (login, registration, logout,
    password recovery, account) and reports which are reachable."""

    def __init__(self, client, threads: int = 10) -> None:
        self.client = client
        self.threads = max(1, threads)

    def analyze(self, base_url: str) -> Dict[str, Any]:
        endpoints: List[Dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {
                executor.submit(self._probe, base_url, path, category): path
                for path, category in AUTH_PATHS.items()
            }
            for future in concurrent.futures.as_completed(futures):
                endpoints.append(future.result())
        endpoints.sort(key=lambda item: item["path"])

        accessible = [item for item in endpoints if item["accessible"]]
        categories_found = sorted({item["category"] for item in accessible})

        return {
            "endpoints": endpoints,
            "accessible_count": len(accessible),
            "categories_found": categories_found,
            "login_found": "login" in categories_found,
            "registration_found": "registration" in categories_found,
            "logout_found": "logout" in categories_found,
            "recovery_found": "recovery" in categories_found,
            "total_risk_score": 0,
            "recommendations": [],
            "decision_payload": {"findings": [], "total_risk_score": 0},
        }

    def _probe(self, base_url: str, path: str, category: str) -> Dict[str, Any]:
        url = urljoin(base_url, path)
        result: Dict[str, Any] = {
            "path": path,
            "url": url,
            "category": category,
            "status_code": None,
            "accessible": False,
        }
        try:
            response, _ = self.client.get(url)
        except Exception:
            return result
        result["status_code"] = response.status_code
        result["accessible"] = response.status_code in ACCESSIBLE_STATUS_CODES
        return result
