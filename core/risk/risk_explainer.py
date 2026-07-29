from __future__ import annotations

from typing import List

from models.risk_factor import RiskFactor

# A factor only earns an explanation bullet once it's actually contributing something -
# "0/15 Internal-only exposure" isn't a reason the score is high, so it's left out.
MIN_POINTS_TO_EXPLAIN = 1


class RiskExplainer:
    """Turns a RiskScore's numeric factor breakdown into the plain-language "Contributing
    factors" bullet list (Ders 31 item 9) - the difference between "Risk Score: 87" and
    an analyst actually understanding *why*."""

    def explain(self, factors: List[RiskFactor]) -> List[str]:
        lines = [f"+ {factor.label}" for factor in factors if factor.points >= MIN_POINTS_TO_EXPLAIN]
        return lines or ["+ No significant contributing factors"]
