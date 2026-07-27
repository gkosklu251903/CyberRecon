from typing import Dict


class Scoring:
    @staticmethod
    def severity_to_score(severity: str) -> int:
        return {
            "Critical": 25,
            "High": 15,
            "Medium": 8,
            "Low": 4,
            "Info": 1,
        }.get(severity, 0)

    @staticmethod
    def confidence_to_score(confidence: int) -> int:
        if confidence >= 90:
            return 0
        if confidence >= 75:
            return 2
        if confidence >= 50:
            return 4
        return 6

    @staticmethod
    def map_risk_to_label(score: int) -> str:
        if score <= 20:
            return "Low"
        if score <= 50:
            return "Medium"
        if score <= 80:
            return "High"
        return "Critical"
