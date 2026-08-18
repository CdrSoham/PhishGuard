"""
Risk Scoring Engine for PhishGuard
Calculates transparent, cumulative, and capped (0-100) phishing risk scores
along with severity categories and rule breakdown.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Tuple
from .detector import DetectionResult, Indicator


@dataclass
class RiskAssessment:
    """Comprehensive risk evaluation report."""
    score: int
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    badge_color: str  # Hex or CSS color for UI display
    summary: str
    breakdown: List[Dict[str, any]] = field(default_factory=list)
    category_scores: Dict[str, int] = field(default_factory=dict)
    indicator_count: int = 0


class RiskScorer:
    """
    Computes an additive, auditable risk score bounded strictly between 0 and 100.
    """

    # Severity bands definition
    SEVERITY_TIERS = [
        (0, 20, "LOW", "#10B981", "Email appears legitimate. Minimal or no phishing indicators detected."),
        (21, 50, "MEDIUM", "#F59E0B", "Suspicious characteristics detected. Manual analyst verification recommended."),
        (51, 75, "HIGH", "#F97316", "High probability of phishing. Multiple strong social engineering or link anomalies flagged."),
        (76, 100, "CRITICAL", "#EF4444", "Severe active phishing threat. Immediate quarantine and containment recommended.")
    ]

    @classmethod
    def calculate(cls, detection_result: DetectionResult) -> RiskAssessment:
        """
        Calculates cumulative risk score from all detected indicators.
        """
        raw_score = 0
        breakdown = []
        category_scores: Dict[str, int] = {}

        for indicator in detection_result.indicators:
            raw_score += indicator.score
            category_scores[indicator.category] = category_scores.get(indicator.category, 0) + indicator.score

            breakdown.append({
                "id": indicator.id,
                "category": indicator.category,
                "title": indicator.title,
                "description": indicator.description,
                "severity": indicator.severity,
                "points": indicator.score,
                "evidence": indicator.evidence
            })

        # Cap score between 0 and 100
        final_score = max(0, min(100, raw_score))

        # Determine severity tier
        severity = "LOW"
        badge_color = "#10B981"
        summary_text = "No indicators detected."

        for min_score, max_score, tier_name, color, tier_summary in cls.SEVERITY_TIERS:
            if min_score <= final_score <= max_score:
                severity = tier_name
                badge_color = color
                summary_text = tier_summary
                break

        # Contextual summary tailoring
        if final_score == 0:
            summary_text = "Clean. No anomalous or suspicious indicators detected in headers, body, or links."
        elif final_score > 0 and len(detection_result.indicators) == 1 and final_score <= 20:
            summary_text = f"Low risk. Only 1 low-confidence indicator ({detection_result.indicators[0].title}) detected. Email is likely benign."

        return RiskAssessment(
            score=final_score,
            severity=severity,
            badge_color=badge_color,
            summary=summary_text,
            breakdown=breakdown,
            category_scores=category_scores,
            indicator_count=len(detection_result.indicators)
        )
