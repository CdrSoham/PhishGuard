"""
Unit tests for RiskScorer module.
"""

import unittest
from analyzer.detector import DetectionResult, Indicator
from analyzer.risk_score import RiskScorer


class TestRiskScorer(unittest.TestCase):

    def test_clean_email_zero_score(self):
        """Tests that an empty result yields score 0 and LOW severity."""
        result = DetectionResult()
        assessment = RiskScorer.calculate(result)
        self.assertEqual(assessment.score, 0)
        self.assertEqual(assessment.severity, "LOW")
        self.assertEqual(assessment.indicator_count, 0)

    def test_score_bounding_max_100(self):
        """Tests that cumulative score is strictly capped at 100."""
        result = DetectionResult()
        for i in range(10):
            result.add_indicator(Indicator(
                id=f"TEST_RULE_{i}",
                category="Testing",
                title="Severe Threat",
                description="Threat",
                severity="CRITICAL",
                score=25
            ))
        assessment = RiskScorer.calculate(result)
        self.assertEqual(assessment.score, 100)
        self.assertEqual(assessment.severity, "CRITICAL")

    def test_severity_tier_medium(self):
        """Tests medium risk tier threshold (21-50)."""
        result = DetectionResult()
        result.add_indicator(Indicator(
            id="TEST_1",
            category="Testing",
            title="Urgency",
            description="Urgent",
            severity="MEDIUM",
            score=15
        ))
        result.add_indicator(Indicator(
            id="TEST_2",
            category="Testing",
            title="Shortener",
            description="Shortener",
            severity="MEDIUM",
            score=15
        ))
        assessment = RiskScorer.calculate(result)
        self.assertEqual(assessment.score, 30)
        self.assertEqual(assessment.severity, "MEDIUM")

    def test_severity_tier_high(self):
        """Tests high risk tier threshold (51-75)."""
        result = DetectionResult()
        result.add_indicator(Indicator(id="T1", category="Cat", title="Rule 1", description="", severity="HIGH", score=25))
        result.add_indicator(Indicator(id="T2", category="Cat", title="Rule 2", description="", severity="HIGH", score=25))
        result.add_indicator(Indicator(id="T3", category="Cat", title="Rule 3", description="", severity="LOW", score=10))
        assessment = RiskScorer.calculate(result)
        self.assertEqual(assessment.score, 60)
        self.assertEqual(assessment.severity, "HIGH")


if __name__ == "__main__":
    unittest.main()
