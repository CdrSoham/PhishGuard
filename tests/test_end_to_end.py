"""
End-to-End and Edge-Case Tests for PhishGuard Analyzer
Covers empty input, malformed inputs, sample validations, report generation,
and false-positive scenarios.
"""

from pathlib import Path
import unittest

from analyzer.email_parser import EmailParser, ParsedEmail
from analyzer.detector import PhishingDetector
from analyzer.risk_score import RiskScorer
from analyzer.mitre import MitreMapper
from analyzer.report import IncidentReportGenerator


class TestEndToEndAndEdgeCases(unittest.TestCase):

    def setUp(self):
        self.detector = PhishingDetector()
        self.samples_dir = Path(__file__).parent.parent / "samples"

    def test_empty_input_handling(self):
        """Ensures analyzer handles completely empty input without crashing."""
        email_data = EmailParser.parse_manual_input("", "", "", "", "")
        result = self.detector.analyze(email_data)
        assessment = RiskScorer.calculate(result)
        mitre = MitreMapper.map_indicators(result.indicators)
        actions = MitreMapper.get_recommended_actions(assessment.score, result.indicators, mitre)
        
        txt_report = IncidentReportGenerator.generate_text_report(email_data, result, assessment, mitre, actions)
        json_report = IncidentReportGenerator.generate_json_report(email_data, result, assessment, mitre, actions)

        self.assertEqual(assessment.score, 0)
        self.assertEqual(assessment.severity, "LOW")
        self.assertEqual(len(result.indicators), 0)
        self.assertIn("PHISHGUARD SOC INCIDENT TRIAGE REPORT", txt_report)
        self.assertIn('"score": 0', json_report)

    def test_malformed_input_handling(self):
        """Ensures analyzer handles malformed headers, special chars, and broken formatting."""
        malformed_raw = ":::###@@@\n\n<<NotAnEmail>>\nFrom: ???\nSubject: %%%$$$^^^\n\nRandom text with broken url http://:80 and invalid chars \x00\xff"
        email_data = EmailParser.parse_raw_email(malformed_raw)
        result = self.detector.analyze(email_data)
        assessment = RiskScorer.calculate(result)
        
        self.assertIsInstance(assessment.score, int)
        self.assertTrue(0 <= assessment.score <= 100)

    def test_false_positive_benign_business_scenario(self):
        """Tests that a standard routine business email does not trigger high false-positive scores."""
        benign_body = """
        Hi Team,
        Here are the meeting minutes from our Tuesday sprint retrospective.
        Please review the project roadmap on our internal documentation page:
        https://wiki.company.internal/projects/sprint-34
        
        Let me know if you have any questions before our sync tomorrow at 10 AM.
        
        Best,
        Engineering Lead
        """
        email_data = EmailParser.parse_manual_input(
            sender='"Engineering Lead" <lead@company.internal>',
            recipient="team@company.internal",
            subject="Sprint 34 Retrospective Notes",
            body=benign_body
        )
        result = self.detector.analyze(email_data)
        assessment = RiskScorer.calculate(result)

        # Score should be Low Risk (<= 20)
        self.assertLessEqual(assessment.score, 20)
        self.assertEqual(assessment.severity, "LOW")

    def test_sample_legitimate_email(self):
        """Tests samples/legitimate.txt against expected Low risk threshold."""
        sample_path = self.samples_dir / "legitimate.txt"
        self.assertTrue(sample_path.exists(), "legitimate.txt sample must exist")
        
        content = sample_path.read_text(encoding="utf-8")
        email_data = EmailParser.parse_raw_email(content)
        result = self.detector.analyze(email_data)
        assessment = RiskScorer.calculate(result)

        self.assertLessEqual(assessment.score, 20)
        self.assertEqual(assessment.severity, "LOW")

    def test_sample_phishing_email(self):
        """Tests samples/phishing.txt against expected High/Critical risk threshold."""
        sample_path = self.samples_dir / "phishing.txt"
        self.assertTrue(sample_path.exists(), "phishing.txt sample must exist")
        
        content = sample_path.read_text(encoding="utf-8")
        email_data = EmailParser.parse_raw_email(content)
        result = self.detector.analyze(email_data)
        assessment = RiskScorer.calculate(result)
        mitre = MitreMapper.map_indicators(result.indicators)

        self.assertGreaterEqual(assessment.score, 75)
        self.assertEqual(assessment.severity, "CRITICAL")
        tech_ids = {t.id for t in mitre}
        self.assertIn("T1566", tech_ids)

    def test_sample_suspicious_reset_email(self):
        """Tests samples/suspicious_reset.txt against expected suspicious threshold."""
        sample_path = self.samples_dir / "suspicious_reset.txt"
        self.assertTrue(sample_path.exists(), "suspicious_reset.txt sample must exist")
        
        content = sample_path.read_text(encoding="utf-8")
        email_data = EmailParser.parse_raw_email(content)
        result = self.detector.analyze(email_data)
        assessment = RiskScorer.calculate(result)

        self.assertGreater(assessment.score, 50)
        self.assertIn(assessment.severity, ["HIGH", "CRITICAL"])


if __name__ == "__main__":
    unittest.main()
