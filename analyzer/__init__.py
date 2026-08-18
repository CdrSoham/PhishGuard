"""
PhishGuard - Phishing Email Analyzer
Core analysis package for cybersecurity detection, risk scoring, and SOC reporting.
"""

from .email_parser import EmailParser, ParsedEmail
from .detector import PhishingDetector, DetectionResult, Indicator
from .risk_score import RiskScorer, RiskAssessment
from .mitre import MitreMapper, MitreTechnique
from .report import IncidentReportGenerator

__all__ = [
    "EmailParser",
    "ParsedEmail",
    "PhishingDetector",
    "DetectionResult",
    "Indicator",
    "RiskScorer",
    "RiskAssessment",
    "MitreMapper",
    "MitreTechnique",
    "IncidentReportGenerator",
]
