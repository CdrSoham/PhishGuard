"""
Incident Report Generator Module for PhishGuard
Generates exportable SOC Incident Reports in plain text (for ticketing/markdown)
and structured JSON format (for SIEM/SOAR ingestion).
"""

from datetime import datetime, timezone
import json
from typing import Any, Dict, List

from .email_parser import ParsedEmail
from .detector import DetectionResult
from .risk_score import RiskAssessment
from .mitre import MitreTechnique


class IncidentReportGenerator:
    """
    Constructs standardized cybersecurity incident triage reports.
    """

    @classmethod
    def generate_json_report(
        cls,
        parsed_email: ParsedEmail,
        detection_result: DetectionResult,
        risk_assessment: RiskAssessment,
        mitre_techniques: List[MitreTechnique],
        recommended_actions: List[str]
    ) -> str:
        """
        Generates a formatted JSON string for SIEM/SOAR export.
        """
        report_data: Dict[str, Any] = {
            "metadata": {
                "tool": "PhishGuard - Phishing Email Analyzer",
                "version": "1.0.0",
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "report_type": "SOC_PHISHING_INCIDENT_ANALYSIS"
            },
            "email_details": {
                "sender": parsed_email.sender,
                "sender_display_name": parsed_email.sender_display_name,
                "sender_email": parsed_email.sender_email,
                "sender_domain": parsed_email.sender_domain,
                "recipient": parsed_email.recipient,
                "subject": parsed_email.subject,
                "extracted_urls": parsed_email.urls,
                "extracted_attachments": parsed_email.attachments,
                "authentication_verdicts": parsed_email.auth_headers
            },
            "risk_assessment": {
                "score": risk_assessment.score,
                "max_score": 100,
                "severity": risk_assessment.severity,
                "summary": risk_assessment.summary,
                "category_scores": risk_assessment.category_scores,
                "total_indicators_flagged": risk_assessment.indicator_count
            },
            "detected_indicators": risk_assessment.breakdown,
            "url_analysis": detection_result.suspicious_urls,
            "mitre_attack_mappings": [
                {
                    "technique_id": t.id,
                    "name": t.name,
                    "tactic": t.tactic,
                    "description": t.description,
                    "reference_url": t.url,
                    "triggered_by": t.triggered_by
                }
                for t in mitre_techniques
            ],
            "soc_recommended_actions": recommended_actions
        }

        return json.dumps(report_data, indent=2)

    @classmethod
    def generate_text_report(
        cls,
        parsed_email: ParsedEmail,
        detection_result: DetectionResult,
        risk_assessment: RiskAssessment,
        mitre_techniques: List[MitreTechnique],
        recommended_actions: List[str]
    ) -> str:
        """
        Generates a human-readable SOC Analyst plain text summary report.
        """
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        lines = [
            "================================================================================",
            "                     PHISHGUARD SOC INCIDENT TRIAGE REPORT                      ",
            "================================================================================",
            f"Generated At       : {now_str}",
            f"Tool               : PhishGuard Analyzer v1.0 (Defensive Cybersecurity)",
            "--------------------------------------------------------------------------------",
            "1. INCIDENT OVERVIEW & EXECUTIVE SUMMARY",
            "--------------------------------------------------------------------------------",
            f"Risk Score         : {risk_assessment.score} / 100",
            f"Threat Severity    : {risk_assessment.severity}",
            f"Summary            : {risk_assessment.summary}",
            f"Indicators Flagged : {risk_assessment.indicator_count}",
            "",
            "--------------------------------------------------------------------------------",
            "2. EMAIL METADATA",
            "--------------------------------------------------------------------------------",
            f"From Header        : {parsed_email.sender or '[Not Provided]'}",
            f"Display Name       : {parsed_email.sender_display_name or '[None]'}",
            f"Sender Email       : {parsed_email.sender_email or '[None]'}",
            f"Sender Domain      : {parsed_email.sender_domain or '[None]'}",
            f"To Header          : {parsed_email.recipient or '[Not Provided]'}",
            f"Subject            : {parsed_email.subject or '[Not Provided]'}",
            f"SPF Verdict        : {parsed_email.auth_headers.get('spf', 'Not Found')}",
            f"DKIM Verdict       : {parsed_email.auth_headers.get('dkim', 'Not Found')}",
            f"DMARC Verdict      : {parsed_email.auth_headers.get('dmarc', 'Not Found')}",
            "",
            "--------------------------------------------------------------------------------",
            "3. DETECTED THREAT INDICATORS",
            "--------------------------------------------------------------------------------"
        ]

        if not risk_assessment.breakdown:
            lines.append("  [+] No threat indicators detected.")
        else:
            for idx, item in enumerate(risk_assessment.breakdown, 1):
                lines.append(f"  [{idx}] {item['title']} (Score Contribution: +{item['points']} pts | Severity: {item['severity']})")
                lines.append(f"      Category   : {item['category']}")
                lines.append(f"      Description: {item['description']}")
                if item.get('evidence'):
                    lines.append(f"      Evidence   : {item['evidence']}")
                lines.append("")

        lines.extend([
            "--------------------------------------------------------------------------------",
            "4. URL & LINK INTELLIGENCE",
            "--------------------------------------------------------------------------------"
        ])
        if not detection_result.suspicious_urls:
            lines.append("  [+] No URLs extracted from email.")
        else:
            for idx, u in enumerate(detection_result.suspicious_urls, 1):
                lines.append(f"  [{idx}] URL   : {u['url']}")
                lines.append(f"      Host  : {u['hostname']}")
                lines.append(f"      Flags : {u['flags']}")

        lines.extend([
            "",
            "--------------------------------------------------------------------------------",
            "5. ATTACHMENTS DETECTED",
            "--------------------------------------------------------------------------------"
        ])
        if not detection_result.detected_attachments:
            lines.append("  [+] No attachments detected in email content or headers.")
        else:
            for idx, att in enumerate(detection_result.detected_attachments, 1):
                lines.append(f"  [{idx}] Filename: {att}")

        lines.extend([
            "",
            "--------------------------------------------------------------------------------",
            "6. MITRE ATT&CK MAPPINGS",
            "--------------------------------------------------------------------------------"
        ])
        if not mitre_techniques:
            lines.append("  [+] No MITRE ATT&CK techniques correlated.")
        else:
            for t in mitre_techniques:
                lines.append(f"  [>] {t.id} - {t.name} (Tactic: {t.tactic})")
                lines.append(f"      Description : {t.description}")
                lines.append(f"      Reference   : {t.url}")
                lines.append(f"      Triggered By: {', '.join(t.triggered_by)}")
                lines.append("")

        lines.extend([
            "--------------------------------------------------------------------------------",
            "7. SOC ANALYST RECOMMENDED ACTIONS & PLAYBOOK",
            "--------------------------------------------------------------------------------"
        ])
        for act in recommended_actions:
            # Clean markdown bold asterisks for plain text
            clean_act = act.replace("**", "")
            lines.append(f"  {clean_act}")

        lines.extend([
            "",
            "================================================================================",
            "                        END OF PHISHGUARD INCIDENT REPORT                       ",
            "================================================================================"
        ])

        return "\n".join(lines)
