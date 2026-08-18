"""
MITRE ATT&CK Mapping Module for PhishGuard
Correlates detected phishing indicators with Enterprise MITRE ATT&CK tactics and techniques.
Provides actionable SOC response playbooks tailored to identified techniques.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set
from .detector import DetectionResult, Indicator


@dataclass
class MitreTechnique:
    """MITRE ATT&CK Technique metadata and context."""
    id: str
    name: str
    tactic: str  # e.g., "Initial Access", "Reconnaissance", "Execution", "Defense Evasion"
    description: str
    url: str
    triggered_by: List[str] = field(default_factory=list)


class MitreMapper:
    """
    Maps detected indicators to MITRE ATT&CK framework techniques
    and generates tailored SOC analyst recommended response actions.
    """

    TECHNIQUE_DATABASE = {
        "T1566": MitreTechnique(
            id="T1566",
            name="Phishing",
            tactic="Initial Access",
            description="Adversaries send phishing messages to gain access to victim systems via social engineering.",
            url="https://attack.mitre.org/techniques/T1566/"
        ),
        "T1566.001": MitreTechnique(
            id="T1566.001",
            name="Spearphishing Attachment",
            tactic="Initial Access",
            description="Adversaries send spearphishing emails with a malicious file attachment to execute code.",
            url="https://attack.mitre.org/techniques/T1566/001/"
        ),
        "T1566.002": MitreTechnique(
            id="T1566.002",
            name="Spearphishing Link",
            tactic="Initial Access",
            description="Adversaries send spearphishing emails with a malicious link directing users to attacker-controlled infrastructure.",
            url="https://attack.mitre.org/techniques/T1566/002/"
        ),
        "T1598": MitreTechnique(
            id="T1598",
            name="Phishing for Information",
            tactic="Reconnaissance",
            description="Adversaries send targeted emails to solicit sensitive data, credentials, or organizational intel.",
            url="https://attack.mitre.org/techniques/T1598/"
        ),
        "T1598.002": MitreTechnique(
            id="T1598.002",
            name="Spearphishing Link for Information",
            tactic="Reconnaissance",
            description="Adversaries send links to credential harvesting landing pages or deceptive login portals.",
            url="https://attack.mitre.org/techniques/T1598/002/"
        ),
        "T1036.005": MitreTechnique(
            id="T1036.005",
            name="Masquerading: Match Legitimate Name or Location",
            tactic="Defense Evasion",
            description="Adversaries manipulate domain names, display names, and subdomains (typosquatting/homoglyphs) to mimic legitimate entities.",
            url="https://attack.mitre.org/techniques/T1036/005/"
        ),
        "T1059": MitreTechnique(
            id="T1059",
            name="Command and Scripting Interpreter",
            tactic="Execution",
            description="Adversaries abuse scripting languages (PowerShell, VBScript, Batch, Macros) to execute arbitrary commands.",
            url="https://attack.mitre.org/techniques/T1059/"
        ),
        "T1204.001": MitreTechnique(
            id="T1204.001",
            name="User Execution: Malicious Link",
            tactic="Execution",
            description="Adversaries rely on the victim clicking a malicious link in an email to trigger further exploitation.",
            url="https://attack.mitre.org/techniques/T1204/001/"
        ),
        "T1204.002": MitreTechnique(
            id="T1204.002",
            name="User Execution: Malicious File",
            tactic="Execution",
            description="Adversaries rely on the victim opening an attachment file to trigger execution or macro activation.",
            url="https://attack.mitre.org/techniques/T1204/002/"
        ),
    }

    @classmethod
    def map_indicators(cls, indicators: List[Indicator]) -> List[MitreTechnique]:
        """
        Maps a list of detected indicators to relevant MITRE ATT&CK techniques.
        """
        technique_triggers: Dict[str, List[str]] = {}

        for ind in indicators:
            ind_id = ind.id
            cat = ind.category

            # Rule mappings
            if "DOMAIN" in ind_id or "SENDER" in ind_id:
                technique_triggers.setdefault("T1036.005", []).append(ind.title)
                technique_triggers.setdefault("T1566", []).append(ind.title)

            if cat == "URLs & Links":
                technique_triggers.setdefault("T1566.002", []).append(ind.title)
                technique_triggers.setdefault("T1204.001", []).append(ind.title)
                if any(x in ind_id for x in ["KEYWORDS", "DECEPTIVE", "SHORTENER"]):
                    technique_triggers.setdefault("T1598.002", []).append(ind.title)

            if cat == "Credential Harvesting":
                technique_triggers.setdefault("T1598", []).append(ind.title)
                technique_triggers.setdefault("T1566", []).append(ind.title)

            if cat == "Social Engineering":
                technique_triggers.setdefault("T1566", []).append(ind.title)

            if cat == "Attachments":
                technique_triggers.setdefault("T1566.001", []).append(ind.title)
                technique_triggers.setdefault("T1204.002", []).append(ind.title)
                if any(x in ind_id for x in ["BAT", "PS1", "VBS", "JS", "MACRO", "EXE", "SCR", "HTA"]):
                    technique_triggers.setdefault("T1059", []).append(ind.title)

        # Build list of triggered MitreTechnique instances
        results = []
        for tech_id, triggers in technique_triggers.items():
            if tech_id in cls.TECHNIQUE_DATABASE:
                base = cls.TECHNIQUE_DATABASE[tech_id]
                results.append(MitreTechnique(
                    id=base.id,
                    name=base.name,
                    tactic=base.tactic,
                    description=base.description,
                    url=base.url,
                    triggered_by=list(set(triggers))
                ))

        # Sort by tactic logical flow: Initial Access -> Reconnaissance -> Defense Evasion -> Execution
        tactic_order = {"Initial Access": 1, "Reconnaissance": 2, "Defense Evasion": 3, "Execution": 4}
        results.sort(key=lambda t: tactic_order.get(t.tactic, 99))
        return results

    @classmethod
    def get_recommended_actions(cls, score: int, indicators: List[Indicator], techniques: List[MitreTechnique]) -> List[str]:
        """
        Generates standard SOC Tier-1 / Tier-2 incident response recommendations.
        """
        actions = []

        if score <= 20:
            actions.append("1. **Normal Processing**: Email demonstrates standard corporate characteristics and no major threat indicators.")
            actions.append("2. **Informational Monitoring**: No immediate quarantine or blocking required unless user reports suspicious follow-up.")
            return actions

        # Standard Baseline Actions for Suspicious / Malicious
        actions.append("1. **Do Not Interact**: Instruct user not to click any links, open attachments, or reply with credentials.")
        actions.append("2. **Quarantine Email**: Isolate message in email gateway (O365 Security / Google Admin / Proofpoint) to prevent enterprise propagation.")

        tech_ids = {t.id for t in techniques}

        if "T1566.002" in tech_ids or any(ind.category == "URLs & Links" for ind in indicators):
            actions.append("3. **Block Malicious URLs/Domains**: Add detected URLs and destination IPs to Web Proxy / DNS Sinkhole / EDR blocklists.")
            actions.append("4. **Proxy & Firewall Audit**: Check proxy logs to determine if other employees in the organization clicked the link within the last 24-48 hours.")

        if "T1566.001" in tech_ids or any(ind.category == "Attachments" for ind in indicators):
            actions.append("5. **Contain Attachment**: Submit attachment hash (SHA-256) to local sandbox / VirusTotal / EDR for telemetry analysis.")
            actions.append("6. **Endpoint Sweep**: Search EDR / SIEM logs for instances of the attachment filename or file hash executed on endpoints.")

        if "T1598" in tech_ids or any(ind.category == "Credential Harvesting" for ind in indicators):
            actions.append("7. **Credential Reset & MFA Verification**: If recipient entered credentials on destination portal, immediately trigger forced password reset and revoke active sessions.")

        if score >= 76:
            actions.append("8. **Threat Hunting**: Search mail flow logs for identical Subject line or Sender domain to identify other targeted mailboxes.")
            actions.append("9. **Incident Escalation**: Open a High/Critical SOC Incident ticket for Tier-2 / Tier-3 incident response follow-up.")

        return actions
