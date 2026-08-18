# PhishGuard — Cybersecurity & SOC Analyst Interview Preparation Guide

This guide is designed to help you explain the **PhishGuard** project clearly and technically in a cybersecurity or SOC Tier-1/Tier-2 analyst interview.

---

## 🎯 "Tell Me About Your Project" (Elevator Pitch)

> *"I built **PhishGuard**, a lightweight, defensive SOC-style phishing email analysis workstation in Python and Streamlit. The tool solves the problem of 'black-box' email filters by providing transparent, evidence-based threat triage.  
> 
> A user can paste raw email headers or body text, and PhishGuard's heuristic engine inspects six primary threat vectors: sender lookalike domains and homoglyphs, suspicious URL structures, social engineering urgency language, credential/OTP harvesting requests, dangerous attachment extensions, and SPF/DKIM/DMARC authentication failures.  
> 
> It calculates a cumulative 0–100 risk score, correlates every indicator with the **MITRE ATT&CK framework** (such as T1566 for Phishing and T1598 for Phishing for Information), provides actionable containment steps, and exports standardized plain text and JSON incident reports ready for SIEM or ticketing systems. The entire tool runs 100% locally with zero external API dependencies."*

---

## 📚 Technical Interview Q&A

### 1. What problem does PhishGuard solve?
Phishing remains the #1 initial access attack vector for data breaches, ransomware, and credential compromise. While enterprise Secure Email Gateways (SEGs) filter incoming mail, Tier-1 SOC analysts frequently need to triage user-reported suspicious emails. Many automated tools output binary 'Clean/Malicious' labels without explaining the underlying reasons. PhishGuard provides explainable, evidence-based triage where every indicator contributes transparently to the overall risk assessment.

### 2. Why did I build it?
To gain hands-on defensive security engineering experience in email header analysis, regex rule-writing, indicator of compromise (IOC) extraction, risk scoring mathematics, and mapping real-world threats to the MITRE ATT&CK taxonomy.

### 3. How does the application work?
The application follows a linear pipeline:
1. **Ingestion**: Accepts structured inputs or raw RFC-822 email text via Streamlit.
2. **Parsing**: Uses Python's standard `email` module to extract MIME parts, sender envelope details, display names, URLs, attachments, and authentication headers (`Authentication-Results`, `Received-SPF`).
3. **Detection**: Runs deterministic heuristic checks across 6 security categories.
4. **Scoring**: Computes an additive risk score bounded strictly between 0 and 100.
5. **Correlation**: Maps detected indicators to MITRE ATT&CK techniques.
6. **Reporting**: Generates SOC incident triage reports in `.txt` and `.json` formats.

### 4. How does phishing detection work?
PhishGuard uses a multi-layered heuristic approach:
- **Sender/Domain**: Homoglyph mapping (e.g., `paypa1`), string similarity against target brands (`difflib.SequenceMatcher`), brand keyword injection (`paypal-security-update.xyz`), high-abuse TLDs (`.xyz`, `.top`, `.click`), and display name brand spoofing.
- **Social Engineering**: Regex patterns matching urgency deadlines, account suspension threats, fabricated security alerts, and financial/reward lures.
- **Credential Harvesting**: Regex patterns targeting explicit solicitations for passwords, OTP/MFA tokens, payment card details, and SSNs.
- **Attachments**: Extension analysis for dangerous executables, script interpreters (`.bat`, `.vbs`, `.ps1`), double extensions (`.pdf.exe`), and macro-enabled Office files (`.docm`, `.xlsm`).
- **Authentication**: Extraction of SPF, DKIM, and DMARC verdicts from email headers.

### 5. How are URLs analyzed?
PhishGuard performs static structural analysis without making live HTTP requests:
1. **Scheme**: Flags plain `http://` in authentication or corporate contexts.
2. **Host Type**: Uses Python's `ipaddress` module to flag direct IP address hostnames (e.g., `http://192.168.1.45/login`), which bypass domain registration checks.
3. **Shortener Obfuscation**: Matches hostnames against a curated list of URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `cutt.ly`).
4. **Deceptive Subdomains**: Inspects nested subdomains where a brand name is placed in the subdomain while the apex domain belongs to an unrelated third party (`paypal.com.verify.attacker.com`).
5. **Path Keywords**: Matches sensitive authentication terms (`/login`, `/verify`, `/account-update`, `/wp-admin`) in URL paths.

### 6. How does risk scoring work?
The scoring model is additive and bounded between 0 and 100:
- Each detection rule contributes a specific weight based on severity (e.g., Homoglyph Domain: +25 pts, Raw IP URL: +25 pts, Credential Request: +25 pts, SPF Fail: +18 pts, Urgency Phrase: +10 pts).
- The total score is clamped between 0 and 100:
  - **0 – 20: LOW RISK** (Benign / Informational)
  - **21 – 50: MEDIUM RISK** (Suspicious / Manual Review)
  - **51 – 75: HIGH RISK** (Likely Phishing / Quarantine)
  - **76 – 100: CRITICAL RISK** (Active Threat / Immediate Containment)
- This prevents single low-confidence indicators from causing false alarms while ensuring multi-vector attacks quickly reach High or Critical severity.

### 7. Why use rule-based detection?
1. **Explainability**: Every alert includes exact string matches or header evidence that an analyst can audit.
2. **Performance**: Runs in milliseconds locally with zero cold-start delay or GPU overhead.
3. **No Training Data Dependency**: Does not require massive labeled datasets to operate.
4. **Direct SOC Relevance**: Standardizes patterns similar to YARA, Snort, and Sigma rules used in production SOC environments.

### 8. What are the limitations of rule-based detection?
- **Evasion via Obfuscation**: Attackers can use zero-width spaces, character encoding tricks, or newly emerging homoglyphs.
- **Image-Only Phishing**: Emails where all text is embedded in an image bypass text-based regex.
- **Maintenance**: Static lists of TLDs, brands, and shorteners require periodic updates.

### 9. What is MITRE ATT&CK?
The MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) framework is a globally accessible, curated knowledge base of adversary behaviors based on real-world observations. It provides a common taxonomy for security teams to describe threats and evaluate defensive posture.

### 10. Why is T1566 relevant?
**T1566 (Phishing)** is the primary Initial Access technique adversaries use to establish their initial foothold inside an organization's perimeter.

### 11. What is T1566.001?
**T1566.001 (Spearphishing Attachment)**: Sub-technique where adversaries attach a weaponized file (executable, script, or macro-enabled document) to an email to achieve code execution when opened.

### 12. What is T1566.002?
**T1566.002 (Spearphishing Link)**: Sub-technique where adversaries embed a link in an email directing the victim to an attacker-controlled website for credential harvesting or drive-by payload downloads.

### 13. How could this fit into a real SOC?
In an enterprise SOC:
1. **User Reporting**: An employee clicks 'Report Phishing' in Outlook or Gmail.
2. **SOAR Ingestion**: The SOAR platform (Splunk SOAR, Cortex XSOAR, Swimlane) forwards the `.eml` payload to PhishGuard's engine.
3. **Automated Triage**: If the score is $\ge 75$, the SOAR triggers automated quarantine across all enterprise mailboxes and pushes the IOCs (domains, URLs) to perimeter firewall/DNS blocklists.
4. **Ticket Enrichment**: PhishGuard's JSON report is attached to the SOC ticketing system (ServiceNow / Jira) for Tier-1 analyst verification.

### 14. How could a SIEM integrate with this?
PhishGuard exports standardized JSON incident reports containing structured fields (`timestamp_utc`, `risk_score`, `severity`, `mitre_attack_mappings`, `detected_indicators`, `extracted_urls`). A SIEM (Splunk, Microsoft Sentinel, Elastic Security) can ingest these logs via HTTP Event Collector (HEC) or syslog for dashboarding, trend analysis, and correlation with endpoint telemetry.

### 15. How could machine learning improve it?
- **NLP / Transformers**: Models like BERT or RoBERTa can evaluate semantic intent and conversational context rather than relying solely on exact keyword patterns.
- **Computer Vision (OCR)**: Optical Character Recognition can extract text rendered inside images to catch image-only phishing.
- **Domain Age & Passive DNS**: ML models combining WHOIS registration age and passive DNS features can flag newly registered domains (NRDs).

### 16. How would a SOC analyst investigate a detected phishing email?
1. **Header Analysis**: Check SPF, DKIM, DMARC, Return-Path, and Received headers to verify sending infrastructure.
2. **URL Inspection**: Defang URLs, check domain age (WHOIS), and look up reputation on VirusTotal/URLScan.
3. **Attachment Sandbox**: Compute SHA-256 file hash and detonate in an isolated sandbox (Any.Run, Hybrid Analysis) to observe process trees and network callbacks.
4. **User Impact Assessment**: Search mail flow logs to identify all recipients of the message and check proxy/EDR telemetry to see if any user clicked the link or executed the attachment.
5. **Containment**: Quarantine the email from all inboxes, block sender and domains on email gateway and firewall, and reset credentials for impacted users.

### 17. What false positives can occur?
- Legitimate marketing newsletters with urgent discount deadlines.
- Authentic automated password reset notifications requested by users.
- Third-party billing systems with different domain names.  
*Mitigation*: PhishGuard requires multiple compounding indicators to reach High/Critical severity and verifies authentication headers (SPF/DKIM/DMARC) before penalizing.

### 18. What would I improve in version 2?
- Add an optional sandbox / VirusTotal API enrichment toggle.
- Add an embedded OCR engine (`pytesseract`) for image attachment scanning.
- Integrate a local transformer model (DistilBERT) for semantic text classification.
- Add a direct `.eml` / `.msg` file upload widget in the Streamlit UI.
