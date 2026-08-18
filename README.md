# PhishGuard

**Phishing Email Analyzer & SOC Incident Triage Platform**

Live Demo: (https://phishguard-by-soham.streamlit.app/)  
GitHub: https://github.com/CdrSoham/PhishGuard

---

## Overview

**PhishGuard** is a lightweight, defensive Security Operations Center (SOC) phishing email analysis tool. It enables security analysts, incident responders, and learners to inspect email headers and content, evaluate multi-vector threat indicators, calculate a transparent 0–100 risk score, map detections to the **MITRE ATT&CK** framework, and generate actionable incident response reports.

The application runs **100% locally** without requiring external APIs, paid threat intelligence feeds, or database infrastructure.

---

## Problem Statement

Phishing is the primary initial access vector (**MITRE ATT&CK T1566**) for enterprise compromises, credential theft, and ransomware deployment. In a modern SOC, Tier-1 analysts process dozens of user-reported emails daily.

Many enterprise email security solutions operate as black-box filters, making it difficult for junior analysts and students to understand *why* an email was flagged. PhishGuard solves this by providing **deterministic, explainable threat attribution** where every risk point is tied directly to observable technical evidence.

---

## Objectives

- **Defensive Threat Triage**: Provide a safe, local environment to inspect suspicious emails without live web requests or malware execution.
- **Explainable Risk Scoring**: Calculate an auditable, additive score (0–100) with clear indicator breakdowns.
- **MITRE ATT&CK Correlation**: Map every flagged indicator to standardized adversary tactics and techniques.
- **Incident Response Readiness**: Automatically generate standardized incident triage reports in plain text (`.txt`) and structured JSON (`.json`).
- **Educational & Portfolio Value**: Demonstrate core SOC skills including IOC extraction, regex rule-writing, header analysis, and triage workflows.

---

## Features

- **Dual Input Modes**: Analyze structured input fields (Sender, Recipient, Subject, Body, Headers) or raw RFC-822 / `.eml` email text.
- **Header Authentication Analysis**: Inspect SPF, DKIM, and DMARC verdicts from `Authentication-Results` and `Received-SPF` headers.
- **Lookalike & Typosquatting Detection**: Identify character substitutions (homoglyphs), brand keyword injection, and suspicious TLDs.
- **Display Name Spoofing Detection**: Flag discrepancies between sender display names and actual envelope domains.
- **URL & Link Intelligence**: Detect plain HTTP, direct IP addresses, URL shorteners, deceptive brand subdomains, and credential-harvesting paths.
- **Social Engineering & Urgency Scanners**: Identify artificial urgency, account suspension threats, legal coercion, and prize lures.
- **Credential Harvesting Detection**: Flag requests for passwords, MFA/OTP tokens, payment cards, CVVs, PINs, and SSNs.
- **Dangerous Attachment Inspection**: Detect script payloads, double extensions (`.pdf.exe`), and macro-enabled Office files (`.docm`, `.xlsm`).
- **SOC Analyst Playbook**: Provide immediate containment and remediation guidance.
- **Report Export**: Download full triage reports in TXT or JSON format.

---

## Architecture

```
User Email (Raw / Structured)
    ↓
Email Parser (RFC-822 & MIME Extraction)
    ↓
Indicator Extraction (Domains, URLs, Attachments, Headers)
    ↓
Detection Engine (Heuristic & Signature Rules)
    ↓
Risk Scoring (0–100 Bounded Calculation)
    ↓
MITRE ATT&CK Mapping (T1566, T1598, T1036, T1059, T1204)
    ↓
SOC Alert & Dashboard
    ↓
Incident Report (TXT / JSON Export)
```

```mermaid
flowchart TD
    A[User Email Input] --> B[Email Parser & URL Refanger]
    
    subgraph Engine [Detection Engine]
        B --> C1[Sender & Domain Typosquatting]
        B --> C2[URL & IP Host Analysis]
        B --> C3[Urgency & Coercion Heuristics]
        B --> C4[Credential & OTP Harvesting]
        B --> C5[Attachment & Macro Detection]
        B --> C6[SPF / DKIM / DMARC Header Verification]
    end
    
    C1 & C2 & C3 & C4 & C5 & C6 --> D[Risk Scoring Engine 0-100]
    D --> E[MITRE ATT&CK Correlation]
    E --> F[SOC Dashboard]
    F --> G1[Threat Severity Badge]
    F --> G2[Indicator Breakdown Table]
    F --> G3[Containment Playbook]
    F --> G4[Downloadable TXT & JSON Reports]
```

---

## Detection Methodology

PhishGuard analyzes email components across six security categories:

1. **Sender & Domain Analysis**:
   - Compares domain labels against known target brands using homoglyph substitution mappings (`0` $\rightarrow$ `o`, `1` $\rightarrow$ `l`, `rn` $\rightarrow$ `m`).
   - Computes string similarity ratios (`SequenceMatcher`) to identify typosquatted variations.
   - Flags high-abuse TLDs (`.xyz`, `.top`, `.click`, `.buzz`, `.monster`, etc.).
   - Identifies display name brand impersonation against unrelated sender domains.

2. **URL & Link Analysis**:
   - Detects raw IP address hostnames (e.g., `http://192.168.1.45/login`) using Python's standard `ipaddress` module.
   - Identifies known URL shortener hostnames (`bit.ly`, `tinyurl.com`, `t.co`, `cutt.ly`, etc.).
   - Flags deceptive subdomains where target brand names precede an unrelated apex domain.
   - Inspects URL query paths for sensitive authentication keywords (`/login`, `/verify`, `/account-update`).

3. **Social Engineering Heuristics**:
   - Scans text for artificial urgency phrases (`"within 24 hours"`, `"immediate action required"`).
   - Flags fear-inducing language (`"account suspended"`, `"legal action"`, `"arrest warrant"`).
   - Detects financial and prize lures (`"lottery winner"`, `"claim reward"`, `"unauthorized invoice"`).

4. **Credential Harvesting Scanners**:
   - Identifies explicit requests for passwords, passcodes, PIN numbers, and OTP / 2FA tokens.
   - Flags solicitations for payment cards, CVV/CVC numbers, and Social Security Numbers.

5. **Attachment Analysis**:
   - Detects dangerous standalone executables and scripts (`.exe`, `.scr`, `.bat`, `.cmd`, `.js`, `.vbs`, `.ps1`, `.hta`, `.iso`).
   - Identifies double-extension masking (e.g., `Invoice.pdf.exe`).
   - Flags macro-enabled Microsoft Office document extensions (`.docm`, `.xlsm`, `.pptm`).

6. **Email Authentication**:
   - Evaluates SPF, DKIM, and DMARC status from email headers (`FAIL`, `SOFTFAIL`, `NONE`).

---

## Risk Scoring

The risk score is calculated using an additive weighted model bounded strictly between **0 and 100**:

| Score Range | Severity Tier | Color | SOC Interpretation |
|:---:|:---:|:---:|:---|
| **0 – 20** | **LOW** | 🟢 Green | Benign email. No significant phishing indicators detected. |
| **21 – 50** | **MEDIUM** | 🟡 Yellow | Suspicious characteristics present. Analyst manual review recommended. |
| **51 – 75** | **HIGH** | 🟠 Orange | High probability of phishing. Immediate quarantine advised. |
| **76 – 100** | **CRITICAL** | 🔴 Red | Severe phishing threat. Containment and domain block required. |

---

## MITRE ATT&CK Mapping

Detected indicators are correlated with the **MITRE ATT&CK Enterprise Matrix**:

| Technique ID | Technique Name | Tactic | Description |
|:---|:---|:---|:---|
| **T1566** | Phishing | Initial Access | Adversaries send phishing messages to gain access. |
| **T1566.001** | Spearphishing Attachment | Initial Access | Malicious file attachment used to execute payload. |
| **T1566.002** | Spearphishing Link | Initial Access | Malicious link directing to credential harvest or exploit site. |
| **T1598** | Phishing for Information | Reconnaissance | Targeted message soliciting credentials or intel. |
| **T1598.002** | Spearphishing Link for Information | Reconnaissance | Link leading to credential-harvesting landing page. |
| **T1036.005** | Masquerading: Match Legitimate Name | Defense Evasion | Domain/name typosquatting and homoglyphs. |
| **T1059** | Command & Scripting Interpreter | Execution | Script/macro attachments (`.ps1`, `.vbs`, `.docm`). |
| **T1204** | User Execution | Execution | Relying on the user to click a link or open a file. |

---

## Technologies Used

- **Language**: Python 3.10+
- **Frontend / Dashboard**: Streamlit
- **Parsing & Heuristics**: Python Standard Library (`email`, `re`, `urllib.parse`, `difflib`, `ipaddress`, `json`, `datetime`)
- **Testing**: Python Standard Library (`unittest`)

---

## Project Structure

```
PhishGuard/
│
├── app.py                   # Streamlit SOC Analyst Web Interface
├── analyzer/
│   ├── __init__.py          # Package exports
│   ├── detector.py          # Heuristic phishing detection engine
│   ├── email_parser.py      # RFC-822 & structured email parser
│   ├── risk_score.py        # Transparent 0-100 risk scoring calculator
│   ├── mitre.py             # MITRE ATT&CK mapper & response playbooks
│   └── report.py            # Plain text & JSON incident report generator
│
├── samples/
│   ├── legitimate.txt       # Authentic GitHub billing receipt sample
│   ├── phishing.txt         # Critical PayPal phishing email with IP link & attachment
│   └── suspicious_reset.txt # Microsoft 365 password reset lure sample
│
├── tests/
│   ├── __init__.py
│   ├── test_detector.py     # Unit tests for detection heuristics
│   ├── test_email_parser.py # Unit tests for header and body parsing
│   ├── test_end_to_end.py   # End-to-end edge-case & sample tests
│   └── test_risk_score.py   # Unit tests for scoring bounds and tiers
│
├── screenshots/
│   └── README.md            # Guidance for adding UI screenshots
│
├── requirements.txt         # Dependencies (streamlit)
├── README.md                # Project documentation
├── INTERVIEW_NOTES.md       # Interview preparation guide
└── .gitignore               # Standard Git ignore file
```

---

## Installation

### Prerequisites
- Python 3.10 or higher
- Git

### Steps
```bash
# 1. Clone repository
git clone https://github.com/CdrSoham/PhishGuard.git
cd PhishGuard

# 2. Create virtual environment
python -m venv .venv

# 3. Activate virtual environment
# Windows:
.\.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# 4. Install dependencies
pip install -r requirements.txt
```

---

## Running Locally

### Start Web Application
```bash
streamlit run app.py
```
Open **`http://localhost:8501`** in your browser.

### Run Automated Unit Tests
```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

---

## Example Analysis

### Sample 1: Legitimate Email (`samples/legitimate.txt`)
- **From**: `"GitHub Billing Team" <support@github.com>`
- **Risk Score**: `0 / 100` (LOW RISK 🟢)
- **Verdict**: SPF/DKIM/DMARC Pass. Links point to genuine `github.com` infrastructure.

### Sample 2: Obvious Phishing (`samples/phishing.txt`)
- **From**: `"PayPal Account Security" <alert-support@paypa1-security.xyz>`
- **Risk Score**: `100 / 100` (CRITICAL RISK 🔴)
- **Indicators**: Homoglyph domain (`paypa1`), `.xyz` TLD, IP URL (`http://192.168.1.45/login`), double-extension executable attachment (`.pdf.exe`), OTP/password harvesting, SPF/DKIM/DMARC fail.

### Sample 3: Suspicious Reset (`samples/suspicious_reset.txt`)
- **From**: `"Microsoft 365 Security" <admin-notify@cloud-auth-notice.click>`
- **Risk Score**: `100 / 100` (CRITICAL RISK 🔴)
- **Indicators**: Display name brand mismatch, `bit.ly` URL shortener, password reset lure, DMARC fail.

---

## Screenshots

Screenshots of the application can be added to the `screenshots/` directory:
- `screenshots/dashboard_critical.png` — SOC Analysis Dashboard
- `screenshots/mitre_mapping.png` — MITRE ATT&CK Mapping
- `screenshots/incident_report.png` — Incident Report Export

---

## Limitations

- **Heuristic Rule-Based Scope**: Detection relies on deterministic patterns. Obfuscation techniques such as image-only phishing without text may not trigger text-based rules.
- **Offline Analysis**: The tool does not perform live DNS lookups, domain age queries (WHOIS), or URL sandbox detonation to preserve user privacy and prevent external traffic.

---

## Future Improvements

- **Machine Learning Layer**: Add NLP-based semantic text classification (e.g., fine-tuned transformer model) to supplement regex rules.
- **Optical Character Recognition (OCR)**: Extract text from embedded images to detect image-only phishing.
- **Threat Intel Feeds**: Optional API integrations (e.g., VirusTotal, URLScan.io) for analysts who wish to query live external reputation databases.

---

## Security Disclaimer

PhishGuard is designed solely for **defensive cybersecurity analysis, threat education, and SOC incident triage**. It does not perform active network attacks, web scraping, email delivery, or malware execution.

---

## Author

Created as a defensive cybersecurity and SOC analyst portfolio project.
