"""
Phishing Detection Engine for PhishGuard
Inspects parsed email attributes across multiple threat vectors:
- Sender & Lookalike Domain Analysis
- Suspicious URLs & Link Properties
- Social Engineering & Urgency Indicators
- Credential Harvesting Language
- Dangerous & Macro Attachment Types
- SPF / DKIM / DMARC Authentication Failures
"""

from dataclasses import dataclass, field
import difflib
import ipaddress
import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from .email_parser import ParsedEmail


@dataclass
class Indicator:
    """Individual security indicator detected in the email."""
    id: str
    category: str
    title: str
    description: str
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    score: int
    evidence: str = ""


@dataclass
class DetectionResult:
    """Consolidated detection results with all indicators found."""
    indicators: List[Indicator] = field(default_factory=list)
    detected_urls_count: int = 0
    suspicious_urls: List[Dict[str, str]] = field(default_factory=list)
    detected_attachments: List[str] = field(default_factory=list)
    categories_flagged: Set[str] = field(default_factory=set)

    def add_indicator(self, indicator: Indicator) -> None:
        self.indicators.append(indicator)
        self.categories_flagged.add(indicator.category)


class PhishingDetector:
    """
    Defensive phishing analysis engine that implements signature, heuristic,
    and rule-based checks on email components.
    """

    # Popular target brands frequently targeted by phishing campaigns
    TARGET_BRANDS = [
        "paypal", "microsoft", "google", "apple", "amazon",
        "netflix", "chase", "bankofamerica", "wellsfargo", "citibank",
        "linkedin", "facebook", "instagram", "dropbox", "docusign",
        "adobe", "fedex", "ups", "dhl", "coinbase", "binance"
    ]

    # Character substitutions used in lookalike / typosquat domains (leet-speak & homoglyphs)
    HOMOGLYPH_MAP = {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "8": "b",
        "rn": "m",
        "vv": "w",
        "cl": "d",
    }

    # High-risk / commonly abused Top-Level Domains (TLDs)
    SUSPICIOUS_TLDS = {
        "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "fit",
        "rest", "click", "live", "loan", "work", "icu", "monster",
        "cfd", "sbs", "surf", "casa", "bar", "skin", "quest", "link"
    }

    # Known URL Shortener services
    URL_SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
        "cutt.ly", "rb.gy", "shorte.st", "trib.al", "rebrand.ly",
        "soo.gd", "tiny.cc", "adf.ly", "bit.do"
    }

    # Suspicious keywords inside URL paths/parameters
    SUSPICIOUS_URL_KEYWORDS = [
        "login", "verify", "update", "banking", "secure", "account",
        "wp-admin", "signin", "confirm", "passcode", "wallet",
        "recover", "billing", "authenticate", "validation", "security-alert"
    ]

    # Dangerous attachment extensions
    DANGEROUS_EXTENSIONS = {
        ".exe": ("Executable binary file", 25, "CRITICAL"),
        ".scr": ("Screensaver executable payload", 25, "CRITICAL"),
        ".bat": ("Windows Batch script", 20, "HIGH"),
        ".cmd": ("Windows Command script", 20, "HIGH"),
        ".js": ("JavaScript standalone script", 20, "HIGH"),
        ".vbs": ("VBScript script payload", 20, "HIGH"),
        ".ps1": ("PowerShell script execution payload", 20, "HIGH"),
        ".hta": ("HTML Application executable", 25, "CRITICAL"),
        ".iso": ("Disk Image container (often bypassing Mark of the Web)", 20, "HIGH"),
        ".img": ("Disk Image container", 20, "HIGH"),
        ".vhd": ("Virtual Hard Disk container", 20, "HIGH"),
        ".jar": ("Java Executable archive", 15, "MEDIUM"),
        ".wsf": ("Windows Script File", 20, "HIGH"),
        ".pif": ("Program Information File shortcut", 25, "CRITICAL"),
    }

    # Macro-enabled Office files
    MACRO_EXTENSIONS = {
        ".docm": "Macro-enabled Microsoft Word Document",
        ".xlsm": "Macro-enabled Microsoft Excel Spreadsheet",
        ".pptm": "Macro-enabled Microsoft PowerPoint Presentation",
        ".dotm": "Macro-enabled Word Template",
        ".xltm": "Macro-enabled Excel Template",
    }

    # Social Engineering: Urgency & Coercion regex rules
    URGENCY_RULES = [
        (r'\b(immediate(?:ly)?|urgent(?:ly)?|within 24 hours|within 48 hours|right away|action required)\b',
         "Urgent Call to Action",
         "Creates artificial time pressure to induce rash user behavior.",
         10, "MEDIUM"),
        (r'\b(account (?:will be |has been )?(?:suspended|terminated|disabled|locked|closed|deactivated))\b',
         "Threat of Account Suspension",
         "Threatens immediate disruption to force credential input.",
         15, "HIGH"),
        (r'\b(unauthorized (?:access|activity|transaction|login|charges?)|security alert|suspicious sign-in)\b',
         "Fabricated Security Alert",
         "Falsely claims account compromise to trigger panic.",
         12, "MEDIUM"),
        (r'\b(legal action|arrest warrant|law enforcement|court notice|fined?|police department)\b',
         "Legal Coercion / Threat",
         "Uses intimidation and legal consequences to intimidate recipient.",
         20, "HIGH"),
        (r'\b(you (?:have )?won|lottery winner|claim your (?:reward|prize|gift card|bonus)|congratulations.*reward)\b',
         "Prize / Lottery / Reward Lure",
         "Lures recipient with promises of financial rewards or free items.",
         15, "MEDIUM"),
        (r'\b(payment failed|invoice overdue|unpaid bill|refund pending|wire transfer confirmation)\b',
         "Financial / Invoice Lure",
         "Fabricates financial obligations or pending refunds.",
         10, "MEDIUM"),
    ]

    # Credential Harvesting regex rules
    CREDENTIAL_RULES = [
        (r'\b(enter|provide|verify|confirm|update|submit)\s+(?:your\s+)?(password|passcode|secret key|login credentials?)\b',
         "Password Harvesting Request",
         "Explicitly requests user password or login credentials.",
         25, "CRITICAL"),
        (r'\b(otp|one-time (?:password|passcode)|2fa (?:token|code)|verification code|authenticator code)\b',
         "MFA / OTP Interception Request",
         "Attempts to solicit multi-factor authentication codes.",
         25, "CRITICAL"),
        (r'\b(credit card|debit card|card number|cvv|cvc|security code|expiration date|cardholder)\b',
         "Payment Card Data Request",
         "Solicits sensitive payment card information and CVV/CVC numbers.",
         25, "CRITICAL"),
        (r'\b(bank account|routing number|online banking (?:pin|password|credentials)|wire details)\b',
         "Banking Credentials Request",
         "Demands confidential banking and financial account credentials.",
         25, "CRITICAL"),
        (r'\b(social security number|ssn|national insurance number|tax id)\b',
         "Government ID / SSN Solicitation",
         "Attempts identity theft via government identification numbers.",
         20, "HIGH"),
        (r'\b(reset (?:your )?password|change password immediately|password expiration notification)\b',
         "Deceptive Password Reset Lure",
         "Directs user to change or reset passwords under false pretenses.",
         12, "MEDIUM"),
    ]

    def analyze(self, email_data: ParsedEmail) -> DetectionResult:
        """
        Executes comprehensive defensive analysis against the parsed email.
        """
        result = DetectionResult()

        # 1. Analyze Sender and Domain
        self._analyze_sender(email_data, result)

        # 2. Analyze URLs
        self._analyze_urls(email_data, result)

        # 3. Analyze Social Engineering & Urgency
        self._analyze_social_engineering(email_data, result)

        # 4. Analyze Credential Harvesting
        self._analyze_credential_harvesting(email_data, result)

        # 5. Analyze Attachments
        self._analyze_attachments(email_data, result)

        # 6. Analyze Authentication Headers
        self._analyze_auth_headers(email_data, result)

        return result

    # --------------------------------------------------------------------------
    # 1. SENDER & DOMAIN ANALYSIS
    # --------------------------------------------------------------------------
    def _analyze_sender(self, email_data: ParsedEmail, result: DetectionResult) -> None:
        """Inspects sender display name, domain, lookalike patterns, and TLDs."""
        domain = email_data.sender_domain
        display_name = email_data.sender_display_name
        email_addr = email_data.sender_email

        if not domain and not email_addr:
            return

        # Check Suspicious TLD
        if domain:
            tld = domain.split(".")[-1] if "." in domain else ""
            if tld in self.SUSPICIOUS_TLDS:
                result.add_indicator(Indicator(
                    id="DOMAIN_SUSPICIOUS_TLD",
                    category="Sender / Domain",
                    title=f"Suspicious Top-Level Domain (.{tld})",
                    description=f"Sender domain uses a high-abuse TLD (.{tld}) frequently leveraged in phishing campaigns.",
                    severity="HIGH",
                    score=15,
                    evidence=f"Domain: {domain}"
                ))

        # Check Brand Impersonation / Typosquatting in Domain
        if domain:
            self._check_domain_typosquatting(domain, result)

        # Check Display Name vs Domain Mismatch (Brand Spoofing)
        if display_name and domain:
            self._check_display_name_spoofing(display_name, domain, result)

    def _check_domain_typosquatting(self, domain: str, result: DetectionResult) -> None:
        """Detects typosquatting, character substitution, and target brand keyword injection."""
        clean_domain = domain.lower().split(":")[0]  # Remove any port if present
        domain_labels = clean_domain.split(".")

        # Extract primary registered domain part (e.g. 'paypa1' from 'paypa1.com')
        main_label = domain_labels[-2] if len(domain_labels) >= 2 else domain_labels[0]

        # Normalized string replacing homoglyphs / numbers with letters
        normalized_label = main_label
        for num_or_sub, letter in self.HOMOGLYPH_MAP.items():
            normalized_label = normalized_label.replace(num_or_sub, letter)

        # Also split by hyphens and underscores for compound labels (e.g. 'paypa1-security')
        tokens = re.split(r'[-_]', main_label)
        normalized_tokens = re.split(r'[-_]', normalized_label)

        for brand in self.TARGET_BRANDS:
            # Case 1: Exact brand match in official domain (e.g. paypal.com -> legitimate brand)
            if main_label == brand or clean_domain == f"{brand}.com" or clean_domain == f"{brand}.org":
                continue

            # Case 2: Homoglyph substitution in main label or any token (e.g. 'paypa1' -> 'paypal', 'micros0ft' -> 'microsoft')
            if normalized_label == brand and main_label != brand:
                result.add_indicator(Indicator(
                    id="DOMAIN_HOMOGLYPH_TYPOSQUAT",
                    category="Sender / Domain",
                    title=f"Lookalike / Homoglyph Domain ({brand.capitalize()})",
                    description=f"Domain '{domain}' uses character substitution to mimic legitimate brand '{brand}'.",
                    severity="CRITICAL",
                    score=25,
                    evidence=f"Sender domain '{domain}' impersonates brand '{brand}'"
                ))
                return

            # Check individual tokens for homoglyphs (e.g. 'paypa1' in 'paypa1-security')
            for token, norm_token in zip(tokens, normalized_tokens):
                if norm_token == brand and token != brand:
                    result.add_indicator(Indicator(
                        id="DOMAIN_HOMOGLYPH_TYPOSQUAT",
                        category="Sender / Domain",
                        title=f"Lookalike / Homoglyph Domain ({brand.capitalize()})",
                        description=f"Domain '{domain}' contains typosquatted brand '{brand}' ({token}).",
                        severity="CRITICAL",
                        score=25,
                        evidence=f"Typosquatted token '{token}' impersonates '{brand}'"
                    ))
                    return

            # Case 3: Brand string embedded in hyphenated lookalike domain (e.g. 'paypal-security-update.com')
            if brand in main_label and main_label != brand:
                result.add_indicator(Indicator(
                    id="DOMAIN_BRAND_INJECTION",
                    category="Sender / Domain",
                    title=f"Brand Keyword Injection ({brand.capitalize()})",
                    description=f"Domain '{domain}' embeds brand keyword '{brand}' in an unofficial lookalike domain.",
                    severity="HIGH",
                    score=20,
                    evidence=f"Hyphenated/Compound domain: {domain}"
                ))
                return

            # Brand in normalized label (e.g. 'paypa1-security' -> 'paypal-security')
            if brand in normalized_label and normalized_label != brand:
                result.add_indicator(Indicator(
                    id="DOMAIN_HOMOGLYPH_TYPOSQUAT",
                    category="Sender / Domain",
                    title=f"Compound Lookalike Domain ({brand.capitalize()})",
                    description=f"Domain '{domain}' embeds homoglyph-substituted brand keyword '{brand}'.",
                    severity="CRITICAL",
                    score=25,
                    evidence=f"Normalized brand match: '{brand}' in '{domain}'"
                ))
                return

            # Case 4: Levenshtein distance check (1-2 character edits from genuine brand)
            for token in tokens:
                similarity = difflib.SequenceMatcher(None, token, brand).ratio()
                if 0.75 <= similarity < 1.0 and abs(len(token) - len(brand)) <= 2:
                    result.add_indicator(Indicator(
                        id="DOMAIN_TYPOSQUAT_SIMILARITY",
                        category="Sender / Domain",
                        title=f"Typosquatted Brand Domain ({brand.capitalize()})",
                        description=f"Domain '{domain}' is deceptively similar ({round(similarity*100)}% match) to legitimate brand '{brand}'.",
                        severity="HIGH",
                        score=20,
                        evidence=f"Similarity score: {round(similarity*100)}% to '{brand}'"
                    ))
                    return

    def _check_display_name_spoofing(self, display_name: str, domain: str, result: DetectionResult) -> None:
        """Detects if display name claims a trusted brand but domain belongs to a third-party / freemail."""
        display_lower = display_name.lower()
        domain_lower = domain.lower()

        for brand in self.TARGET_BRANDS:
            if brand in display_lower and brand not in domain_lower:
                result.add_indicator(Indicator(
                    id="SENDER_DISPLAY_NAME_MISMATCH",
                    category="Sender / Domain",
                    title=f"Display Name Brand Impersonation ({brand.capitalize()})",
                    description=f"Display name claims to be '{display_name}' ({brand.capitalize()}), but email originates from an unrelated domain '{domain}'.",
                    severity="HIGH",
                    score=20,
                    evidence=f"Display Name: '{display_name}' vs Sender Domain: '{domain}'"
                ))
                return

    # --------------------------------------------------------------------------
    # 2. URL & LINK ANALYSIS
    # --------------------------------------------------------------------------
    def _analyze_urls(self, email_data: ParsedEmail, result: DetectionResult) -> None:
        """Inspects all extracted URLs for malicious patterns."""
        urls = email_data.urls
        result.detected_urls_count = len(urls)

        for url in urls:
            parsed_url = urlparse(url)
            hostname = parsed_url.hostname or ""
            path_and_query = f"{parsed_url.path} {parsed_url.query}".lower()
            url_flags = []

            # 2A. Check for Raw IP address URL
            is_ip = False
            try:
                ipaddress.ip_address(hostname)
                is_ip = True
                result.add_indicator(Indicator(
                    id="URL_IP_BASED_HOST",
                    category="URLs & Links",
                    title="Direct IP Address URL",
                    description=f"URL uses a raw IP address ('{hostname}') instead of a registered domain, a common evasion tactic.",
                    severity="CRITICAL",
                    score=25,
                    evidence=url
                ))
                url_flags.append("Raw IP Host")
            except ValueError:
                pass

            # 2B. Check Plain HTTP (Insecure link in sensitive context)
            if parsed_url.scheme == "http" and not is_ip:
                result.add_indicator(Indicator(
                    id="URL_INSECURE_HTTP",
                    category="URLs & Links",
                    title="Insecure HTTP Link",
                    description=f"Link uses plain unencrypted HTTP ('{url}'), atypical for legitimate authenticated services.",
                    severity="LOW",
                    score=8,
                    evidence=url
                ))
                url_flags.append("Insecure HTTP")

            # 2C. Check URL Shorteners
            if hostname.lower() in self.URL_SHORTENERS:
                result.add_indicator(Indicator(
                    id="URL_SHORTENER_OBFUSCATION",
                    category="URLs & Links",
                    title=f"Obfuscated URL Shortener ({hostname})",
                    description=f"Link uses URL shortener '{hostname}' to conceal destination hostname and bypass reputation filters.",
                    severity="MEDIUM",
                    score=15,
                    evidence=url
                ))
                url_flags.append("URL Shortener")

            # 2D. Check Excessive Subdomains / Deceptive Brand Subdomains
            subdomains = hostname.split(".")
            if len(subdomains) >= 4 and not is_ip:
                result.add_indicator(Indicator(
                    id="URL_EXCESSIVE_SUBDOMAINS",
                    category="URLs & Links",
                    title="Excessive Subdomain Nesting",
                    description=f"Hostname '{hostname}' has {len(subdomains)} domain levels, often used to create deceptive URLs (e.g. brand.domain.attacker.com).",
                    severity="MEDIUM",
                    score=12,
                    evidence=hostname
                ))
                url_flags.append("Excessive Subdomains")

            # Check if brand is in subdomain while apex domain is different
            if len(subdomains) >= 3 and not is_ip:
                apex_domain = ".".join(subdomains[-2:])
                subdomain_prefix = ".".join(subdomains[:-2]).lower()
                for brand in self.TARGET_BRANDS:
                    if brand in subdomain_prefix and brand not in apex_domain:
                        result.add_indicator(Indicator(
                            id="URL_DECEPTIVE_BRAND_SUBDOMAIN",
                            category="URLs & Links",
                            title=f"Deceptive Brand Subdomain Spoofing ({brand.capitalize()})",
                            description=f"Hostname places brand '{brand}' in subdomain while apex domain belongs to '{apex_domain}'.",
                            severity="CRITICAL",
                            score=25,
                            evidence=f"Host: {hostname} (Actual Domain: {apex_domain})"
                        ))
                        url_flags.append("Deceptive Subdomain")

            # 2E. Check Suspicious Keywords in Path/Query
            # Only flag if domain is different from legitimate sender or if other URL anomalies exist
            is_same_as_sender = (email_data.sender_domain and hostname.endswith(email_data.sender_domain))
            matched_keywords = [kw for kw in self.SUSPICIOUS_URL_KEYWORDS if kw in path_and_query]
            if matched_keywords and not (is_same_as_sender and parsed_url.scheme == "https" and not url_flags):
                result.add_indicator(Indicator(
                    id="URL_SUSPICIOUS_KEYWORDS",
                    category="URLs & Links",
                    title=f"Phishing Path Keywords ({', '.join(matched_keywords[:3])})",
                    description=f"URL contains sensitive authentication keywords: {', '.join(matched_keywords)}.",
                    severity="MEDIUM",
                    score=10,
                    evidence=url
                ))
                url_flags.append(f"Keywords: {','.join(matched_keywords)}")

            # Record URL details for SOC view
            result.suspicious_urls.append({
                "url": url,
                "hostname": hostname,
                "flags": ", ".join(url_flags) if url_flags else "Clean / Informational"
            })

    # --------------------------------------------------------------------------
    # 3. SOCIAL ENGINEERING & URGENCY
    # --------------------------------------------------------------------------
    def _analyze_social_engineering(self, email_data: ParsedEmail, result: DetectionResult) -> None:
        """Inspects body and subject for psychological coercion, urgency, and lures."""
        content = f"{email_data.subject} \n {email_data.body}"

        for pattern, title, desc, score, severity in self.URGENCY_RULES:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                result.add_indicator(Indicator(
                    id="SOCENG_URGENCY_COERCION",
                    category="Social Engineering",
                    title=title,
                    description=desc,
                    severity=severity,
                    score=score,
                    evidence=f"Matched text: \"{match.group(0)}\""
                ))

    # --------------------------------------------------------------------------
    # 4. CREDENTIAL HARVESTING
    # --------------------------------------------------------------------------
    def _analyze_credential_harvesting(self, email_data: ParsedEmail, result: DetectionResult) -> None:
        """Inspects text for requests of passwords, 2FA/OTPs, payment cards, or PINs."""
        content = f"{email_data.subject} \n {email_data.body}"

        for pattern, title, desc, score, severity in self.CREDENTIAL_RULES:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                result.add_indicator(Indicator(
                    id="CRED_HARVESTING_SOLICITATION",
                    category="Credential Harvesting",
                    title=title,
                    description=desc,
                    severity=severity,
                    score=score,
                    evidence=f"Matched phrase: \"{match.group(0)}\""
                ))

    # --------------------------------------------------------------------------
    # 5. ATTACHMENT ANALYSIS
    # --------------------------------------------------------------------------
    def _analyze_attachments(self, email_data: ParsedEmail, result: DetectionResult) -> None:
        """Inspects attachment names and extensions for dangerous payloads."""
        attachments = email_data.attachments
        result.detected_attachments = attachments

        for filename in attachments:
            clean_name = filename.strip().lower()

            # Check Double Extension (e.g. Invoice.pdf.exe or scan.doc.js)
            parts = clean_name.split(".")
            if len(parts) >= 3:
                inner_ext = f".{parts[-2]}"
                outer_ext = f".{parts[-1]}"
                if inner_ext in [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"]:
                    if outer_ext in self.DANGEROUS_EXTENSIONS or outer_ext in [".js", ".vbs", ".exe", ".scr", ".bat"]:
                        result.add_indicator(Indicator(
                            id="ATTACH_DOUBLE_EXTENSION",
                            category="Attachments",
                            title=f"Double Extension Masquerading ({filename})",
                            description=f"Attachment '{filename}' uses a deceptive double extension to conceal executable payload behind a document icon.",
                            severity="CRITICAL",
                            score=30,
                            evidence=f"Filename: {filename}"
                        ))
                        continue

            # Check Dangerous Executable / Script Extensions
            for ext, (desc, score, severity) in self.DANGEROUS_EXTENSIONS.items():
                if clean_name.endswith(ext):
                    result.add_indicator(Indicator(
                        id=f"ATTACH_DANGEROUS_{ext.strip('.').upper()}",
                        category="Attachments",
                        title=f"Dangerous Attachment Payload ({ext})",
                        description=f"Attachment '{filename}' is a {desc}, posing immediate code execution risk.",
                        severity=severity,
                        score=score,
                        evidence=f"Attachment: {filename}"
                    ))
                    break

            # Check Macro-enabled Office Files
            for ext, desc in self.MACRO_EXTENSIONS.items():
                if clean_name.endswith(ext):
                    result.add_indicator(Indicator(
                        id="ATTACH_MACRO_OFFICE",
                        category="Attachments",
                        title=f"Macro-Enabled Office Document ({ext})",
                        description=f"Attachment '{filename}' is a {desc}, which can execute malicious VBA macro scripts upon opening.",
                        severity="HIGH",
                        score=20,
                        evidence=f"Attachment: {filename}"
                    ))
                    break

    # --------------------------------------------------------------------------
    # 6. AUTHENTICATION HEADERS (SPF / DKIM / DMARC)
    # --------------------------------------------------------------------------
    def _analyze_auth_headers(self, email_data: ParsedEmail, result: DetectionResult) -> None:
        """Evaluates SPF, DKIM, and DMARC verdicts from header parsing."""
        auth = email_data.auth_headers
        if not auth or (auth.get("spf") == "Not Found" and auth.get("dkim") == "Not Found" and auth.get("dmarc") == "Not Found"):
            return

        spf = auth.get("spf", "NOT FOUND").upper()
        dkim = auth.get("dkim", "NOT FOUND").upper()
        dmarc = auth.get("dmarc", "NOT FOUND").upper()

        # Check SPF
        if spf in ["FAIL", "SOFTFAIL"]:
            result.add_indicator(Indicator(
                id=f"AUTH_SPF_{spf}",
                category="Authentication",
                title=f"SPF Verification {spf.capitalize()}",
                description=f"Sender IP failed SPF validation ({spf}). Sending server is not authorized by domain DNS records.",
                severity="HIGH" if spf == "FAIL" else "MEDIUM",
                score=18 if spf == "FAIL" else 10,
                evidence=f"SPF: {spf}"
            ))

        # Check DKIM
        if dkim == "FAIL":
            result.add_indicator(Indicator(
                id="AUTH_DKIM_FAIL",
                category="Authentication",
                title="DKIM Cryptographic Signature Fail",
                description="DKIM signature verification failed. Email body or headers may have been altered in transit or forged.",
                severity="HIGH",
                score=18,
                evidence="DKIM: FAIL"
            ))

        # Check DMARC
        if dmarc == "FAIL":
            result.add_indicator(Indicator(
                id="AUTH_DMARC_FAIL",
                category="Authentication",
                title="DMARC Policy Enforcement Fail",
                description="Email failed DMARC alignment policy. Domain spoofing strongly suspected.",
                severity="CRITICAL",
                score=25,
                evidence="DMARC: FAIL"
            ))
