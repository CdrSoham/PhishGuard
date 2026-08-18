"""
Unit tests for PhishingDetector and MitreMapper modules.
"""

import unittest
from analyzer.email_parser import EmailParser
from analyzer.detector import PhishingDetector
from analyzer.mitre import MitreMapper


class TestPhishingDetector(unittest.TestCase):

    def setUp(self):
        self.detector = PhishingDetector()

    def test_raw_ip_url_detection(self):
        """Tests flagging URLs with raw IPv4 hostnames."""
        email_data = EmailParser.parse_manual_input(
            sender="service@alerts.com",
            body="Click here to verify: http://192.168.1.100/login"
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        self.assertIn("URL_IP_BASED_HOST", ind_ids)

    def test_url_shortener_detection(self):
        """Tests flagging obfuscated URL shorteners."""
        email_data = EmailParser.parse_manual_input(
            sender="info@news.com",
            body="Review document at http://bit.ly/secure-doc-update"
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        self.assertIn("URL_SHORTENER_OBFUSCATION", ind_ids)

    def test_deceptive_brand_subdomain(self):
        """Tests detecting deceptive brand in subdomain of an attacker domain."""
        email_data = EmailParser.parse_manual_input(
            sender="support@security.com",
            body="Login at https://paypal.com.verify-account.attackerportal.com/login"
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        self.assertIn("URL_DECEPTIVE_BRAND_SUBDOMAIN", ind_ids)

    def test_homoglyph_typosquatting(self):
        """Tests detecting homoglyphs in sender domain (paypa1 instead of paypal)."""
        email_data = EmailParser.parse_manual_input(
            sender="alert@paypa1-security.com",
            body="Your account needs verification"
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        # Should flag either homoglyph typosquatting or brand injection
        self.assertTrue(any("DOMAIN_" in ind for ind in ind_ids))

    def test_suspicious_tld_detection(self):
        """Tests flagging suspicious high-risk TLDs like .xyz or .click."""
        email_data = EmailParser.parse_manual_input(
            sender="admin@cloud-portal.xyz",
            body="Routine notice"
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        self.assertIn("DOMAIN_SUSPICIOUS_TLD", ind_ids)

    def test_display_name_spoofing(self):
        """Tests detecting mismatch between display name brand and sender domain."""
        email_data = EmailParser.parse_manual_input(
            sender='"Microsoft Support Team" <admin123@free-host.org>',
            body="Update your credentials"
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        self.assertIn("SENDER_DISPLAY_NAME_MISMATCH", ind_ids)

    def test_urgency_and_threat_detection(self):
        """Tests detecting urgency and account suspension pressure."""
        email_data = EmailParser.parse_manual_input(
            sender="test@test.com",
            body="Your account will be suspended within 24 hours. Immediate action required!"
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        self.assertIn("SOCENG_URGENCY_COERCION", ind_ids)

    def test_credential_and_otp_harvesting(self):
        """Tests detecting explicit requests for passwords and OTP/2FA codes."""
        email_data = EmailParser.parse_manual_input(
            sender="test@test.com",
            body="Please enter your password and provide your OTP verification code to confirm."
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        self.assertIn("CRED_HARVESTING_SOLICITATION", ind_ids)

    def test_dangerous_attachment_double_extension(self):
        """Tests detecting double extension masquerading."""
        email_data = EmailParser.parse_manual_input(
            sender="hr@company.com",
            body="Attached: Payroll_Report.pdf.exe"
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        self.assertIn("ATTACH_DOUBLE_EXTENSION", ind_ids)

    def test_macro_attachment_detection(self):
        """Tests detecting macro-enabled Office attachments."""
        email_data = EmailParser.parse_manual_input(
            sender="finance@vendor.com",
            body="Attached: Q3_Invoice_Template.docm"
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        self.assertIn("ATTACH_MACRO_OFFICE", ind_ids)

    def test_auth_headers_failure(self):
        """Tests detecting SPF and DMARC failures."""
        email_data = EmailParser.parse_manual_input(
            sender="ceo@corp.com",
            raw_headers="Authentication-Results: spf=fail dkim=fail dmarc=fail"
        )
        res = self.detector.analyze(email_data)
        ind_ids = [ind.id for ind in res.indicators]
        self.assertIn("AUTH_SPF_FAIL", ind_ids)
        self.assertIn("AUTH_DKIM_FAIL", ind_ids)
        self.assertIn("AUTH_DMARC_FAIL", ind_ids)

    def test_mitre_mapping(self):
        """Tests mapping detected phishing indicators to MITRE ATT&CK techniques."""
        email_data = EmailParser.parse_manual_input(
            sender='"PayPal Support" <alert@paypa1-sec.xyz>',
            body="Immediate action required! Enter your password at http://192.168.1.5/login Attached: Form.pdf.exe"
        )
        res = self.detector.analyze(email_data)
        techniques = MitreMapper.map_indicators(res.indicators)
        tech_ids = [t.id for t in techniques]

        self.assertIn("T1566", tech_ids)       # Phishing
        self.assertIn("T1566.002", tech_ids)   # Spearphishing Link
        self.assertIn("T1566.001", tech_ids)   # Spearphishing Attachment
        self.assertIn("T1598", tech_ids)       # Phishing for Information
        self.assertIn("T1036.005", tech_ids)   # Masquerading


if __name__ == "__main__":
    unittest.main()
