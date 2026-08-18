"""
Unit tests for EmailParser module.
"""

import unittest
from analyzer.email_parser import EmailParser, ParsedEmail


class TestEmailParser(unittest.TestCase):

    def test_sender_identity_extraction(self):
        """Tests parsing display name, email, and domain from standard format."""
        email_data = EmailParser.parse_manual_input(
            sender='"Security Operations" <alert@example.org>',
            recipient="analyst@company.com",
            subject="Test Alert",
            body="Hello world"
        )
        self.assertEqual(email_data.sender_display_name, "Security Operations")
        self.assertEqual(email_data.sender_email, "alert@example.org")
        self.assertEqual(email_data.sender_domain, "example.org")

    def test_defanged_url_extraction(self):
        """Tests refanging and extracting hxxp and bracketed domain URLs."""
        text = "Visit hxxp://malicious[.]com/login and https://legit.org/page"
        urls = EmailParser.extract_urls(text)
        self.assertIn("http://malicious.com/login", urls)
        self.assertIn("https://legit.org/page", urls)

    def test_auth_headers_extraction(self):
        """Tests extracting SPF, DKIM, and DMARC from Authentication-Results header."""
        raw_headers = """
Authentication-Results: mx.google.com;
    dkim=pass header.i=@github.com;
    spf=pass (google.com: domain of support@github.com designates 192.30.252.192 as permitted sender);
    dmarc=pass (p=REJECT sp=REJECT) header.from=github.com
Received-SPF: pass
        """
        auth = EmailParser.extract_auth_headers(raw_headers)
        self.assertEqual(auth["spf"], "PASS")
        self.assertEqual(auth["dkim"], "PASS")
        self.assertEqual(auth["dmarc"], "PASS")

    def test_text_attachment_detection(self):
        """Tests finding attachment mentions in email text."""
        email_data = EmailParser.parse_manual_input(
            sender="hr@corp.com",
            body="Please find attached: Q3_Bonus_Report.xlsm for your review."
        )
        self.assertIn("Q3_Bonus_Report.xlsm", email_data.attachments)


if __name__ == "__main__":
    unittest.main()
