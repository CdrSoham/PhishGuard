"""
Email Parser Module for PhishGuard
Handles extraction of metadata, sender identities, URLs, attachments,
and authentication headers (SPF, DKIM, DMARC) from raw or structured email inputs.
"""

from dataclasses import dataclass, field
import email
from email import policy
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse


@dataclass
class ParsedEmail:
    """Structured representation of an email analyzed by PhishGuard."""
    sender: str = ""
    sender_display_name: str = ""
    sender_email: str = ""
    sender_domain: str = ""
    recipient: str = ""
    subject: str = ""
    body: str = ""
    raw_headers: str = ""
    urls: List[str] = field(default_factory=list)
    attachments: List[str] = field(default_factory=list)
    auth_headers: Dict[str, str] = field(default_factory=dict)
    headers_dict: Dict[str, str] = field(default_factory=dict)


class EmailParser:
    """
    Parses email inputs, extracting structured cybersecurity artifacts:
    - Sender identity (display name vs actual address)
    - URLs (including defanged like hxxp:// or example[.]com)
    - Attachment file names
    - Authentication headers (SPF, DKIM, DMARC)
    """

    # Regex for extracting URLs (standard and common defanged patterns)
    URL_REGEX = re.compile(
        r'(?:(?:https?|hxxps?|ftp):\/\/|www\.)[^\s<>"\'\(\)]+',
        re.IGNORECASE
    )

    # Regex for detecting email addresses inside fields like "Name <user@domain.com>"
    EMAIL_ADDRESS_REGEX = re.compile(
        r'[\w\.-]+@([\w\.-]+\.[a-zA-Z]{2,})'
    )

    # Regex for detecting common attachment references in text bodies or headers
    ATTACHMENT_TEXT_REGEX = re.compile(
        r'(?:attachment|attached|file|document):\s*([a-zA-Z0-9_\-\. ]+\.[a-zA-Z0-9]{2,5})',
        re.IGNORECASE
    )

    @classmethod
    def parse_raw_email(cls, raw_text: str) -> ParsedEmail:
        """
        Parses a complete RFC 822 raw email string (headers + body).
        """
        parsed = ParsedEmail()
        if not raw_text or not raw_text.strip():
            return parsed

        try:
            msg = email.message_from_string(raw_text, policy=policy.default)
            parsed.sender = msg.get("From", "")
            parsed.recipient = msg.get("To", "")
            parsed.subject = msg.get("Subject", "")

            # Extract headers as a dictionary and raw string
            header_lines = []
            for k, v in msg.items():
                parsed.headers_dict[k.lower()] = str(v)
                header_lines.append(f"{k}: {v}")
            parsed.raw_headers = "\n".join(header_lines)

            # Extract body (plain text preferred, fallback to HTML)
            body_parts = []
            attachments = []

            if msg.is_multipart():
                for part in msg.walk():
                    content_type = part.get_content_type()
                    content_disposition = str(part.get("Content-Disposition", ""))
                    filename = part.get_filename()

                    if filename:
                        attachments.append(filename)
                    elif "attachment" in content_disposition.lower():
                        # Try to find filename parameter
                        match = re.search(r'filename="?([^";]+)"?', content_disposition, re.IGNORECASE)
                        if match:
                            attachments.append(match.group(1).strip())

                    if content_type == "text/plain":
                        payload = part.get_payload(decode=True)
                        if payload:
                            body_parts.append(payload.decode(errors="ignore"))
                    elif content_type == "text/html" and not body_parts:
                        payload = part.get_payload(decode=True)
                        if payload:
                            body_parts.append(payload.decode(errors="ignore"))
            else:
                payload = msg.get_payload(decode=True)
                if payload:
                    body_parts.append(payload.decode(errors="ignore"))
                else:
                    body_parts.append(str(msg.get_payload()))

            parsed.body = "\n".join(body_parts) if body_parts else ""
            parsed.attachments = attachments

        except Exception:
            # Fallback if standard email module fails on non-standard input
            lines = raw_text.splitlines()
            body_lines = []
            is_body = False
            for line in lines:
                if not is_body and line.strip() == "":
                    is_body = True
                    continue
                if is_body:
                    body_lines.append(line)
                else:
                    if line.lower().startswith("from:"):
                        parsed.sender = line[5:].strip()
                    elif line.lower().startswith("to:"):
                        parsed.recipient = line[3:].strip()
                    elif line.lower().startswith("subject:"):
                        parsed.subject = line[8:].strip()
            parsed.body = "\n".join(body_lines)
            parsed.raw_headers = raw_text

        # Extract sender identity components
        cls._populate_sender_identity(parsed)
        # Extract URLs
        parsed.urls = cls.extract_urls(f"{parsed.body} {parsed.raw_headers}")
        # Extract text-mentioned attachments if not already populated from MIME
        cls._extract_text_attachments(parsed)
        # Extract authentication headers
        parsed.auth_headers = cls.extract_auth_headers(parsed.raw_headers)

        return parsed

    @classmethod
    def parse_manual_input(
        cls,
        sender: str = "",
        recipient: str = "",
        subject: str = "",
        body: str = "",
        raw_headers: str = ""
    ) -> ParsedEmail:
        """
        Parses manually provided fields from the UI form.
        """
        parsed = ParsedEmail(
            sender=sender.strip(),
            recipient=recipient.strip(),
            subject=subject.strip(),
            body=body.strip(),
            raw_headers=raw_headers.strip()
        )

        cls._populate_sender_identity(parsed)
        parsed.urls = cls.extract_urls(f"{parsed.body} {parsed.raw_headers}")
        cls._extract_text_attachments(parsed)
        parsed.auth_headers = cls.extract_auth_headers(parsed.raw_headers)

        return parsed

    @classmethod
    def _populate_sender_identity(cls, parsed: ParsedEmail) -> None:
        """
        Deconstructs 'From' field into Display Name, Email Address, and Domain.
        Example: '"Microsoft Support" <security@update-service.xyz>'
        -> Display Name: "Microsoft Support"
        -> Email Address: "security@update-service.xyz"
        -> Domain: "update-service.xyz"
        """
        raw_sender = parsed.sender.strip()
        if not raw_sender:
            return

        # Pattern: Display Name <email@domain.com>
        match = re.search(r'^(.*?)(?:<([\w\.-]+@[\w\.-]+\.[a-zA-Z]{2,})>)?$', raw_sender)
        if match and match.group(2):
            display_name = match.group(1).strip(' "\'')
            email_addr = match.group(2).strip().lower()
        else:
            # Fallback: check if the string itself contains an email
            email_match = re.search(r'[\w\.-]+@[\w\.-]+\.[a-zA-Z]{2,}', raw_sender)
            if email_match:
                email_addr = email_match.group(0).lower()
                display_name = raw_sender.replace(email_addr, "").strip(' <>\'"')
            else:
                email_addr = raw_sender.lower()
                display_name = ""

        parsed.sender_display_name = display_name
        parsed.sender_email = email_addr

        if "@" in email_addr:
            parsed.sender_domain = email_addr.split("@")[-1].strip().lower()

    @classmethod
    def extract_urls(cls, text: str) -> List[str]:
        """
        Extracts and refangs URLs from text.
        Converts hxxp -> http, [.] -> . for safe regex matching.
        """
        if not text:
            return []

        # Refang defanged representations for detection analysis
        normalized_text = text.replace("[.]", ".").replace("hxxp://", "http://").replace("hxxps://", "https://")
        normalized_text = normalized_text.replace("(.)", ".").replace("[:]", ":")

        matches = cls.URL_REGEX.findall(normalized_text)
        urls = []
        for url in matches:
            cleaned = url.strip('.,;()[]\'"<>')
            if not cleaned.startswith(("http://", "https://", "ftp://")):
                cleaned = "http://" + cleaned
            if cleaned not in urls:
                urls.append(cleaned)

        return urls

    @classmethod
    def _extract_text_attachments(cls, parsed: ParsedEmail) -> None:
        """
        Extracts attachment names mentioned in text or headers if not already found.
        """
        full_text = f"{parsed.subject}\n{parsed.body}\n{parsed.raw_headers}"
        matches = cls.ATTACHMENT_TEXT_REGEX.findall(full_text)
        for match in matches:
            filename = match.strip()
            if filename and filename not in parsed.attachments:
                parsed.attachments.append(filename)

        # Also search for explicit filename="something.ext" patterns in raw headers
        header_filenames = re.findall(r'filename=["\']?([^"\'\r\n;]+)["\']?', parsed.raw_headers, re.IGNORECASE)
        for fname in header_filenames:
            fname = fname.strip()
            if fname and fname not in parsed.attachments:
                parsed.attachments.append(fname)

    @classmethod
    def extract_auth_headers(cls, raw_headers: str) -> Dict[str, str]:
        """
        Extracts SPF, DKIM, and DMARC verdicts from email authentication headers.
        Common headers:
        - Authentication-Results: ... spf=pass dkim=pass dmarc=pass ...
        - Received-SPF: Pass / Fail / Softfail ...
        """
        auth_results = {
            "spf": "Not Found",
            "dkim": "Not Found",
            "dmarc": "Not Found",
            "raw_summary": ""
        }

        if not raw_headers:
            return auth_results

        headers_lower = raw_headers.lower()

        # 1. Check Authentication-Results header
        # Example: dkim=pass (ok), spf=pass, dmarc=pass
        auth_match = re.search(r'authentication-results:\s*([^\r\n]+(?:\r?\n[ \t]+[^\r\n]+)*)', headers_lower)
        if auth_match:
            auth_block = auth_match.group(1).replace("\n", " ").replace("\r", " ")
            auth_results["raw_summary"] = auth_block

            spf_match = re.search(r'spf=(\w+)', auth_block)
            if spf_match:
                auth_results["spf"] = spf_match.group(1).upper()

            dkim_match = re.search(r'dkim=(\w+)', auth_block)
            if dkim_match:
                auth_results["dkim"] = dkim_match.group(1).upper()

            dmarc_match = re.search(r'dmarc=(\w+)', auth_block)
            if dmarc_match:
                auth_results["dmarc"] = dmarc_match.group(1).upper()

        # 2. Check Received-SPF if SPF not already found
        if auth_results["spf"] == "Not Found":
            spf_recv = re.search(r'received-spf:\s*(\w+)', headers_lower)
            if spf_recv:
                auth_results["spf"] = spf_recv.group(1).upper()

        # 3. Check DKIM-Signature presence if DKIM status is still Not Found
        if auth_results["dkim"] == "Not Found" and "dkim-signature:" in headers_lower:
            auth_results["dkim"] = "PRESENT (Signature exists)"

        return auth_results
