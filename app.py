"""
PhishGuard - Phishing Email Analyzer
A lightweight SOC-style defensive cybersecurity tool for analyzing email content and headers,
calculating transparent risk scores (0-100), mapping indicators to MITRE ATT&CK,
and generating actionable incident response reports.
"""

from pathlib import Path
import streamlit as st

from analyzer.email_parser import EmailParser, ParsedEmail
from analyzer.detector import PhishingDetector
from analyzer.risk_score import RiskScorer
from analyzer.mitre import MitreMapper
from analyzer.report import IncidentReportGenerator


# Configure Streamlit page
st.set_page_config(
    page_title="PhishGuard - Phishing Email Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Professional SOC Dark-Theme Design System
st.markdown("""
<style>
    /* Theme Base */
    .stApp {
        background-color: #0d1117;
        color: #e6edf3;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    
    /* Header Container */
    .soc-header {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 20px 24px;
        margin-bottom: 20px;
    }
    .soc-title {
        font-size: 26px;
        font-weight: 700;
        color: #58a6ff;
        margin: 0;
        letter-spacing: 0.5px;
    }
    .soc-subtitle {
        font-size: 13px;
        color: #8b949e;
        margin-top: 4px;
        margin-bottom: 0;
    }

    /* Metric Cards */
    .metric-card {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 16px;
        text-align: center;
    }
    .metric-value {
        font-size: 30px;
        font-weight: 800;
        margin: 4px 0;
    }
    .metric-label {
        font-size: 11px;
        color: #8b949e;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        font-weight: 600;
    }

    /* Severity Badges */
    .badge-low {
        background-color: rgba(46, 160, 67, 0.15);
        color: #3fb950;
        border: 1px solid #238636;
        padding: 4px 10px;
        border-radius: 6px;
        font-weight: 700;
        font-size: 13px;
        display: inline-block;
    }
    .badge-medium {
        background-color: rgba(210, 153, 34, 0.15);
        color: #d29922;
        border: 1px solid #9e6a03;
        padding: 4px 10px;
        border-radius: 6px;
        font-weight: 700;
        font-size: 13px;
        display: inline-block;
    }
    .badge-high {
        background-color: rgba(219, 109, 40, 0.15);
        color: #db6d28;
        border: 1px solid #bd561d;
        padding: 4px 10px;
        border-radius: 6px;
        font-weight: 700;
        font-size: 13px;
        display: inline-block;
    }
    .badge-critical {
        background-color: rgba(248, 81, 73, 0.15);
        color: #f85149;
        border: 1px solid #da3633;
        padding: 4px 10px;
        border-radius: 6px;
        font-weight: 700;
        font-size: 13px;
        display: inline-block;
    }

    /* Indicator item card */
    .indicator-card {
        background: #161b22;
        border-left: 4px solid #58a6ff;
        border-radius: 6px;
        padding: 12px 16px;
        margin-bottom: 10px;
        border-top: 1px solid #21262d;
        border-right: 1px solid #21262d;
        border-bottom: 1px solid #21262d;
    }
    .indicator-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        font-weight: 600;
        font-size: 14px;
    }
    .indicator-desc {
        color: #c9d1d9;
        font-size: 13px;
        margin-top: 4px;
    }
    .indicator-evidence {
        background: #0d1117;
        border: 1px solid #30363d;
        border-radius: 4px;
        padding: 6px 10px;
        margin-top: 8px;
        font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, Courier, monospace;
        font-size: 12px;
        color: #79c0ff;
        word-break: break-all;
    }

    /* MITRE Card */
    .mitre-card {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 6px;
        padding: 14px 18px;
        margin-bottom: 10px;
    }
    .mitre-tag {
        background: #1f6feb;
        color: #ffffff;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 12px;
        font-weight: 700;
        font-family: monospace;
    }
</style>
""", unsafe_allow_html=True)


def load_sample_file(filename: str) -> str:
    """Safely loads sample email from the project samples directory."""
    path = Path(__file__).parent / "samples" / filename
    if path.exists():
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    return ""


# Initialize session state
if "sender_input" not in st.session_state:
    st.session_state.sender_input = ""
if "recipient_input" not in st.session_state:
    st.session_state.recipient_input = ""
if "subject_input" not in st.session_state:
    st.session_state.subject_input = ""
if "body_input" not in st.session_state:
    st.session_state.body_input = ""
if "headers_input" not in st.session_state:
    st.session_state.headers_input = ""
if "raw_rfc_input" not in st.session_state:
    st.session_state.raw_rfc_input = ""


def set_sample_email(sample_key: str):
    """Populates input fields with predefined sample email content."""
    if sample_key == "legitimate":
        content = load_sample_file("legitimate.txt")
        st.session_state.raw_rfc_input = content
        parsed = EmailParser.parse_raw_email(content)
        st.session_state.sender_input = parsed.sender
        st.session_state.recipient_input = parsed.recipient
        st.session_state.subject_input = parsed.subject
        st.session_state.body_input = parsed.body
        st.session_state.headers_input = parsed.raw_headers
    elif sample_key == "phishing":
        content = load_sample_file("phishing.txt")
        st.session_state.raw_rfc_input = content
        parsed = EmailParser.parse_raw_email(content)
        st.session_state.sender_input = parsed.sender
        st.session_state.recipient_input = parsed.recipient
        st.session_state.subject_input = parsed.subject
        st.session_state.body_input = parsed.body
        st.session_state.headers_input = parsed.raw_headers
    elif sample_key == "suspicious_reset":
        content = load_sample_file("suspicious_reset.txt")
        st.session_state.raw_rfc_input = content
        parsed = EmailParser.parse_raw_email(content)
        st.session_state.sender_input = parsed.sender
        st.session_state.recipient_input = parsed.recipient
        st.session_state.subject_input = parsed.subject
        st.session_state.body_input = parsed.body
        st.session_state.headers_input = parsed.raw_headers
    elif sample_key == "clear":
        st.session_state.sender_input = ""
        st.session_state.recipient_input = ""
        st.session_state.subject_input = ""
        st.session_state.body_input = ""
        st.session_state.headers_input = ""
        st.session_state.raw_rfc_input = ""


# Sidebar Controls & Sample Loader
with st.sidebar:
    st.markdown("### 🛡️ PhishGuard")
    st.caption("SOC Analyst Phishing Triage Station")

    st.markdown("---")
    st.subheader("📁 Test Sample Emails")
    st.write("Load realistic defensive test cases:")

    col_s1, col_s2 = st.columns(2)
    with col_s1:
        if st.button("🟢 Legitimate", use_container_width=True, help="Load authentic GitHub receipt"):
            set_sample_email("legitimate")
            st.rerun()
    with col_s2:
        if st.button("🔴 Obvious Phish", use_container_width=True, help="Load PayPal phishing email with IP link"):
            set_sample_email("phishing")
            st.rerun()

    col_s3, col_s4 = st.columns(2)
    with col_s3:
        if st.button("🟠 Suspicious Reset", use_container_width=True, help="Load deceptive Microsoft 365 reset email"):
            set_sample_email("suspicious_reset")
            st.rerun()
    with col_s4:
        if st.button("🔄 Clear All", use_container_width=True, help="Reset all fields"):
            set_sample_email("clear")
            st.rerun()

    st.markdown("---")
    st.subheader("📌 Tool Principles")
    st.markdown(
        "- **100% Local**: Zero external API dependencies\n"
        "- **Explainable**: Multi-factor additive scoring\n"
        "- **MITRE ATT&CK**: Standardized TTP mappings\n"
        "- **Defensive Only**: Safe analysis environment"
    )


# Header Banner
st.markdown("""
<div class="soc-header">
    <div class="soc-title">🛡️ PHISHGUARD — Phishing Email Analyzer</div>
    <div class="soc-subtitle">
        Defensive Cybersecurity Threat Intelligence & SOC Triage Platform • Heuristic Inspection Engine • MITRE ATT&CK Correlated
    </div>
</div>
""", unsafe_allow_html=True)


# Main Tabs
tab_input, tab_dashboard, tab_mitre, tab_playbook, tab_report = st.tabs([
    "📥 1. Email Ingestion",
    "📊 2. SOC Analysis Dashboard",
    "🎯 3. MITRE ATT&CK Mapping",
    "🚨 4. Recommended Actions",
    "📄 5. Incident Report Export"
])


# ------------------------------------------------------------------------------
# TAB 1: EMAIL INGESTION
# ------------------------------------------------------------------------------
with tab_input:
    st.subheader("Email Ingestion & Extraction")
    input_mode = st.radio(
        "Input Mode:",
        ["Standard Structured Fields", "Raw RFC-822 / EML Format (Headers + Body)"],
        horizontal=True
    )

    if input_mode == "Standard Structured Fields":
        col1, col2 = st.columns(2)
        with col1:
            sender = st.text_input(
                "Sender (From:)",
                value=st.session_state.sender_input,
                placeholder='"Security Team" <security@update-service.xyz>',
                help="Sender display name and email address"
            )
            recipient = st.text_input(
                "Recipient (To:)",
                value=st.session_state.recipient_input,
                placeholder="analyst@enterprise.org"
            )
            subject = st.text_input(
                "Subject:",
                value=st.session_state.subject_input,
                placeholder="Action Required: Verify your credentials"
            )
        with col2:
            raw_headers = st.text_area(
                "Email Headers (Optional):",
                value=st.session_state.headers_input,
                placeholder="Authentication-Results: spf=pass dkim=pass dmarc=pass ...\nReceived-SPF: pass ...",
                height=175
            )

        body = st.text_area(
            "Email Body Content:",
            value=st.session_state.body_input,
            placeholder="Paste email text or HTML content...",
            height=200
        )

        parsed_email = EmailParser.parse_manual_input(
            sender=sender,
            recipient=recipient,
            subject=subject,
            body=body,
            raw_headers=raw_headers
        )

    else:
        raw_rfc = st.text_area(
            "Paste Raw RFC-822 / EML String:",
            value=st.session_state.raw_rfc_input,
            placeholder="From: ...\nTo: ...\nSubject: ...\nAuthentication-Results: ...\n\nEmail body content...",
            height=380
        )
        parsed_email = EmailParser.parse_raw_email(raw_rfc)

    col_btn, _ = st.columns([1, 4])
    with col_btn:
        analyze_clicked = st.button("🚀 Analyze Email Threat", type="primary", use_container_width=True)


# Run detection pipeline
detector = PhishingDetector()
detection_result = detector.analyze(parsed_email)
risk_assessment = RiskScorer.calculate(detection_result)
mitre_techniques = MitreMapper.map_indicators(detection_result.indicators)
recommended_actions = MitreMapper.get_recommended_actions(
    risk_assessment.score,
    detection_result.indicators,
    mitre_techniques
)


def get_severity_badge_html(severity: str) -> str:
    css_class = f"badge-{severity.lower()}"
    return f'<span class="{css_class}">{severity} RISK</span>'


# ------------------------------------------------------------------------------
# TAB 2: SOC ANALYSIS DASHBOARD
# ------------------------------------------------------------------------------
with tab_dashboard:
    st.subheader("SOC Threat Triage & Risk Assessment")

    # Metrics Row
    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Risk Score</div>
            <div class="metric-value" style="color: {risk_assessment.badge_color};">{risk_assessment.score} / 100</div>
        </div>
        """, unsafe_allow_html=True)
    with m2:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Threat Severity</div>
            <div class="metric-value" style="font-size: 20px; margin-top: 8px;">{get_severity_badge_html(risk_assessment.severity)}</div>
        </div>
        """, unsafe_allow_html=True)
    with m3:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Flagged Indicators</div>
            <div class="metric-value" style="color: #58a6ff;">{risk_assessment.indicator_count}</div>
        </div>
        """, unsafe_allow_html=True)
    with m4:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Extracted URLs</div>
            <div class="metric-value" style="color: #c9d1d9;">{len(parsed_email.urls)}</div>
        </div>
        """, unsafe_allow_html=True)

    # Progress bar visual
    st.progress(risk_assessment.score / 100.0)

    # Verdict summary box
    summary_color = risk_assessment.badge_color
    st.markdown(f"""
    <div style="background-color: #161b22; border-left: 4px solid {summary_color}; border-radius: 6px; padding: 12px 18px; margin: 14px 0;">
        <strong style="color: {summary_color}; font-size: 15px;">Triage Verdict:</strong>
        <span style="color: #f0f6fc; font-size: 14px; margin-left: 8px;">{risk_assessment.summary}</span>
    </div>
    """, unsafe_allow_html=True)

    # Breakdown Columns
    col_left, col_right = st.columns([3, 2])

    with col_left:
        st.markdown("### ⚠️ Detected Threat Indicators")
        if not risk_assessment.breakdown:
            st.success("✅ No threat indicators detected. The email appears safe based on analyzed rules.")
        else:
            for item in risk_assessment.breakdown:
                border_color = "#f85149" if item["severity"] in ["CRITICAL", "HIGH"] else "#d29922"
                st.markdown(f"""
                <div class="indicator-card" style="border-left-color: {border_color};">
                    <div class="indicator-header">
                        <span style="color: #f0f6fc;">[!] {item['title']}</span>
                        <span style="color: #58a6ff; font-weight: 700;">+{item['points']} pts</span>
                    </div>
                    <div class="indicator-desc"><strong>Category:</strong> {item['category']} &nbsp;|&nbsp; <strong>Severity:</strong> {item['severity']}</div>
                    <div class="indicator-desc">{item['description']}</div>
                    {f'<div class="indicator-evidence">Evidence: {item["evidence"]}</div>' if item.get('evidence') else ''}
                </div>
                """, unsafe_allow_html=True)

    with col_right:
        st.markdown("### 🔎 Component Inspection")

        with st.expander("🌐 Extracted URLs & Domains", expanded=True):
            if not detection_result.suspicious_urls:
                st.write("No URLs extracted from email.")
            else:
                for idx, u in enumerate(detection_result.suspicious_urls, 1):
                    st.markdown(f"**Link {idx}:** `{u['url']}`")
                    st.caption(f"Host: `{u['hostname']}` | **Flags**: {u['flags']}")
                    st.divider()

        with st.expander("📎 Attachments Found", expanded=True):
            if not detection_result.detected_attachments:
                st.write("No attachments detected.")
            else:
                for att in detection_result.detected_attachments:
                    st.markdown(f"• **Filename:** `{att}`")

        with st.expander("🔐 Email Authentication (SPF / DKIM / DMARC)", expanded=True):
            auth = parsed_email.auth_headers
            spf_val = auth.get("spf", "Not Found")
            dkim_val = auth.get("dkim", "Not Found")
            dmarc_val = auth.get("dmarc", "Not Found")

            c_spf, c_dkim, c_dmarc = st.columns(3)
            with c_spf:
                spf_color = "🟢" if "PASS" in spf_val else ("🔴" if "FAIL" in spf_val else "⚪")
                st.metric("SPF", f"{spf_color} {spf_val}")
            with c_dkim:
                dkim_color = "🟢" if "PASS" in dkim_val else ("🔴" if "FAIL" in dkim_val else "⚪")
                st.metric("DKIM", f"{dkim_color} {dkim_val}")
            with c_dmarc:
                dmarc_color = "🟢" if "PASS" in dmarc_val else ("🔴" if "FAIL" in dmarc_val else "⚪")
                st.metric("DMARC", f"{dmarc_color} {dmarc_val}")


# ------------------------------------------------------------------------------
# TAB 3: MITRE ATT&CK MAPPING
# ------------------------------------------------------------------------------
with tab_mitre:
    st.subheader("🎯 MITRE ATT&CK Framework Correlation")
    st.caption("Techniques mapped to Enterprise ATT&CK based on detected indicators:")

    if not mitre_techniques:
        st.info("No MITRE ATT&CK techniques correlated for this email.")
    else:
        for t in mitre_techniques:
            st.markdown(f"""
            <div class="mitre-card">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                    <div>
                        <span class="mitre-tag">{t.id}</span>
                        <strong style="color: #f0f6fc; font-size: 15px; margin-left: 8px;">{t.name}</strong>
                    </div>
                    <span style="color: #8b949e; font-size: 12px; font-weight: 600;">Tactic: {t.tactic}</span>
                </div>
                <div style="color: #c9d1d9; font-size: 13px; margin-bottom: 6px;">{t.description}</div>
                <div style="font-size: 12px; color: #8b949e;">
                    <strong>Triggered By:</strong> {", ".join(t.triggered_by)}
                </div>
                <div style="margin-top: 6px;">
                    <a href="{t.url}" target="_blank" style="color: #58a6ff; font-size: 12px; text-decoration: underline;">
                        View MITRE ATT&CK Documentation &rarr;
                    </a>
                </div>
            </div>
            """, unsafe_allow_html=True)


# ------------------------------------------------------------------------------
# TAB 4: SOC PLAYBOOK & RECOMMENDED ACTIONS
# ------------------------------------------------------------------------------
with tab_playbook:
    st.subheader("🚨 SOC Analyst Incident Response Playbook")
    st.caption("Operational containment and remediation procedures:")

    for action in recommended_actions:
        st.markdown(f"""
        <div style="background: #161b22; border-left: 4px solid #238636; border-radius: 6px; padding: 12px 16px; margin-bottom: 8px;">
            <div style="color: #f0f6fc; font-size: 14px;">{action}</div>
        </div>
        """, unsafe_allow_html=True)


# ------------------------------------------------------------------------------
# TAB 5: INCIDENT REPORT EXPORT
# ------------------------------------------------------------------------------
with tab_report:
    st.subheader("📄 Generate & Export Incident Report")
    st.caption("Download standardized SOC Incident Triage reports for ticketing systems or SIEM ingestion:")

    report_txt = IncidentReportGenerator.generate_text_report(
        parsed_email,
        detection_result,
        risk_assessment,
        mitre_techniques,
        recommended_actions
    )

    report_json = IncidentReportGenerator.generate_json_report(
        parsed_email,
        detection_result,
        risk_assessment,
        mitre_techniques,
        recommended_actions
    )

    col_dl1, col_dl2 = st.columns(2)
    with col_dl1:
        st.download_button(
            label="📥 Download SOC Incident Report (.TXT)",
            data=report_txt,
            file_name=f"phishguard_report_{risk_assessment.severity.lower()}_{risk_assessment.score}.txt",
            mime="text/plain",
            type="primary",
            use_container_width=True
        )
    with col_dl2:
        st.download_button(
            label="📥 Download SIEM / SOAR JSON (.JSON)",
            data=report_json,
            file_name=f"phishguard_report_{risk_assessment.severity.lower()}_{risk_assessment.score}.json",
            mime="application/json",
            use_container_width=True
        )

    st.markdown("### Report Preview")
    st.text_area("Plain Text Report Output", value=report_txt, height=350)
