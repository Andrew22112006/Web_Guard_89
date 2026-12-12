
from io import BytesIO
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def generate_pdf_report(url, hostname, risk, details):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#1769AA"),
        fontSize=24,
        spaceAfter=8
    )

    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        textColor=colors.grey,
        fontSize=10
    )

    section_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#1769AA"),
        spaceBefore=14,
        spaceAfter=8
    )

    normal_style = styles["Normal"]

    story = []

    # ------------------------------------------
    # REPORT HEADER
    # ------------------------------------------

    story.append(Paragraph("WEBGUARD", title_style))

    story.append(
        Paragraph(
            "Website Reliability and Security Assessment Report",
            subtitle_style
        )
    )

    story.append(Spacer(1, 20))

    scan_date = datetime.now(timezone.utc).strftime(
        "%d-%m-%Y %H:%M UTC"
    )

    # ------------------------------------------
    # BASIC WEBSITE INFORMATION
    # ------------------------------------------

    story.append(
        Paragraph("Website Information", section_style)
    )

    basic_info = [
        ["Website URL", Paragraph(escape(str(url)), normal_style)],
        ["Hostname", escape(str(hostname))],
        ["Scan Date", scan_date],
        ["Risk Score", f'{risk["risk_score"]} / 100'],
        ["Risk Level", escape(str(risk["risk_level"]))]
    ]

    info_table = Table(
        basic_info,
        colWidths=[130, 350]
    )

    info_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.lightgrey),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(info_table)

    # ------------------------------------------
    # RISK SUMMARY
    # ------------------------------------------

    story.append(
        Paragraph("Overall Risk Assessment", section_style)
    )

    score = risk["risk_score"]
    level = risk["risk_level"]

    risk_summaries = {
        "Low Risk": (
            "The website has a relatively low risk score based on "
            "the configured security checks. Continue following "
            "safe browsing practices."
        ),
        "Moderate Risk": (
            "Some potential security concerns were identified. "
            "Review the findings before sharing sensitive information."
        ),
        "High Risk": (
            "Multiple security concerns may be present. Exercise "
            "caution and avoid entering sensitive information until "
            "the identified issues are investigated."
        ),
        "Critical Risk": (
            "The assessment identified serious warning indicators. "
            "Avoid interacting with the website until the concerns "
            "have been investigated."
        )
    }

    summary = risk_summaries.get(
        level,
        "The website could not be assigned a standard risk description."
    )

    story.append(
        Paragraph(
            f"<b>Risk Score:</b> {score}/100",
            normal_style
        )
    )

    story.append(
        Paragraph(
            f"<b>Risk Level:</b> {escape(str(level))}",
            normal_style
        )
    )

    story.append(Spacer(1, 6))

    story.append(
        Paragraph(escape(summary), normal_style)
    )

    # ------------------------------------------
    # RISK ASSESSMENT FINDINGS
    # ------------------------------------------

    story.append(
        Paragraph("Risk Assessment Findings", section_style)
    )

    reasons = risk.get("reasons", [])

    if reasons:
        for reason in reasons:
            story.append(
                Paragraph(
                    "&#8226; " + escape(str(reason)),
                    normal_style
                )
            )
            story.append(Spacer(1, 5))
    else:
        story.append(
            Paragraph(
                "No configured risk indicators were detected.",
                normal_style
            )
        )

    # ------------------------------------------
    # SECURITY RECOMMENDATIONS
    # ------------------------------------------

    story.append(
        Paragraph("Security Recommendations", section_style)
    )

    recommendations = []

    url_data = details.get("url_analysis", {})
    ssl_data = details.get("ssl_analysis", {})
    domain_data = details.get("domain_analysis", {})
    redirect_data = details.get("redirect_analysis", {})
    reputation_data = details.get("reputation_analysis", {})

    url_warnings = url_data.get("warnings", [])

    if url_data.get("scheme") == "http":
        recommendations.append(
            "Use the HTTPS version of the website whenever available."
        )

    if url_warnings:
        recommendations.append(
            "Investigate suspicious URL characteristics before "
            "visiting or sharing sensitive information."
        )

    if not ssl_data.get("https_supported"):
        recommendations.append(
            "The website does not appear to support HTTPS. "
            "Avoid submitting sensitive information."
        )

    elif not ssl_data.get("certificate_valid"):
        recommendations.append(
            "The SSL certificate could not be verified. "
            "Do not ignore browser certificate warnings."
        )

    days_remaining = ssl_data.get("days_remaining")

    if isinstance(days_remaining, (int, float)) and 0 <= days_remaining <= 30:
        recommendations.append(
            "The SSL certificate is nearing expiry. "
            "Its renewal should be checked."
        )

    if reputation_data.get("reputation") == "Suspicious":
        recommendations.append(
            "The domain appears in WebGuard's configured suspicious "
            "domain list. Avoid interacting with it."
        )

    if redirect_data.get("redirect_count", 0) > 3:
        recommendations.append(
            "The website uses multiple redirects. Verify the final "
            "destination before proceeding."
        )

    if not recommendations:
        recommendations.append(
            "No specific recommendation was triggered by the "
            "configured checks. Continue using standard safe browsing "
            "practices and verify important websites independently."
        )

    for recommendation in recommendations:
        story.append(
            Paragraph(
                "&#8226; " + escape(recommendation),
                normal_style
            )
        )
        story.append(Spacer(1, 5))

    # ------------------------------------------
    # URL ANALYSIS
    # ------------------------------------------

    story.append(
        Paragraph("URL Analysis", section_style)
    )

    story.append(
        Paragraph(
            "Scheme: " + escape(str(url_data.get("scheme"))),
            normal_style
        )
    )

    story.append(
        Paragraph(
            "Hostname: " + escape(str(url_data.get("hostname"))),
            normal_style
        )
    )

    for warning in url_warnings:
        story.append(
            Paragraph(
                "Warning: " + escape(str(warning)),
                normal_style
            )
        )

    # ------------------------------------------
    # SSL CERTIFICATE ANALYSIS
    # ------------------------------------------

    story.append(
        Paragraph("SSL Certificate Analysis", section_style)
    )

    ssl_rows = [
        ["HTTPS Supported", escape(str(ssl_data.get("https_supported")))],
        ["Certificate Valid", escape(str(ssl_data.get("certificate_valid")))],
        ["Issuer", escape(str(ssl_data.get("issuer")))],
        ["Expiry Date", escape(str(ssl_data.get("expiry_date")))],
        ["Days Remaining", escape(str(ssl_data.get("days_remaining")))]
    ]

    ssl_table = Table(
        ssl_rows,
        colWidths=[160, 320]
    )

    ssl_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(ssl_table)

    # ------------------------------------------
    # DOMAIN INFORMATION
    # ------------------------------------------

    story.append(
        Paragraph("Domain Information", section_style)
    )

    domain_rows = [
        [
            Paragraph(escape(str(key)), normal_style),
            Paragraph(escape(str(value)), normal_style)
        ]
        for key, value in domain_data.items()
    ]

    if domain_rows:
        domain_table = Table(
            domain_rows,
            colWidths=[160, 320]
        )

        domain_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP")
        ]))

        story.append(domain_table)

    else:
        story.append(
            Paragraph(
                "Domain information is unavailable.",
                normal_style
            )
        )

    # ------------------------------------------
    # REDIRECT ANALYSIS
    # ------------------------------------------

    story.append(
        Paragraph("Redirect Analysis", section_style)
    )

    story.append(
        Paragraph(
            "Redirect Count: " +
            escape(str(redirect_data.get("redirect_count"))),
            normal_style
        )
    )

    story.append(
        Paragraph(
            "Final URL: " +
            escape(str(redirect_data.get("final_url"))),
            normal_style
        )
    )

    # ------------------------------------------
    # DOMAIN REPUTATION
    # ------------------------------------------

    story.append(
        Paragraph("Domain Reputation", section_style)
    )

    story.append(
        Paragraph(
            "Reputation: " +
            escape(str(reputation_data.get("reputation"))),
            normal_style
        )
    )

    story.append(
        Paragraph(
            escape(str(reputation_data.get("message"))),
            normal_style
        )
    )

    # ------------------------------------------
    # DISCLAIMER
    # ------------------------------------------

    story.append(Spacer(1, 20))

    story.append(
        Paragraph(
            "<b>Disclaimer:</b> WebGuard provides a heuristic "
            "assessment based on configured checks and a local demo "
            "reputation list. It does not guarantee that a website "
            "is safe or malicious. A low risk score does not guarantee "
            "security. Always verify websites independently.",
            styles["Italic"]
        )
    )

    # ------------------------------------------
    # GENERATE PDF
    # ------------------------------------------

    document.build(story)

    return buffer.getvalue()
