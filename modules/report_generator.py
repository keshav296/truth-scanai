
import os
import json

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def generate_report(record):

    os.makedirs("reports", exist_ok=True)

    filename = f"TruthScan_Report_{record['id']}.pdf"
    filepath = os.path.join("reports", filename)

    document = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#087EAB"),
        fontSize=22,
        spaceAfter=15
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#087EAB"),
        spaceBefore=15,
        spaceAfter=8
    )

    result_data = record.get("result_data", {})

    if isinstance(result_data, str):
        try:
            result_data = json.loads(result_data)
        except json.JSONDecodeError:
            result_data = {}

    story = []

    story.append(Paragraph("TRUTHSCAN AI", title_style))

    story.append(Paragraph(
        "Digital Forensics Analysis Report",
        styles["Heading2"]
    ))

    story.append(Spacer(1, 15))

    # GENERAL DETAILS
    details = [
        ["Report ID", str(record["id"])],
        ["Analysis Type", str(record["analysis_type"])],
        ["Date and Time", str(record["created_at"])]
    ]

    # Show risk details only for text and URL analysis
    if record["analysis_type"] in ["Text Analysis", "URL Analysis"]:

        details.append([
            "Risk Score",
            str(record["risk_score"]) + "/100"
        ])

        details.append([
            "Risk Level",
            str(record["risk_level"])
        ])

    table = Table(
        details,
        colWidths=[45 * mm, 110 * mm]
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1),
         colors.HexColor("#DCEEF7")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(table)

    # INPUT DETAILS
    story.append(Paragraph("Input Details", heading_style))

    input_text = str(record["input_data"])

    input_text = (
        input_text
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )

    story.append(Paragraph(input_text, styles["BodyText"]))

    # FILE METADATA
    if record["analysis_type"] == "File Analysis":

        story.append(Paragraph(
            "File Metadata",
            heading_style
        ))

        metadata = [
            ["File Name", str(result_data.get("filename", "N/A"))],
            ["Extension", str(result_data.get("extension", "N/A"))],
            ["File Size", str(result_data.get("file_size", "N/A")) + " bytes"],
            ["Estimated MIME Type", str(result_data.get("mime_type", "N/A"))]
        ]

        metadata_table = Table(
            metadata,
            colWidths=[55 * mm, 100 * mm]
        )

        metadata_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1),
             colors.HexColor("#DCEEF7")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP")
        ]))

        story.append(metadata_table)

    # DETECTED INDICATORS
    story.append(Paragraph(
        "Detected Indicators",
        heading_style
    ))

    indicators = result_data.get("indicators", [])

    if indicators:

        indicator_rows = [["Category", "Indicator"]]

        for item in indicators:
            indicator_rows.append([
                str(item.get("category", "")),
                str(item.get("keyword", ""))
            ])

        indicator_table = Table(
            indicator_rows,
            colWidths=[70 * mm, 85 * mm]
        )

        indicator_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#DCEEF7")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP")
        ]))

        story.append(indicator_table)

    else:
        story.append(Paragraph(
            "No configured indicators detected.",
            styles["BodyText"]
        ))

    # SHA-256 HASH
    if "sha256" in result_data:

        story.append(Paragraph(
            "SHA-256 Hash",
            heading_style
        ))

        story.append(Paragraph(
            str(result_data["sha256"]),
            styles["Code"]
        ))

    # DISCLAIMER
    story.append(Spacer(1, 25))

    story.append(Paragraph(
        "Disclaimer: Automated analysis results are indicators "
        "and do not independently confirm fraud or malicious activity. "
        "File metadata and hash values do not establish file safety.",
        styles["Italic"]
    ))

    story.append(Spacer(1, 15))

    story.append(Paragraph(
        "Generated by TruthScan AI",
        styles["Normal"]
    ))

    document.build(story)

    return filepath
