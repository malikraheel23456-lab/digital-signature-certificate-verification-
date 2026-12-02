"""PDF report generation."""
from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.units import mm


def create_verification_pdf(result):
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm,
                            topMargin=18*mm, bottomMargin=18*mm)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("Digital Signature Verification Report", styles["Title"]),
        Spacer(1, 8*mm),
        Paragraph("Academic prototype report — RSA-PSS + SHA-256", styles["Normal"]),
        Spacer(1, 8*mm)
    ]
    rows = [
        ["Field", "Result"],
        ["Document", result.get("filename", "Unknown")],
        ["Verification time", result.get("timestamp", "")],
        ["Digital signature", result.get("signature_status", "NOT CHECKED")],
        ["Registered employee", result.get("employee_name", "Not selected")],
        ["Employee role", result.get("employee_role", "Not available")],
        ["Registered key trust", result.get("trust_status", "NOT CHECKED")],
        ["SHA-256 public-key fingerprint", result.get("fingerprint", "")],
        ["Approval workflow", result.get("approval_summary", "Not checked")],
        ["X.509 certificate status", result.get("certificate_status", "NOT PROVIDED")],
        ["Certificate subject", result.get("certificate_subject", "")],
        ["Certificate issuer", result.get("certificate_issuer", "")],
        ["Certificate expiry", result.get("certificate_expiry", "")],
        ["Certificate key match", result.get("certificate_key_match", "")],
        ["Issuer validation", result.get("certificate_issuer_check", "")],
        ["Revocation check", result.get("certificate_revocation_check", "")],
        ["Certificate SHA-256 fingerprint", result.get("certificate_fingerprint", "")]
    ]
    table = Table(rows, colWidths=[55*mm, 110*mm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("GRID", (0,0), (-1,-1), 0.5, colors.HexColor("#B7C9D6")),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("LEFTPADDING", (0,0), (-1,-1), 7),
        ("RIGHTPADDING", (0,0), (-1,-1), 7),
        ("TOPPADDING", (0,0), (-1,-1), 7),
        ("BOTTOMPADDING", (0,0), (-1,-1), 7)
    ]))
    story.extend([
        table, Spacer(1, 8*mm),
        Paragraph("Interpretation", styles["Heading2"]),
        Paragraph(result.get("interpretation", ""), styles["BodyText"]),
        Spacer(1, 5*mm),
        Paragraph("A valid signature proves that the corresponding private key signed these exact bytes. "
                  "The employee registry is an educational, app-managed directory, not a production PKI "
                  "or legal identity authority.", styles["Italic"])
    ])
    doc.build(story)
    return buffer.getvalue()
