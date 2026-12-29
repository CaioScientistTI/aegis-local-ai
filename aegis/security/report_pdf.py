"""Gerador de Laudo Técnico AppSec P0/P1/P2 em PDF (ReportLab)."""

from __future__ import annotations

import io
from html import escape
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_audit_pdf_bytes(run: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=1.6 * cm,
        rightMargin=1.6 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title=f"Laudo AppSec Aegis — {run['id']}",
        author="Aegis Local AI",
    )

    styles = getSampleStyleSheet()
    navy = colors.HexColor("#06264D")
    cyan = colors.HexColor("#0877B8")
    dark = colors.HexColor("#0B131E")
    muted = colors.HexColor("#4B5563")
    border = colors.HexColor("#D1D9E6")

    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=16, leading=20, textColor=navy)
    sub = ParagraphStyle("Sub", parent=styles["Normal"], fontName="Helvetica", fontSize=9.5, leading=13, textColor=muted, spaceAfter=8)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=navy, spaceBefore=10, spaceAfter=5)
    th = ParagraphStyle("TH", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.3, leading=11, textColor=colors.white)
    td = ParagraphStyle("TD", parent=styles["Normal"], fontName="Helvetica", fontSize=8.0, leading=11, textColor=dark, wordWrap="CJK")
    td_b = ParagraphStyle("TDB", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.0, leading=11, textColor=dark, wordWrap="CJK")

    story = [
        Paragraph(f"LAUDO TÉCNICO APPSEC — AEGIS LOCAL AI ({escape(str(run['id']))})", h1),
        Paragraph(
            f"Auditoria defensiva executada em alvo explicitamente autorizado. Data UTC: {escape(str(run['created_at']))}",
            sub,
        ),
        HRFlowable(width="100%", thickness=2, color=cyan, spaceAfter=10),
    ]

    summary_rows = [
        [Paragraph("Métrica", th), Paragraph("Resultado", th)],
        [Paragraph("Alvo autorizado", td_b), Paragraph(escape(str(run["target_path"])), td)],
        [Paragraph("Score de Segurança", td_b), Paragraph(f"<b>{run['security_score']}/100</b> — {escape(str(run['verdict']))}", td)],
        [
            Paragraph("Achados por severidade", td_b),
            Paragraph(
                f"P0 Crítico: <b>{run['p0_count']}</b> &nbsp;|&nbsp; P1 Alto: <b>{run['p1_count']}</b> &nbsp;|&nbsp; P2 Médio: <b>{run['p2_count']}</b>",
                td,
            ),
        ],
        [Paragraph("Arquivos analisados", td_b), Paragraph(str(run["files_scanned"]), td)],
        [Paragraph("Motores utilizados", td_b), Paragraph(escape(", ".join(run.get("scanners_used", []))), td)],
    ]
    summary_table = Table(summary_rows, colWidths=[4.8 * cm, 13.0 * cm])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), navy),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("GRID", (0, 0), (-1, -1), 0.5, border),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 8))

    findings = run.get("findings", [])
    story.append(Paragraph(f"Achados Priorizados ({len(findings)})", h2))

    if not findings:
        story.append(Paragraph("Nenhum achado estático P0/P1/P2 foi detectado neste alvo.", td))
    else:
        rows = [[
            Paragraph("Sev.", th),
            Paragraph("Regra / OWASP", th),
            Paragraph("Localização", th),
            Paragraph("Descrição &amp; Remediação", th),
        ]]
        for item in findings[:80]:
            sev = escape(str(item.get("severity", "P2")))
            rule_block = f"<b>{escape(str(item.get('rule_id', '')))}</b><br/>{escape(str(item.get('cwe', '')))}<br/>{escape(str(item.get('owasp', '')))}"
            loc_block = f"{escape(str(item.get('file_path', '')))}:{escape(str(item.get('line', 1)))}"
            desc_block = (
                f"<b>{escape(str(item.get('title', '')))}</b><br/>"
                f"<i>Trecho:</i> {escape(str(item.get('snippet', ''))[:140])}<br/>"
                f"<i>Correção:</i> {escape(str(item.get('remediation', '')))}"
            )
            rows.append([
                Paragraph(f"<b>{sev}</b>", td_b),
                Paragraph(rule_block, td),
                Paragraph(loc_block, td),
                Paragraph(desc_block, td),
            ])
        table = Table(rows, colWidths=[1.3 * cm, 3.8 * cm, 3.8 * cm, 8.9 * cm], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ("GRID", (0, 0), (-1, -1), 0.5, border),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(table)

    doc.build(story)
    return buf.getvalue()
