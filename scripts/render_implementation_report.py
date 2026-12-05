"""Render the implementation report from its Markdown source using the pinned ReportLab wheel."""

from __future__ import annotations

import argparse
from pathlib import Path
from xml.sax.saxutils import escape

import reportlab
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

ROOT = Path(__file__).resolve().parents[1]
INK = colors.HexColor("#142d39")
GREEN = colors.HexColor("#116c61")
MUTED = colors.HexColor("#42616b")
MARGIN = 55


def _make_table(rows: list[list[str]], styles: dict[str, ParagraphStyle]) -> Table:
    """Size the two supported report tables to the A4 text frame."""
    widths = {2: [131, 341], 3: [108, 181, 183]}[len(rows[0])]
    if any(len(row) != len(widths) for row in rows):
        raise ValueError("Inconsistent column count in a report table")
    cells = [
        [Paragraph(escape(value), styles["table_head" if index == 0 else "cell"]) for value in row]
        for index, row in enumerate(rows)
    ]
    table = Table(cells, colWidths=widths, hAlign="LEFT", repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#d9eee9")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f4")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return table


def render(source: Path, destination: Path) -> None:
    """Render numbered sections, paragraphs and tables from the project's report source."""
    fonts_dir = Path(reportlab.__file__).resolve().parent / "fonts"
    for name, filename in [("ReportBody", "Vera.ttf"), ("ReportBold", "VeraBd.ttf")]:
        pdfmetrics.registerFont(TTFont(name, str(fonts_dir / filename)))
    base = ParagraphStyle("base", fontName="ReportBody", fontSize=11.5, leading=16.6,
                          textColor=INK, spaceAfter=8)
    styles = {
        "heading": ParagraphStyle("heading", parent=base, fontName="ReportBold", fontSize=21,
                                  leading=26, spaceAfter=15),
        "subheading": ParagraphStyle("subheading", parent=base, fontName="ReportBold",
                                     textColor=GREEN, fontSize=12.5, leading=16, spaceAfter=6),
        "caption": ParagraphStyle("caption", parent=base, textColor=MUTED, fontSize=10, leading=13.5),
        "cell": ParagraphStyle("cell", parent=base, fontSize=10.6, leading=14.7),
        "table_head": ParagraphStyle("table_head", parent=base, fontName="ReportBold",
                                    textColor=GREEN, fontSize=10.7, leading=14.7),
    }
    header, *sections = source.read_text(encoding="utf-8").strip().split("\n## ")
    title, metadata = header.strip().splitlines()
    course, _, author, date = [entry.strip() for entry in metadata.split("•")]
    title = title.removeprefix("# ")
    if not sections:
        raise ValueError("Report has no numbered sections")
    story = []
    for index, section in enumerate(sections):
        if index:
            story.append(PageBreak())
        heading, *lines = section.strip().splitlines()
        story.append(Paragraph(escape(heading), styles["heading"]))
        rows = []
        for line in [*lines, ""]:
            if line.startswith("|"):
                cells = [cell.strip() for cell in line.strip("|").split("|")]
                if not all(set(cell) <= {":", "-"} for cell in cells):
                    rows.append(cells)
                continue
            if rows:
                story.extend([_make_table(rows, styles), Spacer(1, 10)])
                rows.clear()
            if line.startswith("### "):
                story.append(Paragraph(escape(line[4:]), styles["subheading"]))
            elif line:
                style = styles["caption"] if line.startswith("Evidence:") else base
                story.append(Paragraph(escape(line), style))

    def frame(canvas, document):
        width, height = A4
        canvas.setStrokeColor(colors.HexColor("#bed3d1"))
        canvas.line(MARGIN, height-55, width-MARGIN, height-55)
        canvas.line(MARGIN, 47, width-MARGIN, 47)
        canvas.setFillColor(GREEN)
        canvas.setFont("ReportBold", 10)
        canvas.drawString(MARGIN, height-42, "PARSER REPAIR  /  IMPLEMENTATION REPORT")
        canvas.setFillColor(MUTED)
        canvas.setFont("ReportBody", 10)
        canvas.drawRightString(width-MARGIN, height-42, course)
        canvas.drawString(MARGIN, 30, f"{author}   •   {date}")
        canvas.drawRightString(width-MARGIN, 30, str(document.page))

    document = SimpleDocTemplate(str(destination), pagesize=A4, rightMargin=MARGIN,
                                 leftMargin=MARGIN, topMargin=70, bottomMargin=58,
                                 title=title, author=author, invariant=1)
    document.build(story, onFirstPage=frame, onLaterPages=frame)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "docs" / "IMPLEMENTATION_REPORT.md")
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "IMPLEMENTATION_REPORT.pdf")
    args = parser.parse_args()
    render(args.source, args.out)
