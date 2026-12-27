"""PDF report."""
import io
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import __version__

_FONTS = Path(__file__).parent / "static" / "fonts"
pdfmetrics.registerFont(TTFont("HH", str(_FONTS / "DejaVuSans.ttf")))
pdfmetrics.registerFont(TTFont("HH-Bold", str(_FONTS / "DejaVuSans-Bold.ttf")))
_GLYPHS = pdfmetrics.getFont("HH").face.charToGlyph

DARK, RED, ORANGE, GREEN = (colors.HexColor(c) for c in ("#0b1220", "#d3152c", "#c25a00", "#15803d"))
GREY, LINE, SOFT = (colors.HexColor(c) for c in ("#5b6576", "#d9dee7", "#f4f6f9"))
TONE = {"Phishing": RED, "Suspicious": ORANGE, "Low risk": GREEN, "malicious": RED, "suspicious": ORANGE, "clean": GREEN,
        "fail": RED, "weak": ORANGE, "pass": GREEN}
STATUS = {"malicious": "Malicious", "suspicious": "Suspicious", "clean": "No flags", "not_found": "Not found",
          "error": "Unavailable", "skipped": "Not checked"}

BODY = ParagraphStyle("b", fontName="HH", fontSize=8.5, leading=12, wordWrap="CJK")
SMALL = ParagraphStyle("s", parent=BODY, fontSize=7.5, leading=10.5, textColor=GREY)
HEAD = ParagraphStyle("h", parent=BODY, fontName="HH-Bold", fontSize=11.5, leading=15, spaceBefore=11, spaceAfter=5, wordWrap=None, keepWithNext=1)
WORDS = ParagraphStyle("w", parent=BODY, wordWrap=None)


def _text(value, limit=600):
    """Escape and drop characters the font cannot draw."""
    value = "".join(c if ord(c) in _GLYPHS or c.isspace() else "" for c in str(value or ""))
    return escape(value if len(value) <= limit else value[:limit] + "…")


def _cell(value, style=BODY, tone=None, bold=False, limit=600):
    text = _text(value, limit)
    if bold:
        text = f'<font name="HH-Bold">{text}</font>'
    if tone:
        text = f'<font color="{tone.hexval().replace("0x", "#")}">{text}</font>'
    return Paragraph(text or "–", style)


def _table(rows, widths, header=True):
    if header:
        rows = [[_cell(c, SMALL, bold=True) for c in rows[0]]] + rows[1:]
    table = Table(rows, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
             ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
             ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), SOFT))
    table.setStyle(TableStyle(style))
    return table


def _decorate(canvas, doc):
    width, height = A4
    canvas.saveState()
    if doc.page == 1:
        canvas.setFillColor(DARK)
        canvas.rect(0, height - 26 * mm, width, 26 * mm, stroke=0, fill=1)
        canvas.setFont("HH-Bold", 18)
        canvas.setFillColor(colors.white)
        canvas.drawString(16 * mm, height - 14 * mm, "Hook")
        canvas.setFillColor(colors.HexColor("#ff2e48"))
        canvas.drawString(16 * mm + pdfmetrics.stringWidth("Hook", "HH-Bold", 18), height - 14 * mm, "Hunter")
        canvas.setFillColor(colors.HexColor("#c3cad6"))
        canvas.setFont("HH", 8.5)
        canvas.drawString(16 * mm, height - 20 * mm, "Phishing analysis report")
    canvas.setFont("HH", 7)
    canvas.setFillColor(GREY)
    canvas.drawString(16 * mm, 9 * mm, f"HookHunter {__version__}  ·  Links are defanged (hxxp, [.]) so they cannot be opened by mistake")
    canvas.drawRightString(width - 16 * mm, 9 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(r):
    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=17 * mm,
                            title=f"HookHunter report: {r['verdict']}", author="HookHunter")
    tone = TONE[r["verdict"]]
    label = ParagraphStyle("v", fontName="HH-Bold", fontSize=17, leading=22, textColor=colors.white)
    small = ParagraphStyle("vs", fontName="HH", fontSize=8.5, leading=12, textColor=colors.white)
    right = ParagraphStyle("vr", parent=label, alignment=2)
    text = {"Phishing": "This message or link shows clear signs of a phishing attempt.",
            "Suspicious": "Some signs of phishing were found. Treat with caution.",
            "Low risk": "No strong signs of phishing were found. This does not prove that it is safe."}[r["verdict"]]
    banner = Table([[[Paragraph(f"Verdict: {r['verdict']}", label), Paragraph(text, small)],
                     [Paragraph(f"{r['confidence']}%", right), Paragraph("Confidence", ParagraphStyle("x", parent=small, alignment=2))]]],
                   colWidths=[133 * mm, 45 * mm])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), tone), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                                ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 11)]))
    flow = [Spacer(1, 15 * mm), banner, Spacer(1, 4 * mm)]

    mail = r["email"]
    info = [["Analysed", r["created"]], ["Target" if r["kind"] == "url" else "File", r["name"]]]
    if r.get("source"):
        info.append(["Sample source", r["source"]["text"]])
    if mail:
        info += [["Subject", mail["subject"]], ["From", mail["from"]], ["To", mail["to"]], ["Reply-To", ", ".join(mail["reply_to"])],
                 ["Return-Path", mail["return_path"]], ["Date", mail["date"]], ["Sending IP", mail["sender_ip"]]]
    info.append(["SHA256", r["hashes"]["sha256"]])
    if mail:
        info.append(["MD5", r["hashes"]["md5"]])
    flow.append(_table([[_cell(k, SMALL, bold=True), _cell(v)] for k, v in info if v], [32, 146], header=False))

    flow.append(Paragraph("Why this verdict", HEAD))
    if r["findings"]:
        rows = [["Finding", "Category", "Weight"]]
        rows += [[_cell(f["message"], WORDS), _cell(f["category"], SMALL), _cell(f"{f['weight']:.2f}", SMALL)] for f in r["findings"]]
        flow.append(_table(rows, [124, 36, 18]))
    else:
        flow.append(_cell("No warning signs were found."))

    if mail:
        rows = [["Check", "Result", "Detail"]]
        for key in ("spf", "dkim", "dmarc"):
            item = mail["auth"][key]
            rows.append([_cell(key.upper(), bold=True), _cell(item["result"], tone=TONE.get(item["state"]), bold=True), _cell(item["detail"], SMALL)])
        flow.append(KeepTogether([Paragraph("Email authentication", HEAD), _table(rows, [24, 32, 122])]))

    flow.append(Paragraph("Threat intelligence", HEAD))
    rows = [["Service", "Result", "Details"]]
    rows += [[_cell(s["label"], bold=True), _cell(STATUS[s["status"]], tone=TONE.get(s["status"]), bold=True), _cell(s["summary"], WORDS)]
             for s in r["intel_summary"]]
    flow.append(_table(rows, [40, 34, 104]))

    if r.get("domains"):
        rows = [["Domain", "Registered", "Age at the time"]]
        rows += [[_cell(d["domain"].replace(".", "[.]")), _cell(d["registered"]), _cell(f"{d['age_days']:,} days", tone=RED if d["age_days"] < 31 else None)]
                 for d in r["domains"]]
        flow.append(KeepTogether([Paragraph("Domain age", HEAD), _table(rows, [98, 40, 40])]))

    if r["urls"]:
        flow.append(Paragraph(f"URLs ({len(r['urls'])})", HEAD))
        rows = [["Address", "Status", "Notes"]]
        for u in r["urls"][:25]:
            notes = "; ".join(f["message"] for f in u["findings"])
            rows.append([_cell(u["defanged"], SMALL, limit=220), _cell(STATUS[u["status"]], SMALL, TONE.get(u["status"]), True), _cell(notes, SMALL)])
        flow.append(_table(rows, [86, 24, 68]))
        if len(r["urls"]) > 25:
            flow.append(_cell(f"{len(r['urls']) - 25} more URLs are listed in the web version.", SMALL))

    if r["attachments"]:
        flow.append(Paragraph(f"Attachments ({len(r['attachments'])})", HEAD))
        for a in r["attachments"][:15]:
            rows = [["Name", a["name"]], ["Type and size", f"{a['type']}, {a['size']:,} bytes"], ["MD5", a["md5"]], ["SHA1", a["sha1"]],
                    ["SHA256", a["sha256"]], ["Notes", "; ".join(f["message"] for f in a["findings"]) or "No flags"]]
            flow += [KeepTogether([_table([[_cell(k, SMALL, bold=True), _cell(v, SMALL)] for k, v in rows], [32, 146], header=False)]), Spacer(1, 3 * mm)]

    flow += [Spacer(1, 3 * mm), _cell("Confidence is a rule-based score built from the weights above, not a measured probability. "
                                      "Services marked “Not checked” or “Unavailable” did not contribute.", ParagraphStyle("n", parent=SMALL, wordWrap=None))]
    doc.build(flow, onFirstPage=_decorate, onLaterPages=_decorate)
    return out.getvalue()
