#!/usr/bin/env python3
"""Định dạng lại docx do pandoc sinh: Arial, chữ đen, bảng có viền, code Courier New, A4 lề hẹp."""
import sys

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

BLACK = RGBColor(0, 0, 0)


def set_font(style, name, size=None, bold=None):
    f = style.font
    f.name = name
    f.color.rgb = BLACK
    if size:
        f.size = Pt(size)
    if bold is not None:
        f.bold = bold
    rpr = style.element.get_or_add_rPr()
    fonts = rpr.find(qn("w:rFonts"))
    if fonts is None:
        fonts = OxmlElement("w:rFonts")
        rpr.append(fonts)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        fonts.set(qn(a), name)
    for a in ("w:asciiTheme", "w:hAnsiTheme", "w:cstheme", "w:eastAsiaTheme"):
        fonts.attrib.pop(qn(a), None)


def borders(table):
    tblPr = table._tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement(f"w:{edge}")
        e.set(qn("w:val"), "single")
        e.set(qn("w:sz"), "4")
        e.set(qn("w:color"), "000000")
        b.append(e)
    old = tblPr.find(qn("w:tblBorders"))
    if old is not None:
        tblPr.remove(old)
    tblPr.append(b)


def fit_columns(table, total_cm=17.4):
    """Chia bề rộng cột theo độ dài nội dung (gfm bỏ qua tỉ lệ dấu '-' của pipe table)."""
    rows = table.rows
    ncol = len(table.columns)
    if ncol < 2:
        return
    need, minw = [], []
    for c in range(ncol):
        cells = [r.cells[c].text for r in rows if c < len(r.cells)]
        lens = sorted(len(x) for x in cells)
        need.append(min(max(lens[int(0.8 * (len(lens) - 1))] if lens else 1, 4), 70))
        longest = min(max((len(w) for x in cells for w in x.split()), default=1), 22)
        minw.append(0.19 * longest + 0.45)          # cm, chữ 9 pt cộng lề ô
    spare = max(total_cm - sum(minw), 0)
    widths = [Cm(m + spare * n / sum(need)) for m, n in zip(minw, need)]
    tblPr = table._tbl.tblPr
    lay = tblPr.find(qn("w:tblLayout"))
    if lay is None:
        lay = OxmlElement("w:tblLayout")
        tblPr.append(lay)
    lay.set(qn("w:type"), "fixed")
    tw = tblPr.find(qn("w:tblW"))
    if tw is None:
        tw = OxmlElement("w:tblW")
        tblPr.append(tw)
    tw.set(qn("w:type"), "dxa")
    tw.set(qn("w:w"), str(int(total_cm * 567)))
    grid = table._tbl.tblGrid
    for gc, w in zip(grid.findall(qn("w:gridCol")), widths):
        gc.set(qn("w:w"), str(int(w.cm * 567)))
    for r in rows:
        for c, cell in enumerate(r.cells[:ncol]):
            cell.width = widths[c]


def main(path):
    doc = Document(path)
    names = {s.name for s in doc.styles}
    for n in ("Normal", "Body Text", "First Paragraph", "Compact", "Title", "Subtitle", "Caption",
              "Image Caption", "Table Caption", "TOC Heading", "Hyperlink"):
        if n in names:
            set_font(doc.styles[n], "Arial", 10.5 if n in ("Normal", "Body Text", "First Paragraph", "Compact") else None)
    sizes = {1: 16, 2: 14, 3: 12, 4: 11, 5: 10.5}
    for lvl, sz in sizes.items():
        n = f"Heading {lvl}"
        if n in names:
            set_font(doc.styles[n], "Arial", sz, True)
    for n in ("Source Code", "Verbatim Char"):
        if n in names:
            set_font(doc.styles[n], "Courier New", 8)
    for sec in doc.sections:
        sec.orientation = WD_ORIENT.PORTRAIT
        sec.page_width, sec.page_height = Cm(21), Cm(29.7)
        sec.left_margin = sec.right_margin = Cm(1.8)
        sec.top_margin = sec.bottom_margin = Cm(1.8)
    for t in doc.tables:
        borders(t)
        fit_columns(t)
        for row in t.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    for r in p.runs:
                        r.font.size = Pt(9)
    # Word cập nhật mục lục khi mở file
    settings = doc.settings.element
    uf = settings.find(qn("w:updateFields"))
    if uf is None:
        uf = OxmlElement("w:updateFields")
        settings.append(uf)
    uf.set(qn("w:val"), "true")
    doc.save(path)


if __name__ == "__main__":
    main(sys.argv[1])
