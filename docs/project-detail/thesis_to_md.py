#!/usr/bin/env python3
"""Chuyển toàn văn đồ án (thesis/chapters/*.tex) sang pandoc markdown cho Phần II của PROJECT_DETAIL.docx.

- Đánh số chương, mục, bảng, hình như bản PDF và thay \\ref bằng số (pandoc không tự làm).
- Hình: trang N của docs/architecture/export/sentinel-pulse-architecture.pdf → PNG đã xuất sẵn (không xuất lại).
- Trích dẫn giữ dạng [@key]; build_project_detail.py chạy citeproc trên cả bài.
- Không sửa thesis/.

Cách dùng: python3 docs/project-detail/thesis_to_md.py OUT.md
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
CH = ROOT / "thesis/chapters"
ORDER = ["abstract", "abbreviations", "introduction", "background", "related-work", "design",
         "implementation", "evaluation", "discussion", "conclusion"]
PAGES = {1: "1-tong-quan.png", 2: "2-probe-ebpf.png", 3: "3-worker-mo-hinh-token.png",
         4: "4-hoc-va-danh-gia.png", 5: "5-tong-quan-phan-ml.png"}
EVENT = re.compile(r"\\(chapter\*?|section|subsection)\{|\\begin\{(longtable|sidewaysfigure|figure)\}"
                   r"|\\end\{(longtable|sidewaysfigure|figure)\}|\\caption\{|\\label\{([^}]*)\}")


def number(tex):
    """Gắn số vào tiêu đề và caption; trả (tex mới, nhãn → số)."""
    ch = sec = sub = tab = fig = 0
    env, cur, labels, out, pos = None, "", {}, [], 0
    for m in EVENT.finditer(tex):
        out.append(tex[pos:m.end()])
        pos = m.end()
        kind, beg, end, lab = m.group(1), m.group(2), m.group(3), m.group(4)
        if kind == "chapter":
            ch, sec, sub, tab, fig = ch + 1, 0, 0, 0, 0
            cur = str(ch)
            out.append(f"Chương {ch}. ")
        elif kind == "chapter*":
            cur = ""
        elif kind == "section":
            sec, sub = sec + 1, 0
            cur = f"{ch}.{sec}"
            out.append(cur + " ")
        elif kind == "subsection":
            sub += 1
            cur = f"{ch}.{sec}.{sub}"
            out.append(cur + " ")
        elif beg:
            env = "tab" if beg == "longtable" else "fig"
            if env == "tab":
                tab += 1
            else:
                fig += 1
        elif end:
            env = None
        elif m.group(0).startswith("\\caption"):
            out.append(f"Bảng {ch}.{tab}. " if env == "tab" else f"Hình {ch}.{fig}. ")
        elif lab is not None:
            labels[lab] = f"{ch}.{tab}" if env == "tab" else f"{ch}.{fig}" if env == "fig" else cur
    out.append(tex[pos:])
    return "".join(out), labels


def figures(tex):
    tex = re.sub(r"\\(begin|end)\{sidewaysfigure\}", r"\\\1{figure}", tex)

    def img(m):
        return r"\includegraphics[width=16cm]{docs/architecture/export/" + PAGES[int(m.group(1))] + "}"
    return re.sub(r"\\includegraphics\[[^\]]*page=(\d+)\]\{[^}]*\}", img, tex)


def simple_columns(tex):
    """pandoc đọc mất chữ số đầu ô khi cột khai báo >{\\raggedright\\arraybackslash}p{\\dimexpr ...}; rút về p{X\\linewidth}."""
    return re.sub(r">\{\\raggedright\\arraybackslash\}p\{\\dimexpr ([0-9.]+)\\linewidth-2\\tabcolsep\\relax\}",
                  r"p{\1\\linewidth}", tex)


# Docx không ghi khoảng tin cậy (quy ước tài liệu họp và tài liệu này); số điểm giữ nguyên.
CI_SUBS = [
    (r" \(CI [\d,]+--[\d,]+%\)", ""),
    (r" ?\\\[CI 95% theo vòng\\\]", ""),
    (r" ?\\\[CI 95%\\\]", ""),
    (r",? CI \\\[\d[\d,.]*; \d[\d,.]*\\\]", ""),
    (r" \\\[\d[\d,.]*; ?\d[\d,.]*\\\]", ""),
    (r", khoảng tin cậy 95% \\\[\d+; \d+\\\] \(bootstrap ghép cặp theo bản ghi, trong từng kịch bản\)", ""),
    (r", khoảng tin cậy 95% \(bootstrap ghép cặp theo bản ghi, trong từng kịch bản\)", ""),
    (r", khoảng tin cậy 95% [\d,]+--[\d,]+%", ""),
    (r"\(0,26%, 0,23--0,29%\)", "(0,26%)"),
    (r", với khoảng tin cậy 95%\.", "."),
    (r" Cận dưới CI của recall là [^.]*\(t3\), nên khẳng định được recall [^.]*95%\.", ""),
    (r"Khoảng tin cậy 95% dùng Wilson cho tỉ lệ và bootstrap theo workload \(10\.000 lần\) cho gánh cảnh báo\. ", ""),
    (r"khoảng tin cậy 95% của tỉ lệ ghép theo vòng đều chứa 0, trừ một ô âm",
     "chi phí thêm không phân biệt được với 0, trừ một ô âm"),
]
CI_DROP_LINES = ("Khoảng Wilson", "Bootstrap theo cụm", "khoảng tin cậy (95% nếu không ghi khác)")


def clean_ci(md):
    for a, b in CI_SUBS:
        md = re.sub(a, b, md)
    md = "\n".join(l for l in md.split("\n") if not any(d in l for d in CI_DROP_LINES))
    left = [l for l in md.split("\n") if re.search(r"CI 95|CI \\\[|tin cậy 95|Wilson|[Bb]ootstrap", l)]
    for l in left:
        print("CÒN CI:", l[:160], file=sys.stderr)
    return md


def main(out):
    tex = "\n\n".join((CH / f"{n}.tex").read_text() for n in ORDER)
    tex = tex.replace(r"\Bigl", r"\left").replace(r"\Bigr", r"\right")   # pandoc không đổi được \Bigl sang OMML
    tex, labels = number(figures(simple_columns(tex)))
    missing = sorted(set(re.findall(r"\\ref\{([^}]*)\}", tex)) - set(labels))
    if missing:
        sys.exit(f"nhãn không tìm thấy: {missing}")
    tex = re.sub(r"\\ref\{([^}]*)\}", lambda m: labels[m.group(1)], tex)
    tex = re.sub(r"\\label\{[^}]*\}", "", tex)
    tex = re.sub(r"\\addcontentsline\{[^}]*\}\{[^}]*\}\{[^}]*\}", "", tex)
    md = subprocess.run(["pandoc", "-f", "latex", "-t", "markdown-raw_tex-raw_attribute-simple_tables-multiline_tables-grid_tables", "--wrap=none",
                         "--shift-heading-level-by=1"],
                        input=r"\newcommand{\real}[1]{#1}" + "\n" + tex, capture_output=True, text=True,
                        check=True, cwd=ROOT).stdout
    md = re.sub(r"(?m)^#{6} (.*)$", r"**\\1**", clean_ci(md))
    pathlib.Path(out).write_text(md)
    print(out, len(md.split()), "words,", len(labels), "labels")


if __name__ == "__main__":
    main(sys.argv[1])
