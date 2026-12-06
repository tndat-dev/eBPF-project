#!/usr/bin/env python3
"""Dựng docs/PROJECT_DETAIL.docx: tài liệu chi tiết của đồ án, chỉ dữ liệu mới nhất.

Cấu trúc và nguồn:
  Mở đầu       docs/project-detail/00-mo-dau.md
  Phần I       docs/project-detail/01-tong-quan.md (mục 1-8), 09-ket-qua.md (mục 9-10)
  Phần II      thesis/chapters/*.tex qua docs/project-detail/thesis_to_md.py (toàn văn đồ án)
  Phần III     docs/project-detail/20-paper.md (phần riêng của bài báo)
  Phần IV      sentinel_pulse/README.md, notes/CODE_READING_GUIDE.md
  Phần V       11-cum-hien-tai.md, 12-lenh.md (+ docs/CLUSTER_REBUILD_COMMANDS.md, testbed/cluster-restore/*.sh,
               12-4-pulse.md), 13-pulse-cum-moi.md, 14-du-lieu-repo.md
  Phụ lục      biên nhận lượt cuối (validation-evidence/results-20261201/pulse-live-diurnal-final-1128/README.md),
               30-trang-thai.md
  Tài liệu tham khảo: citeproc trên thesis/references.bib + mục chỉ có trong paper/latex/references.bib
  Hình: docs/architecture/export/*.png đã xuất sẵn (không xuất lại draw.io)

Quy ước docx: không ghi khoảng tin cậy, không biểu đồ dữ liệu, chữ đen Arial.

Cách chạy (từ gốc repo): python3 docs/project-detail/build_project_detail.py
Cần pandoc; định dạng lại style bằng python-docx (uv run --with python-docx).
"""
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = ROOT / "docs/project-detail"
OUT_MD = HERE / "PROJECT_DETAIL.md"
OUT_DOCX = ROOT / "docs/PROJECT_DETAIL.docx"
FIG = "docs/architecture/export"
RECEIPT = "validation-evidence/results-20261201/pulse-live-diurnal-final-1128/README.md"
GFM = "gfm+pipe_tables+attributes+implicit_figures"


def no_ci(text):
    """Bỏ khoảng tin cậy và các dòng phương pháp khoảng tin cậy (quy ước docx)."""
    drop = ("Khoảng Wilson", "Bootstrap theo cụm", "| Thống kê | Wilson", "wilson1927", "efron1993")
    lines = [l for l in text.splitlines() if not any(d in l for d in drop)]
    text = "\n".join(lines) + "\n"
    text = re.sub(r" ?\[CI 95 %\]", "", text)
    text = re.sub(r" \[\d[\d,.]*; \d[\d,.]*\]", "", text)      # [96,19; 98,01]
    text = re.sub(r" \[\d[\d.]*, \d[\d.]*\]", "", text)        # [98.8, 100] (biên nhận tiếng Anh)
    return text


FIGURES = {
    "## 4. Kiến trúc hệ thống": [("1-tong-quan.png", "Hình 1. Tổng quan Sentinel Pulse"),
                                  ("5-tong-quan-phan-ml.png", "Hình 2. Phần học máy")],
    "### 4.1 Đường đi của một syscall": [("2-probe-ebpf.png", "Hình 3. Probe eBPF")],
    "## 5. Mô hình phát hiện, chi tiết": [("3-worker-mo-hinh-token.png", "Hình 4. Worker và mô hình token")],
    "## 8. Phương pháp đánh giá": [("4-hoc-va-danh-gia.png", "Hình 5. Học và đánh giá")],
}


def add_figures(text):
    for head, figs in FIGURES.items():
        block = "".join(f"\n![{cap}]({FIG}/{f}){{width=16cm}}\n" for f, cap in figs)
        text = text.replace(head + "\n", head + "\n" + block, 1)
    return text


def plain_links(text):
    """Liên kết tương đối của markdown trong repo không mở được trong docx: giữ chữ, bỏ đích."""
    return re.sub(r"\[([^\]]+)\]\((?!https?:)[^)]*\)", r"\1", text)


def demote(text, letter, title):
    """Tiêu đề '# ...' thành '## <title>', các mức dưới hạ một bậc.
    File tự đánh số (hướng dẫn đọc code): giữ số gốc sau <letter>., vì trong bài trỏ tới số đó.
    File không đánh số: đánh <letter>.n tuần tự; letter=None thì không đánh số."""
    heads = [l for l in text.split("\n") if re.match(r"^#{2,4} ", l)]
    numbered = any(re.match(r"^#{2,4} \d", l) for l in heads)
    out, n, fence = [], [0, 0, 0], False
    for line in text.split("\n"):
        if line.startswith("```"):
            fence = not fence
        m = None if fence else re.match(r"^(#{1,4}) (.*)$", line)
        if not m:
            out.append(line)
            continue
        lvl, head = len(m.group(1)), m.group(2)
        if lvl == 1:
            out.append(f"## {title}")
        elif numbered:
            num = re.match(r"^(\d+(?:\.\d+)*)\.? (.*)$", head)
            out.append(f"{'#' * (lvl + 1)} " + (f"{letter}.{num.group(1)} {num.group(2)}" if num else head))
        elif letter is None:
            out.append(f"{'#' * (lvl + 1)} {head}")
        else:
            i = lvl - 2
            n[i] += 1
            n[i + 1:] = [0] * (2 - i)
            out.append(f"{'#' * (lvl + 1)} {letter}." + ".".join(str(x) for x in n[:i + 1]) + f" {head}")
    return "\n".join(out)


def restore_scripts():
    out = []
    for p in sorted((ROOT / "testbed/cluster-restore").glob("*.sh")):
        head = [l[2:] for l in p.read_text().splitlines()[1:6] if l.startswith("# ")]
        out.append(f"#### `testbed/cluster-restore/{p.name}`\n\n" + " ".join(head) + "\n\n```bash\n"
                   + p.read_text().rstrip() + "\n```\n")
    return "\n".join(out)


def rebuild_commands():
    t = (ROOT / "docs/CLUSTER_REBUILD_COMMANDS.md").read_text()
    t = t.split("\n", 1)[1]                      # bỏ tiêu đề cấp 1
    # mục "Chưa làm" đã cũ: phần còn thiếu được khôi phục ở 12.2
    t = re.sub(r"(?s)## Chưa làm.*?(?=## Thứ tự thời gian)", "", t)
    t = re.sub(r"(?m)^## ", "#### ", t)
    t = re.sub(r"(?m)^### ", "##### ", t)
    return t


def read(name):
    return (HERE / name).read_text()


def to_markdown(gfm_text):
    """gfm → pandoc markdown (để ghép với phần thesis có trích dẫn và công thức)."""
    return subprocess.run(["pandoc", "-f", GFM, "-t", "markdown", "--wrap=none"], input=gfm_text,
                          capture_output=True, text=True, check=True).stdout


def bibliography(tmp):
    """thesis/references.bib + các mục chỉ có trong paper/latex/references.bib."""
    thesis = (ROOT / "thesis/references.bib").read_text()
    have = set(re.findall(r"(?m)^@\w+\{([^,]+),", thesis))
    extra = [e for e in re.split(r"(?m)^(?=@)", (ROOT / "paper/latex/references.bib").read_text())
             if (m := re.match(r"@\w+\{([^,]+),", e)) and m.group(1) not in have]
    path = pathlib.Path(tmp) / "references.bib"
    path.write_text(thesis + "\n" + "".join(extra))
    return path


def main():
    title, intro = read("00-mo-dau.md").split("\n", 1)
    part1 = "# Phần I. Tổng quan cho người mới\n\n" + read("01-tong-quan.md") + "\n" + read("09-ket-qua.md")
    part4 = ("# Phần IV. Mã nguồn\n\n"
             + demote((ROOT / "sentinel_pulse/README.md").read_text(), "A",
                      "A. Bản đồ mã nguồn (`sentinel_pulse/README.md`)") + "\n\n"
             + demote((ROOT / "notes/CODE_READING_GUIDE.md").read_text(), "B",
                      "B. Hướng dẫn đọc code tới từng hàm (`notes/CODE_READING_GUIDE.md`)"))
    part5 = ("# Phần V. Cụm, lệnh và dữ liệu\n\n" + read("11-cum-hien-tai.md") + "\n"
             + read("12-lenh.md").replace("<<REBUILD>>", rebuild_commands())
             .replace("<<RESTORE>>", restore_scripts()).replace("<<PULSE>>", read("12-4-pulse.md"))
             + "\n" + read("13-pulse-cum-moi.md") + "\n" + read("14-du-lieu-repo.md"))
    receipt = ("# Phụ lục\n\n" + demote((ROOT / RECEIPT).read_text(), None,
               f"Phụ lục A. Biên nhận của lượt live cuối (nguyên văn tiếng Anh, `{RECEIPT}`)"))
    gfm_md = [to_markdown(plain_links(no_ci(p))) for p in (intro, add_figures(part1), part4, part5, receipt)]
    with tempfile.TemporaryDirectory() as tmp:
        thesis_md = pathlib.Path(tmp) / "thesis.md"
        subprocess.run([sys.executable, str(HERE / "thesis_to_md.py"), str(thesis_md)], check=True)
        part2 = ("# Phần II. Toàn văn đồ án\n\nChuyển nguyên văn từ bản LaTeX của đồ án (`thesis/chapters/*.tex`, "
                 "bản PDF: `thesis/main.pdf`). Số chương, mục, bảng và hình giữ như bản PDF; khoảng tin cậy được "
                 "bỏ theo quy ước của tài liệu này.\n\n" + thesis_md.read_text())
        doc = [gfm_md[0], gfm_md[1], part2, read("20-paper.md"), gfm_md[2], gfm_md[3], gfm_md[4],
               read("30-trang-thai.md")]
        text = "\n\n".join(d.rstrip() + "\n" for d in doc)
        OUT_MD.write_text(text)
        bib = bibliography(tmp)
        subprocess.run(["pandoc", str(OUT_MD), "-f", "markdown", "-o", str(OUT_DOCX),
                        "--reference-doc", str(HERE / "reference.docx"), "--resource-path", str(ROOT),
                        "--toc", "--toc-depth=2", "--no-highlight", "-M", "toc-title=Mục lục",
                        "--citeproc", "--bibliography", str(bib), "-M", "lang=vi-VN",
                        "-M", "reference-section-title=Tài liệu tham khảo",
                        "-M", "title=" + title.lstrip("# ").strip()], check=True, cwd=ROOT)
    subprocess.run(["uv", "run", "-q", "--with", "python-docx", "python3", str(HERE / "style_docx.py"),
                    str(OUT_DOCX)], check=True)
    print(OUT_DOCX, OUT_DOCX.stat().st_size, "bytes")


if __name__ == "__main__":
    sys.exit(main())
