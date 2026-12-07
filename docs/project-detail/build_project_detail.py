#!/usr/bin/env python3
"""Dựng docs/PROJECT_DETAIL.docx: tài liệu chi tiết của đồ án, chỉ hệ thống cuối và dữ liệu mới nhất.

Cấu trúc và nguồn (docs/project-detail/):
  Mở đầu       00-mo-dau.md
  Phần I       01-tong-quan.md (mục 1-8), 09-ket-qua.md (mục 9-10)
  Phần II      11-dung-cum.md (mục 11: dựng cụm, cài nền tảng, kiểm tra), 12-cum-hien-tai.md (mục 12),
               13-chay-pulse.md + 13-pulse-cum-moi.md + 13-du-lieu-repo.md + 13-anh-demo.md (mục 13: chạy Pulse và lấy kết quả)
               Thứ tự do chủ đồ án đặt 07/12: dựng cụm lên đầu Phần II; phần chạy Pulse là một mục riêng ở cuối.
               Mục 11 và 13 viết tay theo từng bước (lệnh dễ đọc, mỗi dòng một lệnh, có bước kiểm tra), tương đương
               docs/CLUSTER_REBUILD_COMMANDS.md và testbed/cluster-restore/*.sh; hai nguồn này giữ bản đầy đủ (log, sự cố,
               script chạy tự động, cả các công cụ của AIMS không liên quan đồ án). Sửa lệnh ở đó thì sửa cả 11-dung-cum.md.
  Phần III     30-trang-thai.md
  Cuối         Tài liệu tham khảo: citeproc trên thesis/references.bib, kiểu số [n] (numeric.csl); chỉ liệt kê tài liệu
               được trích bằng [@khoá] trong nguồn
  Hình: docs/architecture/export/*.png đã xuất sẵn (không xuất lại draw.io)

Quy ước (chủ đồ án, 06/12): thành phần của hệ thống cuối gọi bằng tên dễ hiểu (workload model, split scoring,
exec-session model, noisy-workload threshold), không nhắc mô hình cũ, không ghi đường dẫn file code trong văn xuôi
(khối lệnh giữ nguyên). Không ghi khoảng tin cậy, không biểu đồ dữ liệu, chữ đen Arial.

Cách chạy (từ gốc repo): python3 docs/project-detail/build_project_detail.py
Cần pandoc; định dạng lại style bằng python-docx (uv run --with python-docx).
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = ROOT / "docs/project-detail"
OUT_MD = HERE / "PROJECT_DETAIL.md"
OUT_DOCX = ROOT / "docs/PROJECT_DETAIL.docx"
FIG = "docs/architecture/export"
# Tài liệu tham khảo ở cuối: chỉ các mục của thesis/references.bib được trích bằng [@khoá], đánh số theo thứ tự trích.
CSL = HERE / "numeric.csl"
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


FIGURES = {   # chỉ hình tổng quan (trang 1 của drawio, chủ đồ án sửa 07/12)
    "## 4. Kiến trúc hệ thống": [("1-tong-quan.png", "Hình 1. Kiến trúc tổng thể")],
}


def add_figures(text):
    for head, figs in FIGURES.items():
        block = "".join(f"\n![{cap}]({FIG}/{f}){{width=16cm}}\n" for f, cap in figs)
        text = text.replace(head + "\n", head + "\n" + block, 1)
    return text


def plain_links(text):
    """Liên kết tương đối của markdown trong repo không mở được trong docx: giữ chữ, bỏ đích."""
    return re.sub(r"(?<!!)\[([^\]]+)\]\((?!https?:)[^)]*\)", r"\1", text)


def read(name):
    return (HERE / name).read_text()


def to_markdown(gfm_text):
    """gfm → pandoc markdown (để ghép với phần thesis có trích dẫn và công thức)."""
    out = subprocess.run(["pandoc", "-f", GFM, "-t", "markdown", "--wrap=none"], input=gfm_text,
                         capture_output=True, text=True, check=True).stdout
    # gfm không đọc trích dẫn: \[@khoá\] → [@khoá]; thêm 2 dấu cách phía trước để giữ độ dài, vì bảng nhiều dòng
    # của pandoc định cột theo vị trí ký tự
    return re.sub(r"\\\[@([\w-]+)\\\]", r"  [@\1]", out)


def main():
    title, intro = read("00-mo-dau.md").split("\n", 1)
    part1 = "# Phần I. Tổng quan\n\n" + read("01-tong-quan.md") + "\n" + read("09-ket-qua.md")
    part2 = "# Phần II. Cụm, lệnh và dữ liệu\n\n" + "\n".join(
        read(f) for f in ("11-dung-cum.md", "12-cum-hien-tai.md", "13-chay-pulse.md", "13-pulse-cum-moi.md",
                          "13-du-lieu-repo.md", "13-anh-demo.md"))
    part3 = read("30-trang-thai.md")
    doc = [to_markdown(plain_links(no_ci(p))) for p in (intro, add_figures(part1), part2, part3)]
    OUT_MD.write_text("\n\n".join(d.rstrip() + "\n" for d in doc))
    subprocess.run(["pandoc", str(OUT_MD), "-f", "markdown", "-o", str(OUT_DOCX),
                    "--reference-doc", str(HERE / "reference.docx"), "--resource-path", str(ROOT),
                    "--toc", "--toc-depth=2", "--no-highlight", "-M", "toc-title=Mục lục", "-M", "lang=vi-VN",
                    "--citeproc", "--bibliography", str(ROOT / "thesis/references.bib"), "--csl", str(CSL),
                    "-M", "reference-section-title=Tài liệu tham khảo",
                    "-M", "title=" + title.lstrip("# ").strip()], check=True, cwd=ROOT)
    subprocess.run(["uv", "run", "-q", "--with", "python-docx", "python3", str(HERE / "style_docx.py"),
                    str(OUT_DOCX)], check=True)
    print(OUT_DOCX, OUT_DOCX.stat().st_size, "bytes")


if __name__ == "__main__":
    sys.exit(main())
