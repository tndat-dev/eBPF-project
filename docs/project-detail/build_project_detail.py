#!/usr/bin/env python3
"""Dựng docs/PROJECT_DETAIL.docx: tài liệu chi tiết của đồ án, chỉ hệ thống cuối và dữ liệu mới nhất.

Cấu trúc và nguồn (docs/project-detail/):
  Mở đầu       00-mo-dau.md
  Phần I       01-tong-quan.md (mục 1-8), 09-ket-qua.md (mục 9-10)
  Phần II      11-cum-hien-tai.md, 12-lenh.md (+ docs/CLUSTER_REBUILD_COMMANDS.md, testbed/cluster-restore/*.sh,
               12-4-pulse.md), 13-pulse-cum-moi.md, 14-du-lieu-repo.md
  Phần III     30-trang-thai.md
  Cuối         Tài liệu tham khảo: citeproc trên thesis/references.bib (trừ BIB_SKIP), như mục cuối của đồ án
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
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = ROOT / "docs/project-detail"
OUT_MD = HERE / "PROJECT_DETAIL.md"
OUT_DOCX = ROOT / "docs/PROJECT_DETAIL.docx"
FIG = "docs/architecture/export"
# Tài liệu tham khảo ở cuối, như đồ án: mọi mục của thesis/references.bib trừ các mục tài liệu này không nhắc tới
# (phương pháp khoảng tin cậy, mô hình cũ).
BIB_SKIP = {"efron1993", "wilson1927", "geurts2006"}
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
    return re.sub(r"(?<!!)\[([^\]]+)\]\((?!https?:)[^)]*\)", r"\1", text)


def restore_scripts():
    out = []
    for p in sorted((ROOT / "testbed/cluster-restore").glob("*.sh")):
        head = p.read_text().splitlines()[1][2:].rstrip(",")  # dòng tiêu đề
        # chỉ giữ lệnh: dòng chỉ có comment (lý do, sự cố đã gặp) nằm trong file script, không vào tài liệu
        body = "\n".join(l for l in p.read_text().splitlines()[1:] if not l.lstrip().startswith("#"))
        out.append(f"#### `testbed/cluster-restore/{p.name}`\n\n" + head + "\n\n```bash\n"
                   + body.strip() + "\n```\n")
    return "\n".join(out)


def rebuild_commands():
    t = (ROOT / "docs/CLUSTER_REBUILD_COMMANDS.md").read_text()
    # PROJECT_DETAIL chỉ ghi kết quả cuối (chủ đồ án, 07/12): bỏ lời dẫn về log, bài học, lần chạy lỗi,
    # mục "Chưa làm" và bảng thứ tự thời gian; file CLUSTER_REBUILD_COMMANDS.md giữ đủ.
    t = "Các lệnh làm thay đổi cụm, chạy trên node, theo hạng mục. Tạo VM và cài Ubuntu 24.04 ban đầu làm tay.\n\n" \
        + t[t.index("| Node | IP |"):]
    t = re.sub(r"(?s)## Chưa làm.*?(?=## |\Z)", "", t)
    t = re.sub(r"(?s)## Thứ tự thời gian.*\Z", "", t)
    t = re.sub(r"(?ms)^(Bài học:|`istio-cni` lần đầu|\(Lần đầu chạy).*?(?:\n\n|\Z)", "", t)
    t = re.sub(r"(?m)^Pod microservice kẹt.*\n", "", t)
    t = re.sub(r"(?m)^# kubelet không đổi được group.*\n", "", t)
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
    """thesis/references.bib bỏ các mục trong BIB_SKIP; mọi mục còn lại đều được liệt kê (nocite @*)."""
    entries = re.split(r"(?m)^(?=@)", (ROOT / "thesis/references.bib").read_text())
    keep = [e for e in entries if not ((m := re.match(r"@\w+\{([^,]+),", e)) and m.group(1) in BIB_SKIP)]
    path = pathlib.Path(tmp) / "references.bib"
    path.write_text("".join(keep))
    return path


def main():
    title, intro = read("00-mo-dau.md").split("\n", 1)
    part1 = "# Phần I. Tổng quan\n\n" + read("01-tong-quan.md") + "\n" + read("09-ket-qua.md")
    part2 = ("# Phần II. Cụm, lệnh và dữ liệu\n\n" + read("11-cum-hien-tai.md") + "\n"
             + read("12-lenh.md").replace("<<REBUILD>>", rebuild_commands())
             .replace("<<RESTORE>>", restore_scripts()).replace("<<PULSE>>", read("12-4-pulse.md"))
             + "\n" + read("13-pulse-cum-moi.md") + "\n" + read("14-du-lieu-repo.md"))
    part3 = read("30-trang-thai.md")
    doc = [to_markdown(plain_links(no_ci(p))) for p in (intro, add_figures(part1), part2, part3)]
    OUT_MD.write_text("---\nnocite: |\n  @*\n---\n\n" + "\n\n".join(d.rstrip() + "\n" for d in doc))
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["pandoc", str(OUT_MD), "-f", "markdown", "-o", str(OUT_DOCX),
                        "--reference-doc", str(HERE / "reference.docx"), "--resource-path", str(ROOT),
                        "--toc", "--toc-depth=2", "--no-highlight", "-M", "toc-title=Mục lục", "-M", "lang=vi-VN",
                        "--citeproc", "--bibliography", str(bibliography(tmp)),
                        "-M", "reference-section-title=Tài liệu tham khảo",
                        "-M", "title=" + title.lstrip("# ").strip()], check=True, cwd=ROOT)
    subprocess.run(["uv", "run", "-q", "--with", "python-docx", "python3", str(HERE / "style_docx.py"),
                    str(OUT_DOCX)], check=True)
    print(OUT_DOCX, OUT_DOCX.stat().st_size, "bytes")


if __name__ == "__main__":
    sys.exit(main())
