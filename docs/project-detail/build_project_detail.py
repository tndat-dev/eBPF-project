#!/usr/bin/env python3
"""Dựng docs/PROJECT_DETAIL.docx (tài liệu chi tiết đồ án, chỉ dữ liệu mới nhất).

Nguồn:
  docs/PROJECT_OVERVIEW.md           mục 1-8, lệnh Pulse (12.3-12.13), mục 14-15
  docs/project-detail/*.md           phần viết riêng: mở đầu, kết quả cuối, cụm hiện tại, Pulse trên cụm mới
  docs/CLUSTER_REBUILD_COMMANDS.md   lệnh dựng cụm mới 05-06/12
  testbed/cluster-restore/*.sh       script khôi phục nền tảng 06/12 (chạy trên master)
  docs/architecture/export/*.png     hình draw.io đã xuất (không xuất lại)

Quy ước docx: không ghi khoảng tin cậy, không biểu đồ dữ liệu, chữ đen Arial.

Cách chạy (từ gốc repo):
  python3 docs/project-detail/build_project_detail.py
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


def sections(text):
    """Tách theo heading cấp 2 '## N.'; trả dict số -> nội dung (kể cả heading)."""
    parts = re.split(r"(?m)^(?=## \d+\. )", text)
    out = {}
    for p in parts:
        m = re.match(r"## (\d+)\. ", p)
        if m:
            out[int(m.group(1))] = p.rstrip().rstrip("-").rstrip() + "\n"
    return out


def subsections(sec):
    """Tách một mục thành các '### ' con; trả list (tiêu đề, nội dung)."""
    parts = re.split(r"(?m)^(?=### )", sec)
    return [(p.splitlines()[0], p) for p in parts if p.startswith("### ")]


def no_ci(text):
    """Bỏ khoảng tin cậy và các dòng phương pháp khoảng tin cậy (quy ước docx)."""
    drop = ("Khoảng Wilson", "Bootstrap theo cụm", "| Thống kê | Wilson", "wilson1927", "efron1993")
    lines = [l for l in text.splitlines() if not any(d in l for d in drop)]
    text = "\n".join(lines) + "\n"
    text = re.sub(r" ?\[CI 95 %\]", "", text)
    text = re.sub(r" \[\d[\d,.]*; \d[\d,.]*\]", "", text)
    return text


RENUMBER = [
    ("mục 9.3–9.6", "mục 9.3"), ("Mục 9.3–9.6", "Mục 9.3"), ("mục 9.7", "mục 9.4"),
    ("mục 9.8", "mục 9.5"), ("mục 9.9", "mục 9.6"), ("mục 10.3", "mục 10"),
]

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


def main():
    ov = (ROOT / "docs/PROJECT_OVERVIEW.md").read_text()
    sec = sections(ov)
    title, intro = (HERE / "00-mo-dau.md").read_text().split("\n", 1)
    body = [intro]
    for n in range(1, 9):
        body.append(sec[n])
    body.append((HERE / "09-ket-qua.md").read_text())
    body.append((HERE / "11-cum-hien-tai.md").read_text())
    # 12. Lệnh
    pulse_cmds = [s for t, s in subsections(sec[12]) if re.match(r"### 12\.(3|4|5|6|7|8|9|10|11|12|13) ", t)]
    pulse = "\n".join(pulse_cmds)
    for i, old in enumerate(range(3, 14)):
        pulse = re.sub(rf"(?m)^### 12\.{old} ", f"#### 12.4.{i + 1} ", pulse)
    body.append((HERE / "12-lenh.md").read_text()
                .replace("<<REBUILD>>", rebuild_commands())
                .replace("<<RESTORE>>", restore_scripts())
                .replace("<<PULSE>>", pulse))
    body.append((HERE / "13-pulse-cum-moi.md").read_text())
    body.append(sec[14])
    body.append(sec[15])
    text = "\n\n".join(b.rstrip() + "\n" for b in body)
    for a, b in RENUMBER:
        text = text.replace(a, b)
    text = add_figures(no_ci(text))
    OUT_MD.write_text(text)
    ref = HERE / "reference.docx"
    subprocess.run(["pandoc", str(OUT_MD), "-f", "gfm+pipe_tables+attributes+implicit_figures",
                    "-o", str(OUT_DOCX), "--reference-doc", str(ref), "--resource-path", str(ROOT),
                    "--toc", "--toc-depth=2", "--no-highlight", "-M", "toc-title=Mục lục",
                    "-M", "title=" + title.lstrip("# ").strip()], check=True, cwd=ROOT)
    subprocess.run(["uv", "run", "-q", "--with", "python-docx", "python3", str(HERE / "style_docx.py"),
                    str(OUT_DOCX)], check=True)
    print(OUT_DOCX, OUT_DOCX.stat().st_size, "bytes")


if __name__ == "__main__":
    sys.exit(main())
