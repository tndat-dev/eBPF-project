"""DongTing (Zenodo record 6627050), read as downloaded: Normal_data.zip, Abnormal_data.zip and Baseline.xlsx, whose only sheet
names the label and the part of every sequence (split/kernel_convert_baseline.csv, the same sheet as CSV, is used instead when
present). Both zips hold zips of '|'-separated syscall logs named sy_<kcb_bug_name>[.log]."""
# Đọc DongTing: {nhóm DTDS: [(mã chuỗi, có phải tấn công, tên syscall)]}, mỗi chuỗi cắt còn 4.495 syscall đầu.
import csv
import io
import os
import sys
import zipfile

CUT = 4495


def logs(outer):
    """(base name, bytes) of every log; member names are never used as paths."""
    with zipfile.ZipFile(outer) as z:
        for info in z.infolist():
            if info.filename.endswith('.zip'):
                with z.open(info) as f, zipfile.ZipFile(io.BytesIO(f.read())) as inner:
                    for m in inner.infolist():
                        if not m.is_dir():
                            yield os.path.basename(m.filename), inner.read(m)


def parse(blob):
    head = blob.strip().strip(b'|').split(b'|', CUT)[:CUT]
    return [sys.intern(t.decode('ascii', 'replace').strip()) for t in head if t.strip()]


def table(data):
    path = data / 'split' / 'kernel_convert_baseline.csv'
    if path.exists():
        with open(path, newline='') as f:
            yield from csv.DictReader(f)
        return
    import openpyxl
    rows = openpyxl.load_workbook(data / 'Baseline.xlsx', read_only=True)['kernel_convert_baseline'].iter_rows(values_only=True)
    head = next(rows)
    yield from (dict(zip(head, r)) for r in rows)


def load(data):
    by_name = {}
    for r in table(data):
        by_name.setdefault((r['kcb_seq_lables'], r['kcb_bug_name']), []).append(r)
    found = []
    for label, zname in (('Normal', 'Normal_data.zip'), ('Attach', 'Abnormal_data.zip')):
        left = []
        for base, blob in logs(data / zname):
            b = base.removeprefix('sy_')
            row = next((by_name[label, k].pop() for k in (b, b.removesuffix('.log')) if by_name.get((label, k))), None)
            if row is None:
                left.append(parse(blob))
            else:
                found.append((row, label, parse(blob)))
        rest = [r for (lab, _), v in by_name.items() if lab == label for r in v]
        if len(left) == 1 and len(rest) == 1:                     # one file name in another encoding: pair what is left
            found.append((rest[0], label, left[0]))
        elif left or rest:
            print(f'{label}: {len(left)} logs without a row, {len(rest)} rows without a log')
    out = {}
    for row, label, names in sorted(found, key=lambda x: x[0]['kcb_seq_id']):
        out.setdefault(row['kcb_seq_class'], []).append((row['kcb_seq_id'], label == 'Attach', names))
    return out
