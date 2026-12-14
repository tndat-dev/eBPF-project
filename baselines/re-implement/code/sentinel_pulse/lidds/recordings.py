"""Reading one recording of the LID-DS 2021 layout (LID-DS 2019 and CB-DS are converted to it by lidds2019.py, cbds.py).

A recording is an inner zip: ``.sc`` (syscall trace), ``.json`` (metadata with the exploit time), ``.pcap``, ``.res``. Line
format: ``timestamp_ns user_id process_id process_name thread_id syscall direction args...``.
"""
# Đọc một bản ghi LID-DS (trace syscall .sc + metadata .json có thời điểm exploit); mọi bộ chấm dataset dùng recording().
from __future__ import annotations

import io
import json
import zipfile


def recording(inner: bytes):
    """(metadata, syscall lines) of one inner recording zip."""
    z = zipfile.ZipFile(io.BytesIO(inner))
    names = z.namelist()
    meta = json.loads(z.read(next(n for n in names if n.endswith('.json'))))
    sc = z.read(next(n for n in names if n.endswith('.sc'))).decode(errors='replace').splitlines()
    return meta, sc
