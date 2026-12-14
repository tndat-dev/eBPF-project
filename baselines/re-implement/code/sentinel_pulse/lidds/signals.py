"""Arguments and return values of a syscall exit line: the open path and mode, the error name, the returned byte count and
its log2 bucket, and the 0.5 s window of a timestamp. The token alphabets (scripts/analysis) are made of them."""
# Đọc tham số và giá trị trả về từ một dòng trace: đường dẫn mở, mã lỗi, số byte, cửa sổ 0,5 s.
from __future__ import annotations

import math
import posixpath
import re

WINDOW_NS = 500_000_000
BYTE_BUCKETS = 16
OPENS = {'open', 'openat', 'openat2', 'creat'}
WRITE_FLAGS = ('O_WRONLY', 'O_RDWR', 'O_CREAT', 'O_TRUNC', 'O_APPEND')
READS = {'read', 'pread', 'pread64', 'readv', 'preadv', 'recv', 'recvfrom', 'recvmsg', 'recvmmsg'}
WRITES = {'write', 'pwrite', 'pwrite64', 'writev', 'pwritev', 'send', 'sendto', 'sendmsg', 'sendmmsg', 'sendfile', 'splice'}

FD_PATH = re.compile(r'\bfd=(-?\d+)\(<f>([^)]*)\)')
FD_ERR = re.compile(r'\bfd=(-\d+)\((E[A-Z0-9]+)\)')
RES = re.compile(r'\bres=(-?\d+)(?:\((E[A-Z0-9]+)\))?')
NAME = re.compile(r'\bname=(\S+)')
FLAGS = re.compile(r'\bflags=\d+\(([^)]*)\)')


def window_end(ts_ns: int) -> float:
    return (ts_ns // WINDOW_NS + 1) * 0.5


def normal_path(raw: str) -> str:
    """'x(/abs/x)' -> '/abs/x'; lexical normalisation; relative names kept relative (cwd unknown)."""
    m = re.fullmatch(r'(.*)\((/.*)\)', raw)
    path = m.group(2) if m else raw
    return posixpath.normpath(path) if path else path


def open_path(args: str):
    """(mode, path) of an open-like exit, or None."""
    m = FD_PATH.search(args)
    if m and int(m.group(1)) >= 0 and m.group(2):
        path = posixpath.normpath(m.group(2))
    else:
        n = NAME.search(args)
        if not n:
            return None
        path = normal_path(n.group(1))
    f = FLAGS.search(args)
    mode = 'w' if f and any(flag in f.group(1).split('|') for flag in WRITE_FLAGS) else 'r'
    return mode, path


def error_of(args: str):
    m = RES.search(args)
    if m and int(m.group(1)) < 0:
        return m.group(2) or str(-int(m.group(1)))
    m = FD_ERR.search(args)
    return m.group(2) if m else None


def byte_count(args: str):
    m = RES.search(args)
    return int(m.group(1)) if m and int(m.group(1)) > 0 else None


def bucket(n: int) -> int:
    return min(BYTE_BUCKETS - 1, int(math.log2(n)))
