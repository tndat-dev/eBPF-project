"""Syscall events with their parameters, read from the LID-DS 2021 line format (LID-DS 2019 and CB-DS are converted to it
by sentinel_pulse/lidds): ``timestamp_ns user_id process_id process_name thread_id syscall direction args...``.

Both directions are kept, as Sysdig/Falco emit them (U-SCAD's evt.dir is a feature). The fields follow U-SCAD's Table 1
where LID-DS records them; proc.sname, proc.pname, proc.exe, proc.args and evt.buflen are not in LID-DS (CHOICES.md).
The CB-DS archive built with ``cbds.py --proc`` carries them as the first arguments of each line
(``_sname= _pname= _exe= _buflen= _pargs=``, spaces as %20); they then join the structural string and the numeric row.
"""
# Đọc sự kiện syscall có tham số (định dạng dòng LID-DS 2021) thành mảng numpy cho hai baseline.
from __future__ import annotations

from dataclasses import dataclass
import re

import numpy as np

ARG = re.compile(r'(\w+)=(\S*)')
PROC = ('_sname', '_pname', '_exe', '_pargs')
PARGS_MAX = 120                                     # characters of proc.args kept in the structural string


def unquote(v):
    return v.replace('%20', ' ').replace('%25', '%')
FD = re.compile(r'^(-?\d+)\(<(\w+)>(.*)\)$')
NUM = re.compile(r'^(-?\d+)(?=$|\()')
HEX = re.compile(r'^([0-9A-Fa-f]+)(?=$|\()')
REL = re.compile(r'^[^/(][^(]*\((/[^)]*)\)$')


@dataclass
class Recording:
    """One recording (one container) as parallel arrays; ``text`` is the structural parameter string of each event."""
    name: str
    ts: np.ndarray          # int64 ns
    tid: np.ndarray         # int64
    syscall: list           # str per event
    direction: np.ndarray   # int8: 1 enter '>', 0 exit '<'
    fd_type: list           # str per event ('' when none): f, 4t, 6t, 4u, u, p, e, ...
    mode: list              # str per event ('' when none)
    numeric: np.ndarray     # float64 (n, 5): deltatime ns, fd.num, rawres, size, buflen (nan when absent)
    text: list              # str per event: 'proc.name syscall argument' (the structural parameters)
    fields: list = None     # tuple per event: the structural parameters of `text` one by one, without the syscall

    def __len__(self):
        return len(self.ts)

    @property
    def seconds(self):
        return self.ts / 1e9


def number(value):
    m = NUM.match(value)
    if m:
        return float(m.group(1))
    m = HEX.match(value)                            # mmap/brk results are hexadecimal addresses
    return float(int(m.group(1), 16)) if m else np.nan


def parse(name: str, lines) -> Recording:
    ts, tid, sc, dr, fdt, mode, num, text, fields, same = [], [], [], [], [], [], [], [], [], {}
    last = None
    for line in lines:
        p = line.split(' ', 7)
        if len(p) < 7 or p[6] not in ('<', '>'):
            continue
        try:
            t = int(p[0]); th = int(p[4])
        except ValueError:
            continue
        args = dict(ARG.findall(p[7])) if len(p) > 7 else {}
        fd_num = np.nan
        ftype, target = '', ''
        fd = args.get('fd')
        if fd is not None:
            m = FD.match(fd)
            if m:
                fd_num, ftype, target = float(m.group(1)), m.group(2), m.group(3)
            else:
                fd_num = number(fd)
        res = args.get('res')
        if res is not None and '(<' in res:            # res=3(<f>/etc/passwd): the returned descriptor
            m = FD.match(res)
            if m:
                ftype = ftype or m.group(2); target = target or m.group(3)
        for key in ('name', 'path', 'filename', 'exe', 'pathname'):
            if key in args and args[key]:
                target = args[key]; break
        if 'tuple' in args and args['tuple']:
            target = args['tuple']; ftype = ftype or 'tuple'
        if 'addr' in args and not target and not args['addr'].isalnum():
            target = args['addr']
        m = REL.match(target)                           # 'x(/abs/x)': sysdig adds the resolved absolute path
        if m:
            target = m.group(1)
        delta = float(t - last) if last is not None else 0.0
        last = t
        ts.append(t); tid.append(th); sc.append(p[5]); dr.append(1 if p[6] == '>' else 0); fdt.append(ftype)
        mode.append(args.get('mode', ''))
        buflen = number(args['_buflen']) if args.get('_buflen') else np.nan
        num.append((delta, fd_num, number(res) if res is not None else np.nan,
                    number(args['size']) if 'size' in args else np.nan, buflen))
        if '_pname' in args:                            # CB-DS with process fields: proc.sname pname name exe syscall arg args
            sname, pname, exe, pargs = (unquote(args.get(k, '')) for k in PROC)
            text.append(' '.join(x for x in (sname, pname, p[3], exe, p[5], target, pargs[:PARGS_MAX]) if x))
            f = (sname, pname, p[3], exe, target, pargs[:PARGS_MAX])
        else:
            text.append(f'{p[3]} {p[5]} {target}'.rstrip())
            f = (p[3], target)
        fields.append(same.setdefault(f, f))            # one object per distinct tuple
    return Recording(name, np.asarray(ts, np.int64), np.asarray(tid, np.int64), sc, np.asarray(dr, np.int8), fdt, mode,
                     np.asarray(num, np.float64).reshape(-1, 5), text, fields)
