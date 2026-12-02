"""A small archive in the LID-DS 2021 layout: a server under normal load and recordings with an in-process exploit."""
import io
import json
import zipfile

import numpy as np

NAMES = ['read', 'write', 'close', 'epoll_wait', 'futex', 'sendto', 'recvfrom', 'openat']


def _trace(rng, start, seconds, attack_at=None):
    """A server that reads, writes small responses and opens files under /srv/data; after ``attack_at`` it writes
    into /etc once and sends one 64 KiB response (in-process exploit: no new syscall, no exec)."""
    lines, t, done = [], start, False
    while t < start + seconds:
        tid = int(rng.integers(1, 4))
        name = NAMES[int(rng.integers(0, len(NAMES)))]
        ts = int(t * 1e9)
        lines.append(f'{ts} 33 {tid} srv {tid} {name} > fd=3')
        if name == 'openat':
            path, flags = f'/srv/data/f{int(rng.integers(0, 50))}', '1(O_RDONLY)'
            if attack_at is not None and t > attack_at and not done:
                path, flags, done = '/etc/passwd', '577(O_TRUNC|O_CREAT|O_WRONLY)', True
            lines.append(f'{ts + 1000} 33 {tid} srv {tid} openat < fd=4(<f>{path}) name={path} flags={flags}')
        elif name in ('read', 'write', 'sendto', 'recvfrom'):
            size = int(rng.integers(100, 2000))
            if attack_at is not None and t > attack_at + 1 and name == 'sendto':
                size = 65536
            lines.append(f'{ts + 1000} 33 {tid} srv {tid} {name} < res={size} data=AA')
        t += float(rng.exponential(.004))
    return '\n'.join(lines)


def _archive(tmp_path):
    rng = np.random.default_rng(7)
    outer = tmp_path/'SCN.zip'
    with zipfile.ZipFile(outer, 'w') as z:
        plan = [('training', 40, None), ('validation', 45, None), ('test/normal', 6, None), ('test/normal_and_attack', 10, 12.0)]
        for split, count, attack in plan:
            for i in range(count):
                start = 1000.0 + 100 * i
                inner = io.BytesIO()
                with zipfile.ZipFile(inner, 'w') as r:
                    meta = dict(exploit=attack is not None, time=dict(exploit=[dict(absolute=start + attack)] if attack else []))
                    r.writestr(f'rec{i}.json', json.dumps(meta))
                    r.writestr(f'rec{i}.sc', _trace(rng, start, 30.0, None if attack is None else start + attack))
                z.writestr(f'SCN/{split}/{split.replace("/", "_")}_{i}.zip', inner.getvalue())
    return outer
