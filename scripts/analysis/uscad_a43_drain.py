#!/usr/bin/env python3
"""Amendment 43 of baseline-comparison-v1, part A: which input line gives the Drain column of the authors' own Table 3?

    uscad_a43_drain.py DIR --out FILE.json [--limit N]

DIR holds the nine CSV files of github.com/wsl-fd/dataset_RADSCCBUSCRG (release recap), the public data of reference [23] of
U-SCAD (Wu et al., Netinfo Security 2023, 23(12): 91-102), whose Table 3 gives the number of templates and the loss of Drain
(depth 4, threshold 0.5, extra regular expressions for URLs and file paths, online, line by line) on these recordings. The
algorithm and its settings are known; the input line is not described. A reading that reproduces the published numbers
identifies the authors' preprocessing, so that their own miner can then be checked against the same table.
Only event metadata is read; the buffer column is dropped on reading. No label, no detection score.
"""
# Tìm cách dựng dòng đầu vào cho ra đúng số mẫu Drain mà tác giả công bố trên dữ liệu công khai của họ (bài [23], bảng 3).
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import csv
import json
import math
from pathlib import Path
import re
import time

COLUMNS = ('evt.rawtime,evt.deltatime,container.image,container.id,proc.sname,proc.pname,proc.name,proc.exe,proc.args,evt.type,evt.dir,'
           'fd.typechar,fd.num,evt.arg.name,evt.arg.mode,evt.arg.addr,evt.arg.tuple,evt.arg.path,evt.rawres,evt.arg.size,evt.buflen,evt.buffer').split(',')
AT = {c: i for i, c in enumerate(COLUMNS)}
PROC, ARGS = [AT[f'proc.{c}'] for c in ('sname', 'pname', 'name', 'exe', 'args')], [AT[f'evt.arg.{c}'] for c in ('name', 'addr', 'tuple', 'path')]
WHOLE = [i for c, i in AT.items() if c not in ('evt.rawtime', 'evt.deltatime', 'container.id', 'evt.buffer')]
# Table 3 of [23]: templates and loss of the authors' miner, Drain, SwissLog
PUBLISHED = {'CVE-2017-7529': (8, 11, 9, 5.16, 5.59, 6.92), 'CVE-2017-12635_6': (10, 12, 7, 6.06, 9.11, 6.01), 'CVE-2018-3760': (28, 57, 64, 13.78, 66.37, 23.33),
             'CVE-2019-5418': (26, 38, 45, 13.19, 28.41, 30.68), 'CVE-2020-9484': (19, 17, 13, 7.39, 6.78, 14.73), 'CVE-2020-13942': (77, 93, 63, 13.06, 12.28, 40.39),
             'CVE-2020-23839': (28, 27, 36, 7.44, 64.32, 34.79), 'EPS_CWE-434': (398, 77, 245, 24.97, 45.1, 74.71), 'PHP_CWE-434': (64, 55, 57, 12.29, 36.41, 23.95)}
MIXED = 'CVE-2017-7529'                          # the public file holds the containers of two other scenarios, no nginx
URL, PATH = re.compile(r'\b[a-zA-Z][a-zA-Z0-9+.-]*://\S+'), re.compile(r'(?<![\w<.-])\.{0,2}/[^\s,;"\'()\[\]=]*')
SEPARATORS = re.compile(r'["()\-=\s+/:;\'\[\]]+')       # section 2.1 of [23]
LINES, TOKENS, WHO, KIND = ('arg', 'type+arg', 'type+arg, all events', 'process+type+arg', 'process and arg apart', 'all columns'), ('space', 'separators'), ('all', 'scenario'), ('logparser', 'drain3')
WILD = '<*>'


class Drain:
    """Drain (He et al., ICWS 2017) as in the logparser implementation: fixed depth tree, similarity = equal constant words / length."""

    def __init__(self, depth=4, sim=.5, children=100):
        self.words, self.sim, self.children, self.root, self.clusters, self.single = depth - 3, sim, children, {}, [], {}     # layers: root, length, words, leaf

    @staticmethod
    def near(template, words):
        same = sum(a == b for a, b in zip(template, words) if a != WILD)
        return same / len(words), template.count(WILD)

    def add(self, words, key):
        node = self.root.setdefault(len(words), {})
        path, leaf = words[:self.words], node
        for w in path:                           # search: the word, else the wildcard branch
            leaf = leaf.get(w) if w in leaf else leaf.get(WILD)
            if leaf is None:
                break
        found = self.single.get(words[0]) if len(words) == 1 and words[0] != WILD else None
        if leaf is not None and len(words) > 1:  # a line of one word is similar (1) to its own cluster only, else 0: no scan
            best = max(leaf.get('', ()), key=lambda c: self.near(c['template'], words), default=None)
            if best is not None and self.near(best['template'], words)[0] >= self.sim:
                found = best
        if found is None:
            found = dict(template=list(words), lines=[])
            self.clusters.append(found)
            for w in path:                       # insert: words with digits go to the wildcard branch
                if w not in node:
                    if any(ch.isdigit() for ch in w) or w == WILD or len(node) >= self.children:
                        w = WILD
                    node.setdefault(w, {})
                node = node[w]
            node.setdefault('', []).append(found)
            if len(words) == 1:
                self.single[words[0]] = found
        else:
            found['template'] = [a if a == b else WILD for a, b in zip(found['template'], words)]
        found['lines'].append(key)
        return found


def ok(v):
    return v not in ('', '<NA>')


def rows(path, limit):
    csv.field_size_limit(1 << 30)
    out, bad = [], 0
    with open(path, newline='', encoding='utf-8', errors='replace') as f:
        for r in csv.reader(f):
            if len(r) != len(COLUMNS) or not r[0].isdigit():
                bad += r[:1] != ['evt.rawtime']
                continue
            out.append(r[:-1])
            if limit and len(out) >= limit:
                break
    return out, bad


def texts(data, line):
    """[(set name, text)] of one event for one reading of the input line."""
    for r in data:
        arg = ' '.join(r[i] for i in ARGS if ok(r[i]))
        kind = r[AT['evt.type']] + r[AT['evt.dir']]
        if line == 'arg':
            if arg: yield 0, arg
        elif line == 'type+arg':
            if arg: yield 0, f'{kind} {arg}'
        elif line == 'type+arg, all events':
            yield 0, f'{kind} {arg}'.strip()
        elif line == 'process+type+arg':
            yield 0, ' '.join([*(r[i] for i in PROC if ok(r[i])), kind, arg]).strip()
        elif line == 'process and arg apart':
            yield 0, ' '.join(r[i] for i in PROC if ok(r[i]))
            if arg: yield 1, arg
        else:
            yield 0, ' '.join(r[i] for i in WHOLE if ok(r[i]))


def words(text, tokens, kind):
    a, b = (f' {WILD} ', f' {WILD} ') if kind == 'logparser' else (' <URL> ', ' <PATH> ')
    text = PATH.sub(b, URL.sub(a, text))
    return text.split() if tokens == 'space' else [w for w in SEPARATORS.split(text) if w] or [WILD]


def mine(counts, tokens, kind):
    """Templates and the loss parts of one set of lines {text: number of events}; a repeated line never opens a new template."""
    d = Drain()
    for t in counts:
        d.add(words(t, tokens, kind), t)
    parts = {k: 0. for k in ('masked/constant', 'raw/constant', 'raw/all')}
    for c in d.clusters:
        n = sum(counts[t] for t in c['lines'])
        const = max(1, sum(w != WILD for w in c['template']))
        length = len(c['template'])
        raw = sum(counts[t] * len([w for w in SEPARATORS.split(t) if w]) for t in c['lines']) / n
        parts['masked/constant'] += ((length - const) / const) ** 2
        parts['raw/constant'] += (max(0, raw - const) / const) ** 2
        parts['raw/all'] += (max(0, raw - length) / length) ** 2
    return len(d.clusters), parts


def one(job):
    path, limit = job
    began = time.time()
    data, bad = rows(path, limit)
    per = Counter(r[AT['container.id']] for r in data)
    big = {c for c, n in per.items() if n >= .1 * len(data)}
    out = {}
    for who in WHO:
        part = data if who == 'all' else [r for r in data if r[AT['container.id']] in big]
        for line in LINES:
            sets = (Counter(), Counter())
            for k, t in texts(part, line):
                sets[k][t] += 1
            for tokens in TOKENS:
                for kind in KIND:
                    got = [mine(s, tokens, kind) for s in sets if s]
                    out[' | '.join((line, tokens, who, kind))] = dict(templates=sum(g[0] for g in got), distinct=sum(map(len, sets)),
                                                                     loss={k: sum(g[1][k] for g in got) for k in got[0][1]})
    return Path(path).stem.removesuffix('_Normal'), dict(events=len(data), unreadable=bad, containers=len(per), scenario_containers=len(big), seconds=round(time.time() - began), readings=out)


def judge(res):
    """Per reading: files whose number of templates is within 20 % (or 2) of the published Drain number, mixed-up file left out."""
    files = [f for f in PUBLISHED if f in res and f != MIXED]
    table = []
    for r in next(iter(res.values()))['readings']:
        n = {f: res[f]['readings'][r]['templates'] for f in files}
        far = sorted(abs(math.log(n[f] / PUBLISHED[f][1])) for f in files)
        table.append(dict(reading=r, close=sum(abs(n[f] - PUBLISHED[f][1]) <= max(2, .2 * PUBLISHED[f][1]) for f in files), median=round(far[len(far) // 2], 3), templates=n))
    return sorted(table, key=lambda x: (-x['close'], x['median']))


def losses(res, reading):
    """Every reading of the loss (what is counted, log base) against the published Drain loss: median |ln ratio| over the files."""
    files, out = [f for f in PUBLISHED if f in res and f != MIXED], {}
    for part in ('masked/constant', 'raw/constant', 'raw/all'):
        for base, name in ((math.e, 'ln'), (10, 'log10'), (2, 'log2')):
            v = {f: math.log(max(2, res[f]['readings'][reading]['templates']), base) ** 1.5 + res[f]['readings'][reading]['loss'][part] for f in files}
            far = sorted(abs(math.log(v[f] / PUBLISHED[f][4])) for f in files)
            out[f'{part}, {name}'] = dict(median=round(far[len(far) // 2], 3), loss={f: round(x, 2) for f, x in v.items()})
    return dict(sorted(out.items(), key=lambda kv: kv[1]['median']))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('dir'); ap.add_argument('--out', required=True); ap.add_argument('--limit', type=int, default=0); ap.add_argument('--parallel', type=int, default=9)
    a = ap.parse_args()
    began = time.time()
    with ProcessPoolExecutor(a.parallel) as ex:
        res = dict(ex.map(one, [(str(p), a.limit) for p in sorted(Path(a.dir).glob('*_Normal.csv'))]))
    table = judge(res)
    doc = dict(protocol='baseline-comparison-v1 amendment 43 part A', published={f: dict(templates=v[1], loss=v[4]) for f, v in PUBLISHED.items()}, left_out=MIXED,
               rule='identified = 6 of the 8 files within 20 % (or 2 templates) of the published number of Drain templates', readings=table,
               identified=[t['reading'] for t in table if t['close'] >= 6], losses_of_best=losses(res, table[0]['reading']),
               files={f: {k: v for k, v in r.items() if k != 'readings'} for f, r in res.items()},
               mixed_file={r: v['templates'] for r, v in res.get(MIXED, {}).get('readings', {}).items()}, seconds=round(time.time() - began))
    Path(a.out).write_text(json.dumps(doc, indent=1, ensure_ascii=False))
    print(f"{doc['seconds']} s, readings {len(table)}, identified {len(doc['identified'])}")
    for t in table[:8]:
        print(t['close'], t['median'], t['reading'], list(t['templates'].values()))
    print('published', [PUBLISHED[f][1] for f in table[0]['templates']])


if __name__ == '__main__':
    main()
