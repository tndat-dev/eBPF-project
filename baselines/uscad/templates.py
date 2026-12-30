"""Parameter templates of U-SCAD (section 3.3) and their fastText embedding (section 3.4.2).

The paper's own template miner ([23]: BM25 candidates, LCS alignment, Jaro similarity, hierarchical clustering) is described
without code or thresholds; Drain3 (Drain, He et al. 2017, which the paper compares against in Table 3, with its settings:
depth 4, threshold 0.5) mines the templates instead.
Input of the miner: 'proc.name syscall argument' with separators split into tokens, so a path or socket tuple is a word
sequence as in the paper's tokenisation step. Variables are the tokens of the input under a wildcard or mask.
"""
# Template tham số (Drain3 thay cho thuật toán của U-SCAD, vốn không có code) và embedding fastText cho template và biến.
from __future__ import annotations

import re

import numpy as np

SPLIT = re.compile(r'(->|[/.:=,\[\]])')
MASKS = ((r'\b\d{1,3}(?:\s\.\s\d{1,3}){3}\b', 'IP'), (r'\b[0-9a-fA-F]{8,}\b', 'HEX'), (r'\b-?\d+\b', 'NUM'))


def words(text: str) -> str:
    return ' '.join(SPLIT.sub(r' \1 ', text).split())


def common(a, b):
    """Positions in b of a longest common subsequence of the word lists a and b."""
    n = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) - 1, -1, -1):
        for j in range(len(b) - 1, -1, -1):
            n[i][j] = n[i + 1][j + 1] + 1 if a[i] == b[j] else max(n[i + 1][j], n[i][j + 1])
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            out.append(j); i += 1; j += 1
        elif n[i + 1][j] >= n[i][j + 1]:
            i += 1
        else:
            j += 1
    return out


class Templates:
    unit = False                        # models saved before amendment 40 have no such attribute
    nearest = False                     # True (amendment 42): a text that no template matches takes the nearest template, its differing words are variables

    def __init__(self, sim=0.5, depth=4, dim=50, seed=0, unit=False):
        from drain3 import TemplateMiner
        from drain3.masking import MaskingInstruction
        from drain3.template_miner_config import TemplateMinerConfig
        cfg = TemplateMinerConfig()
        cfg.drain_sim_th, cfg.drain_depth, cfg.profiling_enabled = sim, depth, False
        cfg.masking_instructions = [MaskingInstruction(p, m) for p, m in MASKS]
        self.miner = TemplateMiner(config=cfg)
        self.dim, self.seed, self.unit = dim, seed, unit
        self.memo = {}                  # text -> (cluster id or 0, structural vector)

    def learn(self, texts):
        """Mine the templates of the distinct training texts (first-seen order), then fit fastText on their words."""
        corpus = self.mine(texts)
        from gensim.models import FastText
        self.ft = FastText(sentences=corpus, vector_size=self.dim, window=3, min_count=1, epochs=5, sg=0,
                           seed=self.seed, workers=1)

    def mine(self, texts):
        corpus = []
        for t in texts:
            w = words(t)
            self.miner.add_log_message(w)
            corpus.append(w.split())
        self.clusters = {c.cluster_id: c for c in self.miner.drain.clusters}
        return corpus

    def of_field(self, values):
        """Templates of one structural field alone (Figure 5), with the word vectors of this object."""
        t = Templates(dim=self.dim, seed=self.seed, unit=self.unit)
        t.mine(values)
        t.ft = self.ft
        return t

    def cluster_of(self, text: str) -> int:
        return self.lookup(text)[0]

    def vector(self, text: str) -> np.ndarray:
        return self.lookup(text)[1]

    def lookup(self, text):
        hit = self.memo.get(text)
        if hit is None:
            w = words(text)
            c = self.miner.match(w)
            if c is None:
                cid, template, variables = 0, *(self.closest(text) if self.nearest else (None, w.split()))
            else:
                cid, template = c.cluster_id, c.get_template()
                params = self.miner.get_parameter_list(template, w) or []
                variables = [x for p in params for x in str(p).split()]
            tv = self.mean([x for x in (template.split() if template else []) if not x.startswith('<')])
            hit = self.memo[text] = (cid, np.concatenate([tv, self.mean(variables)]).astype(np.float32))
        return hit

    def closest(self, text):
        """(template with the longest common word subsequence with the text, words of the text outside it): "find the template that
        best matches ... the differing parts are added as new variables" (section 3.4.2). Ties: the template of more training texts."""
        q = self.miner.masker.mask(words(text)).split()
        best = max(self.clusters.values(), key=lambda c: (len(common(c.get_template().split(), q)), c.size, -c.cluster_id), default=None)
        if best is None:
            return None, words(text).split()
        inside = set(common(best.get_template().split(), q))
        masked = self.miner.get_parameter_list(' '.join(q), words(text)) or []      # what the masks stand for
        return best.get_template(), [x for j, x in enumerate(q) if j not in inside and not x.startswith('<')] + [x for p in masked for x in str(p).split()]

    def mean(self, tokens):
        if not tokens:
            return np.zeros(self.dim, np.float32)
        v = np.asarray([self.ft.wv[t] for t in tokens])
        if self.unit:                   # as fastText's getSentenceVector: each word vector divided by its norm, zero vectors skipped
            norm = np.linalg.norm(v, axis=1, keepdims=True)
            v = (v / np.where(norm > 0, norm, 1))[norm[:, 0] > 0]
            if not len(v):
                return np.zeros(self.dim, np.float32)
        return np.mean(v, axis=0)
