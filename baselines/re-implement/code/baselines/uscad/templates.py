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


class Templates:
    def __init__(self, sim=0.5, depth=4, dim=50, seed=0):
        from drain3 import TemplateMiner
        from drain3.masking import MaskingInstruction
        from drain3.template_miner_config import TemplateMinerConfig
        cfg = TemplateMinerConfig()
        cfg.drain_sim_th, cfg.drain_depth, cfg.profiling_enabled = sim, depth, False
        cfg.masking_instructions = [MaskingInstruction(p, m) for p, m in MASKS]
        self.miner = TemplateMiner(config=cfg)
        self.dim, self.seed = dim, seed
        self.memo = {}                  # text -> (cluster id or 0, structural vector)

    def learn(self, texts):
        """Mine the templates of the distinct training texts (first-seen order), then fit fastText on their words."""
        corpus = []
        for t in texts:
            w = words(t)
            self.miner.add_log_message(w)
            corpus.append(w.split())
        from gensim.models import FastText
        self.ft = FastText(sentences=corpus, vector_size=self.dim, window=3, min_count=1, epochs=5, sg=0,
                           seed=self.seed, workers=1)
        self.clusters = {c.cluster_id: c for c in self.miner.drain.clusters}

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
                cid, template, variables = 0, None, w.split()
            else:
                cid, template = c.cluster_id, c.get_template()
                params = self.miner.get_parameter_list(template, w) or []
                variables = [x for p in params for x in str(p).split()]
            tv = self.mean([x for x in (template.split() if template else []) if not x.startswith('<')])
            hit = self.memo[text] = (cid, np.concatenate([tv, self.mean(variables)]).astype(np.float32))
        return hit

    def mean(self, tokens):
        if not tokens:
            return np.zeros(self.dim, np.float32)
        return np.mean([self.ft.wv[t] for t in tokens], axis=0)
