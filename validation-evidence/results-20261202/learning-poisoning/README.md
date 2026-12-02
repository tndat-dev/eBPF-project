# Attack recordings inside the learning data of t3 (02/12)

Protocol `learning-poisoning-v1` (registered 02/12 13:49) and amendment 1 (registered after the first result, which it
states). `scripts/analysis/lidds_poisoning.py` on .234, LID-DS 2021 development, caches of token-design-study, three draws
per k. k = number of whole attack recordings of the scenario added to its learning recordings; they are left out of the
scored attacks. `poisoning.json` (plain, D), `poison-support.json` (S-m).

The k = 0 row reproduces the registered t3 development result: 529/544, 5 false alarms (code at `e440b93`, after the
codebase audit).

| Recall, mean of the draws (false-alarm recordings per draw) | k = 0 | k = 1 | k = 3 | k = 10 |
|---|---|---|---|---|
| t3, no defence | 97.2 % (5) | 20.0 % (5) | 9.4 % (5) | 1.8 % (5) |
| D: learning recordings above the threshold removed, refit | 97.1 % (28) | 97.0 % (20) | 38.8 % (16-21) | 6.5 % (20-28) |
| S-2 | 77.6 % (4) | 76.1 % (4) | 5.9 % | 1.6 % |
| S-3 | 80.1 % (4) | 80.2 % (2-3) | 4.9 % | 0.1 % |
| S-5 | 65.1 % (8) | 54.8 % (3-7) | 45.4 % (0) | 0.1 % |

Neither defence meets its registered condition: D adds 23 false alarms to clean data, S-m loses 17-32 points of recall on
clean data. D finds every poisoned recording at k = 1 (45/45 over the draws), 54/135 at k = 3 and 33/450 at k = 10, and marks
about 30 clean recordings of 4,034 per draw; so it is useful as a list for a person to check, not as an automatic filter.

Limits: the poison is the same exploit of the same scenario as the scored attacks, so the model sees almost the same
sequence; a different attack in the data hides less. Labels, not a live measurement; the cluster fit was not repeated.
