# DeSFAM: choices made where the paper is open

Paper: Zehra et al. *DeSFAM*. IEEE Access 13, 2025. doi:10.1109/ACCESS.2025.3592192. No code was published. Only the detector SyscallAD (section IV.D) is implemented, in the one configuration kept as baseline.

**This configuration does not reproduce the paper.** It is the one whose DongTing F1 is nearest to the published value. T0 = 0.009 lies below the floor T_min = 0.5, so the first scored windows of a sequence meet a very low threshold: 675 of the 1,529 detections and 84 of the 140 false alarms on DongTing exist only because of that. `run_desfam.py` therefore writes the result from the floor beside every result.

| Item | Paper | Choice |
|---|---|---|
| Windows | 15 syscalls, stride 3; Algorithm 2 also names lengths 5, 10, 15 without saying how they are used | One model per length 5, 10, 15; the windows of all lengths are judged in stream order (window end, then length) under one threshold |
| Functional groups | Shares of 10 groups, only some of them named | 10 groups after the man pages (`groups.py`) |
| Time features | Statistics of the time gaps | Mean, standard deviation, maximum; 0 on DongTing, which has no timestamps |
| PrefixSpan patterns | Coverage of the frequent benign patterns | Support 1 %, length 2 to 5, mined on 50,000 benign training windows |
| Benign pattern database | Known benign windows bypass the scoring | A window seen at least 5 times in training is benign; it is neither flagged nor used by the threshold |
| VAE, Isolation Forest | VAE 32-8-32, SELU, dropout 0.2, L2; contamination 2 % | Same; Adam 1e-3, batch 256, at most 50 epochs, patience 5; 100 trees |
| Scale of the two scores | Not given | Min-max over the scored training windows, clipped to [0, 1]. The training maximum of the VAE error is an outlier, so the VAE adds almost nothing: at most 0.002 to the score of 99.5 % of the benign DongTing validation windows, against a floor of 0.5. **The baseline is in effect an Isolation Forest**; without the VAE its DongTing F1 is 0.924 |
| Weight alpha | 0.7, chosen on validation data | 0.25, chosen on validation data |
| First threshold T0 | 99.5th percentile over benign windows; training in one place, validation in another | 99.5th percentile of the scaled VAE error over the scored windows of one half of the benign validation sequences |
| Threshold update | Equation 3: T = max(T_min, 0.9 T + 0.1 A); Algorithm 2 updates on unflagged windows only | Equation 3 after every scored window, restarted at T0 for every sequence |
| Windows to sequence | Not given | Attack when at least 2 % of the windows are flagged; the share is chosen with labels on validation data (an addition) |
| Feedback loop | False alarms join the benign data and the models learn again; no procedure | The other half of the benign validation sequences is flagged with alpha 0.7 and Algorithm 2's update; every flagged window becomes a benign training sequence; at most 3 rounds |
| Class balancing, augmented attacks | Named | Not done: by the paper itself both models learn benign windows only |
| Test set | A sampling of DongTing that is not described; about 26.5 % attacks (Figure 15) | The official DongTing test split, 70.7 % attacks; F1 and accuracy are also given at 26.5 % |
| LID-DS 2021 | Not used | The DongTing configuration unchanged; a detection also needs a flagged window that ends after the exploit |
