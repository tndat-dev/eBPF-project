# U-SCAD: choices made where the paper is open

Paper: Ye, Yan, Wu, Tan, Wu. *U-SCAD: An Unsupervised Method of System Call-Driven Anomaly Detection for Containerized Edge Clouds*. Future Internet 17(5):218, 2025. doi:10.3390/fi17050218. No code was published.

These choices were registered with protocol `baseline-comparison-v1` (10/12/2026) before any score on real data. Defaults live in `baselines/uscad/detector.py` (`Settings`).

| Item | Paper | Choice | Why |
|---|---|---|---|
| Template miner | Own algorithm from [23]: BM25 candidates, LCS alignment, Jaro similarity, hierarchical template tree | Drain3 (`sim_th` 0.4, depth 4), masks for IP, hex ≥ 8 chars, integers | [23]'s miner is not published. The paper compares against Drain (Table 3) and finds Drain makes more templates. |
| Miner input | Fields tokenised on separators, special content masked | One string per event: `proc.name syscall argument`, split on `/ . : = , [ ] ->`. The argument is the path, name, socket tuple or address of the event | — |
| Structural fields | proc.sname, proc.pname, proc.name, proc.exe, proc.args, evt.arg.name/addr/tuple/path | proc.name and the event's argument | LID-DS and CB-DS record no parent name, exe or command line. |
| Numeric fields | evt.deltatime, fd.num, evt.rawres, evt.arg.size, evt.buflen | The first four; buflen always absent | buflen is not in the LID-DS line format. deltatime is measured from the previous event of the recording (one container). |
| Numeric embedding | Sign + absolute value divided by the training maximum | Same, clipped at 1 on test data | — |
| Typed fields | evt.type, evt.dir, fd.type, evt.arg.mode | Same; vocabularies from training (fd type and mode capped at 30 values), unknown = index 0 | — |
| fastText dimension | 100 (section 3.4.2) and 50 (Table 6) | 50 by default; 100 tried on development | The two sections disagree; Table 6 gives the model settings. |
| fastText training | Not given | gensim FastText, CBOW, window 3, 5 epochs, min count 1, on the distinct training strings | — |
| Variable vector | Mean of the variables' embeddings | Mean of the fastText vectors of the tokens under wildcards or masks | — |
| Model | "DGHL encoder and decoder" (section 3.4.3), yet Table 6 lists 3 encoder layers, 8 attention heads, feed-forward 512, input 512 | Transformer encoder with those settings: linear projection to 512, learned position embedding, linear output head that reconstructs the Syscall2vec vector | Table 6 describes a Transformer. DGHL itself is a convolutional generator, not a Transformer. |
| Local window K (section 3.4.2) | Window of K vectors with replication padding | The model's window of 256 events, front-padded by repeating the first event | Table 6 `max_window_size` = 256. |
| Masking | "Random masks to the system call types" | During training, the one-hot type of 15 % of positions is set to zero; the target is the unmasked vector | Rate not given. |
| Training | Not given | Adam lr 1e-4, batch 16, at most 10 epochs, early stopping (patience 2) on windows of the one-in-ten training recordings kept aside; at most 3,000 training windows of 256 events (stride 128), drawn by reservoir sampling | CPU budget. Training windows are sampled uniformly over all windows of the training recordings. |
| Sequence rules | 16-grams of syscall types, rolling hash; candidates "within the 90th percentile" of frequency; accepted when the loss is below the 60th percentile | Candidates: the most frequent 16-grams that together cover 90 % of all 16-gram occurrences. Accepted when the mean per-event reconstruction loss of the positions where the 16-gram ends (in the sampled windows) is at most the 60th percentile of all per-event losses. A candidate never seen in a sampled window is not accepted | — |
| Single-point rules | Template accepted when: (1) frequency and container count are high enough; (2) occurrences are not bunched in time; (3) context is similar; (4) anomaly score is below the 60th percentile | (1) at least 10 events in at least 2 training recordings (lower bound: the most recordings any one of the template's strings appears in); (4) as for sequences. (2) and (3) are not implemented | (2) and (3) have no definition that can be implemented. |
| Filtering at detection | Per container, the last events are kept; an event is filtered by a sequence rule first, then by a single-point rule; an unfiltered event sends a fixed number of events before and after it to the analyser; filter window 128 | A 256-event window ends at every 128th event and at the last event of the recording. It is analysed when it holds at least one unfiltered event. The first 15 events of a recording have no full 16-gram, so only the single-point rule can filter them | — |
| Window score | Loss L = ‖O − I‖; a window is anomalous when any item's score exceeds the POT threshold | Score = largest per-event mean squared error in the window; time = time of the window's last event | — |
| POT | Siffer et al. 2017; parameters not given | Initial level 0.98, risk q = 1e-4 (SPOT defaults), generalised Pareto fitted by maximum likelihood on the validation window scores | — |
| Per-application model | One model per application | One model per scenario (LID-DS) or per dataset (CB-DS), on its training recordings | — |
| Rule hot updates, Kafka, Falco | Part of the system | Not implemented | Do not affect detection on fixed recordings. |
