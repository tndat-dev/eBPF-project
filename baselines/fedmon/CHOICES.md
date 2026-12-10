# FedMon: choices made where the paper is open

Paper: Zehra, Syed, Faseeha. *FedMon: A Federated eBPF Monitoring Framework…*, arXiv:2510.10126v1, 11/10/2025. No code or data was published.

The paper describes its detector in a few sentences: eBPF agents, "frequency histograms, temporal statistics and short syscall sequences", a VAE trained with Flower (FedAvg, Krum optional), a local Isolation Forest on the VAE embeddings, and a hybrid score. Everything below is our choice. These choices were registered with protocol `baseline-comparison-v1` (10/12/2026) before any score on real data. Defaults live in `baselines/fedmon/detector.py` (`Settings`).

| Item | Choice | Why |
|---|---|---|
| Unit | One window of one container (one recording of LID-DS or CB-DS) | — |
| Window | 0.5 s by default, so every method decides at the same cadence as Pulse; 5 s tried on development | The paper gives no window length. |
| Frequency histogram | Share of each syscall name in the window; names from the training data, others go to one bucket | — |
| Temporal statistics | log(1 + event count); mean and standard deviation of log(1 + inter-event gap in ns), divided by 20 | — |
| Short sequences | Syscall-name 3-grams within the container, hashed into 256 buckets, as shares | — |
| VAE | MLP: input → 128 → 64 → latent 16 (mean and log-variance) → 64 → 128 → input; loss = squared error + KL; Adam 1e-3, batch 64 | Size not given. |
| Federated training | 3 clients; 20 rounds of 1 local epoch; server takes the average of the client weights, weighted by window count | This is Flower's FedAvg rule, written directly in PyTorch so the run needs no Ray or simulation server. Krum is not used in the main comparison. |
| Clients on datasets | A recording goes to client `crc32(name) mod 3` | There is one application per scenario, so the clients are shards of it. |
| Clients on the cluster | The three worker nodes | Their loads differ, so the clients' data are not identically distributed. |
| Variants | `fedmon` (federated), `fedmon-central` (one model on all data), `fedmon-local` (one VAE per client) | Mirrors the paper's central/local/federated discussion. |
| Isolation Forest | 200 trees per client on the client's training VAE means (random_state 0). A client with fewer than 50 windows uses all clients' windows | — |
| Hybrid score | Mean of the reconstruction error and the Isolation Forest score, each scaled as (x − p50)/(p99 − p50) on the client's training windows | The paper gives no combination rule. |
| Own threshold | 99th percentile of the validation window scores | Not given in the paper. |
| Enforcement, WAN bandwidth | Not compared | Pulse runs in shadow mode; there is a single cluster. |
