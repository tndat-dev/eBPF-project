# Kiến trúc Sentinel Pulse: từng thành phần trong hình và code tương ứng

Ngày 07/12/2026 chủ đồ án rút hình kiến trúc còn một trang (trang 1, kiến trúc tổng thể); các mục trang 2–4 dưới đây mô tả bản 03/12 còn trong `export/sentinel-pulse-architecture.pdf`.

Tài liệu đi theo đúng 4 trang đầu của hình kiến trúc (trang 5 là bản sao của trang 1, dừng ở phần ML)
`docs/architecture/sentinel-pulse-architecture.drawio` (ảnh xuất trong `docs/architecture/export/`:
`1-tong-quan.png`, `2-probe-ebpf.png`, `3-worker-mo-hinh-token.png`, `4-hoc-va-danh-gia.png`).
Mỗi hộp trong hình có một mục: nó làm gì, code nằm ở file và hàm nào, chạy ở đâu, đọc và ghi file nào. Từ 07/12 hình không
còn dòng `code:` và chỉ dùng tên dễ đọc (workload model, split scoring, exec-session model, noisy-workload threshold); đường dẫn
code chỉ ghi ở tài liệu này.

Trạng thái (03/12/2026): hệ thống của lượt live cuối `pulse-live-diurnal-final-1128`: mô hình `lidds-ml-v5-t3` (top 3, trim
0,5%, α′ 0,0003), đường báo S1a + A6, fit `/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/`, probe
`pulse-tokens-prog-bee57bf`, snapshot code `/mnt/sentinel-pulse-archive/runtime-da78519-20261128/source/`. Hai mức cảnh báo
(info, critical) áp sau lượt đó, ngày 03/12. Đường cảnh báo và RCA vẽ ở trang 1.

Mọi tài liệu chỉ dùng hình draw.io này (chủ đồ án, 19/11):

- đồ án (`thesis/main.pdf`): Hình 4.1 = trang 1, Hình 4.2 = trang 3, Hình 5.1 = trang 2, Hình 6.1 = trang 4, chèn từ `docs/architecture/export/sentinel-pulse-architecture.pdf`;
- báo cáo và slide tiến độ 20/11: `docs/architecture/export/1-tong-quan.png`, `2-probe-ebpf.png`;
- paper: Figure 1 = `docs/architecture/sentinel-pulse-overview-en.drawio` (bản tiếng Anh, xuất
  `docs/architecture/export/overview-en.pdf`);
- lệnh khởi chạy: đầu file `scripts/launch_run.sh`.

Đường dẫn bắt đầu bằng `sentinel_pulse/`, `scripts/`, `testbed/` là file trong repo (`/home/tndat/Downloads/eBPF-project/`
trên máy bạn, `/home/dat/eBPF-project/` trên `.234`). Máy: `.234` k8s-master; `.237` k8s-worker1, `.238` k8s-worker4,
`.239` k8s-worker3; `.233` NFS.

Sửa hình: sửa thẳng `docs/architecture/sentinel-pulse-architecture.drawio` (không chạy lại
`docs/architecture/make_architecture_drawio.py`, nó ghi đè sửa tay), rồi xuất bằng `drawio -x` (lệnh trong
`docs/architecture/README.md`; `-p` đánh số trang từ 1).

## Kiểu mũi tên (có chú giải ở mỗi trang)

| Nét | Nghĩa | Ví dụ |
|---|---|---|
| liền, vàng đậm | dữ liệu trong kernel | syscall → probe → loader |
| liền, đen | dữ liệu sự kiện | cửa sổ token, decision |
| liền, xám | ghi lưu trữ | worker → NFS |
| chấm, xanh | điều khiển, cấu hình: đổi chậm, không mang sự kiện | resolver → allow-list (resolver ghi `/run/sentinel-pulse/allowed-cgroups`, loader nạp vào map `pulse_cgroups`), resolver → worker (`cgroups.json`), `MODELS.json` → worker |
| đứt, tím | chỉ khi đánh giá | planner → campaign (lịch trial), các bước của trang 5 |

---

## Trang 1. Tổng quan hệ thống

### Cụm Kubernetes của lab

6 VM trên ESXi, Ubuntu 24.04, kernel 6.8.0, Kubernetes v1.34, Cilium, Istio ambient. 3 master (`.234`, `.235`, `.236`),
3 worker. Pulse chỉ cài thêm unit systemd trên node; không sửa ứng dụng hay pod.

### namespace production: ứng dụng AIMS

21 workload, khoảng 80 pod (frontend, API gateway, các service Python, PostgreSQL CNPG, Kafka, RabbitMQ, Redis, MinIO...).
Mỗi container là một cgroup v2; Pulse nhận diện container bằng cgroup id.

- Manifest tải normal: `testbed/k8s/production-loadgens.yaml`, `testbed/k8s/aims-sentinel-loadgen.yaml`.

### Probe eBPF của Pulse (kernel)

Bốn chương trình BPF dựng token cho mỗi syscall và đếm 4-gram theo thread. Ô trên trang 1 không liệt kê hook (03/12);
hình vẽ bốn hook ở trang 2.

| Hook | Code |
|---|---|
| `raw_tp/sys_enter` | `sentinel_pulse/ebpf/pulse_counter.bpf.c`: `pulse_sys_enter` → `pulse_record_call` |
| `raw_tp/sys_exit` | `sentinel_pulse/ebpf/pulse_tokens.bpf.h`: `pulse_tok_sys_exit` → `pulse_tok_return` |
| `fexit/__seccomp_filter` | `sentinel_pulse/ebpf/pulse_counter.bpf.c`: `pulse_seccomp_skip` |
| `raw_tp/sched_process_fork` | `sentinel_pulse/ebpf/pulse_tokens.bpf.h`: `pulse_tok_fork` |

- Bản build của lượt 1128: `/home/dat/pulse-tokens-prog-bee57bf/` trên mỗi worker; build bằng `make tokens`
  (`sentinel_pulse/ebpf/Makefile`), kiểm bằng `scripts/token_probe_proof.py` và `scripts/lineage_probe_proof.py`.
- Chi tiết: trang 2.

### Allow-list cgroup

Map `pulse_cgroups` (khai báo trong `sentinel_pulse/ebpf/pulse_counter.bpf.c`): chỉ cgroup có trong map mới được xử lý;
mọi task khác thoát sau một lần tra map (bước 1 của `pulse_record_call`).

- Loader nạp map từ file `/run/sentinel-pulse/allowed-cgroups` (trên worker) mỗi nhịp:
  `sentinel_pulse/ebpf/pulse_counter_loader.c` `refresh_targets_bounded` / `refresh_targets`. Allow-list rỗng thì loader
  dừng (fail closed).

### Loader C (`pulse_counter_tokens_loader`)

User space, chạy làm process con của worker. Mỗi 0,5 s (ngay sau ranh giới cửa sổ của đồng hồ monotonic + 20 ms) đọc
map 4-gram theo lô, in mỗi (cgroup, cửa sổ đã đóng) một dòng `token_grams`, rồi xoá các mục đã in.

- Code: `sentinel_pulse/ebpf/pulse_counter_loader.c`: `main` (vòng lặp chính), `drain_grams` (xả map),
  `print_snapshots` (bộ đếm của nhánh cũ), `tok_stat_sum` (bộ đếm sức khoẻ).
- Khoá: worker kiểm SHA-256 của loader và object cùng proof theo kernel trước khi chạy
  (`sentinel_pulse/pipeline/live_worker.py` `run`).

### sentinel-pulse-resolver

Unit systemd root trên mỗi worker, mỗi 15 s trả lời "cgroup nào là container nào" mà không cần quyền Kubernetes API:
dùng `crictl` và quét `/sys/fs/cgroup`.

- Code: `sentinel_pulse/collector/cgroup_resolver.py`: `cri_pods`, `cri_containers`, `resolve_cgroups`, `refresh`.
- Unit: `sentinel_pulse/systemd/sentinel-pulse-resolver.service`.
- Ghi: `/run/sentinel-pulse/allowed-cgroups` (loader đọc) và `/run/sentinel-pulse/cgroups.json` (worker đọc; cgroup id →
  pod, container, namespace, phiên bản workload).

### Worker chấm điểm

Unit `pulse-matched-worker-<run>` trên mỗi worker (giới hạn 3 core, 3 GB). Đọc stdout của loader, gắn danh tính, chấm mô
hình token của workload, ghi decision. Trang 1 chỉ ghi input và output; phần bên trong (chi tiết: trang 3):

- mô hình ngôn ngữ 4-gram Witten-Bell của workload, khoá bằng SHA-256;
- điểm = trung bình 3 giá trị −ln p lớn nhất (`top` của `MODELS.json`);
- ngưỡng Gumbel trên điểm giữ ra (khối 60 s), một cửa sổ vượt ngưỡng là báo (`scripts/analysis/lidds_scoring.py`);
- ghi NFS bằng thread nền (`AsyncSink`), ngoài vòng chấm.

- Code: `sentinel_pulse/pipeline/live_worker.py` `run`; cấu hình
  `/etc/sentinel-pulse/matched-worker-<run>.json` trên worker (sinh từ `CONFIG.json` bởi
  `sentinel_pulse/pipeline/install_services.py` `install`).
- "Map gram đầy → báo cửa sổ nặng nhất" (D1): `sentinel_pulse/collector/token_capture.py` `MapOverflow.frame`.
- "Ghi NFS bằng thread nền": `sentinel_pulse/pipeline/async_sink.py` `AsyncSink`, `AsyncState`.

### Luồng decision local

`/var/lib/sentinel-pulse-live/<run>/segments/sNNNNN/decisions.jsonl` trên đĩa từng worker: bản sao decision mà bridge và campaign đọc (đọc qua NFS chậm khoảng 5 s). Worker ghi cùng lúc với bản NFS (biến `local` trong
`live_worker.py` `run`).

### Cảnh báo và RCA (.234)

- **Alert bridge** (unit `pulse-alert-bridge-<run>`, dựng bởi `scripts/alert_bridge.sh`): `sentinel_pulse/ops/alert_bridge.py`
  `Streams` bám decision local của từng worker qua SSH, `Bridge.ingest` gom đợt theo container, `push_worker` đẩy vào
  Alertmanager, `PushQueue` giữ đợt gửi lỗi. Webhook của Alertmanager gọi lại bridge; lần giao đầu của mỗi đợt ghi
  `triggers.jsonl`.
- **Hai mức**: `sentinel_pulse/ops/levels.py` `Levels.observe_row`. Mọi đợt là info (`SentinelPulseAnomaly`); critical
  (`SentinelPulseCritical`) khi cửa sổ báo không phải báo session (phần native, hoặc map đầy), hoặc khi container đã có cửa sổ báo session trong
  5 s trước đó. Mức chỉ để người vận hành ưu tiên, không chặn cảnh báo nào.
- **Alertmanager, Grafana**: có sẵn trong cụm; route, rule và dashboard ở `testbed/k8s/monitoring/`.
- **RCA** (unit `rca-<run>`): `sentinel_pulse/rca/service.py` đọc `triggers.jsonl` và luồng Tetragon của ba worker;
  `runtime_tree.py`, `tree.py` dựng cây bằng chứng; `ranking.py` xếp nghi phạm. Bridge gắn case vào cảnh báo
  (`sentinel_pulse/ops/rca_view.py`).
- **Tetragon**: DaemonSet có sẵn trên mỗi worker; policy chỉ quan sát
  `testbed/k8s/tetragon-sentinel-pulse-exec-provenance.yaml`.

### Planner + launcher (đánh giá)

Dựng `CONFIG.json` bất biến của một lượt (hash mô hình, probe, fixture, lịch tải, lịch trial) và cài mọi unit.

- Code: `sentinel_pulse/pipeline/plan_run.py` `plan` (và `rehearsal_schedule` cho diễn tập);
  `scripts/launch_run.sh` (bước `plan`, `workers`, `rca`, `bridge`, `master`, `traffic`, `all`).
- Bộ ghi sự kiện Kubernetes: `scripts/k8s_events_record.py` (system unit `pulse-k8s-events-<run>`, ghi
  `/mnt/sentinel-pulse-archive/<run>/k8s-events.jsonl`).

### Job phân tích (.234)

Mọi job nặng chạy trong `systemd-run` có `MemoryMax` và `OOMPolicy=continue`; không chạy cùng lượt live.

- Fit: `scripts/analysis/token_branch_fit.py`; dataset: `scripts/analysis/lidds_*.py`, `scripts/analysis/lidds2019_dev.py`;
  phân tích lượt live: `scripts/analysis/live_results.py` và các script khác trong `scripts/analysis/`.

### Tải normal (đánh giá)

4 generator gửi HTTP tới AIMS theo hồ sơ ngày đêm `load-diurnal-v1` (night, steady, toolmix, peak, burst, recovery;
`sentinel_pulse/pipeline/traffic_profile.py`).

- Code: `sentinel_pulse/pipeline/traffic.py` (áp từng pha), `testbed/traffic/set_aims_traffic_regime.sh`;
  unit `pulse-matched-traffic-<run>`.

### Chiến dịch tấn công (đánh giá)

Lượt cuối 945 trial; mỗi trial: control 15 s, rồi theo thứ tự có seed: lệnh quản trị, binary vô hại, tấn công, lotl,
event-generator.

- Code: `sentinel_pulse/attack/campaign.py` (`one_pair`, `step_order`, `LOTL_SCRIPT`, `EVENTGEN_ACTIONS`,
  `ADMIN_SETS`); `sentinel_pulse/attack/targets.py` (chép binary vào container, chỉ tới đường dẫn cho phép);
  fixture `testbed/attack/runtime_attack_with_benign_control.c`; unit `pulse-matched-campaign-<run>`.
- Ghi: `/mnt/sentinel-pulse-archive/<run>/pulse-development-matrix/` (`INTERVALS.jsonl`, `trials/`, ...).

### NFS .233

`/mnt/sentinel-pulse-archive` (`10.1.16.233:/sentinel-pulse`): segment 30 phút của mỗi worker
(`/mnt/sentinel-pulse-archive/<run>/workers/<worker>/segments/sNNNNN/`: `decisions.jsonl`, `tokens.jsonl`,
`features.jsonl`, `issues.jsonl`, `TERMINAL.json` có SHA-256), `CONFIG.json`, mô hình
(`/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/`), snapshot code.

### Repo git và dữ liệu công khai

- Repo: GitHub `main`, checkout trên `.234`, `.237`, `.238`, `.239` đồng bộ bằng `git pull --ff-only`
  (`scripts/sync_cluster_checkouts.sh`).
- LID-DS 2021, CB-DS, LID-DS 2019: chấm offline trên `.234` (trang 5).

---

## Trang 2. Probe eBPF trong kernel

### Hàng trên: một syscall đi qua kernel

`syscall(nr, args)` → `seccomp của container` (có thể trả lỗi, syscall không chạy) → `thân syscall` → `trở về user
space`. Đây là đường của kernel, không phải code của Pulse; Pulse gắn hook ở bốn điểm dưới.

### `raw_tp/sys_enter` → `pulse_record_call`

`sentinel_pulse/ebpf/pulse_counter.bpf.c`:

1. `bpf_get_current_cgroup_id()` → tra `pulse_cgroups`; không có thì thoát;
2. `full_counts[nr]++` và bin cặp syscall (nhánh đếm cũ, không dùng để báo);
3. tra hoặc tạo trạng thái thread trong `pulse_last_syscall` (khoá `pid_tgid`); thread mới: `pulse_tok_reset` và
   `pulse_tok_lineage` (thẻ dòng dõi);
4. syscall không có hook (`pulse_tok_hooked` trả 0) → phát token tên ngay: `pulse_tok_emit(..., pulse_tok_plain(nr))`;
   có hook → `tok_pending = 1`.

### `fexit/__seccomp_filter`

`sentinel_pulse/ebpf/pulse_counter.bpf.c` `pulse_seccomp_skip`: khi seccomp bỏ qua syscall (`result == -1`, không phải
lần kiểm lại lồng nhau), syscall không tới `sys_enter`; gọi `pulse_record_call(nr, 1)` để vẫn có token tên và đếm
`seccomp_skipped_or_emulated`.

### `raw_tp/sys_exit` → `pulse_tok_sys_exit`

`sentinel_pulse/ebpf/pulse_tokens.bpf.h`: chỉ chạy khi `tok_pending`; `pulse_tok_return` dựng token theo kết quả:

- lỗi `[-4095, -1]` và syscall có cờ ERR: tên + errno;
- đọc/ghi thành công: tên + `pulse_tok_log2(ret)` (chặn 15);
- mở file thành công: tên + bit ghi + `pulse_tok_dir_of_fd(ret)`;
- còn lại: tên.

Bảng 39 syscall có hook và cờ của chúng: `sentinel_pulse/ebpf/pulse_token_ids.h` `PULSE_HOOKED_ROWS`
(`PULSE_HOOK_SMALL` là bản đo chi phí D6, không dùng).

**Thư mục đầu**: `pulse_tok_dir_of_fd` (fd → `struct file` → dentry, mount), `pulse_tok_walk_step` (một bước đi ngược
`d_parent`, vượt mount, gọi qua `bpf_loop` tối đa 64 lần), `pulse_tok_dir_hash` (FNV-1a của thành phần đầu, 20 bit).

### `.rodata.tokcfg`

`sentinel_pulse/ebpf/pulse_tokens.bpf.h` `pulse_tok_config` (`futex_at_exit`, `count_grams`): loader đặt trước khi nạp
(`--tokens exit-nofutex|exit|grams` trong `pulse_counter_loader.c` `main`); verifier cắt nhánh tắt. Lượt live dùng
`grams` (chế độ D).

### `raw_tp/sched_process_fork`

`sentinel_pulse/ebpf/pulse_tokens.bpf.h` `pulse_tok_fork`: chạy trong process cha; tạo sẵn trạng thái cho con với thẻ
dòng dõi của cha và lịch sử token rỗng. Thread gặp lần đầu không qua fork lấy thẻ bằng `pulse_tok_lineage` (leader →
cha cùng cgroup → pid 1 của namespace là native, còn lại session). Thread session mang mã chương trình (hash của comm) từ
`execve` (`pulse_tok_prog`, trong `pulse_tok_return`); con thừa kế lúc fork.

### `pulse_tok_emit`

`sentinel_pulse/ebpf/pulse_tokens.bpf.h`: khoá `struct pulse_gram_key` = (cgroup, cửa sổ = `now_ns / PULSE_TOK_WINDOW_NS`,
3 token trước + token mới, dòng dõi + mã chương trình); có thì `__sync_fetch_and_add`, chưa có thì `bpf_map_update_elem(..., BPF_NOEXIST)`,
thua tranh chấp thì tra lại, vẫn không có thì `pulse_tok_stat(0)` (insert_fail); rồi dịch lịch sử 3 token.

### Bốn map

| Map | Khai báo | Nội dung |
|---|---|---|
| `pulse_cgroups` | `pulse_counter.bpf.c` | allow-list + bộ đếm theo cgroup (nhánh cũ) |
| `pulse_last_syscall` | `pulse_counter.bpf.c` | trạng thái thread: cgroup, thời điểm, syscall, `tok[3]`, `tok_pending`, `lineage`, `prog` |
| `pulse_grams` | `pulse_tokens.bpf.h` | 262.144 mục: (cgroup, cửa sổ, 4 token, dòng dõi + mã chương trình) → số lần |
| `pulse_stats`, `pulse_tok_stats` | `pulse_counter.bpf.c`, `pulse_tokens.bpf.h` | lỗi chèn trạng thái / gram, đi cây quá sâu, tổng gram |

### Bố cục token 32 bit

`sentinel_pulse/ebpf/pulse_token_ids.h`: `PULSE_TOK_NR_SHIFT` 23, `PULSE_TOK_KIND_SHIFT` 21, `PULSE_TOK_KIND_ERR`,
`PULSE_TOK_KIND_SIZE`, `PULSE_TOK_KIND_OPEN`, `PULSE_TOK_OPEN_WRITE` (bit 20), `PULSE_TOK_DIR_MASK`,
`PULSE_TOK_DIR_ROOT`, `PULSE_TOK_DIR_REL`, `PULSE_TOK_DIR_UNKNOWN`, `PULSE_TOK_NONE` (`0xFFFFFFFF`).
Bên Python: `sentinel_pulse/detector/token_model.py` `call_of`, `strip`, `TOK_NONE`.

### Loader và đầu ra

- **Khởi động**: `pulse_counter_loader.c` `main`: kiểm layout map, đặt `.rodata.tokcfg`, nạp object, gắn 4 hook, nạp
  allow-list; lỗi thì dừng.
- **Mỗi 0,5 s**: `print_snapshots` → `cgroup_snapshot_extended`; `drain_grams` → `token_grams` (có `session_events`,
  `session`); `window_end` = (W + 1) × 0,5 s + lệch giữa đồng hồ thực và monotonic (D2); dòng `token_drain` có
  `insert_fail_cumulative`; `stat`; `snapshot_end`.
- **Proof**: `scripts/token_probe_proof.py`: trong cgroup cô lập, tổng sự kiện token = tổng `full_counts` (bản f8ccbb2:
  361.900 / 442.796 / 393.644 trên 3 worker), token mẫu đúng, đường seccomp đúng.

---

## Trang 3. Worker và mô hình token

### Dòng `token_grams` từ loader

Worker đọc stdout của loader theo khối, tách dòng, gom tới `snapshot_end`
(`sentinel_pulse/pipeline/live_worker.py` `run`, biến `token_pending`).

### `token_window`

`sentinel_pulse/collector/token_capture.py`: `token_window` (kiểm contract, gắn danh tính), `check_grams` (mỗi gram 4
token + số đếm > 0, ô trống chỉ ở đầu, tổng = `events`), `check_session` (phần session là tập con). Cgroup ngoài
`production` → `None`. Dòng sai → `issues.jsonl`.

### Metadata resolver

`/run/sentinel-pulse/cgroups.json`; worker nạp lại khi file đổi mtime (`live_worker.py` `run`, biến `metadata`).
`workload_key` = `namespace/controller:container`: `sentinel_pulse/collector/watched.py` `workload_key`.

### CountTokenLM của workload

`sentinel_pulse/detector/token_model.py` `CountTokenLM`:

- `learn`, `learn_window`: cộng số đếm vào `count[k][h][w]`, `names`, `given`, `total`;
- `finalize`: tính sẵn `stats` (c(h), T(h)), `unseen_given`, `given_total`;
- `base`: P0(w) = P(tên) × P(biến thể | tên), cộng ½;
- `prob`: Witten–Bell nội suy k = 1, 2, 3 (có `memo`);
- `save`, `load`, `to_json`, `from_json`: file `<hash>.lm.json.gz`.

Cùng số học với bản offline `scripts/analysis/lidds_token_lm.py` `TokenLM` (test `tests/test_token_model.py`).

### Điểm cửa sổ

`CountTokenLM.window_score(grams, top)`: −ln p của từng gram lặp theo số lần, trung bình `top` giá trị lớn nhất;
`top` = `default_top` (đọc từ `MODELS.json`, t3: 3). Ví dụ lượt 1119: tấn công `child_ptrace_handshake` trong
catalog-service, s(W) = 40,50 > τ = 19,30.

### TokenBranch

`sentinel_pulse/detector/token_model.py` `TokenBranch`: `__init__` nạp `MODELS.json` (kiểm SHA-256 từng file mô hình,
đọc `top`, `threshold`); `score(window)` → `token_score`, `token_threshold`, `token_alert`. S1a (`_session_score`,
`native_part`): phần native so với mô hình của workload ở α′ = 0,0003 × hệ số A6, phần session so với một mô hình gộp ở
α′ = 0,00015; một trong hai vượt ngưỡng là báo. Báo session kèm chương trình có sự kiện bất ngờ nhất (`alarm_program`).

### Decision

Dòng `status: token-score` do `live_worker.py` `run` ghi (trường `candidate_alert_preview` = `token_alert`, cùng
`token_score`, `token_threshold`, `events`, `session_events`, và khi map đầy `token_alert_reason`, `token_incomplete`).

### NFS: segment 30 phút; đĩa local; ghi ngoài vòng chấm; khoá trước khi chấm

- Segment và niêm phong `TERMINAL.json`: `live_worker.py` `run` (khối `finally`).
- Bản local: `stream_root` trong cấu hình worker.
- Ghi bất đồng bộ: `sentinel_pulse/pipeline/async_sink.py` `AsyncSink`, `AsyncState`.
- Khoá: `live_worker.py` `run` (kernel, SHA-256 artifact, proof, `FROZEN_SCORER_FILES`), `TokenBranch.__init__`
  (SHA-256 mô hình).

### Học mô hình

`scripts/analysis/token_branch_fit.py`: `split`, `trial_spans`, `crossfit_one`, `fold_of`, `fit_crossfit`,
`trimmed_gumbel`; ngưỡng `threshold` và `gumbel` trong `scripts/analysis/lidds_scoring.py`. Bộ mô hình lượt cuối dựng
bằng `scripts/fit_final_models.sh`: `/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/` (`token/MODELS.json`,
`SESSION-S1a-A6.json`).

---

## Trang 4. Học và đánh giá

### Hàng trên: sáu bước

| Bước | Code | Protocol / biên nhận |
|---|---|---|
| LID-DS 2021 development + CB-DS | `scripts/analysis/lidds_token_alphabets.py`, `lidds_token_crossfit.py`, `lidds_ml_v5.py` | `sentinel_pulse/protocol/lidds-ml-v5*.json` |
| LID-DS 2021 official | như trên (chấm một ứng viên); t3: `scripts/lidds2019_amendment1_run.sh` | `validation-evidence/results-20261118/lidds2019-development/official2021.json` |
| LID-DS 2019 | `scripts/analysis/lidds2019_dev.py` (`split`, `gate`, `study`, `grid`, `official`, `holdout`) | `sentinel_pulse/protocol/lidds2019-development-v1*.json`; `validation-evidence/results-20261118/lidds2019-development/` |
| Thu normal + fit trên cụm | `scripts/launch_run.sh traffic`, `scripts/fit_final_models.sh` | `sentinel_pulse/protocol/burst-round-v1.json`; `/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/` |
| Lượt live v4–v6, 1119 | `scripts/launch_run.sh all`, `scripts/analysis/live_results.py` | `validation-evidence/results-20261118/pulse-live-v6-1117/`, `validation-evidence/results-20261121/pulse-live-final-1119/` |
| Lượt live cuối | như trên, `REHEARSAL=1` trước | `sentinel_pulse/protocol/pulse-live-diurnal-final-v1.json`; `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/` |

### Offline

- Chuyển đổi và chấm: `sentinel_pulse/lidds/` (`recordings.py`, `signals.py`), các script `scripts/analysis/lidds_*.py`.
- Ngưỡng: `scripts/analysis/lidds_scoring.py` `trimmed_gumbel`, `gumbel`, `threshold`.
- Kiểm thêm (development) và overhead probe: biên nhận trong `validation-evidence/` theo ngày; đo overhead:
  `scripts/overhead_ab.sh`, `scripts/app_overhead_ab.py` (D7).

### Trên cụm

- Planner: `sentinel_pulse/pipeline/plan_run.py` (cờ `--token-build`, `--token-models`, `--token-session`, `--admin-commands`,
  `--on-off`, `--eventgen`, `--rehearsal`); launcher `scripts/launch_run.sh`.
- Fit trước lượt live: `scripts/analysis/token_branch_fit.py` (`--extra-run`, `--top`, `--trim`).
- Chấm lượt live: `scripts/analysis/live_results.py` (`load_trials`, `read_decisions`, `trial_table`, `trial_metrics`,
  `burden`), `scripts/analysis/native_stream.py`, `scripts/analysis/live_attribution.py`,
  `scripts/analysis/burden_context.py`.
- Gate cho binary vô hại (đã loại): `scripts/analysis/token_branch_fit.py` (`--pool-level`, `--exec-hold`).

### Bằng chứng và tài liệu

- Protocol: `sentinel_pulse/protocol/*.json`.
- Biên nhận: `validation-evidence/results-YYYYMMDD/`.
- Audit số liệu: `scripts/audit/headline_numbers.py`.
- Đồ án: `thesis/` (tectonic); paper: `paper/latex/` (pdflatex).
- Ghi chép: `notes/STATE.md`, `notes/WORKLOG.md`.
