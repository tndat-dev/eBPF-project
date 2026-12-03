# Hướng dẫn đọc code — hiểu đồ án từ gốc (cập nhật 03/12/2026)

File này là **đường đọc code**: muốn hiểu hệ thống bằng mã nguồn thì đọc gì trước, mỗi file làm gì, chúng nối nhau ra
sao, và đọc xong thì kiểm hiểu đúng chưa bằng cách nào. Khác với [DOCS_INDEX.md](../DOCS_INDEX.md) (danh mục *tài liệu*),
[README.md](../README.md) (từ con số tới biên nhận) và [sentinel_pulse/README.md](../sentinel_pulse/README.md) (bản đồ
package). Mọi đường dẫn tính từ gốc repo.

**Code đã gỡ** (mô hình đếm cây + support, tripwire, hình cũ, báo cáo cũ) nằm trong
[validation-evidence/REMOVED_CODE.md](../validation-evidence/REMOVED_CODE.md), kèm commit còn chứa nó và **bảng đổi tên file**
(vd. `matched_worker.py` → `live_worker.py`). Biên nhận và nhật ký cũ có thể còn gọi tên cũ.

---

## 0. Đồ án là gì (một đoạn)

Một hệ **phát hiện hành vi bất thường lúc chạy** của container Kubernetes. Một **probe eBPF** biến mỗi syscall của
container thành một *token* 32 bit (tên + mã lỗi / cỡ đọc ghi / thư mục đầu) và đếm **4-gram token theo thread** trong cửa
sổ 0,5 s. Một **mô hình ngôn ngữ đếm** (t3, học chỉ từ normal) chấm mỗi cửa sổ; cửa sổ lạ hơn ngưỡng thì báo. Cảnh báo
được đẩy thẳng tới Alertmanager, và RCA dựng cây bằng chứng process. Hai câu hỏi xuyên suốt: **(1) có bắt được tấn công
không?** và **(2) có gắn cờ nhầm hành vi hợp lệ không?** Câu (2) còn mở: một chương trình vô hại mới vẫn gần như luôn bị
báo (xem §7).

---

## 1. Đường đọc chính: theo một syscall từ kernel tới người trực

Đọc đúng thứ tự này. Mỗi bước nêu file, hàm nên đọc, và câu hỏi tự trả lời. Muốn biết **hàm nào gọi hàm nào** thì xem §11.

| # | Chặng | Đọc (hàm) | Tự trả lời |
|---|---|---|---|
| 1 | Token là gì | `sentinel_pulse/ebpf/pulse_token_ids.h` | Vì sao 39 syscall phải chờ giá trị trả về? Bit nào là số syscall, bit nào là loại chi tiết? |
| 2 | Kernel | `sentinel_pulse/ebpf/pulse_counter.bpf.c` (`raw_tp/sys_enter`, `fexit/__seccomp_filter`) → `pulse_tokens.bpf.h` (`raw_tp/sys_exit`; `pulse_tok_emit` ghi 4-gram; `pulse_tok_lineage` native/session; `pulse_tok_prog` tên chương trình; `raw_tp/sched_process_fork`) | Một syscall phát đúng một token ở đâu? Process con thừa hưởng gì? |
| 3 | Lên user space | `sentinel_pulse/ebpf/pulse_counter_loader.c` (đọc map 0,5 s/lần: dòng `token_grams` có `grams`, `session`, `session_prog`; dòng `prog_names`) → `sentinel_pulse/collector/token_capture.py` (`check_grams`, `check_session`, `token_window`, `MapOverflow`) | Dòng sai bị chặn ở đâu? Map đầy thì sao? |
| 4 | **Mô hình** (quan trọng nhất) | `sentinel_pulse/detector/token_model.py`: `CountTokenLM.learn`, `prob`, `window_score`; `TokenBranch` và `_session_score`; `alarm_program` | Vì sao một sự kiện chưa thấy không có xác suất 0? Điểm của cửa sổ là gì? |
| 5 | Worker trên mỗi node | `sentinel_pulse/pipeline/live_worker.py`: `run` (vòng segment → frame), `container_windows`, `token_decision`, `check_binding` | Dòng nào vào `decisions.jsonl`, và vì sao worker không chờ NFS? |
| 6 | Cảnh báo | `sentinel_pulse/ops/alert_bridge.py`: `Bridge.ingest`, `tick`, `push_worker`; `sentinel_pulse/ops/levels.py` (`info`/`critical`) | Đợt cảnh báo mở, kéo dài, đóng khi nào? |
| 7 | RCA | `sentinel_pulse/rca/service.py`: `observe_trigger`, `follow_up_allowed`, `emit_cases`, `prune_ring` → `rca/runtime_tree.py` (`build_runtime_tree`) → `rca/ranking.py` (`rank_suspects`) → `rca/focus.py` → `ops/rca_view.py` | Vì sao chương trình của cảnh báo đứng đầu? Case tiếp nối mở khi nào? |

**Chỉ có 30 phút:** bước 1 → 4 (`CountTokenLM`) → 5 (`token_decision`) → một biên nhận:
`validation-evidence/results-20261201/pulse-live-diurnal-final-1128/README.md`.

**Muốn hiểu cách học và chấm:** sau bước 4, đọc `scripts/analysis/token_branch_fit.py` (cluster) và
`scripts/analysis/lidds_token_crossfit.py` + `scripts/analysis/lidds_scoring.py` (dataset).

---

## 2. Luồng dữ liệu kernel → người trực

```
syscall ─► probe eBPF ─► map 4-gram ─► loader C ─► live_worker.py (mỗi node, 0,5 s)
           token + gram   (cgroup, cửa sổ,         token_window: kiểm dòng, gắn pod
           theo thread     4 token, dòng dõi,       TokenBranch.score: chấm
                           chương trình)            decisions.jsonl (local + NFS) ── tokens.jsonl (NFS)
                                                       │
                  cgroup_resolver.py ghi allow-list ◄──┤
                                                       ▼
   Alertmanager ◄── alert_bridge.py (SentinelPulseAnomaly info; SentinelPulseCritical) ──► triggers.jsonl
                                                                                              │
   Grafana / trang case ◄── rca_view.py ◄── case JSON ◄── rca/service.py ◄── luồng Tetragon ◄─┘
```

### Các loại dòng cần nhận ra

| File | Dòng | Dùng để |
|---|---|---|
| `decisions.jsonl` | `status: "token-score"` | điểm, ngưỡng, `candidate_alert_preview` (có báo không), `token_alert_stream` (native/session), `token_alert_program` (tên chương trình của cảnh báo session) |
| `decisions.jsonl` | `status: "container-window"` | một dòng cho mỗi container được theo dõi mỗi 0,5 s: mẫu số replica-giờ của gánh cảnh báo. Lượt trước 01/12 dùng `candidate-raw-score-only` (`live_results.REPLICA_STATUSES` đọc cả hai) |
| `tokens.jsonl` | `type: "token_window"` | cửa sổ đã gắn danh tính: `grams` (cả cửa sổ), `session` (phần session), `session_prog` (phần session theo chương trình) |
| `tokens.jsonl` | `type: "prog_names"` | mã băm → tên chương trình |
| `CONFIG.json` | — | "hợp đồng" bất biến của lượt: commit, SHA-256 mô hình, lịch trial, lịch tải |

---

## 3. Mô hình t3 và hai nhánh: khái niệm then chốt

- **Token 32 bit:** số syscall = `tok >> 23`; bit 21–22 là loại chi tiết (0 tên, 1 errno, 2 cỡ, 3 mở file). `0xFFFFFFFF`
  là ô lịch sử trống ở đầu thread. Bảng chữ của hệ thống là `select1f`.
- **4-gram theo thread:** mỗi syscall cho một gram gồm 3 token trước của *chính thread đó* và token mới.
- **`CountTokenLM`:** nội suy Witten–Bell từ ngữ cảnh dài về ngắn, đáy là P(tên) × P(token | tên), nên token lạ của tên quen
  vẫn có xác suất. Điểm cửa sổ = trung bình **top-3** giá trị −ln P (t3; v5 dùng top-10).
- **Ngưỡng:** cực đại điểm giữ ra (cross-fit 5 fold, khối 60 s trên cụm, bản ghi trên dataset), bỏ 0,5% cao nhất, khớp Gumbel
  theo moment, α′ = 0,0003. Tức ngưỡng ≈ trung bình + 5,9 độ lệch chuẩn của các cực đại. α′ là núm chỉnh, không phải tỉ lệ
  báo nhầm được bảo đảm (giới hạn W8).
- **native / session:** native = cây process của workload; session = vào qua runtime exec (`kubectl exec`, exec probe) và con
  cháu. Kernel gắn thẻ và thừa hưởng qua `fork`.
- **S1a (đường cảnh báo hiện tại):** phần native so với mô hình t3 của *workload* (α′ = 0,0003 × hệ số **A6** của workload), phần
  session so với **một** mô hình session gộp (α′ = 0,00015); một trong hai vượt là báo. Hệ cũ (**S0**) chấm cả cửa sổ.
- **Hai mức cảnh báo:** mọi cảnh báo ở `info`. `critical` khi cảnh báo không thuộc session, hoặc container có cảnh báo session
  khác trong 5 s trước đó. Nghĩa là "còn tiếp diễn", không phải "có hại".
- **Trial:** control 17 s, một lệnh vận hành, binary vô hại, tấn công (fixture), tấn công bằng tool có sẵn (`lotl`), một hành
  động event-generator, thứ tự xáo bằng seed. **Tập chính** = 6, 12, 24 lần/s; **PAD** = tấn công pha loãng; **bật-tắt** = chỉ
  một giây hoạt động mỗi chu kỳ.
- **Gánh cảnh báo:** số đợt (các cửa sổ báo của cùng container cách nhau < 15 s) trên mỗi replica-giờ normal.

---

## 4. Bản đồ thư mục (code hiện tại)

| Thư mục | Vai trò |
|---|---|
| `sentinel_pulse/ebpf/` | Probe C: hook, token, 4-gram, dòng dõi, tên chương trình; loader; `make tokens`. `visibility_probe*`, `seccomp_fixture.c` chỉ để kiểm probe |
| `sentinel_pulse/collector/` | `token_capture.py` (cửa sổ token), `watched.py` (namespace, khoá workload, danh sách syscall probe đếm), `cgroup_resolver.py` (pod → cgroup, chạy root trên mỗi node) |
| `sentinel_pulse/detector/` | `token_model.py` (mô hình); `load_threshold.py` chỉ dùng cho nghiên cứu ngưỡng theo tải |
| `sentinel_pulse/pipeline/` | `plan_run.py` (dựng `CONFIG.json`), `install_services.py` (unit systemd), `live_worker.py`, `traffic.py` + `traffic_profile.py` (tải normal: diurnal, sale), `async_sink.py` (ghi NFS ngoài vòng chấm) |
| `sentinel_pulse/attack/` | `campaign.py` (các bước của một trial: `one_pair`, `step_order`), `targets.py`, `cluster.py`, `tetragon_evidence.py` (thời điểm exec trong kernel) |
| `sentinel_pulse/ops/` | `alert_bridge.py`, `levels.py`, `rca_view.py` (trang case, dashboard) |
| `sentinel_pulse/rca/` | `service.py`, `runtime_events.py` + `connect.py` (chuẩn hoá sự kiện Tetragon), `tree.py`, `runtime_tree.py`, `ranking.py`, `focus.py`, `triage.py`, `baseline_seed.py`, `audit_cases.py` |
| `sentinel_pulse/lidds/` | Đọc LID-DS 2021 (`recordings.py`, `signals.py`), chuyển LID-DS 2019 (`lidds2019.py`) và CB-DS (`cbds.py`) sang cùng bố cục |
| `sentinel_pulse/protocol/` | Protocol đăng ký trước. **Không sửa**; thay đổi là một file amendment |
| `scripts/` | Vận hành: `launch_run.sh`, `fit_final_models.sh`, `analyze_live_run.sh`, `alert_bridge.sh`, các script proof và đo chi phí |
| `scripts/analysis/` | Phân tích offline và sau lượt chạy; mỗi file một câu hỏi (§5, §6) |
| `testbed/` | Fixture tấn công, tải, microbenchmark, manifest K8s |
| `validation-evidence/results-YYYYMMDD/` | Biên nhận: README + JSON; mọi con số truy về đây |
| `thesis/` | Đồ án LaTeX. `paper/` dừng ở lượt 1119, chỉ cập nhật khi chủ đồ án nhắc |
| `notes/` | `STATE.md` (hiện trạng, việc tiếp), `WORKLOG.md` (nhật ký), file này |

---

## 5. Nhánh dataset: chọn và chốt mô hình

| Bước | File | Ghi chú |
|---|---|---|
| Đọc bản ghi | `sentinel_pulse/lidds/recordings.py`, `signals.py` | trace syscall và tham số |
| Token hoá, bảng chữ | `scripts/analysis/lidds_token_alphabets.py`, `lidds_token_lm.py` | cùng số học với `token_model.py` (test chốt sai lệch < 1e-12) |
| Chấm cross-fit | `lidds_token_crossfit.py` (`val/<tên>` là bản ghi giữ ra) | |
| Chấm và chỉ số | `lidds_scoring.py` (chia development/official, Gumbel, recall/precision/độ trễ) | dùng inventory `results-20261101/lidds-v4/*-alarms.json.gz` |
| Nghiên cứu thiết kế | `lidds_token_cache.py` → `lidds_token_study.py` | bảng chữ, từng syscall, top-k, ngưỡng |
| LID-DS 2019 | `lidds2019_token.py` (gate + chấm), `lidds2019_dev.py` (chốt t3) | |
| Dữ liệu học bị nhiễm | `lidds_poisoning.py` | `k = 0` tái lập t3 development 529/544 |

Kết quả cần nhớ của t3: LID-DS 2021 official 1.236/1.271 (97,25%), 15/7.938 báo nhầm; CB-DS 891/891 với 3 báo nhầm.

---

## 6. Nhánh cụm: học, chạy, phân tích một lượt live

1. **Học:** lượt thu normal (`launch_run.sh` không có `TOKEN_MODELS`, bước `traffic` và `workers`) →
   `scripts/fit_final_models.sh` (`DRY=1` in lệnh mà không chạy) → `token_branch_fit.py`, `improvement_round2.py a6`,
   `session_branch_config.py` → `MODELS.json`, `SESSION-S1a-A6.json`.
2. **Kiểm probe trước lượt:** `scripts/token_probe_proof.py`, `scripts/lineage_probe_proof.py`.
3. **Chạy:** `scripts/launch_run.sh all` (biến môi trường ghi ở đầu file). Trình tự: `plan_run.plan` →
   `install_services.install` trên từng worker → RCA → bridge → traffic + campaign. Chạy `REHEARSAL=1` trước.
4. **Phân tích:** `scripts/analyze_live_run.sh` (RUN, FIT, PROTOCOL) gọi theo thứ tự các script dưới.

| Câu hỏi | Script |
|---|---|
| Recall, control, precision, độ trễ, gánh? | `live_results.py` |
| S0 / S1a / theo chương trình, gánh theo chế độ tải, H9, H10? | `session_stream.py` |
| Phần native một mình? | `native_stream.py` |
| Cảnh báo có tới Alertmanager không, mất bao lâu? | `bridge_delivery.py`, `alert_delivery_latency.py` |
| Đợt normal đến từ đâu? | `burden_context.py`, `burden_labels.py` |
| Tấn công bị bắt nhờ hành vi của nó hay nhờ cửa sổ khởi chạy? | `live_attribution.py` |
| RCA: có case không, hạng mấy, vì sao thiếu? | `rca_coverage.py`, `rca_rank_diff.py`, `rca_tree_quality.py` |
| Chương trình nào gây cảnh báo, và lọc cây? | `session_extract.py` → `rca_attribution.py` |
| Gate và hai mức cảnh báo? | `session_extract.py` → `session_phase.py` |
| Luật audit của Kubernetes? | `b3_audit.py` |
| Chi phí probe? | `scripts/overhead_ab.sh` → `overhead_ab.py`; `map_capacity_test.py`; `app_overhead_ab.py` |

---

## 7. Đọc kết quả cho đúng

- **Đạt:** bắt gần như mọi tấn công trong campaign, độ trễ p95 khoảng 0,5 s, cảnh báo tới Alertmanager p95 khoảng 0,75 s,
  RCA chỉ đúng chương trình khi bằng chứng còn.
- **Chưa giải được:** chương trình vô hại mới và lệnh vận hành lạ vẫn bị báo. Các hướng đã thử, và vì sao đều không đủ, nằm
  trong `thesis/chapters/discussion.tex` (mục đầu). Đây là giới hạn của "học normal", không phải lỗi code.
- **Không có trong hệ thống:** luật R1, R2 của B3 và tripwire; baseline cùng protocol; exploit thật trên cụm.

---

## 8. Vì sao tin được số

- **Protocol** (`sentinel_pulse/protocol/*.json`): viết *trước* khi chạy, có `registered_at` và `registered_before`; sửa đổi là
  amendment, kể cả khi đã thấy kết quả (khi đó ghi rõ `seen_before`).
- **Biên nhận**: README + JSON trong `validation-evidence/`, ghi commit hoặc snapshot đã chạy.
- **Kiểm toán**: `scripts/audit/headline_numbers.py` tính lại mọi số chủ chốt của đồ án từ biên nhận và chạy trong test. Sửa
  một câu trong đồ án mà không sửa kiểm toán thì test hỏng.
- **Test** (`tests/`, `uv run --with pytest --with numpy --with scipy python -m pytest -q tests`, khoảng 3–6 phút). Đọc test là cách
  nhanh nhất để hiểu hợp đồng của một hàm, ví dụ `test_token_model.py`, `test_live_worker.py`, `test_alert_bridge.py`,
  `test_rca_stream_bounds.py`, `test_session_phase.py`.

---

## 9. Thực hành: truy một cảnh báo từ đầu tới cuối

Làm thử với một lượt bất kỳ trên `.234` để kiểm mình hiểu đúng (lượt đang chạy chỉ đọc, không chạy job nặng):

1. Lấy một dòng `token-score` có `"candidate_alert_preview":true` trong
   `/mnt/sentinel-pulse-archive/<run>/workers/<node>/segments/s*/decisions.jsonl`. Ghi `pod_uid`, `container_name`, `window_end`,
   `token_alert_stream`, `token_alert_program`.
2. Tìm cửa sổ cùng khoá và cùng `window_end` trong `tokens.jsonl` của segment đó, xem các gram có `-ln p` lớn nhất bằng
   `CountTokenLM.load(...)` (đường dẫn mô hình trong `CONFIG.json`, mục `tokens`).
3. Xem đợt cảnh báo trong `/var/lib/sentinel-pulse-alert-bridge/<run>/episodes.jsonl`, và case RCA có cùng `episode` trong
   `/var/lib/sentinel-pulse-rca/rca-<run>/cases/<episode>.json` (cần root).
4. Đối chiếu với trial: `pulse-development-matrix/INTERVALS.jsonl` (bước nào đang chạy lúc `window_end`).

Nếu đọc được bốn bước này thì đã hiểu toàn bộ đường đi của hệ thống.

---

## 10. Quy ước trong code

- Chú thích tiếng Việt (`# ...`, `/* ... */`) giải thích để đọc; docstring tiếng Anh nêu hợp đồng của hàm. Đầu mỗi script
  ghi nó làm gì, thuộc protocol nào, và cách gọi.
- Job nặng trên `.234` luôn chạy trong `systemd-run` có `MemoryMax` và `OOMPolicy=continue`, không cùng lúc với lượt live.
- Lượt live chạy từ **snapshot** (`runtime-<commit>-<ngày>/source` trên NFS), không từ checkout. Sửa code xong phải push và tạo
  snapshot mới mới có hiệu lực.

---

## 11. Luồng gọi từng hàm (hệ thống chạy thật)

Cách đọc: thụt vào = được hàm phía trên gọi; `→` = kết quả hoặc nơi dữ liệu đi tiếp. Không ghi số dòng vì sẽ lệch khi sửa code;
tìm bằng `rg -n "def ten_ham" sentinel_pulse` hoặc `rg -n "ten_ham\(" sentinel_pulse/ebpf`. Phần này nêu mọi hàm của `sentinel_pulse/`, trừ vài hàm phụ rất ngắn;
hàm của `scripts/` chỉ nêu hàm chính (§11.10, §12).

### 11.1 Kernel: `sentinel_pulse/ebpf/pulse_counter.bpf.c` + `pulse_tokens.bpf.h`

Bốn hook, cùng ghi vào trạng thái theo thread `pulse_last_syscall[pid_tgid]`:

```
raw_tp/sys_enter ─────── pulse_sys_enter ──► pulse_record_call(nr, 0)
fexit/__seccomp_filter ─ pulse_seccomp_skip ► pulse_record_call(nr, 1)      chỉ khi seccomp trả -1 (syscall bị bỏ qua)
  pulse_record_call
    tra pulse_cgroups theo cgroup id        không theo dõi, hoặc nr ≥ 1024 → thoát
    full_counts[nr]++, syscall_bin, transition_bin    bộ đếm cho dòng container-window, không dùng để báo
    cgroup đổi → pulse_tok_reset + pulse_tok_lineage
    pulse_tok_hooked(nr)?                   39 syscall phải chờ giá trị trả về
      không, hoặc bị seccomp bỏ qua → pulse_tok_emit(pulse_tok_plain(nr))     token chỉ có tên
      có                            → tok_pending = 1, chờ sys_exit

raw_tp/sys_exit ──────── pulse_tok_sys_exit                  chỉ khi tok_pending và cùng cgroup
  pulse_tok_return(nr, pulse_tok_flags(nr), giá trị trả về)
    execve thành công trên thread session → pulse_tok_prog   băm 15 bit của comm, ghi pulse_prog_names
    chi tiết của token: errno | pulse_tok_log2(số byte)
                      | mở file: pulse_tok_dir_of_fd → bpf_loop(pulse_tok_walk_step) → pulse_tok_dir_hash
    pulse_tok_emit

raw_tp/sched_process_fork ─ pulse_tok_fork                   con nhận dòng dõi và chương trình của cha

pulse_tok_emit      khoá {cgroup, cửa sổ 0,5 s, 3 token trước + token này, dòng dõi | chương trình} trong pulse_grams, +1;
                    pulse_tok_stat đếm gram và đếm lần chèn thất bại (map đầy); rồi dịch lịch sử 3 token
pulse_tok_lineage   dòng dõi của thread đầu nhóm → của cha cùng cgroup → pulse_tok_ns_pid == 1 là native, còn lại là session
```

### 11.2 Loader: `sentinel_pulse/ebpf/pulse_counter_loader.c` + `pulse_counter_projection.h`

```
main
  đọc tham số, cấp bộ đệm gram, mở object, ghi .rodata.tokcfg, nạp vào kernel, kiểm bố cục map
  refresh_targets_bounded → refresh_targets (→ contains, remember_targets)      allow-list của resolver → map pulse_cgroups
  gắn 4 hook
  mỗi 0,5 s (mono_ns: ranh giới cửa sổ + 20 ms), cho tới khi stop() nhận tín hiệu:
    refresh_targets_bounded
    print_snapshots → pulse_project_cpu → pulse_add_u64     dòng cgroup_snapshot_extended
    drain_grams                                             dòng token_grams; chỉ lấy cửa sổ đã đóng
      đọc map theo lô tối đa 8.192 mục → qsort(by_cgroup_window) → is_target, same_gram (gộp) → in → xoá theo lô
    dòng token_drain (tok_stat_sum)                         có insert_fail_cumulative: map đầy
    print_prog_names                                        dòng prog_names: mã băm → tên lệnh
    các dòng stat, rồi snapshot_end                         hết một frame; wall_time cho giờ thực
```

`print_snapshots` không tham gia quyết định báo. Nó cho dòng `container-window` (mẫu số replica-giờ) và cho các script kiểm probe.
`visibility_probe.bpf.c` (`slot`, `owned`, `increment`, `visibility_enter`, `visibility_seccomp_exit`), `visibility_probe.c`
(`self_cgroup`, `snapshot`, `fixture`) và `seccomp_fixture.c` chỉ để kiểm probe nhìn thấy gì, không chạy trong hệ thống.

### 11.3 Resolver: `sentinel_pulse/collector/cgroup_resolver.py` (root, trên mỗi node, 15 s/lần)

```
main → refresh
  cri_pods (crictl)         → infer_role, infer_workload_name, workload_revision
  cri_containers (crictl)
  resolve_cgroups           ưu tiên cgroup của container; không có mới lấy cgroup sâu nhất của pod
  atomic_write × 2          /run/sentinel-pulse/allowed-cgroups (loader đọc) và cgroups.json (worker đọc)
```

### 11.4 Worker: `sentinel_pulse/pipeline/live_worker.py`

```
run(config)
  check_binding                       kernel, build và proof phải đúng bản đã đăng ký (integrity.sha256_file)
  TokenBranch(...)                    nạp mô hình, kiểm SHA-256; lượt thu normal thì không có
  vòng segment (30 phút hoặc khi lỗi) → khởi động loader
    vòng đọc stdout của loader, gom theo frame tới snapshot_end:
      container_windows               dòng container-window
        container_identity (→ watched.workload_key), full_delta
      MapOverflow.frame               map đầy → báo cửa sổ nhiều gram nhất của frame
      với mỗi token_grams:
        token_capture.token_window    kiểm dòng, gắn danh tính pod
          check_grams, check_session, watched.workload_key
        TokenBranch.score             §11.5
        token_decision                dòng token-score
      ghi: decisions.jsonl (bản local ghi trực tiếp cho bridge; bản NFS qua AsyncSink), tokens.jsonl (AsyncSink)
    5 s/lần: AsyncState.put → STATUS.json (atomic_json)
    hết segment → TERMINAL.json có SHA-256 của mọi file
```

`stopped` bắt SIGTERM/SIGINT; `issue` ghi issues.jsonl. `NullSink` (chỗ ghi rỗng) nay chỉ còn test dùng.
`pipeline/async_sink.py`: `AsyncSink.write` chỉ bỏ vào hàng đợi, luồng `AsyncSink._run` ghi và `_drop_cache`; `AsyncState` giữ bản mới nhất,
luồng `AsyncState._run` ghi. Nhờ vậy vòng chấm không chờ NFS, trừ khi hàng đợi đầy (200.000 dòng).

### 11.5 Mô hình: `sentinel_pulse/detector/token_model.py`

```
Học (offline)
  CountTokenLM.learn_window → strip → learn (→ call_of)     cộng các bảng đếm
  finalize                                                  tính sẵn c(h), T(h) và xác suất biến thể chưa thấy
  save → to_json            load → from_json → finalize

Chấm một cửa sổ (live)
  TokenBranch.score
    CountTokenLM.window_score(grams)                        điểm cả cửa sổ (token_alert_whole, để so sánh)
      với mỗi gram: −ln prob(strip(gram))
        prob: có trong memo → trả luôn; không thì base (→ call_of) rồi nội suy Witten–Bell k = 1, 2, 3
      trung bình của `top` giá trị cao nhất (t3: top = 3)
    _session_score                                          quyết định thật (S1a + A6)
      native_part(grams, session) → window_score bằng mô hình của workload     > ngưỡng native (đã nhân A6)
      session                     → window_score bằng mô hình session gộp      > ngưỡng session
      báo khi một trong hai vượt; báo vì session → alarm_program: mã băm của chương trình có sự kiện lạ nhất
```

`has_execve` chỉ `token_branch_fit.py` dùng, không nằm trên đường chấm. `persist`, `mask`, `distinct` là lựa chọn của nghiên cứu, hệ thống không bật.
`detector/load_threshold.py` (`snap`, `edges_of`, `bin_of`, `gumbel`, `trimmed_gumbel`, `threshold`, `fit_bins`, `LoadThreshold`)
chỉ phục vụ nghiên cứu ngưỡng theo tải.

### 11.6 Cảnh báo: `sentinel_pulse/ops/alert_bridge.py`, `levels.py`, `rca_view.py` (trên .234)

```
main → Bridge(...), serve(...) (luồng HTTP), push_worker (luồng đẩy), Streams; rồi lặp:
  Streams.drain → Streams.start (ssh, theo dõi decisions.jsonl local của từng worker)
    Bridge.ingest                     mỗi dòng báo
      tree.trigger_kind, tree.identity     sai SHA mô hình hoặc không báo → bỏ
      chưa có đợt mở → đợt mới (id = tree.case_id), Histogram.observe, Bridge.alert → hàng đợi pushes
      Levels.observe_row → Levels.observe  critical? → Bridge.critical_alert → hàng đợi pushes
  Bridge.tick                         im 3 s → đóng đợt; 5 s → làm mới alert; 1 s → attach_cases
    attach_cases → CaseIndex.refresh (→ rca_view.summarize) → alert + triage_alert có thêm chú thích RCA
  Bridge.status → atomic (STATUS.json)
Streams.stop khi dừng

push_worker                           POST /api/v2/alerts; được → Bridge.pushed; hỏng → PushQueue.add, backoff, thử lại tới 1 giờ
  PushQueue: load, add, done (→ _write)     hàng đợi trên đĩa, khởi động lại vẫn còn

serve → Handler
  do_POST /alertmanager         → Bridge.webhook       lần giao đầu của đợt → triggers.jsonl (RCA đọc, §11.7) và deliveries.jsonl
  do_POST /alertmanager/notify  → Bridge.notification  ghi thay cho người nhận
  do_GET  /metrics              → Bridge.metrics → series (→ escape), Histogram.render, rca_health
  do_GET  /cases…               → case_view → rca_view.render_index | filter_rows | case_svg | render_html
```

Alert dựng từ `labels`, `stream_of`, `iso`, `rca_view.alert_annotations`. `Bridge.log` ghi jsonl, `Bridge.count` đếm, `reply` và `log_message`
thuộc HTTP.
`rca_view.py`: `summarize` → `signal`, `classify`, `evidence_status`, `_graph_module` (nạp `scripts/analysis/rca_case_graph.py`);
`render_html` → `suspect_rows`, `_svg_fit`; `case_svg` → `focus.focus` + Graphviz; `CaseIndex.get`, `recent`, `path` cho trang xem.

### 11.7 RCA: `sentinel_pulse/rca/` (trên .234)

```
service.main → Service(config): database, baseline_seed.seed, issue, atomic
Service.run, vòng lặp:
  collect_inventory (60 s, luồng riêng) → kubectl, connect.kubernetes_target_index, triage.probe_entries
  start_stream (mỗi node 2 kênh: policy, lifecycle)
    kubectl exec tetra getevents | python -m sentinel_pulse.rca.event_reader      (reader_config truyền cấu hình)
      event_reader.main → convert → parse → encode
        runtime_events.normalize_runtime_event → integer, text, process, credentials, outcome, connect._socket_address
        ranking.workload_of, tree.event_time
  drain_streams → store_line → store       sự kiện vào vòng đệm trong bộ nhớ; exec vào binaries và exec_log
  tail_alert_triggers (→ read_complete)    dòng mới của triggers.jsonl
    observe_trigger → trigger_kind, identity, case_id
      container còn cool-down (300 s) → follow_up_allowed → _follow_up_verdict (→ execs), audit_follow_up
      → bảng cases, emitted = 0
  recheck_follow_ups                       xét lại sau 2 s các trigger bị từ chối vì chưa thấy exec mới
  emit_cases                               case chờ đủ after_seconds + 2 s:
    lấy sự kiện của container trong [báo − 30 s, báo] → resolve (tên đối tượng Kubernetes)
    runtime_tree.build_runtime_tree → tree.build_tree, proc, object_node
    ranking.rank_suspects → is_container_runtime, is_privilege_drop_at_start (→ _seconds), started, focus.command
                            chương trình của cảnh báo (token_alert_program) đứng đầu
    triage.triage → _execs, iso_seconds    chỉ dán nhãn probe, không bỏ case
    atomic → cases/<id>.json; render_runtime_markdown (→ render_markdown) → .md
  maintenance (5 s)                        dọn vòng đệm 60 s, prune_ring (bỏ sự kiện mạng trước), STATUS.json
  stop_stream                              luồng chết hoặc tới hạn xoay
```

Đường khác, lượt live hiện tại không dùng vì có `alert_trigger_file`: `drain_decision_streams` (→ `start_decision_stream`,
`ingest_decision_line`), `tail_decisions` (→ `initial_offset`). `ingest_event` là cùng đường của `event_reader` trong một process, cho test.
Công cụ ngoài dịch vụ: `baseline_seed.py` (`campaign_span`, `build`), `audit_cases.py` (`validate`, `audit`), `connect.py`
(`normalize_connect_event`, `_labeled_integer`, `materialize_connect_edges`, `_atomic_new_jsonl`, `_collection`), `ranking.py`
(`ground_truth_rank`, `hit_rates`), `focus.py` (`focus` → `reach`).

### 11.8 Dựng và chạy một lượt: `scripts/launch_run.sh`

```
plan    → pipeline/plan_run.plan
            biên dịch fixture; pinned (SHA-256 mô hình)
            trial_schedule; rehearsal_schedule khi REHEARSAL=1; number đọc tham số số
            traffic_schedule → traffic_profile.diurnal_schedule (→ day_phases) | sale_schedule
            → CONFIG.json, chỉ đọc
workers → pipeline/install_services.install(role=worker)            unit systemd → live_worker.run
rca     → wait_for_workers, ghi config RCA                          → rca/service.py
bridge  → scripts/alert_bridge.sh                                   → ops/alert_bridge.py
master  → install(role=traffic) → pipeline/traffic.run              mỗi đoạn gọi testbed/traffic/set_aims_traffic_regime.sh
          install(role=campaign) → attack/campaign.run              §11.9
```

`traffic_profile.coverage` (giây của mỗi chế độ) chỉ test dùng. Dùng chung: `sentinel_pulse/common.py` (`atomic_json`, `append_jsonl`; `sealed_path`, `open_sealed`, `sealed_sha256`,
`compression_receipt` đọc segment đã nén) và `integrity.py` (`sha256_file`, `verify_sha256`, `contained_artifact`).

### 11.9 Campaign: `sentinel_pulse/attack/`

```
campaign.run
  kiểm SHA-256 của fixture và policy → chờ attack_not_before → với mỗi cặp trong lịch:
    chờ worker còn cập nhật → ghi ATTEMPTS.jsonl trước (cặp bị ngắt thì ghi unknown, không chạy lại)
    one_pair
      cluster.select_target → ready_pods, select_cgroup;   target_identity, attacker_identity
      control 17 s
      targets.py stage → target (kiểm bằng crictl)          chép binary vào container (binary_path_for_controller, benign_path_for)
      theo step_order: admin_step, benign_step, attack_step, lotl_step, eventgen_step (→ eventgen_outcome)
        attack_step → tetragon_evidence.find_execve_kprobe_event (→ timestamp)     thời điểm exec trong kernel
      targets.py cleanup                                    luôn chạy
    summarize → STATUS.json
```

`Runtime` (`run`, `kubectl_json`, `remote_sudo`) và lớp con `PreviewRuntime` là lớp gọi kubectl và ssh. `find_exec_event`
(→ `_candidate`) tìm sự kiện exec kiểu `process_exec`; `one_pair` không dùng.

### 11.10 Học mô hình và chấm offline

```
scripts/fit_final_models.sh
  token_branch_fit.main
    trial_spans: khoảng trial phải bỏ của lượt có campaign
    split (→ part_of, by_program)      tokens.jsonl → một file cho mỗi workload, bỏ khoảng có trial
    fit_crossfit (mỗi workload) → crossfit_one
      fold_of: đoạn 30 phút chia vòng cho 5 fold; mỗi fold được chấm bằng mô hình học từ 4 fold kia; cực đại mỗi khối 60 s
      trimmed_gumbel → threshold → ngưỡng;  mô hình cuối học trên mọi cửa sổ → MODELS.json, FIT.json
  improvement_round2.a6                             hệ số α′ của từng workload
  session_branch_config.build                       SESSION-S1a-A6.json

LID-DS: sentinel_pulse/lidds/
  recordings.recording                              một bản ghi zip → metadata + dòng syscall
  signals: window_end, open_path (→ normal_path), error_of, byte_count, bucket
  lidds2019.build_release → build_scenario → parse_runs, splits, to_2021 (→ clock_ns), inner_zip
  cbds.build_archive → release_recordings, normal_split, main_container, DockerSysdig (digest), sha256, inner_zip
  rồi lidds_token_crossfit.evaluate → build, windows, fold_of;  lidds_scoring.score → rows, metrics

Sau một lượt: scripts/analyze_live_run.sh → live_results.analyse
  load_trials, read_decisions → trial_table, trial_metrics; episodes_per_workload, burden
```

---

## 12. Script chưa nhắc ở trên

| Nhóm | Script |
|---|---|
| Luật exec không cần mô hình (có bảng trong đồ án) | `scripts/analysis/exec_rule_baseline.py` |
| Tấn công chậm và thống kê cộng dồn 30 giây (offline, không có trong hệ thống) | `lidds_slow_attack.py`, `lidds_slow_defence.py`, `lidds_slow_units.py`, `slow_defence_burden.py`, `slow_units_burden.py` |
| Hai mức cảnh báo: bản live có bằng bản offline không | `levels_check.py` |
| Đang tạm dừng | `lidds_baselines.py`, `falco_comparison.py` |
| Nghiên cứu trước, không có trong hệ thống | `burst_round.py`, `fit_regime_exceedance.py`, `lidds_token_rate.py`, `load_threshold_study.py`, `model_aging.py`, `rule_e_benefit.py`, `rule_intent.py`, `session_model.py` |
| Vẽ một case RCA | `rca_case_graph.py` |
| Chạy LID-DS trên .234 | `scripts/lidds_fetch.py`, `lidds2019_amendment1_run.sh`, `lidds2019_dev_run.sh`, `lidds2019_token_run.sh`, `lidds_token_crossfit_run.sh`, `lidds_token_study_run.sh` |
| Phụ trợ lượt live | `routine_operations.py`, `k8s_events_record.py`, `b3_audit_tail.sh`, `map_overflow_test.py`, `compress_raw_frames.py`, `tetra_orphan_reaper.sh`, `grafana_rca_setup.sh`, `sync_cluster_checkouts.sh`, `ssh_lab.py` |
| Tài liệu tham khảo | `fetch_references.py`, `scripts/audit/literature_numbers.py` |
