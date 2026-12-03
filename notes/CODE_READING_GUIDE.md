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

Mỗi mục có hai phần: **cây gọi** (hàm nào gọi hàm nào) và **bảng hàm** (mỗi hàm làm gì, trả về hoặc ghi ra gì).

Cách đọc cây: thụt vào = được hàm phía trên gọi; `→` = kết quả hoặc nơi dữ liệu đi tiếp. Trong bảng, `Lớp.hàm` là phương thức của lớp,
`hàm.hàm_con` là hàm định nghĩa bên trong; ô `—` là không trả gì đáng kể. Không ghi số dòng vì sẽ lệch khi sửa code; tìm bằng
`rg -n "def ten_ham" sentinel_pulse` hoặc `rg -n "ten_ham\(" sentinel_pulse/ebpf`. Bảng có mọi hàm của `sentinel_pulse/` (trừ `__init__`,
`main` chỉ đọc tham số và vài hàm con một dòng); hàm của `scripts/` chỉ có ở những file của §11.10.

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

**Hàm kernel**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `pulse_sys_enter` | chạy ở mọi lần vào syscall của node; lấy số syscall từ tham số tracepoint | gọi `pulse_record_call(nr, 0)` |
| `pulse_seccomp_skip` | chạy khi `__seccomp_filter` trả về; chỉ lấy trường hợp −1 (syscall bị bỏ qua) và không phải lần kiểm lại. Cần vì syscall bị bỏ qua không tới `sys_enter` | gọi `pulse_record_call(nr, 1)` |
| `pulse_record_call` | cửa chung: lọc theo cgroup và `nr < 1024`, đếm, tra trạng thái của thread, đếm cặp (trước, này) khi cùng cgroup và cách nhau ≤ 5 s, rồi phát token ngay hoặc đặt `tok_pending` chờ giá trị trả về | `pulse_cgroups`, `pulse_last_syscall`; không tạo được trạng thái thì đếm ở `pulse_stats` |
| `syscall_bin` | băm số syscall vào 64 ô | chỉ số ô |
| `transition_bin` | băm cặp (syscall trước, syscall này) vào 64 ô | chỉ số ô |
| `pulse_tok_stat` | +1 một bộ đếm sức khoẻ: 0 = chèn gram thất bại, 1 = đường dẫn sâu hơn 64 bước, 2 = số gram đã đếm | map đếm theo CPU |
| `pulse_tok_reset` | xoá lịch sử thread: 3 ô = `NONE` | trạng thái của thread |
| `pulse_tok_ns_pid` | đọc pid mà process thấy bên trong pid namespace của nó | pid trong container; 0 nếu ở host hoặc đọc lỗi |
| `pulse_tok_lineage` | dòng dõi của thread gặp lần đầu: theo thread chính; không có thì theo cha cùng cgroup (cha chưa có trạng thái thì native); không có nữa thì pid 1 là native, còn lại là session | `NATIVE` hoặc `SESSION` |
| `pulse_tok_plain` | token chỉ có tên | `nr << 23` |
| `pulse_tok_hooked` | syscall này có phải chờ giá trị trả về không (39 syscall; futex tuỳ cấu hình) | 1 hoặc 0 |
| `pulse_tok_flags` | loại chi tiết cần lấy của syscall có hook: lỗi, đọc/ghi, mở file | cờ `ERR`, `RW`, `OPEN` |
| `pulse_tok_emit` | cộng 1 cho 4-gram (3 token trước + token này) của cửa sổ 0,5 s; hai CPU cùng chèn thì tra lại rồi cộng; map đầy thì đếm thất bại | `pulse_grams`; lịch sử thread dịch một ô |
| `pulse_tok_log2` | phần nguyên của log2, chặn ở 15 | nhóm cỡ đọc/ghi (4096 → 12) |
| `pulse_tok_dir_hash` | băm FNV-1a một thành phần đường dẫn, chừa hai mã đặc biệt | mã 20 bit, hoặc `UNKNOWN` khi đọc lỗi |
| `pulse_tok_walk_step` | một bước đi ngược cây thư mục: tới gốc của container thì lấy kết quả; ở gốc một filesystem thì nhảy sang điểm mount; còn lại thì lên thư mục cha | 1 = dừng, 0 = đi tiếp |
| `pulse_tok_dir_of_fd` | từ fd vừa mở lấy `struct file`, rồi đi ngược tối đa 64 bước | mã của thư mục đầu (`/etc/passwd` → `etc`), hoặc `ROOT`, `REL`, `UNKNOWN` |
| `pulse_tok_prog` | băm 15 bit tên lệnh (`comm`) của thread, ghi tên một lần | mã băm; `pulse_prog_names` |
| `pulse_tok_return` | dựng token lúc syscall trả về: errno nếu lỗi; nhóm cỡ nếu đọc/ghi được; chế độ mở và thư mục đầu nếu mở được file; `execve` thành công của thread session thì gán chương trình mới | gọi `pulse_tok_emit` |
| `pulse_tok_sys_exit` | chạy ở mọi lần ra khỏi syscall; chỉ xử lý thread có `tok_pending` và vẫn ở cgroup cũ | gọi `pulse_tok_return` |
| `pulse_tok_fork` | tạo trạng thái cho thread con: dòng dõi và chương trình của cha, lịch sử trống | `pulse_last_syscall` |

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

**Hàm loader**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `main` | đọc tham số, mở object, đặt cấu hình, nạp vào kernel, kiểm bố cục map, điền allow-list (không có cgroup nào thì từ chối chạy), gắn hook, rồi lặp 0,5 s | các dòng JSON trên stdout |
| `stop` | nhận SIGINT/SIGTERM | cờ `exiting` |
| `wall_time` | giờ thực | giây (`CLOCK_REALTIME`) |
| `mono_ns` | đồng hồ cùng loại với `bpf_ktime_get_ns` của kernel, để biết cửa sổ nào đã đóng | ns (`CLOCK_MONOTONIC`) |
| `contains` | tìm một cgroup id trong danh sách (tìm tuần tự) | 1 hoặc 0 |
| `remember_targets` | giữ bản sao allow-list trong RAM cho `is_target` | `token_targets` |
| `refresh_targets` | đọc file allow-list, thêm cgroup mới với bộ đếm 0, xoá cgroup không còn | số cgroup, hoặc mã lỗi âm; map `pulse_cgroups` |
| `refresh_targets_bounded` | gọi hàm trên, gặp `ENOMEM`/`EAGAIN` thì thử tối đa 5 lần, chờ 50, 100, 200… ms | như `refresh_targets` |
| `pulse_add_u64` | cộng hai số 64 bit và kiểm tràn | 0, hoặc −1 khi tràn |
| `pulse_project_cpu` | cộng bộ đếm của một CPU vào tổng của cgroup (theo số syscall, 64 ô băm, 29 syscall theo dõi riêng) | 0, hoặc −1 khi tràn |
| `print_snapshots` | với mỗi cgroup: cộng các CPU rồi in; số cộng dồn, không xoá | dòng `cgroup_snapshot_extended` |
| `by_cgroup_window` | hàm so sánh của `qsort`: cgroup, cửa sổ, 4 token, dòng dõi và chương trình | âm, 0, dương |
| `same_gram` | hai khoá có cùng 4 token không (khác dòng dõi hay chương trình vẫn là một gram) | 1 hoặc 0 |
| `is_target` | cgroup còn trong allow-list không | 1 hoặc 0 |
| `print_prog_names` | in các cặp mã băm → tên lệnh chưa in; ký tự lạ thành `_` | dòng `prog_names` |
| `drain_grams` | đọc `pulse_grams` theo lô tối đa 8.192 mục, chỉ lấy cửa sổ đã đóng, sắp, gộp, in, rồi xoá khỏi map | dòng `token_grams` (`grams`, `session`, `session_prog`); trả số dòng |
| `tok_stat_sum` | cộng một bộ đếm sức khoẻ trên mọi CPU | tổng |

**Chương trình kiểm probe, không chạy trong hệ thống**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `self_cgroup` | tìm cgroup id của chính process qua `/proc/self/cgroup` | inode của thư mục cgroup |
| `snapshot` | đọc 6 bộ đếm và cộng các CPU | mảng 6 số |
| `fixture` | process con tự đặt bộ lọc seccomp, gọi 20 lần `setns` và 20 lần `seccomp` (bị từ chối), 40 lần `mprotect` (được) | 0 khi đúng như dự kiến; một dòng JSON |
| `slot` | ánh xạ `mprotect`, `setns`, `seccomp` vào 3 ô | 0, 1, 2 hoặc −1 |
| `owned` | thread hiện tại có thuộc cgroup đang kiểm không | đúng/sai |
| `increment` | +1 ô của syscall nếu thuộc cgroup đang kiểm | map `visibility_counts` |
| `visibility_enter` | đếm ở `sys_enter` | 3 ô đầu |
| `visibility_seccomp_exit` | đếm ở `__seccomp_filter` khi syscall bị bỏ qua | 3 ô sau |

### 11.3 Resolver: `sentinel_pulse/collector/cgroup_resolver.py` (root, trên mỗi node, 15 s/lần)

```
main → refresh
  cri_pods (crictl)         → infer_role, infer_workload_name, workload_revision
  cri_containers (crictl)
  resolve_cgroups           ưu tiên cgroup của container; không có mới lấy cgroup sâu nhất của pod
  atomic_write × 2          /run/sentinel-pulse/allowed-cgroups (loader đọc) và cgroups.json (worker đọc)
```

**Hàm resolver**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `main` | đọc tham số, lặp `refresh` mỗi 15 s, hoặc một lần với `--once` | — |
| `refresh` | một vòng: pod → container → cgroup → metadata | hai file trong `/run/sentinel-pulse/` |
| `infer_role` | đoán vai trò từ tên pod; chỉ là thông tin kèm theo | chuỗi |
| `infer_workload_name` | bỏ mã băm của Deployment hoặc số thứ tự của StatefulSet khỏi tên pod | tên controller, vd. `payment-service` |
| `workload_revision` | phiên bản của workload: nhãn mã băm template, rồi chú thích Strimzi, rồi mã băm podSpec của CNPG | chuỗi; không có thì `unknown` |
| `cri_pods` | gọi `crictl pods`, lọc namespace, bỏ pod của loadgen, attack-runner và sentinel-pulse | danh sách pod |
| `cri_containers` | gọi `crictl ps -a`, bỏ container thiếu id hoặc pod UID | danh sách {id container, tên, pod UID} |
| `resolve_cgroups` | duyệt cây cgroup v2, khớp pod UID và id container; id cgroup = inode của thư mục. Ưu tiên cgroup của container, không có thì lấy cgroup sâu nhất của pod | cgroup id → metadata |
| `atomic_write` | ghi file tạm, fsync, đổi tên, để người đọc không gặp file dở | file đích |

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
        token_capture.token_window    kiểm dòng, gắn danh tính pod (chi tiết: 11.4.1)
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

#### 11.4.1 `sentinel_pulse/collector/token_capture.py`: kiểm dòng của loader và gắn danh tính

Nằm giữa loader và mô hình. Loader chỉ biết cgroup id; mô hình cần biết workload nào. Đây cũng là chỗ duy nhất kiểm nội dung của
`token_grams` trước khi nó được chấm hoặc ghi lại để học. File này không chấm điểm và không có ngưỡng.

```
live_worker.run, khi nhận snapshot_end:
  MapOverflow.frame(token_drain, các dòng token_grams của frame)    → (chỉ số cửa sổ phải báo, cờ thiếu dữ liệu)
  với mỗi dòng: token_window(row, metadata)
    type và contract đúng? window_end hữu hạn? window ≥ 0?          sai → ValueError
    check_grams(grams, events)                                      sai → ValueError
    check_session(session, session_events, grams)                   khi dòng có thẻ dòng dõi; sai → ValueError
    tổng session_prog == session_events?                            khi dòng có chương trình; sai → ValueError
    metadata[cgroup_id]: ngoài namespace production, hoặc thiếu node, pod UID, container, phiên bản → None
    watched.workload_key(item)                                      "production/payment-service:app"
    → token_window   → TokenBranch.score (§11.5) và tokens.jsonl
```

Ví dụ một dòng (rút gọn). Mỗi gram là 4 token và số lần; `4294967295` (`NONE`) là ô trống lúc thread mới bắt đầu:

```
vào:  {"type":"token_grams","contract":"pulse-token-select1f-v1","cgroup_id":"81234","window":3591200,"window_end":…,
       "events":5,"grams":[[4294967295,A,B,C,1],[A,B,C,D,4]],"session_events":1,"session":[[A,B,C,D,1]],
       "session_prog":[[A,B,C,D,1,mã_băm]]}
ra:   thêm workload_key, node_name, pod_name, pod_uid, container_name, workload_revision; type = "token_window"
```

**Hàm của token_capture.py và watched.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `check_grams` | mỗi gram đúng 4 token + 1 số đếm > 0; token trong 32 bit; token cuối không trống; ô trống chỉ ở đầu; tổng số đếm = `events` | không trả gì; sai thì `ValueError` |
| `check_session` | phần session phải là tập con của cửa sổ: gram nào cũng có trong `grams` với số đếm không lớn hơn; tổng = `session_events` | không trả gì; sai thì `ValueError` |
| `token_window` | chạy các kiểm trên, tra cgroup id trong `cgroups.json`, ghép danh tính. `grams` vẫn là cả cửa sổ; phần native được tính sau bằng `native_part` (§11.5) | dict cửa sổ; `None` khi không theo dõi hoặc thiếu danh tính |
| `MapOverflow` | biến việc map gram đầy thành cảnh báo, vì lúc đó kernel bỏ gram và mô hình có thể không thấy hành vi. Nhớ giá trị `insert_fail_cumulative` trước đó; mỗi segment tạo một đối tượng mới | `seen`, `pending` |
| `MapOverflow.frame` | bộ đếm tăng → chọn cửa sổ có nhiều gram khác nhau nhất của frame (container làm đầy map); frame không có cửa sổ thì chờ frame sau; bộ đếm giảm chỉ đặt lại mốc | (chỉ số cửa sổ hoặc `None`, cờ thiếu dữ liệu) |
| `workload_key` | ghép khoá chọn mô hình | `namespace/workload:container` |

Điều cần biết khi đọc:

- **`ValueError` khác `None`.** `None` là chuyện thường (container không theo dõi), cửa sổ bị bỏ qua. `ValueError` là dữ liệu hỏng:
  worker ghi issue, bỏ **phần còn lại của frame** và xoá lịch sử bộ đếm. Các cửa sổ đứng trước dòng hỏng trong frame đã được chấm và ghi.
- **Cửa sổ bị chọn vì map đầy chỉ thành cảnh báo khi nó có danh tính và workload có mô hình.** Nếu không, frame vẫn có issue
  `gram_map_overflow` và cờ `token_incomplete` nhưng không có cảnh báo map đầy.
- Lần đọc đầu của một segment chỉ lấy mốc, nên không báo.
- Lượt thu normal dùng cùng hàm này, không có `TokenBranch`: cửa sổ đi thẳng vào `tokens.jsonl`. Dữ liệu học và dữ liệu chấm vì vậy qua
  cùng một bộ kiểm.
- Test: `tests/test_token_model.py` (`test_token_window_identity_and_checks`), `tests/test_token_capture.py` (`MapOverflow`).

#### 11.4.2 Worker, chỗ ghi và tiện ích chung

**Hàm của live_worker.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `run` | vòng đời của worker: khoá, kiểm phần đã đăng ký, nạp mô hình, chạy loader theo segment, xử lý từng frame. Nhịp giữa hai frame ngoài 0,35–0,8 s là `cadence_gap`; loader im 30 s thì mở segment mới | `decisions.jsonl`, `tokens.jsonl`, `issues.jsonl`, `STATUS.json`, `TERMINAL.json` |
| `run.stopped` | nhận SIGTERM/SIGINT | cờ `stop`; worker thoát mã 1 để phân biệt với chạy hết giờ |
| `run.issue` | ghi một sự cố và tăng bộ đếm | `issues.jsonl` |
| `check_binding` | kernel, SHA-256 của probe và loader, và kết quả proof phải đúng bản đã đăng ký | sai thì dừng |
| `full_delta` | kiểm một ảnh chụp bộ đếm (tổng, 29 syscall riêng, 64 ô băm khớp nhau) rồi trừ ảnh trước | (số hiện tại, hiệu); hiệu là `None` ở ảnh đầu hoặc khi bộ đếm giảm |
| `container_identity` | danh tính container từ metadata | dict, hoặc `None` khi không theo dõi hay thiếu |
| `container_windows` | mỗi container được theo dõi có hiệu hợp lệ cho một dòng; đây là mẫu số replica-giờ, không dùng để báo | dòng `container-window` |
| `token_decision` | dựng dòng quyết định từ cửa sổ đã chấm, kèm SHA-256 của mô hình và cấu hình session | dòng `token-score` |
| `NullSink` | chỗ ghi rỗng (`write`, `flush` không làm gì), chỉ test dùng | — |

**Hàm của async_sink.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `AsyncSink` | ghi file trên NFS bằng luồng riêng để vòng chấm không chờ | file và `stats` |
| `AsyncSink.write` | bỏ dòng vào hàng đợi; đầy (200.000 dòng) thì chờ và đếm `waits`; luồng ghi đã hỏng thì ném `OSError` | hàng đợi |
| `AsyncSink.flush` | không làm gì; luồng nền tự flush mỗi 0,5 s | — |
| `AsyncSink.fileno` | mô tả file của file thật | số |
| `AsyncSink._run` | luồng nền: gom tối đa 4.096 dòng một lần rồi ghi | file; lỗi thì lưu ở `error` |
| `AsyncSink._drop_cache` | 30 s/lần đẩy dữ liệu xuống và bỏ page cache của file | — |
| `AsyncSink.close` | ghi hết hàng đợi, fsync, đóng | ném lỗi nếu luồng ghi từng hỏng |
| `AsyncState` | ghi `STATUS.json` bằng luồng riêng, chỉ giữ bản mới nhất | file JSON |
| `AsyncState.put` | thay bản đang chờ bằng bản mới | — |
| `AsyncState._run` | luồng nền: ghi bản đang chờ; lỗi NFS thì bỏ qua, bản sau ghi lại | file JSON |
| `AsyncState.close` | ghi nốt bản cuối rồi dừng luồng | — |

**Hàm dùng chung: sentinel_pulse/common.py, sentinel_pulse/integrity.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `atomic_json` | ghi JSON qua file tạm, fsync, đổi tên | file |
| `append_jsonl` | nối một dòng và fsync | file |
| `compression_receipt` | biên nhận của file đã bị thay bằng bản nén | mục biên nhận, hoặc `None` |
| `sealed_path` | file gốc nếu còn, không thì bản `.gz` | đường dẫn |
| `open_sealed` | mở file segment, tự nhận bản thường hay `.gz` | luồng đọc |
| `sealed_sha256` | SHA-256 của nội dung gốc, kể cả khi chỉ còn bản nén (kiểm bản nén theo biên nhận) | chuỗi hex |
| `sha256_file` | SHA-256 của một file, đọc từng MB | chuỗi hex |
| `verify_sha256` | so với giá trị đã ghi | sai thì `ValueError` |
| `contained_artifact` | chỉ nhận tên file trơn nằm trong thư mục mô hình | đường dẫn; sai thì `ValueError` |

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

**Hàm mô hình**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `call_of` | lấy số syscall từ token | `tok >> 23` |
| `strip` | bỏ các ô trống ở đầu gram | tuple 1–4 token |
| `CountTokenLM` | mô hình ngôn ngữ 4-gram: chỉ gồm các bảng đếm | — |
| `CountTokenLM.learn` | cộng một gram với trọng số: ngữ cảnh 1, 2, 3 token, tên syscall, biến thể của tên, tổng | bảng đếm |
| `CountTokenLM.learn_window` | gọi `learn` cho mọi gram của cửa sổ | bảng đếm |
| `CountTokenLM.finalize` | tính sẵn c(h), T(h) và xác suất trung bình của biến thể chưa thấy; xoá memo | chính mô hình |
| `CountTokenLM.base` | mức nền P(tên) × P(token theo tên), làm mượt cộng ½ | xác suất |
| `CountTokenLM.prob` | nội suy Witten–Bell từ mức nền lên ngữ cảnh 1, 2, 3; nhớ tối đa 2 triệu gram | xác suất của token cuối |
| `CountTokenLM.window_score` | trung bình `top` giá trị −ln p cao nhất, gram thấy c lần chiếm c chỗ | điểm; cửa sổ rỗng cho 0 |
| `CountTokenLM.to_json` | chuyển bảng đếm thành dict | dict |
| `CountTokenLM.from_json` | dựng lại mô hình từ dict rồi `finalize` | mô hình |
| `CountTokenLM.save` | ghi JSON nén gzip | file `.lm.json.gz` |
| `CountTokenLM.load` | đọc file đó | mô hình |
| `has_execve` | cửa sổ có sự kiện `execve` không | đúng/sai |
| `TokenBranch` | nạp mọi mô hình và ngưỡng; SHA-256 sai hoặc ngưỡng không hữu hạn thì từ chối chạy (`load` bên trong nạp mô hình session) | — |
| `TokenBranch.score` | chấm một cửa sổ bằng mô hình của workload; có cấu hình session thì chuyển cho `_session_score` | dict điểm, ngưỡng, có báo không; `None` khi workload không có mô hình |
| `TokenBranch._session_score` | quyết định của hệ thống cuối: chấm phần native và phần session riêng, vượt một ngưỡng là báo | thêm điểm và ngưỡng từng phần, `token_alert_stream`, `token_alert_program` |
| `alarm_program` | chương trình có sự kiện session lạ nhất (hoà: số đếm lớn hơn, rồi mã băm nhỏ hơn) | mã băm, hoặc `None` |
| `native_part` | cửa sổ trừ phần session, từng gram | danh sách gram; số âm thì `ValueError` |

**Hàm của load_threshold.py (chỉ nghiên cứu)**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `snap` | luỹ thừa 2 gần nhất | số ≥ 1 |
| `edges_of` | biên các khoảng tải theo phân vị số sự kiện, đã làm tròn và bỏ trùng | danh sách biên |
| `bin_of` | khoảng chứa một số sự kiện | chỉ số |
| `gumbel` | khớp Gumbel bằng mô-men | (μ, β) |
| `trimmed_gumbel` | như trên sau khi bỏ phần cực đại cao nhất | (μ, β) |
| `threshold` | phân vị 1 − α của Gumbel | μ − β·ln(−ln(1 − α)) |
| `fit_bins` | một ngưỡng cho mỗi khoảng tải; khoảng dưới 30 đơn vị dùng ngưỡng chung | danh sách ngưỡng |
| `LoadThreshold` | giữ biên và ngưỡng; gọi với số sự kiện thì trả ngưỡng của khoảng đó; `to_json` để lưu | ngưỡng |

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

**Hàm của alert_bridge.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `main` | đọc cấu hình, tạo `Bridge`, mở HTTP, luồng đẩy và các luồng ssh, rồi lặp `drain` và `tick` | `START.json`, `STATUS.json` |
| `Streams` | một kết nối ssh tới mỗi worker để theo dõi `decisions.jsonl` local | — |
| `Streams.start` | mở ssh chạy đoạn `FOLLOWER`: theo segment mới nhất từ cuối file, chỉ in dòng đang báo | process con; dòng ghi lúc mất kết nối không được đọc lại |
| `Streams.drain` | kết nối chết thì mở lại; đọc các dòng có sẵn, kiểm đúng node, chuyển cho `Bridge.ingest` | đếm `invalid_rows` |
| `Streams.stop` | dừng các process ssh | — |
| `Bridge` | trạng thái của bridge: các đợt đang mở, bộ đếm, biểu đồ độ trễ, chỉ mục case | — |
| `Bridge.ingest` | nhận một quyết định báo: mở đợt mới hoặc kéo dài đợt của container; xét mức critical | hàng đợi `pushes`, `episodes.jsonl` |
| `Bridge.tick` | đóng đợt im quá 3 s, làm mới alert mỗi 5 s, quét case mỗi 1 s, quên đợt đã đóng quá 1 giờ | hàng đợi `pushes` |
| `Bridge.attach_cases` | case RCA mới của một đợt đã biết: đẩy lại alert có chú thích RCA và đẩy `SentinelPulseTriage` | `rca.jsonl` |
| `Bridge.alert` | dựng alert `SentinelPulseAnomaly`, mức info | dict cho Alertmanager |
| `Bridge.critical_alert` | dựng alert `SentinelPulseCritical`, đẩy thêm bên cạnh alert trên | dict |
| `Bridge.triage_alert` | dựng alert định tuyến theo lớp của case | dict |
| `Bridge.labels` | nhãn chung: node, namespace, workload, pod UID, container, đợt | dict |
| `Bridge.pushed` | ghi thời điểm đẩy thành công đầu tiên của đợt | `pushes.jsonl` |
| `Bridge.webhook` | Alertmanager gọi vào: ghi lần giao đầu của mỗi (đường, đợt) và độ trễ; lần đầu của đợt thì ghi trigger cho RCA | `deliveries.jsonl`, `triggers.jsonl` |
| `Bridge.notification` | nơi nhận của tuyến báo ngay, thay cho một người nhận thật | `notifications.jsonl` |
| `Bridge.metrics` | toàn bộ số liệu cho Prometheus | văn bản `/metrics` |
| `Bridge.status` | tóm tắt trạng thái | dict |
| `Bridge.log` | nối một dòng vào `<tên>.jsonl` | file |
| `Bridge.count` | cộng bộ đếm | — |
| `stream_of` | ít nhất nửa số sự kiện của cửa sổ là của session thì `session`; chỉ là nhãn cho người vận hành | `session`, `native`, `unknown` |
| `iso` | giây Unix → chuỗi ISO UTC | chuỗi |
| `escape` | thoát ký tự trong nhãn Prometheus | chuỗi |
| `series` | một dòng số liệu Prometheus | chuỗi |
| `Histogram` | biểu đồ độ trễ kiểu Prometheus: `observe` cộng vào các ngăn, `render` in ra | các dòng `_bucket`, `_sum`, `_count` |
| `rca_health` | đọc `STATUS.json` của RCA thành số liệu, để thấy khi mất bằng chứng | các dòng; không đọc được thì rỗng |
| `PushQueue` | hàng đợi alert chưa giao, nằm trên đĩa | `push-queue.jsonl` |
| `PushQueue.load` | đọc lại file khi khởi động | `pending` |
| `PushQueue._write` | nối một bản ghi và fsync | file |
| `PushQueue.add` | thêm một lần đẩy hỏng | id |
| `PushQueue.done` | đánh dấu đã giao hoặc bỏ; hết việc thì làm rỗng file | file |
| `backoff` | thời gian chờ lần thử sau: 0,5 s nhân đôi, tối đa 30 s | giây |
| `push_worker` | luồng POST alert tới Alertmanager; alert của đợt bị hỏng thì thử lại tới 1 giờ | `pushed`, bộ đếm, `issues.jsonl` |
| `serve` | mở máy chủ HTTP nhiều luồng | server |
| `Handler.do_GET` | `/metrics`, `/healthz`, `/cases…` | phản hồi HTTP |
| `Handler.case_view` | trang case: danh sách, JSON cho Grafana, JSON, Markdown, SVG cả cây hoặc cây rút gọn, HTML | phản hồi HTTP |
| `Handler.do_POST` | chuyển webhook cho `Bridge.webhook` hoặc `Bridge.notification` | 200, hoặc 400 khi JSON hỏng |
| `Handler.reply` | gửi mã, kiểu nội dung và thân | — |
| `Handler.log_message` | tắt log truy cập mặc định | — |
| `atomic` | ghi JSON qua file tạm rồi đổi tên | file |

**Hàm của levels.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `Levels` | nhớ cuối các cửa sổ báo session trong 5 s gần nhất của mỗi container | — |
| `Levels.observe` | critical khi báo không phải vì session, hoặc báo session mà container vừa có cửa sổ báo session trong 5 s trước | đúng/sai |
| `Levels.observe_row` | lấy các giá trị đó từ dòng `token-score` rồi gọi `observe` | đúng/sai |

**Hàm của rca_view.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `signal` | lấy trigger trong cây của case | dict |
| `classify` | lớp của case: có thao tác bảo mật; chỉ là exec probe; nghi phạm đầu là binary mới; còn lại | `security_operation`, `probe_only`, `new_binary`, `other` |
| `summarize` | tóm tắt những gì người vận hành cần trước | dict |
| `evidence_status` | case thiếu gì: không có nghi phạm, không có sự kiện, chạm giới hạn truy vấn | `complete` hoặc lý do |
| `alert_annotations` | chú thích RCA gắn vào alert | dict chuỗi |
| `CaseIndex` | chỉ mục các case, mỗi file chỉ đọc một lần | — |
| `CaseIndex.refresh` | quét thư mục, đọc file mới hoặc đã đổi, giữ tối đa 2.000 tóm tắt | tóm tắt của các case mới |
| `CaseIndex.get` | tóm tắt của một case | dict hoặc `None` |
| `CaseIndex.recent` | các case gần nhất, mới trước | danh sách |
| `CaseIndex.path` | đường dẫn file của case; id phải đúng 24 ký tự hex | đường dẫn hoặc `None` |
| `_graph_module` | nạp `scripts/analysis/rca_case_graph.py` một lần | module |
| `_svg_fit` | cho hình vẽ co theo bề rộng trang | SVG |
| `suspect_rows` | gộp nghi phạm theo binary: hạng tốt nhất, các pid, điểm, lý do, lúc bắt đầu | danh sách |
| `case_svg` | vẽ cây bằng Graphviz, có bộ nhớ đệm; `focused` thì chỉ phần quanh nghi phạm đầu | SVG, hoặc `None` khi không có `dot` |
| `render_html` | trang của một case, có cảnh báo khi bằng chứng thiếu | HTML |
| `filter_rows` | lọc theo workload, node, lớp | danh sách |
| `render_index` | trang danh sách case | HTML |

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

**Hàm của service.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `main` | đọc `--config`, tạo `Service`, chạy | — |
| `Service` | khoá, kiểm cấu hình và SHA-256 mã nguồn, mở CSDL, nạp baseline binary | `START.json` |
| `Service.run` | vòng chính: cập nhật danh sách, giữ các luồng Tetragon, đọc trigger, phát case, bảo trì (`stopped` nhận tín hiệu dừng) | — |
| `Service.count` | cộng bộ đếm | — |
| `Service.issue` | ghi sự cố, xoay file ở 4 MB | `issues.jsonl` |
| `Service.kubectl` | gọi kubectl lấy JSON, chờ tối đa 5 s | dict |
| `Service.collect_inventory` | pod Tetragon của mỗi node, pod production kèm exec probe, chỉ mục IP | 4 giá trị cho vòng chính |
| `Service.start_stream` | mở `kubectl exec tetra getevents` nối với `event_reader`; kênh policy hoặc lifecycle; xoay sau 900 s | hai process con |
| `Service.stop_stream` | dừng hai process đó | — |
| `Service.drain_streams` | đọc các ống có sẵn, mỗi lần tối đa 1 MB; ghi độ trễ của luồng | gọi `store_line` |
| `Service.store_line` | tách phần đầu và tài liệu của một dòng | gọi `store` |
| `Service.store` | cất sự kiện vào vòng đệm; exec thì thêm vào `binaries` và `exec_log` | CSDL; trả thời điểm sự kiện |
| `Service.ingest_event` | cùng đường trong một process, cho test | như trên |
| `Service.resolve` | điền tên đối tượng Kubernetes của đích kết nối | sự kiện |
| `Service.tail_alert_triggers` | đọc dòng mới của `triggers.jsonl` từ vị trí đã nhớ | gọi `observe_trigger` |
| `Service.observe_trigger` | kiểm trigger; container còn cool-down thì xét case tiếp nối hoặc gộp; còn lại mở case | bảng `cases` (chưa phát) |
| `Service.follow_up_allowed` | trong cool-down có được mở case tiếp nối không; bị từ chối vì chưa thấy exec mới thì hẹn xét lại | đúng/sai |
| `Service._follow_up_verdict` | phán quyết và lý do; `execs` lấy các binary đã chạy trong một khoảng | `allowed`, `too_soon` (< 10 s), `cap` (5), `warming_up`, `no_exec`, `binary_not_new` |
| `Service.recheck_follow_ups` | xét lại một lần các trigger đã hẹn (2 s) | gọi `observe_trigger` |
| `Service.audit_follow_up` | ghi lại phán quyết và exec mới nhất lúc đó | `follow_up_audit.jsonl` |
| `Service.emit_cases` | mỗi lượt tối đa 20 case đã đủ giờ: lấy sự kiện, dựng cây, xếp hạng (20 nghi phạm), dán nhãn, ghi | `cases/<id>.json`, `.md` |
| `Service.maintenance` | xoá sự kiện cũ, `exec_log` quá 900 s, case quá giới hạn; vòng đệm quá lớn thì cắt | `STATUS.json` |
| `Service.start_decision_stream` | (không dùng ở lượt live hiện tại) theo dõi quyết định của worker qua ssh | process con |
| `Service.ingest_decision_line` | (không dùng) một dòng quyết định → `observe_trigger` | — |
| `Service.drain_decision_streams` | (không dùng) đọc các luồng đó | — |
| `Service.tail_decisions` | (không dùng) đọc `decisions.jsonl` trên NFS | — |
| `atomic` | ghi JSON qua file tạm | file |
| `database` | mở SQLite: vòng đệm sự kiện trong bộ nhớ; cases, binaries, exec_log trên đĩa | kết nối |
| `prune_ring` | bỏ bớt sự kiện khi quá giới hạn: sự kiện mạng cũ trước | số bị bỏ theo nhóm |
| `read_complete` | đọc các dòng đã trọn từ một vị trí | dòng và vị trí mới |
| `initial_offset` | vị trí sau dòng trọn cuối cùng của file | số byte |
| `reader_config` | phần cấu hình gửi cho `event_reader` | dict |

**Hàm của event_reader.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `main` | đọc JSON của tetra từ stdin, xử lý từng khối, ghi stdout; bản ghi quá 2 MB thì thoát để service mở lại luồng | dòng rút gọn |
| `convert` | một dòng tetra → một dòng rút gọn; lỗi thì thành bộ đếm | bytes |
| `parse` | kiểm node, chuẩn hoá, chỉ giữ namespace production và sự kiện đủ danh tính | (phần đầu, tài liệu), bộ đếm, sự cố hoặc `None` |
| `encode` | ghép phần đầu, tab, tài liệu | bytes |

**Hàm của runtime_events.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `normalize_runtime_event` | một sự kiện Tetragon → dạng gọn; không giữ argv, nội dung file hay mạng | dict hoặc `None` |
| `integer` | giá trị số của một tham số | số hoặc `None` |
| `text` | chuỗi cắt ở 1.024 ký tự | chuỗi hoặc `None` |
| `credentials` | chỉ uid, gid và tên capability | dict |
| `process` | danh tính process, pod, container | dict |
| `outcome` | kết quả của syscall từ giá trị trả về | `success`, `failure`, `in_progress`, `unknown` và errno |

**Hàm của tree.py và runtime_tree.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `event_time` | chuỗi ISO hoặc số → giây Unix | số; sai thì `ValueError` |
| `trigger_kind` | dòng này có phải cảnh báo của đúng mô hình đã đăng ký không | `candidate_alert_preview` hoặc `None` |
| `identity` | khoá container | (node, pod UID, container) |
| `case_id` | băm các trường định danh của dòng báo; cũng là id đợt ở bridge | 24 ký tự hex |
| `build_tree` | cây gốc: tín hiệu → container → process → connect → đích; chỉ ghép khi khớp đúng danh tính và thời gian, không bao giờ chỉ theo PID | dict cây |
| `render_markdown` | phần đầu của bản Markdown | chuỗi |
| `build_runtime_tree` | thêm fork, exec, file, credential, namespace, mount, ptrace, luồng mạng; quá giới hạn thì giữ bằng chứng bảo mật trước | dict cây |
| `build_runtime_tree.proc` | thêm hoặc bổ sung nút process theo `exec_id` | id nút |
| `build_runtime_tree.object_node` | thêm nút đối tượng, phạm vi trong container | id nút |
| `render_runtime_markdown` | Markdown đầy đủ: sự kiện, 5 nghi phạm đầu, đích mạng | chuỗi |

**Hàm của ranking.py, focus.py, triage.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `rank_suspects` | cho điểm mỗi process theo lý do, sắp giảm dần, hoà thì process mới chạy hơn đứng trước; chương trình của cảnh báo lên đầu | danh sách có hạng |
| `is_privilege_drop_at_start` | gọi setuid/setgid về id khác 0 trong 1 s đầu, tức hạ quyền lúc khởi động; không tính điểm | đúng/sai |
| `is_container_runtime` | binary là shim, runc, crun, conmon thì không phải nghi phạm | đúng/sai |
| `workload_of` | tên pod → khoá workload của Pulse | `namespace/workload:container` |
| `started` | lúc process bắt đầu; không biết thì xếp cuối | giây |
| `_seconds` | chuỗi ISO có phần nano giây → giây | số hoặc `None` |
| `ground_truth_rank` | hạng của process đã biết là tấn công; dùng để đánh giá | số hoặc `None` |
| `hit_rates` | tỉ lệ nằm trong hạng 1, 3, 5 | dict |
| `command` | tên lệnh 15 ký tự như loader in ra | chuỗi |
| `focus` | cắt cây còn phần quanh nghi phạm đầu: tổ tiên, con cháu, sự kiện, đối tượng | dict cây |
| `focus.reach` | mọi nút tới được theo một chiều | tập id |
| `triage` | mọi exec của case có phải exec probe không | nhãn, không bỏ case |
| `probe_entries` | tên lệnh của các exec probe trong pod spec | container → tập tên |
| `_execs` | liệt kê các exec trong cây | (thời điểm, process) |
| `iso_seconds` | chuỗi ISO → giây | số |

**Hàm của connect.py, baseline_seed.py, audit_cases.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `_socket_address` | địa chỉ, cổng, họ địa chỉ từ mọi dạng tham số của Tetragon | bộ ba |
| `_labeled_integer` | tham số số theo nhãn | số hoặc `None` |
| `kubernetes_target_index` | IP → Pod, Service, Endpoint; IP của host thì là Node vì không phân biệt được pod | dict |
| `normalize_connect_event` | một sự kiện connect → một cạnh | dict hoặc `None` |
| `materialize_connect_edges` | công cụ: file sự kiện → file cạnh (`edges` sinh từng cạnh) | JSONL |
| `_atomic_new_jsonl` | ghi file mới, không bao giờ ghi đè | số dòng, SHA-256 |
| `_collection` | đọc một danh sách Kubernetes từ file | dict |
| `campaign_span` | khoảng thời gian của một campaign, nới 60 s | (đầu, cuối) |
| `build` | binary mỗi workload đã chạy, thấy lần đầu ngoài campaign | workload → binary |
| `seed` | đưa chúng vào CSDL của lượt mới như đã biết từ trước | số dòng thêm |
| `validate` | lỗi cấu trúc của một case | danh sách lỗi |
| `audit` | kiểm mọi case còn giữ (`percentile` nội suy phân vị độ trễ) | báo cáo |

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

**Hàm của plan_run.py và install_services.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `plan` | dựng thư mục lượt chạy: biên dịch fixture, ghim SHA-256 mô hình, probe, policy, lập lịch trial và lịch tải | `CONFIG.json` chỉ đọc |
| `trial_schedule` | workload × kịch bản × tốc độ, thêm trial pha loãng và bật–tắt, seed cố định | danh sách trial |
| `rehearsal_schedule` | mỗi loại trial một lần trên sáu workload đặc biệt | danh sách trial |
| `traffic_schedule` | theo giờ trong ngày, ngày sale, hoặc năm chế độ hai vòng rồi steady | danh sách đoạn |
| `pinned` | đường dẫn và SHA-256 | dict |
| `number` | `6` → 6, `0.5` → 0,5 | số |
| `install` | cần root; ghi cấu hình worker và unit systemd, không ghi đè. Worker 3 core/3 GB, unit khác 2 core/4 GB | unit systemd |

**Hàm của traffic.py và traffic_profile.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `run` | đặt chế độ tải của từng đoạn đúng giờ; đoạn lỡ thì ghi lại, không chạy bù | `PHASES.jsonl` |
| `day_phases` | các đoạn tải của một ngày, lệch ngẫu nhiên ±10 phút | danh sách đoạn |
| `diurnal_schedule` | ghép các ngày cho hết lượt chạy | danh sách đoạn |
| `sale_schedule` | ngày sale có các đợt burst 10–15 phút | danh sách đoạn |
| `coverage` | số giây của mỗi chế độ | dict |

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

**Hàm của campaign.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `run` | kiểm SHA-256, chờ hết đoạn normal đầu lượt, chạy lần lượt các trial; trial bị ngắt thì ghi unknown và không chạy lại | `ATTEMPTS.jsonl`, `RESULTS.json`, `STATUS.json`, `TERMINAL.json` |
| `one_pair` | một trial đầy đủ: chọn container, control 17 s, đặt binary, các bước, luôn dọn ở cuối | `INTERVALS.jsonl`, `trials/NNNN/` |
| `target_identity` | danh tính đầy đủ của container được nhắm; pod đổi giữa chừng thì dừng | dict |
| `attacker_identity` | trial chẵn dùng token ServiceAccount bị lộ (nếu lượt có đăng ký), trial lẻ dùng người vận hành | (nhãn, lệnh kubectl) |
| `step_order` | thứ tự các bước; xáo theo seed nếu đăng ký, nên chạy lại cho đúng thứ tự | danh sách |
| `one_pair.admin_step` | một lệnh quản trị thật của image | `ADMIN.json` |
| `one_pair.benign_step` | binary vô hại 15 s qua cùng đường exec | `benign.stderr` |
| `one_pair.attack_step` | chạy fixture tấn công 15 s, đồng thời thu sự kiện exec của Tetragon | `kernel.jsonl`, `KERNEL_EVENT.json` |
| `one_pair.lotl_step` | tấn công chỉ bằng công cụ sẵn có của image | `LOTL.json` |
| `one_pair.eventgen_step` | một hành động của Falco event-generator; không đặt được binary thì bỏ bước này | `EVENTGEN.json`, `EVENTGEN.jsonl` |
| `eventgen_outcome` | đọc stderr của event-generator | `executed`, `error`, `skipped`, `unknown` |
| `summarize` | đếm bước tấn công, bước có mốc kernel, sự cố hạ tầng | dict cho `STATUS.json` |
| `PreviewRuntime` | như `Runtime`, `remote_sudo` dùng file known_hosts cố định | — |

**Hàm của cluster.py, targets.py, tetragon_evidence.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `select_target` | container đúng controller, tên và cgroup; xoay vòng theo chỉ số trial, không nhìn kết quả phát hiện | (pod, worker, container, cgroup) |
| `ready_pods` | pod Running, mọi container sẵn sàng | danh sách đã sắp |
| `select_cgroup` | cgroup sâu nhất của container; hai cgroup cùng độ sâu thì lỗi | (cgroup id, metadata) |
| `binary_path_for_controller` | đường dẫn ghi được của image đó | đường dẫn |
| `benign_path_for` | đường dẫn của binary vô hại, cạnh binary tấn công | đường dẫn |
| `Runtime` | `run` gọi lệnh, `kubectl_json` lấy JSON, `remote_sudo` chạy lệnh root qua ssh (mật khẩu qua stdin) | kết quả lệnh |
| `target` | `crictl inspect` phải khớp namespace, pod UID, tên và đang chạy | pid của container |
| `targets.main` | `stage`: chép binary vào container và kiểm SHA-256; `cleanup`: gỡ, từ chối nếu file đã đổi | file trong container |
| `find_execve_kprobe_event` | đúng một sự kiện `execve` của binary tấn công, đúng node và container, trong 10 s | mốc kernel để đo độ trễ; không đúng một thì `ValueError` |
| `find_exec_event` | như trên nhưng từ `process_exec`; `one_pair` không dùng | như trên |
| `_candidate` | kiểm một bản ghi `process_exec` (binary, pod, tham số, thời gian) | dict hoặc `None` |
| `timestamp` | RFC 3339 có nano giây → giây | số |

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

**Hàm của token_branch_fit.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `trial_spans` | khoảng phải bỏ quanh mỗi bước của campaign: từ 5 s trước tới 25 s sau lúc bắt đầu | container → các khoảng |
| `split` | đọc mỗi lượt thu một lần, tách cửa sổ theo workload (hoặc gộp, hoặc theo chương trình) | workload → file tạm |
| `part_of` | phần cả cửa sổ, session hoặc native | danh sách gram; rỗng thì `None` |
| `by_program` | phần session theo từng chương trình | mã băm → gram |
| `crossfit_span` | nới khoảng cross-fit để gồm normal bổ sung | hai khoảng |
| `fold_of` | số thứ tự đoạn 30 phút, lấy dư cho số fold | fold |
| `crossfit_one` | chấm mỗi fold bằng mô hình học từ các fold kia, lấy cực đại mỗi container mỗi 60 s; rồi học lại trên mọi cửa sổ | (mô hình cuối, cực đại, số cửa sổ) |
| `fit_crossfit` | một workload trọn vẹn: cross-fit, Gumbel, ngưỡng, lưu mô hình | dòng `FIT.json`, mục `MODELS.json` |
| `trimmed_gumbel` | khớp Gumbel sau khi bỏ phần cực đại cao nhất (t3: 0,5 %) | (μ, β) |
| `sha` | SHA-256 của file | chuỗi hex |
| `_open` | mở file tạm, `.gz` nếu cần | luồng |
| `_part` | tên file tạm của một fold | đường dẫn |
| `merge_models` | (cũ) cộng mô hình mọi workload | mô hình |
| `fit_pool_threshold` | (cũ) ngưỡng của mô hình gộp, cho gate đã loại | kết quả khớp |
| `fit_one` | (cũ) học trên đoạn training, ngưỡng trên đoạn validation | như `fit_crossfit` |

**Hàm của improvement_round2.py và session_branch_config.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `a6` | tỉ lệ khối giữ ra vượt ngưỡng của mỗi workload; hệ số = min(1, tỉ lệ gộp / tỉ lệ workload), nên chỉ siết chứ không nới | `a6.json` |
| `session_branch_config.build` | ngưỡng native ở α nhánh × hệ số A6, và đúng một mô hình session gộp | nội dung `SESSION-S1a-A6.json` |

**Hàm của sentinel_pulse/lidds/**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `recording` | đọc một bản ghi zip | (metadata, dòng syscall) |
| `window_end` | cuối cửa sổ 0,5 s của một thời điểm | giây |
| `normal_path` | chuẩn hoá đường dẫn | chuỗi |
| `open_path` | chế độ mở và đường dẫn của một lần mở file | (chế độ, đường dẫn) |
| `error_of` | mã lỗi trong dòng trả về | tên lỗi hoặc không có |
| `byte_count` | số byte đọc/ghi được | số hoặc `None` |
| `bucket` | nhóm log2 chặn ở 15, như `pulse_tok_log2` | số |
| `parse_runs` | đọc `runs.csv` của một kịch bản: tên bản ghi, có tấn công không, các mốc giây | danh sách theo thứ tự file |
| `splits` | chia 200 training, 50 validation, còn lại test | bản ghi → phần |
| `clock_ns` | giờ dạng chữ → ns | số |
| `to_2021` | đổi dòng 2019 sang định dạng 2021, xử lý lúc qua nửa đêm, đếm dòng hỏng | các dòng |
| `lidds2019.inner_zip` | đóng một bản ghi theo cấu trúc 2021 | bytes |
| `build_scenario` | đọc hai lượt theo dòng chảy để dựng archive của một kịch bản | zip |
| `build_release` | làm cho mọi kịch bản | archive |
| `release_recordings` | tên các bản ghi trong bản phát hành CB-DS | (nhóm, số) → file |
| `normal_split` | chia normal có seed: 210 training, 60 validation, còn lại test | bản ghi → phần |
| `main_container` | giữ container có nhiều sự kiện nhất | (dòng, số đếm, id) |
| `cbds.inner_zip` | đóng một bản ghi theo cấu trúc LID-DS 2021 | bytes |
| `DockerSysdig` | giải mã `.scap` bằng sysdig trong container không có mạng; `digest` trả mã của image | các dòng |
| `build_archive` | CB-DS → archive theo cấu trúc 2021 (`decode` xử lý một lô) | zip và `SUMMARY.json` |
| `sha256` | SHA-256 của file | chuỗi hex |

**Hàm của lidds_token_crossfit.py và lidds_scoring.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `evaluate` | chấm training và validation bằng cross-fit, chấm test bằng mô hình học hết | điểm từng cửa sổ, metadata |
| `WeightedLM` | mô hình học từ số đếm gram (`learn_counts`), kết quả như học từng lần | — |
| `lidds_token_crossfit.build` | mô hình từ mọi bản ghi trừ fold đang chấm | mô hình |
| `lidds_token_crossfit.fold_of` | fold theo SHA-256 của tên bản ghi | fold |
| `windows` | bản ghi → 4-gram theo cửa sổ, cùng token như probe | cửa sổ → gram |
| `split_recordings` | chỉ đọc bản ghi của các phần được hỏi | (phần, tên, bytes) |
| `normal_dev` | 30 % bản ghi normal dành cho development, seed cố định | tập tên |
| `part_filter` | chọn bản ghi development hoặc official; phần kia không được chấm | hàm lọc |
| `rows` | mỗi bản ghi: có phát hiện, độ trễ, có báo nhầm | dict |
| `score` | chấm mọi kịch bản | (kết quả gộp, từng kịch bản) |
| `metrics` | recall, tỉ lệ báo nhầm, precision, độ trễ, kèm khoảng Wilson | dict |
| `wilson` | khoảng tin cậy 95 % của một tỉ lệ | [thấp, cao] |
| `lidds_scoring.threshold` | ngưỡng Gumbel ở mức α (cùng công thức với `load_threshold.threshold`) | số |
| `write_once` | ghi kết quả, từ chối ghi đè | file |
| `load` | đọc JSON nén | dict |

**Hàm của live_results.py**

| Hàm | Làm gì | Trả về hoặc ghi ra |
|---|---|---|
| `analyse` | ghép tất cả thành báo cáo của một lượt live | dict, rồi JSON |
| `load_trials` | đọc `INTERVALS.jsonl` và mốc kernel; bỏ lệnh quản trị image không có và hành động event-generator không chạy | danh sách trial |
| `admin_failed` | lệnh quản trị có chạy được không | đúng/sai |
| `read_decisions` | đọc mọi `decisions.jsonl` một lượt | thời điểm báo, replica-giây, độ trễ chấm |
| `arms_of` | một dòng quyết định tính là báo của những arm nào | tuple |
| `in_spans` | thời điểm có nằm trong khoảng bị loại không | đúng/sai |
| `first_alarm` | cảnh báo sớm nhất trong 15 s từ lúc trial bắt đầu | thời điểm hoặc `None` |
| `trial_table` | làm việc đó cho mọi arm và trial | bảng |
| `trial_metrics` | recall, control, precision, độ trễ của một tập trial | dict |
| `rate_row` | số trúng, tổng, tỉ lệ, khoảng tin cậy | dict |
| `by_field` | recall theo tốc độ, kịch bản hoặc lệnh | dict |
| `episodes_per_workload` | gộp cửa sổ báo cách nhau dưới 15 s thành đợt, chỉ trên normal | workload → số đợt |
| `burden` | đợt trên replica-giờ, bootstrap theo workload | dict |
| `quantiles` | p50, p95, p99, max | dict |
| `expectations` | so với bốn kỳ vọng đã đăng ký | đúng/sai từng mục |
| `worker_report` | issue, segment, số cửa sổ của mỗi worker | dict |
| `drop_stalled` | bỏ cặp trùng khoảng hạ tầng bị đứng | trial còn lại, cặp bị bỏ |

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
