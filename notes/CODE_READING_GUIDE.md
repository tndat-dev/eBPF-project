# Hướng dẫn đọc code — hiểu đồ án từ gốc (cập nhật 02/12/2026)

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

Đọc đúng thứ tự này. Mỗi bước nêu file, hàm nên đọc, và câu hỏi tự trả lời.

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
