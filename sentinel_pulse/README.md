# sentinel_pulse — bản đồ mã nguồn

README này chỉ hướng dẫn tìm code. Trạng thái và số liệu nằm ở [notes/STATE.md](../notes/STATE.md) và
`validation-evidence/`. Code đã gỡ khỏi HEAD (kèm commit cuối còn chứa nó) ghi trong
[validation-evidence/REMOVED_CODE.md](../validation-evidence/REMOVED_CODE.md).

## Luồng dữ liệu của một lượt live

```
probe eBPF (ebpf/, build token) ──► loader: mỗi 0,5 s một frame (bộ đếm theo container + cửa sổ token 4-gram)
        │
        ▼
pipeline/matched_worker (mỗi node): chấm cửa sổ token bằng detector/token_model (S1a + A6)
        │   decisions.jsonl: token-score (cảnh báo) + container-window (replica-thời gian); tokens.jsonl
        ├──► ops/alert_bridge: đợt cảnh báo → Alertmanager (push), /metrics, trang case
        ├──► rca/service: ghép sự kiện Tetragon thành cây bằng chứng cho mỗi cảnh báo
        ▼
attack/preview_campaign: chạy trial (control, lệnh vận hành, binary vô hại, tấn công, lotl, event-generator)
scripts/analysis/: chấm các khoảng trial và gánh cảnh báo sau lượt chạy (pulse_live_v4.py, session_stream.py, ...)
```

## Các package

| Package | Làm gì | File chính |
|---|---|---|
| [pipeline/](pipeline/) | CONFIG.json của một lượt, unit systemd, worker 0,5 s trên từng node, lịch tải | `plan_matched_run.py`, `matched_services.py`, `matched_worker.py`, `matched_traffic.py`, `traffic_profile.py`, `async_sink.py` |
| [detector/](detector/) | Mô hình token (Witten–Bell 4-gram, ngưỡng Gumbel, nhánh session) trên đường cảnh báo; `load_threshold.py` cho các phân tích ngưỡng | `token_model.py` |
| [collector/](collector/) | Ánh xạ pod → cgroup (resolver), cửa sổ token, danh sách syscall theo dõi | `cgroup_resolver.py`, `token_capture.py`, `capture.py`, `features.py` |
| [attack/](attack/) | Campaign trial trên pod thật, stage binary, thời điểm kernel của tấn công (Tetragon) | `preview_campaign.py`, `preview_target.py`, `cluster.py`, `tetragon_evidence.py` |
| [rca/](rca/) | Nhận cảnh báo, ghép sự kiện Tetragon (process/file/network) thành cây bằng chứng | `service.py`, `tree.py`, `runtime_tree.py`, `connect.py`, `ranking.py` |
| [ops/](ops/) | Alert bridge (Alertmanager, Prometheus, trang case HTML/JSON/SVG) | `alert_bridge.py`, `rca_view.py` |
| [lidds/](lidds/) | Chuyển LID-DS 2019/2021 và CB-DS sang định dạng của probe để chấm dataset | `convert.py`, `lidds2019.py`, `cbds.py`, `signals.py` |

Mô hình đếm cũ (cây + support, lidds-ml-v1–v4) không còn chạy trên cụm. `detector/model.py`, `support_model.py`,
`idle_candidate.py`, `extended_reference_experiment.py`, `collector/extended_capture.py`,
`telemetry_recovery.py` và `syscall_study/matched_study.py` chỉ còn phục vụ chuỗi tái lập dataset
(`scripts/analysis/lidds_evaluate*.py` nạp bundle cũ) và các phân tích được đồ án trích.

File dùng chung ở gốc package: `common.py` (ghi JSON an toàn, đọc file đã nén có niêm phong, nạp artifact cũ),
`integrity.py` (SHA-256), `encoding.py` (nén vector).

Thư mục không phải Python: `ebpf/` (chương trình kernel + loader C), `protocol/` (giao thức đã đăng ký — **không sửa**),
`systemd/` (unit cho resolver, RCA), `k8s/` (TracingPolicy Tetragon cho RCA). Tài sản của cụm thử nghiệm (script
phát tải, binary tấn công, policy exec-provenance) nằm ở [../testbed/](../testbed/).

## Chạy test

```bash
uv run --with pytest --with numpy --with scikit-learn --with scipy python -m pytest -q tests
```

## Lưu ý khi deploy

- Service trên cụm chạy từ **snapshot** của source trên NFS (`runtime-<commit>-<ngày>`), không chạy từ checkout này.
- Worker dừng nếu kernel, loader/object eBPF, proof của probe hoặc mô hình token khác bản lượt chạy đã ghim.
- Từ 01/12/2026 (commit `64cb4b2`) worker chỉ còn nhánh token: không còn `features.jsonl`, mô hình đếm chạy shadow, tripwire, peer
  exchange hay recalibration; replica-thời gian lấy từ dòng `container-window`. Các lượt trước dùng
  `candidate-raw-score-only` cho việc này; các script phân tích đọc được cả hai (`pulse_live_v4.REPLICA_STATUSES`).
