# sentinel_pulse — bản đồ mã nguồn

README này chỉ hướng dẫn tìm code. Trạng thái và số liệu nằm ở [notes/STATE.md](../notes/STATE.md) và
`validation-evidence/`. Code đã gỡ khỏi HEAD (kèm commit cuối còn chứa nó) ghi trong
[validation-evidence/REMOVED_CODE.md](../validation-evidence/REMOVED_CODE.md).

## Luồng dữ liệu của một lượt live

```
probe eBPF (ebpf/, build token) ──► loader: mỗi 0,5 s một frame (bộ đếm theo container + cửa sổ token 4-gram)
        │
        ▼
pipeline/live_worker (mỗi node): chấm cửa sổ token bằng detector/token_model (S1a + A6)
        │   decisions.jsonl: token-score (cảnh báo) + container-window (replica-thời gian); tokens.jsonl
        ├──► ops/alert_bridge: đợt cảnh báo → Alertmanager (push), /metrics, trang case
        ├──► rca/service: ghép sự kiện Tetragon thành cây bằng chứng cho mỗi cảnh báo
        ▼
attack/campaign: chạy trial (control, lệnh vận hành, binary vô hại, tấn công, lotl, event-generator)
scripts/analysis/: chấm các khoảng trial và gánh cảnh báo sau lượt chạy (live_results.py, session_stream.py, ...)
```

## Các package

| Package | Làm gì | File chính |
|---|---|---|
| [pipeline/](pipeline/) | CONFIG.json của một lượt, unit systemd, worker 0,5 s trên từng node, lịch tải | `plan_run.py`, `install_services.py`, `live_worker.py`, `traffic.py`, `traffic_profile.py`, `async_sink.py` |
| [detector/](detector/) | Mô hình token (Witten–Bell 4-gram, ngưỡng Gumbel, nhánh session) trên đường cảnh báo; `load_threshold.py` cho các phân tích ngưỡng | `token_model.py` |
| [collector/](collector/) | Ánh xạ pod → cgroup (resolver), cửa sổ token, namespace và syscall được theo dõi | `cgroup_resolver.py`, `token_capture.py`, `watched.py` |
| [attack/](attack/) | Campaign trial trên pod thật, stage binary, thời điểm kernel của tấn công (Tetragon) | `campaign.py`, `targets.py`, `cluster.py`, `tetragon_evidence.py` |
| [rca/](rca/) | Nhận cảnh báo, ghép sự kiện Tetragon (process/file/network) thành cây bằng chứng | `service.py`, `tree.py`, `runtime_tree.py`, `connect.py`, `ranking.py` |
| [ops/](ops/) | Alert bridge (Alertmanager, Prometheus, trang case HTML/JSON/SVG) | `alert_bridge.py`, `rca_view.py` |
| [lidds/](lidds/) | Đọc LID-DS 2021, chuyển LID-DS 2019 và CB-DS sang bố cục đó, đọc tham số của dòng syscall | `recordings.py`, `lidds2019.py`, `cbds.py`, `signals.py` |

Mô hình đếm cũ (cây + support, lidds-ml-v1–v4) đã gỡ khỏi HEAD ngày 02/12/2026; commit cuối còn chứa nó ghi trong
[validation-evidence/REMOVED_CODE.md](../validation-evidence/REMOVED_CODE.md).

File dùng chung ở gốc package: `common.py` (ghi JSON an toàn, đọc file đã nén có niêm phong), `integrity.py` (SHA-256).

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
  `candidate-raw-score-only` cho việc này; các script phân tích đọc được cả hai (`live_results.REPLICA_STATUSES`).
