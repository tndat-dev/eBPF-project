## 13. Chạy Pulse trên cụm mới: việc còn lại

Nền tảng đã khôi phục ở mục 12.2, gồm Tetragon. Pulse chưa chạy trên cụm mới. Có bốn nhóm việc, theo thứ tự; nhóm 1 đã xong.

1. **Sửa IP và hostname worker trong code: xong ngày 06/12/2026** (chủ đồ án đồng ý). Worker mới là `worker1/2/3` = `.235/.236/.237`; master vẫn là `.234`. File đã sửa:
   - `sentinel_pulse/pipeline/plan_run.py` (`WORKERS`);
   - `scripts/launch_run.sh` (IP và tên node);
   - `scripts/app_overhead_ab.py` (`WORKERS`, `NODE_NAMES`);
   - `scripts/ssh_lab.py`, `scripts/load_cost_run.sh`, `scripts/sync_cluster_checkouts.sh`.

   Các chỗ trỏ tới bridge `10.1.16.234:9478` giữ nguyên, vì master không đổi. Protocol đã đăng ký giữ nguyên IP cũ: đó là bản ghi của các lượt trên cụm cũ. Kiểm tra lại: `rg '10\.1\.16\.23[89]|k8s-worker' sentinel_pulse scripts testbed` chỉ còn khớp trong `sentinel_pulse/protocol/`. Test: 375 passed, 7 skipped.
2. **Build và proof probe trên kernel 7.0** (`sentinel_pulse/ebpf/`, mục 12.4.2) trên cả 3 worker.
3. **Chuẩn bị node** (mục 12.4.1):
   - mount NFS `10.1.16.233:/sentinel-pulse` vào `/mnt/sentinel-pulse-archive`;
   - cài resolver;
   - áp TracingPolicy RCA và `testbed/k8s/tetragon-cpu-request.yaml`;
   - áp luật cảnh báo, dashboard và bộ phát tải.
4. **Học lại mô hình.** Kernel, phiên bản nền tảng và ứng dụng đều đã khác, nên mô hình 1128 không dùng lại được. Các bước:
   - thu normal ít nhất 24 giờ, profile diurnal;
   - fit bằng `scripts/fit_final_models.sh`;
   - chạy một lượt live có protocol đăng ký trước.

   Kết quả trên cụm mới là một môi trường thứ hai. Nó không thay số đo trên cụm cũ.
