## 13. Chạy Pulse trên cụm mới: việc còn lại

Nền tảng đã khôi phục ở mục 12.2, gồm Tetragon. Pulse chưa chạy trên cụm mới. Còn bốn nhóm việc, theo thứ tự.

1. **Sửa IP và hostname worker trong code.** Code còn ghi cứng worker cũ (.237–.239, `k8s-worker1/4/3.local`); worker mới là `worker1/2/3` = `.235/.236/.237`. Các file cần sửa:
   - `sentinel_pulse/pipeline/plan_run.py` (`WORKERS`);
   - `scripts/launch_run.sh` (danh sách node);
   - `scripts/app_overhead_ab.py` (`NODE_NAMES`);
   - `scripts/ssh_lab.py`, `scripts/alert_bridge.sh`, `scripts/load_cost_run.sh`, `scripts/sync_cluster_checkouts.sh`;
   - `scripts/ops/build_pulse_dashboard.py`;
   - `testbed/k8s/monitoring/sentinel-pulse-alerting.yaml`, `testbed/k8s/monitoring/sentinel-pulse-infinity-datasource.yaml`.

   Kiểm tra bằng `rg '10\.1\.16\.|k8s-worker' sentinel_pulse scripts testbed`. Code đang khoá, nên việc này cần chủ đồ án đồng ý.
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
