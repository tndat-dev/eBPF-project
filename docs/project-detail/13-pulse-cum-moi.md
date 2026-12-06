## 13. Chạy Pulse trên cụm mới: việc còn lại

Nền tảng đã khôi phục ở mục 12.2, gồm Tetragon. Pulse chưa chạy trên cụm mới. Có bốn nhóm việc, theo thứ tự; nhóm 1–3 đã xong, còn nhóm 4. MinIO là một trong 21 workload, nên phải chạy trước khi thu normal; MinIO chạy từ 06/12 (mục 11.3).

1. **Sửa IP và hostname worker trong code: xong ngày 06/12/2026** (chủ đồ án đồng ý). Worker mới là `worker1/2/3` = `.235/.236/.237`; master vẫn là `.234`. File đã sửa:
   - `sentinel_pulse/pipeline/plan_run.py` (`WORKERS`);
   - `scripts/launch_run.sh` (IP và tên node);
   - `scripts/app_overhead_ab.py` (`WORKERS`, `NODE_NAMES`);
   - `scripts/ssh_lab.py`, `scripts/load_cost_run.sh`, `scripts/sync_cluster_checkouts.sh`.

   Các chỗ trỏ tới bridge `10.1.16.234:9478` giữ nguyên, vì master không đổi. Protocol đã đăng ký giữ nguyên IP cũ: đó là bản ghi của các lượt trên cụm cũ. Kiểm tra lại: `rg '10\.1\.16\.23[89]|k8s-worker' sentinel_pulse scripts testbed` chỉ còn khớp trong `sentinel_pulse/protocol/`. Test: 375 passed, 7 skipped.
2. **Build và proof probe trên kernel 7.0: xong ngày 06/12/2026.**
   - Lỗi gặp phải: trên Linux 7.0, `__seccomp_filter` bỏ tham số `seccomp_data` (còn `this_syscall`, `recheck_after_trace`), nên verifier từ chối hook `fexit` viết cho 6.8.
   - Cách sửa (commit `efdf8c9`): `sentinel_pulse/ebpf/seccomp_filter_nargs.sh` đọc số tham số từ BTF; `Makefile` truyền `PULSE_SECCOMP_FILTER_NARGS`, và mặc định 3 giữ nguyên build của 6.8.
   - Build `/home/dat/pulse-tokens-prog-efdf8c9` trên mỗi worker (clang 21.1.8, libbpf 1.6.3).
   - Proof token đạt trên cả 3 worker: một token cho mỗi syscall (441.852, 456.188, 455.164 sự kiện, khớp từng cái), đường seccomp đúng, 5 token mẫu đúng.
   - Proof dòng dõi đạt 12/12 kiểm tra trên cả 3 worker (pod thử busybox, `crictl exec`).
3. **Chuẩn bị node: xong ngày 06/12/2026** (`testbed/cluster-restore/13-pulse-node-prep.sh`):
   - NFS `10.1.16.233:/sentinel-pulse` automount ở `/mnt/sentinel-pulse-archive` trên master và 3 worker;
   - `/opt/sentinel-pulse` (mã nguồn `efdf8c9`, `venv`, `runtime-venv` với numpy 2.5.2) và resolver chạy trên 3 worker: sau khi MinIO chạy, cả 3 worker thấy đủ 21/21 workload, khớp danh sách `WORKLOADS` của `sentinel_pulse/pipeline/plan_run.py`;
   - đã áp các TracingPolicy RCA (`sentinel-rca-runtime-v1`, `sentinel-rca-fork-v1`, `sentinel-rca-flow-v1`, `sentinel-pulse-exec-provenance`), đều `enabled`, cùng `testbed/k8s/tetragon-cpu-request.yaml`;
   - đã áp bộ phát tải (chế độ `steady`) và luật cảnh báo (`sentinel-pulse-alerting.yaml`, datasource Infinity);
   - dashboard do `scripts/alert_bridge.sh` tạo khi chạy lượt;
   - master có `gcc`, `sshpass`, `/home/dat/ml-venv` và `/home/dat/.venvs/sentinel-pulse` (numpy, scipy theo `requirements-lock.txt`), known_hosts của `dat` có 3 worker.
4. **Học lại mô hình.** Kernel, phiên bản nền tảng và ứng dụng đều đã khác, nên mô hình 1128 không dùng lại được. Protocol `sentinel_pulse/protocol/new-cluster-normal-capture-v1.json` (đăng ký 06/12 14:51 +07, chủ đồ án duyệt) gồm:
   - **thu normal** `pulse-token-capture-diurnal-newcluster-1206`: 24 giờ, profile diurnal, ghi event Kubernetes, lệnh vận hành định kỳ như capture 1124; không chạy việc nặng nào khác trong lúc thu;
   - **fit** bằng các bước của `scripts/fit_final_models.sh`, tham số đã đăng ký, chỉ trên capture này (80 % đầu để học, 20 % cuối để kiểm). Master có 30 GB nên các bước fit chạy lần lượt;
   - **kiểm capture:** đủ 21 workload trong ít nhất 95 % block 60 s; worker chạy hết lượt; số giờ mỗi chế độ tải; số lệnh vận hành.

   Lượt live trên cụm mới cần protocol riêng và phải đề xuất trước.

   Kết quả trên cụm mới là một môi trường thứ hai. Nó không thay số đo trên cụm cũ.
