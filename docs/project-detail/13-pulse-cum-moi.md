### 13.12 Pulse trên cụm mới

Nền tảng đã khôi phục ở mục 11.2, gồm Tetragon và MinIO. Có bốn nhóm việc, theo thứ tự; nhóm 1–3 đã xong; ở nhóm 4, lượt thu đã xong và đạt cả bốn điều kiện kiểm, fit đang chạy.

1. **Sửa IP và hostname worker trong code: xong ngày 06/12/2026** (chủ đồ án đồng ý). Worker mới là `worker1/2/3` = `.235/.236/.237`; master vẫn là `.234`. Bridge cảnh báo vẫn ở `10.1.16.234:9478`, vì master không đổi. Protocol đã đăng ký giữ nguyên IP cũ: đó là bản ghi của các lượt trên cụm cũ.
2. **Build và proof probe trên kernel 7.0: xong ngày 06/12/2026.**
   - Probe chọn chữ ký hook `fexit` của `__seccomp_filter` theo BTF của kernel đang chạy (code `efdf8c9`), nên cùng một mã nguồn build được trên 6.8 và 7.0.
   - Build `/home/dat/pulse-tokens-prog-efdf8c9` trên mỗi worker (clang 21.1.8, libbpf 1.6.3).
   - Proof token đạt trên cả 3 worker: một token cho mỗi syscall (441.852, 456.188, 455.164 sự kiện, khớp từng cái), đường seccomp đúng, 5 token mẫu đúng.
   - Proof dòng dõi đạt 12/12 kiểm tra trên cả 3 worker (pod thử busybox, `crictl exec`).
3. **Chuẩn bị node: xong ngày 06/12/2026** (mục 13.1):
   - NFS `10.1.16.233:/sentinel-pulse` automount ở `/mnt/sentinel-pulse-archive` trên master và 3 worker;
   - `/opt/sentinel-pulse` (mã nguồn, `venv`, `runtime-venv` với numpy 2.5.2) và resolver chạy trên 3 worker; cả 3 worker thấy đủ 21/21 workload của hệ thống cuối;
   - đã áp các TracingPolicy RCA (`sentinel-rca-runtime-v1`, `sentinel-rca-fork-v1`, `sentinel-rca-flow-v1`, `sentinel-pulse-exec-provenance`), đều `enabled`, và `requests.cpu` của Tetragon;
   - đã áp bộ phát tải và luật cảnh báo (datasource Infinity); dashboard được tạo khi chạy lượt live;
   - master có `gcc`, `sshpass`, hai venv phân tích (numpy, scipy) và known_hosts của `dat` có 3 worker.
4. **Huấn luyện lại mô hình.** Kernel, phiên bản nền tảng và ứng dụng đều đã khác, nên mô hình 1128 không dùng lại được. Protocol `new-cluster-normal-capture-v1` (đăng ký 06/12 14:51 +07, chủ đồ án duyệt) gồm:
   - **thu normal** `pulse-token-capture-diurnal-newcluster-1206`: 24 giờ, profile diurnal, ghi event Kubernetes, lệnh vận hành định kỳ; không chạy việc nặng nào khác trong lúc thu;
   - **fit** workload model, exec-session model và noisy-workload threshold, tham số đã đăng ký, chỉ trên capture này (80 % đầu để huấn luyện, 20 % cuối để kiểm). Master có 30 GB nên các bước fit chạy lần lượt;
   - **kiểm capture:** đủ 21 workload trong ít nhất 95 % block 60 s; worker chạy hết lượt; số giờ mỗi chế độ tải; số lệnh vận hành.

   **Lượt thu** chạy từ 06/12 14:57:53 tới 07/12 14:57:53 (+07), code `e89ad5a` (snapshot `runtime-e89ad5a-20261206`), diurnal seed 43873. Kết quả kiểm:
   - **độ phủ:** cả 21 workload có dữ liệu trong 100 % khối 60 s;
   - **worker:** 3 worker chạy đủ 24 giờ, 48 segment mỗi worker, không restart, không lỗi;
   - **chế độ tải (giờ):** night 6,23, steady 6,42, peak 5,46, toolmix 2,65, recovery 2,67, burst 0,56;
   - **lệnh vận hành:** 142 lần thử, 127 thành công; 15 lần lỗi đều ở container không có công cụ đó trong image.

   **Fit** `pulse-fit-newcluster-1207` bắt đầu 07/12 15:23 (+07): 80 % đầu của lượt thu để huấn luyện, 20 % cuối để kiểm, các bước chạy lần lượt. Workload model huấn luyện xong lúc 18:01 (+07), exec-session model lúc 20:25; lúc 20:48 bước `session-prog` đang chạy.

   Kết quả trên cụm mới là một môi trường thứ hai, không thay số đo trên cụm cũ. Lượt live trên cụm mới cần protocol riêng và phải đề xuất trước.

   **Lượt demo** (để chụp ảnh 13.10–13.21), chạy sau khi fit `pulse-fit-newcluster-1207` xong. Lượt demo là một lượt rehearsal: 2 phút chọn, tối đa 6 trial, mỗi loại một lần (các tốc độ, PAD, bật–tắt), trên frontend, Redis, waypoint, PostgreSQL, RabbitMQ và `api-gateway`. Nó không phải lượt đo: không đăng ký protocol, không đưa số của nó vào kết quả. Trong lúc chạy không làm việc nặng nào khác. Trên master, user `dat`, từ snapshot của lượt thu normal:

   ```bash
   cd /mnt/sentinel-pulse-archive/runtime-e89ad5a-20261206/source
   read -s LAB_SSH_PASSWORD
   export LAB_SSH_PASSWORD
   export RUN=pulse-demo-newcluster-<ngày>
   export SNAP=$PWD
   export TOKEN_BUILD=/home/dat/pulse-tokens-prog-efdf8c9
   export TOKEN_MODELS=/mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/token/MODELS.json
   export TOKEN_SESSION=/mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/SESSION-S1a-A6.json
   export REHEARSAL=1
   export SECONDS_TOTAL=3600
   export ATTACK_RATES=0.1,0.5,1,3,6,12,24
   export ADMIN_COMMANDS=v6
   export LOTL_ATTACK=1
   export DILUTION_PADS=300
   export ON_OFF=10
   export TRAFFIC_PROFILE=diurnal
   bash scripts/launch_run.sh all
   ```

   Trial đầu bắt đầu khoảng 4 phút sau khi lượt chạy (2 phút chọn và 2 phút chờ). Chụp xong thì dừng các unit của lượt trên master; worker trên ba node tự dừng sau `SECONDS_TOTAL`:

   ```bash
   systemctl list-units --all --plain --no-legend "*$RUN*"
   sudo systemctl stop $(systemctl list-units --all --plain --no-legend "*$RUN*" | awk '{print $1}')
   ```
