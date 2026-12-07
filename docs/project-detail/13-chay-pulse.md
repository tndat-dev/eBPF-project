## 13. Chạy Pulse và lấy kết quả

Thứ tự: chuẩn bị node (13.1), build probe (13.2), snapshot code (13.3), thu normal (13.4), huấn luyện (13.5), đăng ký protocol (13.6), lượt live (13.7), phân tích (13.8), dataset công khai (13.9), đo chi phí (13.10), kiểm số (13.11). Trạng thái trên cụm mới và lượt demo ở 13.12; dữ liệu và bản sao lưu ở 13.13.

Lệnh `kubectl` và các script của Pulse chạy trên master, trong checkout `~/eBPF-project`, trừ khi ghi khác. Repo `eBPF-project` đã clone ở `~/eBPF-project` trên cả 4 node.

Dòng **Ảnh 13.n (cần chụp)** đánh dấu ảnh cần chụp ở đúng chỗ đó. Ảnh 13.10–13.21 chỉ chụp được khi Pulse chạy với mô hình, trong lượt demo (mục 13.12). Lượt cuối 1128 không chụp lại được trên Grafana, Alertmanager hay trang case RCA: Prometheus chỉ giữ 24 giờ, còn file case RCA nằm trên master của cụm cũ, đã xoá; ảnh 13.9 và 13.22–13.27 là ảnh terminal của chính các bản ghi của lượt đó. Khi chụp terminal, đặt mật khẩu lab bằng `read -s LAB_SSH_PASSWORD` rồi `export LAB_SSH_PASSWORD`, để mật khẩu không hiện trên ảnh.

### 13.1 Chuẩn bị Pulse trên cụm

**NFS cho dữ liệu Pulse** (trên master và mỗi worker). Mọi dữ liệu của lượt chạy nằm trên `10.1.16.233:/sentinel-pulse`, mount tự động ở `/mnt/sentinel-pulse-archive`:

```bash
sudo apt install -y nfs-common python3-venv
sudo mkdir -p /mnt/sentinel-pulse-archive
sudo nano /etc/fstab
```

Thêm vào cuối file:

```text
10.1.16.233:/sentinel-pulse /mnt/sentinel-pulse-archive nfs4 noauto,x-systemd.automount,x-systemd.idle-timeout=0,_netdev,hard,timeo=600 0 0
```

Nạp lại cấu hình và bật automount:

```bash
sudo systemctl daemon-reload
sudo systemctl restart "$(systemd-escape --path --suffix=automount /mnt/sentinel-pulse-archive)"
```

Kiểm tra: nguồn là `10.1.16.233:/sentinel-pulse`, kiểu `nfs4`.

```bash
ls /mnt/sentinel-pulse-archive
findmnt -T /mnt/sentinel-pulse-archive
```

**Ảnh 13.1 — NFS của Pulse trên một node** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: nguồn `10.1.16.233:/sentinel-pulse`, kiểu `nfs4`; các thư mục lượt chạy và fit.

**Mã nguồn và môi trường Python** (trên mỗi worker). `/opt/sentinel-pulse` giữ bản sao mã nguồn, `venv` cho resolver và `runtime-venv` (có numpy) cho worker:

```bash
git -C ~/eBPF-project pull --ff-only
sudo mkdir -p /opt/sentinel-pulse /etc/sentinel-pulse
sudo rm -rf /opt/sentinel-pulse/sentinel_pulse
sudo cp -r ~/eBPF-project/sentinel_pulse /opt/sentinel-pulse/
git -C ~/eBPF-project rev-parse HEAD | sudo tee /opt/sentinel-pulse/SOURCE_COMMIT
sudo python3 -m venv /opt/sentinel-pulse/venv
sudo python3 -m venv /opt/sentinel-pulse/runtime-venv
sudo /opt/sentinel-pulse/runtime-venv/bin/pip install numpy==2.5.2
```

**Resolver** (trên mỗi worker): dịch cgroup của container sang pod và workload, ghi danh sách cgroup production mà probe được theo dõi:

```bash
sudo cp /opt/sentinel-pulse/sentinel_pulse/systemd/sentinel-pulse-resolver.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-pulse-resolver.service
```

Kiểm tra: số dòng là số container production trên node.

```bash
systemctl status sentinel-pulse-resolver --no-pager
sudo wc -l /run/sentinel-pulse/allowed-cgroups
```

**Ảnh 13.2 — Resolver trên worker** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên, trên `worker1`. Trên ảnh: unit `active (running)`; số container production trên node mà probe được phép theo dõi.

**Công cụ trên master**: `gcc` (dựng lượt chạy cần biên dịch file thử), `sshpass`, hai venv Python cho các script chạy lượt và phân tích, và khoá SSH của 3 worker trong `known_hosts`:

```bash
sudo apt install -y gcc libc6-dev sshpass
python3 -m venv ~/ml-venv
~/ml-venv/bin/pip install -r ~/eBPF-project/sentinel_pulse/requirements-lock.txt
python3 -m venv ~/.venvs/sentinel-pulse
~/.venvs/sentinel-pulse/bin/pip install -r ~/eBPF-project/sentinel_pulse/requirements-lock.txt
ssh-keyscan -t ed25519 10.1.16.235 >> ~/.ssh/known_hosts
ssh-keyscan -t ed25519 10.1.16.236 >> ~/.ssh/known_hosts
ssh-keyscan -t ed25519 10.1.16.237 >> ~/.ssh/known_hosts
```

**TracingPolicy của Tetragon cho RCA** (runtime, fork, luồng mạng, dòng dõi exec) và CPU request của Tetragon:

```bash
cd ~/eBPF-project
kubectl apply -f sentinel_pulse/k8s/tetragon-rca-runtime-policy.yaml
kubectl apply -f sentinel_pulse/k8s/tetragon-rca-flow-policy.yaml
kubectl apply -f testbed/k8s/tetragon-sentinel-pulse-exec-provenance.yaml
kubectl -n kube-system patch ds tetragon --type strategic --patch-file testbed/k8s/tetragon-cpu-request.yaml
```

Lệnh `helm upgrade tetragon` về sau sẽ bỏ patch CPU này; khi đó chạy lại dòng cuối.

**Bộ phát tải, luật cảnh báo và dashboard:**

```bash
kubectl apply -f testbed/k8s/aims-sentinel-loadgen.yaml
kubectl apply -f testbed/k8s/production-loadgens.yaml
kubectl apply -f testbed/k8s/monitoring/sentinel-pulse-alerting.yaml
kubectl apply -f testbed/k8s/monitoring/sentinel-pulse-infinity-datasource.yaml
python3 scripts/ops/build_pulse_dashboard.py --bridge http://10.1.16.234:9478 > testbed/k8s/monitoring/sentinel-pulse-dashboard.json
```

Đặt tay một chế độ tải (lượt chạy tự đổi chế độ theo lịch):

```bash
bash testbed/traffic/set_aims_traffic_regime.sh steady
```

Kiểm tra: các TracingPolicy nằm trong namespace `production` (loại namespaced); 4 policy của Pulse có `STATE` là `enabled`.

```bash
kubectl -n production get tracingpolicynamespaced
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra tracingpolicy list
```

**Ảnh 13.3 — TracingPolicy của Tetragon cho RCA** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: `sentinel-rca-runtime-v1`, `sentinel-rca-fork-v1`, `sentinel-rca-flow-v1`, `sentinel-pulse-exec-provenance` có `STATE` `enabled`, `MODE` `monitor_only`.

### 13.2 Build và proof probe (mỗi worker)

Cần `clang`, `bpftool`, `libbpf-dev` và BTF của kernel (`/sys/kernel/btf/vmlinux`). Build probe vào thư mục mang tên commit, ví dụ `efdf8c9` trên cụm mới:

```bash
cd ~/eBPF-project/sentinel_pulse/ebpf
make tokens TOKENS_BUILD_DIR=/home/dat/pulse-tokens-prog-efdf8c9/build
```

Proof token: probe ghi đúng một token cho mỗi syscall, đường seccomp đúng, token mẫu đúng:

```bash
cd ~/eBPF-project
sudo python3 scripts/token_probe_proof.py \
  --build /home/dat/pulse-tokens-prog-efdf8c9/build \
  --proof /home/dat/pulse-tokens-prog-efdf8c9/proof \
  --source-commit <commit đầy đủ>
```

**Ảnh 13.4 — Proof token của probe trên kernel 7.0** (cần chụp). Chụp trên `worker1`:

```bash
uname -r
jq '{valid, token_events_total, checks}' /home/dat/pulse-tokens-prog-efdf8c9/proof/RESULTS.json
```

Trên ảnh: kernel `7.0.0-44-generic`; `valid: true`; mọi kiểm tra `true`, gồm một token cho mỗi syscall (`one_token_per_syscall`), đường seccomp và 5 token mẫu.

Proof dòng dõi: kiểm thẻ dòng dõi exec trên một container thử (pod busybox, lấy ID container bằng `crictl ps`):

```bash
sudo python3 scripts/lineage_probe_proof.py \
  --build /home/dat/pulse-tokens-prog-efdf8c9/build \
  --container-id <ID container thử> \
  --out <thư mục kết quả>
```

**Ảnh 13.5 — Proof dòng dõi exec** (cần chụp). Chụp trên `worker1`:

```bash
jq '{valid, checks}' /home/dat/pulse-tokens-prog-efdf8c9/lineage-proof/RESULTS.json
```

Trên ảnh: `valid: true`, các kiểm tra dòng dõi đều đạt. Đây là phần tách luồng session (process vào qua `kubectl exec`) khỏi luồng native.

Kết quả trên cụm mới (kernel 7.0, ngày 06/12): build `pulse-tokens-prog-efdf8c9` đạt proof token và 12/12 kiểm tra dòng dõi trên cả 3 worker (mục 13.12). Trên cụm cũ, build `pulse-tokens-prog-bee57bf` đạt trên cả 3 worker ngày 24/11; `CONFIG.json` của lượt cuối trỏ tới `/home/dat/pulse-tokens-prog-bee57bf/build/pulse_counter_tokens_loader`, `.../build/pulse_counter_tokens.bpf.o` và `.../proof`.

### 13.3 Snapshot code của lượt

Mỗi lượt chạy từ một bản clone cố định của commit trên NFS, `/mnt/sentinel-pulse-archive/runtime-<commit>-<ngày>/source` (lượt cuối: `runtime-da78519-20261128`), để code không đổi giữa lượt. Sau khi push lên `main`, đồng bộ checkout trên các VM:

```bash
LAB_SSH_PASSWORD=<mật khẩu lab> bash scripts/sync_cluster_checkouts.sh
```

### 13.4 Thu dữ liệu normal

Trên master, user `dat`, từ thư mục snapshot. Không đặt `TOKEN_MODELS` thì lượt chỉ thu dữ liệu, không chấm. Lệnh của lượt thu trên cụm mới (24 giờ, profile tải diurnal, ghi event Kubernetes):

```bash
cd /mnt/sentinel-pulse-archive/runtime-e89ad5a-20261206/source
export LAB_SSH_PASSWORD=<mật khẩu lab>
export RUN=pulse-token-capture-diurnal-newcluster-1206
export SNAP=$PWD
export TOKEN_BUILD=/home/dat/pulse-tokens-prog-efdf8c9
export SECONDS_TOTAL=86400
export TRAFFIC_PROFILE=diurnal
export K8S_EVENTS=1
bash scripts/launch_run.sh plan        # dựng CONFIG.json của lượt
bash scripts/launch_run.sh workers     # cài unit thu trên 3 worker
bash scripts/launch_run.sh traffic     # chạy bộ sinh tải theo lịch
```

Lệnh vận hành định kỳ (`kubectl` như người quản trị) chạy song song, trong một unit giới hạn 300 MB bộ nhớ:

```bash
sudo systemd-run --unit=pulse-routine-$RUN --uid=dat --gid=dat \
  -p Environment=HOME=/home/dat -p Environment=KUBECONFIG=/home/dat/.kube/config \
  -p MemoryMax=300M -p OOMPolicy=continue --collect \
  /usr/bin/python3 -u $SNAP/scripts/routine_operations.py \
  --output /mnt/sentinel-pulse-archive/$RUN/ROUTINE.jsonl --seconds 86400 --seed 20261206
```

Lượt này chạy từ 06/12 14:57:53 tới 07/12 14:57:53 (+07), diurnal seed 43873. Trên cụm cũ, capture 1124 chạy 48 giờ (`SECONDS_TOTAL=172800`); capture ngày sale dùng `TRAFFIC_PROFILE=sale`.

**Ảnh 13.6 — Kiểm lượt thu normal trên cụm mới** (cần chụp). Chụp trong repo (master hoặc host):

```bash
jq '{Q1: .Q1_coverage.all_pass, Q3: .Q3_regimes.hours, Q4: {attempted: .Q4_routine.attempted, succeeded: .Q4_routine.succeeded}}' \
  validation-evidence/results-20261207/newcluster-capture-1206/capture-checks.json
```

Trên ảnh: Q1 `true` (21/21 workload có dữ liệu trong mọi khối 60 s); số giờ của 6 chế độ tải; 142 lệnh vận hành, 127 thành công.


Khi lượt xong, nén file thô để tiết kiệm NFS (không mất dữ liệu, giữ SHA-256 gốc để kiểm):

```bash
python3 scripts/compress_raw_frames.py --run-root /mnt/sentinel-pulse-archive/<tên lượt>
```

### 13.5 Fit mô hình

Trên master, quyền root. Mỗi bước chạy trong một unit `systemd-run` có giới hạn bộ nhớ, tổng khoảng 9 giờ. Xem trước các lệnh sẽ chạy (`DRY=1`), rồi chạy thật:

```bash
DRY=1 OUT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128 bash scripts/fit_final_models.sh
OUT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128 bash scripts/fit_final_models.sh
```

Script làm lần lượt:

1. fit workload model cho từng workload (top 3, bỏ 0,5 %, α′ = 0,0003, khối 60 s, cross-fit 5 fold theo đoạn 30 phút);
2. fit exec-session model (α′ = 0,00015);
3. tính α′ riêng cho noisy-workload threshold;
4. ghi cấu hình split scoring cho worker.

Dữ liệu huấn luyện của fit cuối trên cụm cũ: capture 1124 (huấn luyện và kiểm), capture 1121, đuôi normal của lượt 1119, capture ngày sale 1127. Trên cụm mới chỉ có capture `pulse-token-capture-diurnal-newcluster-1206` (mục 13.12).

**Ảnh 13.7 — Fit trên cụm mới** (cần chụp). Chụp trên master khi fit đang chạy, chụp lại khi fit xong:

```bash
systemctl status pulse-fit-newcluster-1207 --no-pager
tail -n 12 /var/tmp/pulse-fit-newcluster-1207.log
ls /mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/
```

Trên ảnh: khi đang chạy: unit `active (running)`, log có các bước `start` và `end ... rc=0`; khi xong: mọi bước `rc=0`, thư mục có `token`, `session-pooled`, `session-prog`, `SESSION-S1a-A6.json`.

**Ảnh 13.8 — Ngưỡng của 21 workload model trong hệ thống cuối** (cần chụp). Chụp trên master:

```bash
FIT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128
jq -r 'to_entries[] | "\(.key)  threshold \(.value.threshold * 100 | round / 100)  top \(.value.top)"' $FIT/token/MODELS.json
jq -r 'to_entries[] | select(.value < 1) | "\(.key)  \(.value * 100 | round / 100)"' $FIT/a6-scale.json
```

Trên ảnh: 21 workload, mỗi cái một ngưỡng (14,27–23,13) và top 3; 9 workload ồn có hệ số noisy-workload threshold 0,71–0,96.


### 13.6 Đăng ký protocol

Viết protocol JSON (kỳ vọng, định nghĩa chỉ số, code phân tích), commit và push **trước** khi lượt bắt đầu. Lượt cuối: `pulse-live-diurnal-final-v1`, đăng ký 28/11 17:14, lượt bắt đầu 17:23. Lượt thu trên cụm mới: `new-cluster-normal-capture-v1`, đăng ký 06/12 14:51, lượt bắt đầu 14:57.

### 13.7 Lượt live cuối

Trên master, từ thư mục snapshot. Các biến lấy từ `CONFIG.json` của lượt: 945 cặp tấn công, 7 tốc độ, PAD, bật–tắt, 10 lệnh quản trị, LOTL, event-generator, tải diurnal.

```bash
cd /mnt/sentinel-pulse-archive/runtime-da78519-20261128/source
export LAB_SSH_PASSWORD=<mật khẩu lab>
export RUN=pulse-live-diurnal-final-1128
export SNAP=$PWD
export TOKEN_BUILD=/home/dat/pulse-tokens-prog-bee57bf
export TOKEN_MODELS=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/token/MODELS.json
export TOKEN_SESSION=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/SESSION-S1a-A6.json
export SECONDS_TOTAL=180000
export ATTACK_RATES=0.1,0.5,1,3,6,12,24
export ADMIN_COMMANDS=v6
export RANDOM_ORDER=1
export LOTL_ATTACK=1
export DILUTION_PADS=300
export ON_OFF=10
export EVENTGEN=/mnt/sentinel-pulse-archive/tools/event-generator-0.13.0-static
export TRAFFIC_PROFILE=diurnal
export K8S_EVENTS=1
bash scripts/launch_run.sh all
```

**Ảnh 13.9 — Cấu hình đã khoá của lượt cuối** (cần chụp). Chụp trong repo:

```bash
jq '{run_id, seconds, source_commit, model_hash, traffic: .traffic_profile.name}' \
  validation-evidence/results-20261201/pulse-live-diurnal-final-1128/CONFIG.json
```

Trên ảnh: lượt `pulse-live-diurnal-final-1128`, 180.000 s (50 giờ), commit `da78519…`, mã băm của mô hình, tải `diurnal`.

Bước `all` làm lần lượt:

- `plan`: dựng `CONFIG.json`, biên dịch file thử;
- `workers`: cài unit worker trên 3 node;
- `rca`: chờ worker chạy, cài unit `rca-<run>`;
- `bridge`: dựng alert bridge;
- `master`: unit sinh tải và chiến dịch tấn công.

Lượt thu normal chỉ chạy `plan`, `workers` và `traffic` (không mô hình, không tấn công).

Theo dõi:

- `STATUS.json` của từng worker trong `/mnt/sentinel-pulse-archive/<run>/workers/<node>/`;
- dashboard Grafana `sentinel-pulse-alerts`;
- trang case ở cổng 9478.

Không chạy job nặng cho tới khi lượt xong.

**Ảnh khi Pulse đang chạy** (lượt demo, mục 13.12). Grafana, Alertmanager và Prometheus chỉ có địa chỉ trong cụm, nên chuyển cổng qua master. Từ máy cá nhân (qua VPN):

```bash
ssh -L 3000:127.0.0.1:3000 -L 9093:127.0.0.1:9093 -L 9090:127.0.0.1:9090 dat@10.1.16.234
```

Trong phiên SSH đó (không chụp dòng cuối, nó in mật khẩu Grafana):

```bash
kubectl -n monitoring port-forward svc/monitoring-grafana 3000:80 &
kubectl -n monitoring port-forward svc/monitoring-kube-prometheus-alertmanager 9093:9093 &
kubectl -n monitoring port-forward svc/monitoring-kube-prometheus-prometheus 9090:9090 &
kubectl -n monitoring get secret monitoring-grafana -o jsonpath='{.data.admin-password}' | base64 -d; echo
```

Rồi mở Grafana ở `http://localhost:3000` (user `admin`), Alertmanager ở `http://localhost:9093`, Prometheus ở `http://localhost:9090`, trang case RCA ở `http://10.1.16.234:9478/cases`. Dashboard **Sentinel Pulse – operational alerts and RCA** (uid `sentinel-pulse-alerts`) có trong Grafana sau bước `bridge`; đặt khoảng thời gian `Last 1 hour`.

**Ảnh 13.10 — Khởi động lượt** (cần chụp). Chụp terminal sau lệnh `bash scripts/launch_run.sh all`. Trên ảnh: các bước `plan`, `workers`, `rca`, `bridge`, `master` chạy xong, không lỗi.

**Ảnh 13.11 — Worker đang chạy** (cần chụp). Chụp trên `worker1`, sau khi đặt `RUN` là tên lượt demo:

```bash
systemctl status pulse-matched-worker-$RUN --no-pager
jq . /mnt/sentinel-pulse-archive/$RUN/workers/worker1/STATUS.json
```

Trên ảnh: unit `active (running)`; `STATUS.json` có số giây đã chạy và số frame tăng dần.

**Ảnh 13.12 — Chương trình eBPF đã nạp trong kernel** (cần chụp). Chụp trên một worker:

```bash
sudo bpftool prog show | grep -A3 pulse_
```

Trên ảnh: hai chương trình của Pulse, `pulse_sys_enter` (raw tracepoint `sys_enter`) và `pulse_seccomp_s…` (fexit `__seccomp_filter`).

**Ảnh 13.13 — Decision báo trên worker** (cần chụp). Chụp trên worker có trial, ngay sau trial, sau khi đặt `RUN` là tên lượt demo:

```bash
sudo tail -n 400 /var/lib/sentinel-pulse-live/$RUN/segments/*/decisions.jsonl | \
  jq -c 'select(.candidate_alert_preview == true) | {workload_key, window_end, token_score, token_threshold}' | tail -n 5
```

Trên ảnh: các cửa sổ 0,5 s vượt ngưỡng của workload đang có trial.

**Ảnh 13.14 — Dashboard Grafana, phần đầu** (cần chụp). Chụp hàng ô số liệu trên cùng sau trial đầu: `Alerting now`, `Episodes`, `Immediate`, `p95 push`, `Streams up`, `RCA cases`. Trên ảnh: `Streams up` là 3 (đủ ba worker); `p95 push` dưới 2 s; có đợt cảnh báo và case RCA.

**Ảnh 13.15 — Độ trễ đường đẩy và đường kéo trên Grafana** (cần chụp). Chụp panel `Preview → webhook latency by path` ở cuối lượt. Trên ảnh: đường đẩy (`push`) thấp hơn nhiều so với `pull-fast` và `pull-default`. Đây là lý do Pulse đẩy thẳng vào Alertmanager.

**Ảnh 13.16 — Bảng case RCA trên Grafana** (cần chụp). Chụp panel `Recent RCA cases`. Trên ảnh: mỗi case có thời điểm, workload, node, binary nghi ngờ hàng đầu, lý do, số đích mạng; cột `Evidence` là `complete`.

**Ảnh 13.17 — Cảnh báo trong Alertmanager** (cần chụp). Mở `http://localhost:9093` khi trial đang chạy. Trên ảnh: cảnh báo `SentinelPulseAnomaly` (đường đẩy) và `SentinelPulseTriage` (sau khi RCA xếp loại) với nhãn `workload`, `node`, `container`, `episode`, `severity` (`info` hoặc `critical`), `rca_class`.

**Ảnh 13.18 — Trang case RCA** (cần chụp). Bấm `open case` ở bảng của ảnh 13.16, hoặc mở `http://10.1.16.234:9478/cases` rồi chọn case của một trial tấn công. Trên ảnh: cây process từ 30 s trước tới 5 s sau cảnh báo, danh sách nghi ngờ theo thứ hạng, kết nối mạng.

**Ảnh 13.19 — Cây bằng chứng RCA cỡ lớn** (cần chụp). Bấm `open tree` ở bảng của ảnh 13.16. Trên ảnh: binary của trial đứng hạng 1.

**Ảnh 13.20 — Sự kiện Tetragon của trial** (cần chụp). Chụp trên master khi trial đang chạy:

```bash
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra getevents -o compact --namespace production | head -n 30
```

Trên ảnh: sự kiện `process`, `exit` và kprobe của pod có trial. Đây là nguồn sự kiện của RCA, không phải của mô hình.

**Ảnh 13.21 — Cảnh báo đường kéo trong Prometheus** (cần chụp). Mở `http://localhost:9090/alerts`. Trên ảnh: `SentinelPulseAnomalyPull` của cùng trial, đến chậm hơn đường đẩy.

### 13.8 Phân tích và biên nhận

Trên master, quyền root:

```bash
export RUN=pulse-live-diurnal-final-1128
export FIT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128
export PROTOCOL=sentinel_pulse/protocol/pulse-live-diurnal-final-v1.json
export PROG=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/session-prog
bash scripts/analyze_live_run.sh
```

Script:

1. chờ 3 worker kết thúc;
2. để bridge và RCA xả 10 phút;
3. dừng các unit của lượt;
4. chạy song song các phân tích: giả thuyết H0–H10 trên cảnh báo live, gánh cảnh báo theo chế độ tải và nhãn, độ trễ tới Alertmanager, chấm lại offline cùng cửa sổ, độ phủ và thứ hạng của RCA.

Kết quả chép vào thư mục biên nhận của lượt trong `validation-evidence/`.

**Ảnh kết quả của lượt cuối.** Chạy trong repo, trên master hoặc host, sau khi đặt:

```bash
R=validation-evidence/results-20261201/pulse-live-diurnal-final-1128
T=/mnt/sentinel-pulse-archive/pulse-live-diurnal-final-1128/pulse-development-matrix/trials/0001
```

**Ảnh 13.22 — Một trial: từ sự kiện kernel tới cảnh báo** (cần chụp). Trial 0001: binary tấn công trong pod `catalog-service`, 24 thao tác mỗi giây. Chụp trên master (lệnh thứ hai đọc dữ liệu worker trên NFS), ba lệnh trong một ảnh:

```bash
jq '{kernel_event_rfc3339, kernel_event_at, node_name, pod_name, binary}' $T/KERNEL_EVENT.json
zcat /mnt/sentinel-pulse-archive/pulse-live-diurnal-final-1128/workers/k8s-worker1.local/segments/s00004/decisions.jsonl.gz | \
  grep -F 24b7eeee-b536 | \
  jq -c 'select(.candidate_alert_preview and .window_end > 1795867192 and .window_end < 1795867195) | {workload_key, window_end, token_score, token_threshold, candidate_alert_preview}'
zcat $R/alert-delivery.json.gz | jq '.trials[] | select(.trial_id == "1:attack") | {trial_id, scenario, rate_per_second, push_kernel_to_recipient_seconds, "pull-fast_kernel_to_recipient_seconds", "pull-default_kernel_to_recipient_seconds"}'
```

Trên ảnh: sự kiện kernel lúc `1795867192.771`; cửa sổ báo đầu tiên đóng lúc `1795867193.118`, tức 0,35 s sau, điểm 41,9 so với ngưỡng 17,09; Alertmanager nhận sau 0,53 s theo đường đẩy, so với 5,9 s và 64,8 s theo hai đường kéo.

**Ảnh 13.23 — Kết quả theo kỳ vọng đăng ký (H0)** (cần chụp). Tốc độ 6, 12, 24 mỗi giây:

```bash
jq '.arms.system | {attack: "\(.primary.attack.hits)/\(.primary.attack.n)", control: "\(.primary.control.hits)/\(.primary.control.n)", precision: "\(.primary.precision.hits)/\(.primary.precision.n)", latency_p50: .primary.latency_p50, latency_p95: .primary.latency_p95, expectations}' $R/pulse-live-final.json
```

Trên ảnh: tấn công 311/311, control 0/311, precision 311/311, p50/p95 từ kernel tới cuối cửa sổ báo 0,24/0,48 s; mọi kỳ vọng `true`.

**Ảnh 13.24 — Recall theo tốc độ tấn công** (cần chụp). 

```bash
jq '.arms.system.recall_by_rate | with_entries(.value |= "\(.hits)/\(.n)")' $R/pulse-live-final.json
```

Trên ảnh: mọi tốc độ từ 0,1 tới 24 thao tác mỗi giây đều bắt đủ.

**Ảnh 13.25 — Độ trễ tới Alertmanager theo đường** (cần chụp). 

```bash
zcat $R/alert-delivery.json.gz | jq '.summary | {push: .push | {trials_alerted, p50, p95}, "pull-fast": ."pull-fast" | {trials_alerted, p50, p95}, "pull-default": ."pull-default" | {trials_alerted, p50, p95}}'
```

Trên ảnh: đường đẩy p50/p95 0,49/0,75 s; đường kéo nhanh 5,6/7,9 s; đường kéo mặc định 59,5/67,9 s.

**Ảnh 13.26 — Gánh cảnh báo trên đuôi normal** (cần chụp). 

```bash
jq '.arms.system.burden | {episodes_per_replica_hour: .value, episodes, replica_hours}' $R/pulse-live-final.json
```

Trên ảnh: 297 đợt trong 850,2 replica-giờ, tức 0,35 đợt mỗi replica-giờ.

**Ảnh 13.27 — RCA: thứ hạng binary tấn công** (cần chụp). 

```bash
zcat validation-evidence/results-20261201/rca-rank/rca-rank-pulse-live-diurnal-final-1128.json.gz | \
  jq '{cases, top1: .top1.top1, share: .top1.share, first_case: .rows[0]}'
```

Trên ảnh: 846 case tấn công, binary tấn công đứng hạng 1 ở 550 case (65 %); case của trial 0001 có binary tấn công hạng 1, lý do `novel_binary` và `started_in_window`, 11 nghi ngờ.

### 13.9 Dataset công khai

Tải LID-DS 2021 (liệt kê archive, rồi tải archive cần dùng):

```bash
python scripts/lidds_fetch.py <URL chia sẻ> list
python scripts/lidds_fetch.py <URL chia sẻ> get <tên archive>
```

Nghiên cứu thiết kế trên phần development (mục 9.2), trong unit giới hạn 30 GB bộ nhớ:

```bash
systemd-run --unit=token-study --uid=dat -p MemoryMax=30G -p OOMPolicy=continue -p Nice=10 \
  env SRC=/var/tmp/lid-ds-2021/source-<sha> bash /var/tmp/lid-ds-2021/source-<sha>/scripts/lidds_token_study_run.sh
```

Ma trận cross-fit theo kịch bản:

```bash
SRC=/var/tmp/lid-ds-2021/source-<sha> bash scripts/lidds_token_crossfit_run.sh
```

Chấm phần official một lần, theo protocol, với cấu hình đã chọn trên development:

```bash
PART=official OUT=<thư mục kết quả official> STEPS="cache official" SPEC_FROM=<q1.json của nghiên cứu thiết kế> \
  bash scripts/lidds_token_study_run.sh
```

LID-DS 2019: development, rồi chấm một lần trên 70 % còn lại:

```bash
bash scripts/lidds2019_dev_run.sh
bash scripts/lidds2019_amendment1_run.sh
systemd-run --unit lidds2019-v2 -p MemoryMax=24G -p OOMPolicy=continue --uid=dat --gid=dat \
  env SRC=/home/dat/eBPF-project bash /home/dat/eBPF-project/scripts/lidds2019_token_run.sh
```

Bản chấm trên dataset cho cùng xác suất với bản trên cụm (mục 5).

### 13.10 Đo chi phí

Chi phí của probe trên một worker (microbenchmark syscall, chỉ khi không có lượt chạy), rồi tổng hợp:

```bash
sudo BENCH=<syscall_bench> LOADER=<build>/pulse_counter_tokens_loader OBJECT=<build>/pulse_counter_tokens.bpf.o \
  OUT=/var/tmp/overhead-ab/<node>.jsonl ROUNDS=5 bash scripts/overhead_ab.sh
python3 scripts/analysis/overhead_ab.py /var/tmp/overhead-ab/*.jsonl --output <file kết quả>
```

Sức chứa map của probe (tải từ chương trình thử `testbed/bench/gram_stress.c`):

```bash
sudo python3 scripts/map_capacity_test.py --build <thư mục build> --out <thư mục kết quả> --levels 50000,100000,200000,300000,400000
```

Chi phí trên mỗi request của ứng dụng:

```bash
python3 scripts/app_overhead_ab.py --credential <file chứa mật khẩu lab, quyền 600> --output <thư mục kết quả>
```

Chi phí toàn bộ worker theo mức tải (protocol `load-cost-v1`; các pha config → install → levels → cleanup):

```bash
LAB_SSH_PASSWORD=<mật khẩu lab> bash scripts/load_cost_run.sh all
```

### 13.11 Kiểm số, test và tài liệu

Kiểm lại các con số chính từ biên nhận, chạy test, build đồ án và bài báo:

```bash
python3 scripts/audit/headline_numbers.py --markdown docs/AUDIT.md
uv run --with pytest --with numpy --with scikit-learn --with scipy python -m pytest -q tests
cd thesis
tectonic main.tex
cd ../paper/latex
tectonic paper.tex
```

**Ảnh 13.28 — Mọi con số khớp biên nhận** (cần chụp). Chụp kết quả của lệnh đầu tiên ngay trên (thêm `--markdown /tmp/audit.md` nếu không muốn ghi đè `docs/AUDIT.md`). Trên ảnh: dòng `227/227 claims match their receipts`.

**Ảnh 13.29 — Test của code** (cần chụp). Chụp kết quả của lệnh `pytest` ngay trên (khoảng 4 phút). Trên ảnh: `375 passed, 7 skipped`.
