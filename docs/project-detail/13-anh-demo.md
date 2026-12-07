### 13.14 Ảnh chụp cho demo

Mục này liệt kê các ảnh cần chụp cho buổi demo: chụp gì, bằng lệnh hay địa chỉ nào, lúc nào, và trên ảnh phải thấy gì. Đặt tên file theo mã ảnh, ví dụ `A1-nodes.png`.

**Ba thời điểm chụp:**
- **Chụp ngay:** nhóm A và B, cùng C1–C2. Cụm, probe và lượt thu normal đã có trên cụm mới.
- **Sau khi fit xong:** C3 (fit `pulse-fit-newcluster-1207`).
- **Trong lượt demo:** nhóm D và E. Cảnh báo, dashboard và case RCA chỉ có khi Pulse chạy với mô hình. Lượt demo là một lượt rehearsal ngắn: 2 phút chọn, mỗi loại trial một lần (xem "Lượt demo" ở cuối mục).
- **Không chụp được:** ảnh của lượt cuối và của exploit thật (mục 9.7). Các lượt đó chạy trên cụm cũ, đã xoá. Kết quả của chúng nằm trong bảng ở mục 9.

**Không để lộ mật khẩu trên ảnh.** Đặt mật khẩu lab bằng `read -s` trước khi chụp terminal; không chụp lệnh lấy mật khẩu Grafana:

```bash
read -s LAB_SSH_PASSWORD
export LAB_SSH_PASSWORD
```

**Mở giao diện từ máy cá nhân** (qua VPN). Grafana, Alertmanager và Prometheus chỉ có địa chỉ trong cụm, nên chuyển cổng qua master:

```bash
ssh -L 3000:127.0.0.1:3000 -L 9093:127.0.0.1:9093 -L 9090:127.0.0.1:9090 dat@10.1.16.234
```

Trong phiên SSH đó:

```bash
kubectl -n monitoring port-forward svc/monitoring-grafana 3000:80 &
kubectl -n monitoring port-forward svc/monitoring-kube-prometheus-alertmanager 9093:9093 &
kubectl -n monitoring port-forward svc/monitoring-kube-prometheus-prometheus 9090:9090 &
kubectl -n monitoring get secret monitoring-grafana -o jsonpath='{.data.admin-password}' | base64 -d; echo
```

Trên máy cá nhân mở:
- Grafana: `http://localhost:3000` (user `admin`);
- Alertmanager: `http://localhost:9093`;
- Prometheus: `http://localhost:9090`;
- trang case RCA của bridge: `http://10.1.16.234:9478/cases` (mở thẳng qua VPN).

**Danh sách ảnh:**

| Mã | Ảnh | Khi nào |
|---|---|---|
| A1 | Bốn node, kernel 7.0 | Ngay |
| A2 | Pod của AIMS trên ba worker | Ngay |
| A3 | Trang web AIMS | Ngay |
| A4 | Tetragon và các TracingPolicy cho RCA | Ngay |
| B1 | Proof token của probe trên kernel 7.0 | Ngay |
| B2 | Proof dòng dõi exec | Ngay |
| B3 | Resolver: container production được theo dõi | Ngay |
| C1 | Kiểm lượt thu normal Q1–Q4 | Ngay |
| C2 | Fit đang chạy | Ngay, tới khi fit xong |
| C3 | Kết quả fit: các bước xong, hệ số của noisy-workload threshold | Sau fit |
| D1 | Khởi động lượt demo | Lượt demo |
| D2 | Worker chạy trên ba node | Lượt demo |
| D3 | Chương trình eBPF đã nạp trong kernel | Lượt demo |
| D4 | Decision báo trên worker | Lượt demo, khi có trial |
| E1 | Dashboard Grafana, phần đầu | Lượt demo, sau trial đầu |
| E2 | Độ trễ đường đẩy và đường kéo | Lượt demo, cuối lượt |
| E3 | Bảng case RCA trên Grafana | Lượt demo, sau trial đầu |
| E4 | Cảnh báo trong Alertmanager | Lượt demo, trong lúc trial chạy |
| E5 | Trang case RCA | Lượt demo, sau trial đầu |
| E6 | Cây bằng chứng RCA cỡ lớn | Lượt demo, sau trial đầu |
| E7 | Sự kiện Tetragon của trial | Lượt demo, trong lúc trial chạy |
| E8 | Cảnh báo đường kéo trong Prometheus | Lượt demo |

#### Nhóm A. Cụm và ứng dụng được bảo vệ (mục 12)

**A1. Bốn node, kernel 7.0** (trên master):

```bash
kubectl get nodes -o wide
```

Trên ảnh: 4 node `Ready`; cột `KERNEL-VERSION` là `7.0.0-44-generic`; runtime `containerd://2.2.2`.

**A2. Pod của AIMS trên ba worker:**

```bash
kubectl -n production get pods -o wide
```

Trên ảnh: mọi pod `Running`; cột `NODE` có cả `worker1`, `worker2`, `worker3`. Đây là các workload mà Pulse giám sát.

**A3. Trang web AIMS:** mở `http://10.1.16.234:30573/` trên trình duyệt và chụp trang chủ có danh sách sản phẩm.

**A4. Tetragon và các TracingPolicy cho RCA:**

```bash
kubectl -n kube-system get ds tetragon
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra tracingpolicy list
```

Trên ảnh: DaemonSet `tetragon` đủ 4/4; các policy `sentinel-rca-runtime-v1`, `sentinel-rca-fork-v1`, `sentinel-rca-flow-v1`, `sentinel-pulse-exec-provenance` có `STATE` là `enabled`, `MODE` là `monitor_only`.

#### Nhóm B. Probe eBPF trên worker (mục 4, 13.2)

**B1. Proof token của probe trên kernel 7.0** (trên `worker1`):

```bash
uname -r
jq '{valid, token_events_total, checks}' /home/dat/pulse-tokens-prog-efdf8c9/proof/RESULTS.json
```

Trên ảnh: kernel `7.0.0-44-generic`; `valid: true`; mọi kiểm tra `true`, gồm một token cho mỗi syscall (`one_token_per_syscall`), đường seccomp và 5 token mẫu.

**B2. Proof dòng dõi exec** (trên `worker1`):

```bash
jq '{valid, checks}' /home/dat/pulse-tokens-prog-efdf8c9/lineage-proof/RESULTS.json
```

Trên ảnh: `valid: true` và các kiểm tra dòng dõi đều đạt. Đây là phần tách luồng session (process vào qua `kubectl exec`) khỏi luồng native.

**B3. Resolver: container production được theo dõi** (trên `worker1`):

```bash
systemctl status sentinel-pulse-resolver --no-pager
sudo wc -l /run/sentinel-pulse/allowed-cgroups
```

Trên ảnh: unit `active (running)`; số dòng là số container production trên node mà probe được phép theo dõi.

#### Nhóm C. Thu normal và huấn luyện (mục 13.4, 13.5, 13.12)

**C1. Kiểm lượt thu normal Q1–Q4** (trên host, trong repo):

```bash
jq '{Q1: .Q1_coverage.all_pass, Q3: .Q3_regimes.hours, Q4: {attempted: .Q4_routine.attempted, succeeded: .Q4_routine.succeeded}}' \
  validation-evidence/results-20261207/newcluster-capture-1206/capture-checks.json
```

Trên ảnh: Q1 `true` (21/21 workload có dữ liệu trong mọi khối 60 s); số giờ của 6 chế độ tải; 142 lệnh vận hành, 127 thành công.

**C2. Fit đang chạy** (trên master):

```bash
systemctl status pulse-fit-newcluster-1207 --no-pager
tail -n 8 /var/tmp/pulse-fit-newcluster-1207.log
```

Trên ảnh: unit `active (running)`; log có các bước `start` và `end ... rc=0`.

**C3. Kết quả fit** (trên master, sau khi fit xong):

```bash
tail -n 12 /var/tmp/pulse-fit-newcluster-1207.log
ls /mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/
jq . /mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/a6-scale.json
```

Trên ảnh: mọi bước `rc=0`; thư mục có `token`, `session-pooled`, `session-prog` và `SESSION-S1a-A6.json`; hệ số noisy-workload threshold của các workload ồn.

#### Nhóm D. Pulse chạy trên worker (lượt demo)

**D1. Khởi động lượt demo:** chụp terminal sau lệnh `bash scripts/launch_run.sh all` (xem "Lượt demo"). Trên ảnh: các bước `plan`, `workers`, `rca`, `bridge`, `master` chạy xong, không lỗi.

**D2. Worker chạy trên ba node** (trên mỗi worker, hoặc một worker làm đại diện):

```bash
sudo systemctl status pulse-matched-worker-$RUN --no-pager
jq . /mnt/sentinel-pulse-archive/$RUN/workers/worker1/STATUS.json
```

Trên ảnh: unit `active (running)`; `STATUS.json` có số giây đã chạy và số frame tăng dần.

**D3. Chương trình eBPF đã nạp trong kernel** (trên một worker):

```bash
sudo bpftool prog show | grep -A3 pulse_
```

Trên ảnh: hai chương trình của Pulse, `pulse_sys_enter` (raw tracepoint `sys_enter`) và `pulse_seccomp_s…` (fexit `__seccomp_filter`).

**D4. Decision báo trên worker** (trên worker có trial):

```bash
sudo tail -n 400 /var/lib/sentinel-pulse-live/$RUN/segments/*/decisions.jsonl | \
  jq -c 'select(.candidate_alert_preview == true) | {workload_key, window_end, branch}' | tail -n 5
```

Trên ảnh: các cửa sổ 0,5 s vượt ngưỡng của workload đang có trial.

#### Nhóm E. Cảnh báo và RCA (lượt demo)

Dashboard **Sentinel Pulse – operational alerts and RCA** (uid `sentinel-pulse-alerts`) xuất hiện trong Grafana khi bước `bridge` của lượt chạy. Đặt khoảng thời gian `Last 1 hour`.

**E1. Dashboard, phần đầu:** chụp hàng ô số liệu trên cùng: `Alerting now`, `Episodes`, `Immediate`, `p95 push`, `Streams up`, `RCA cases`. Trên ảnh: `Streams up` là 3 (đủ ba worker); `p95 push` dưới 2 s; có đợt cảnh báo và case RCA.

**E2. Độ trễ đường đẩy và đường kéo:** panel `Preview → webhook latency by path`. Trên ảnh: đường đẩy (`push`) thấp hơn nhiều so với hai đường kéo (`pull-fast`, `pull-default`). Đây là lý do Pulse đẩy thẳng vào Alertmanager (mục 6.2).

**E3. Bảng case RCA:** panel `Recent RCA cases`. Trên ảnh: mỗi case có thời điểm, workload, node, binary nghi ngờ hàng đầu, lý do, số đích mạng, cột `Evidence` là `complete`.

**E4. Cảnh báo trong Alertmanager:** mở `http://localhost:9093`, chụp các cảnh báo `SentinelPulseAnomaly` (đường đẩy) và `SentinelPulseTriage` (sau khi RCA xếp loại) khi trial đang chạy. Trên ảnh: nhãn `workload`, `node`, `container`, `episode`, `severity` (`info` hoặc `critical`) và `rca_class`.

**E5. Trang case RCA (mục 6.1):** bấm `open case` ở bảng E3, hoặc mở `http://10.1.16.234:9478/cases` rồi chọn một case. Trên ảnh: cây process 30 s trước tới 5 s sau cảnh báo, danh sách nghi ngờ theo thứ hạng, kết nối mạng.

**E6. Cây bằng chứng cỡ lớn:** bấm `open tree` ở bảng E3. Chụp cây của một trial tấn công. Trên ảnh: binary của trial đứng hạng 1.

**E7. Sự kiện Tetragon của trial** (trên master, trong lúc trial chạy):

```bash
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra getevents -o compact --namespace production | head -n 30
```

Trên ảnh: các sự kiện `process`, `exit` và kprobe của pod đang có trial. Đây là nguồn sự kiện của RCA, không phải của mô hình.

**E8. Cảnh báo đường kéo trong Prometheus:** mở `http://localhost:9090/alerts`, chụp `SentinelPulseAnomalyPull`. Trên ảnh: cùng một cảnh báo đi theo đường kéo, để so với E2.

#### Lượt demo

Lượt demo dùng mô hình fit trên cụm mới và chạy rehearsal:
- 2 phút chọn;
- tối đa 6 trial, mỗi loại một lần (các tốc độ, PAD, bật–tắt), trên frontend, Redis, waypoint, PostgreSQL, RabbitMQ, `api-gateway`.

Lượt demo không phải lượt đo: không đăng ký protocol, không đưa số của nó vào kết quả. Chạy sau khi fit `pulse-fit-newcluster-1207` xong. Trong lúc chạy không làm việc nặng nào khác.

Trên master, user `dat`, từ snapshot của lượt thu normal:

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

Trial đầu tiên bắt đầu khoảng 4 phút sau khi lượt chạy (2 phút chọn và 2 phút chờ). Sau khi chụp xong, dừng các unit của lượt trên master:

```bash
systemctl list-units --all --plain --no-legend "*$RUN*"
sudo systemctl stop $(systemctl list-units --all --plain --no-legend "*$RUN*" | awk '{print $1}')
```

Worker trên ba node tự dừng sau `SECONDS_TOTAL`.
