## 13. Chạy Pulse và lấy kết quả

Thứ tự: chuẩn bị node (13.1), build probe (13.2), snapshot code (13.3), thu normal (13.4), huấn luyện (13.5), đăng ký protocol (13.6), lượt live (13.7), phân tích (13.8), dataset công khai (13.9), đo chi phí (13.10), kiểm số (13.11). Trạng thái trên cụm mới ở 13.12; dữ liệu và bản sao lưu ở 13.13; ảnh chụp cho demo ở 13.14.

Lệnh `kubectl` và các script của Pulse chạy trên master, trong checkout `~/eBPF-project`, trừ khi ghi khác. Repo `eBPF-project` đã clone ở `~/eBPF-project` trên cả 4 node.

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
wc -l /run/sentinel-pulse/allowed-cgroups
```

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

Proof dòng dõi: kiểm thẻ dòng dõi exec trên một container thử (pod busybox, lấy ID container bằng `crictl ps`):

```bash
sudo python3 scripts/lineage_probe_proof.py \
  --build /home/dat/pulse-tokens-prog-efdf8c9/build \
  --container-id <ID container thử> \
  --out <thư mục kết quả>
```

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
