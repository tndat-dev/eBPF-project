#### 12.4.1 Chuẩn bị Pulse trên cụm

**NFS** (trên master và mỗi worker): mount `10.1.16.233:/sentinel-pulse` vào `/mnt/sentinel-pulse-archive`, dạng automount systemd. Kiểm:

```bash
u=$(systemd-escape --path --suffix=automount /mnt/sentinel-pulse-archive)
sudo systemctl start "$u"; findmnt -T /mnt/sentinel-pulse-archive
```

**Code và môi trường** trên mỗi worker: `/opt/sentinel-pulse` giữ bin, policy, `venv` (resolver) và `runtime-venv` (worker). Gói Python ghim trong `sentinel_pulse/requirements-lock.txt`.

**Resolver** (mỗi worker):

```bash
sudo install -m 0644 sentinel_pulse/systemd/sentinel-pulse-resolver.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-pulse-resolver.service
cat /run/sentinel-pulse/allowed-cgroups | wc -l      # số container production trên node
```

**Tetragon policy và tài nguyên:**

```bash
kubectl apply -f sentinel_pulse/k8s/tetragon-rca-runtime-policy.yaml     # runtime + fork
kubectl apply -f sentinel_pulse/k8s/tetragon-rca-flow-policy.yaml
kubectl apply -f testbed/k8s/tetragon-sentinel-pulse-exec-provenance.yaml
kubectl -n kube-system patch ds tetragon --type strategic --patch-file testbed/k8s/tetragon-cpu-request.yaml   # từ 03/12; helm upgrade sau đó sẽ bỏ patch này
```

**Bộ phát tải và giám sát:**

```bash
kubectl apply -f testbed/k8s/aims-sentinel-loadgen.yaml
kubectl apply -f testbed/k8s/production-loadgens.yaml
bash testbed/traffic/set_aims_traffic_regime.sh steady      # đặt tay một chế độ; lượt chạy tự áp theo lịch
kubectl apply -f testbed/k8s/monitoring/sentinel-pulse-alerting.yaml
kubectl apply -f testbed/k8s/monitoring/sentinel-pulse-infinity-datasource.yaml
python3 scripts/ops/build_pulse_dashboard.py --bridge http://10.1.16.234:9478 > testbed/k8s/monitoring/sentinel-pulse-dashboard.json
```


#### 12.4.2 Build và proof probe (mỗi worker)

Cần `clang`, `bpftool`, `libbpf-dev` và BTF của kernel (`/sys/kernel/btf/vmlinux`).

```bash
cd sentinel_pulse/ebpf
make tokens TOKENS_BUILD_DIR=/home/dat/pulse-tokens-prog-bee57bf/build
sudo python3 scripts/token_probe_proof.py --build /home/dat/pulse-tokens-prog-bee57bf/build \
     --proof /home/dat/pulse-tokens-prog-bee57bf/proof --source-commit <commit bee57bf…>
sudo python3 scripts/lineage_probe_proof.py ...          # 8 kiểm tra thẻ dòng dõi trên pod thử
```

Trên cụm mới (kernel 7.0), build `pulse-tokens-prog-efdf8c9` đạt proof token và proof dòng dõi trên cả 3 worker ngày 06/12 (mục 13). Trên cụm cũ, proof của build `pulse-tokens-prog-bee57bf` đạt trên cả 3 worker ngày 24/11. `CONFIG.json` của lượt cuối trỏ tới:
- `/home/dat/pulse-tokens-prog-bee57bf/build/pulse_counter_tokens_loader`;
- `.../build/pulse_counter_tokens.bpf.o`;
- `.../proof`.


#### 12.4.3 Snapshot code của lượt

Sau khi push commit lên `main`, tạo một bản clone của commit đó trên NFS tại `/mnt/sentinel-pulse-archive/runtime-<commit>-<ngày>/source` (lượt cuối: `runtime-da78519-20261128`). Checkout làm việc trên các VM được đồng bộ bằng:

```bash
LAB_SSH_PASSWORD=<mật khẩu lab> bash scripts/sync_cluster_checkouts.sh
```


#### 12.4.4 Capture normal

Trên .234, user `dat`, từ thư mục snapshot. Không đặt `TOKEN_MODELS` thì là capture; `traffic` chỉ chạy bộ sinh tải.

```bash
cd /mnt/sentinel-pulse-archive/runtime-<commit>-<ngày>/source
LAB_SSH_PASSWORD=<mật khẩu lab> RUN=pulse-token-capture-diurnal2-1124 SNAP=$PWD \
  TOKEN_BUILD=/home/dat/pulse-tokens-prog-bee57bf SECONDS_TOTAL=172800 TRAFFIC_PROFILE=diurnal K8S_EVENTS=1 \
  bash scripts/launch_run.sh plan
... bash scripts/launch_run.sh workers
... bash scripts/launch_run.sh traffic
# lệnh vận hành định kỳ chạy song song (exec-identity-v1):
python3 scripts/routine_operations.py --output /mnt/sentinel-pulse-archive/pulse-token-capture-diurnal2-1124/ROUTINE.jsonl \
  --seconds 172800 --seed 20261124
```

Capture 1124 chạy 24/11 18:56 → 26/11 18:56 (+07), diurnal seed 21400. Capture ngày sale dùng `TRAFFIC_PROFILE=sale`.

Nén frame thô để tiết kiệm NFS (đã làm với capture sale ngày 28/11, giữ niêm phong):

```bash
python3 scripts/compress_raw_frames.py ...
```


#### 12.4.5 Fit mô hình

Trên .234, root; mỗi bước là một unit `systemd-run` có giới hạn bộ nhớ, tổng khoảng 9 giờ.

```bash
OUT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128 bash scripts/fit_final_models.sh
DRY=1 OUT=... bash scripts/fit_final_models.sh            # in lệnh, không chạy
```

Script:
1. chạy `scripts/analysis/token_branch_fit.py` cho mô hình t3 theo workload (`--top 3 --trim 0.005 --alpha 0.0003 --block 60 --folds 5 --fold-seconds 1800`);
2. chạy cùng script với `--part session --share 0.5` cho mô hình session gộp;
3. chạy với `--by-prog` cho mô hình theo chương trình (B2);
4. tính A6 bằng `scripts/analysis/improvement_round2.py a6`;
5. ghi `SESSION-S1a-A6.json` bằng `scripts/analysis/session_branch_config.py`.

Dữ liệu học:
- capture 1124 (train và validation);
- capture 1121;
- đuôi normal của lượt 1119;
- capture sale 1127.


#### 12.4.6 Đăng ký protocol

Viết `sentinel_pulse/protocol/<tên>.json` (kỳ vọng, định nghĩa chỉ số, code phân tích), commit và push **trước** khi lượt bắt đầu. Lượt cuối: `pulse-live-diurnal-final-v1.json`, đăng ký 28/11 17:14 (+07), lượt bắt đầu 17:23.


#### 12.4.7 Lượt live cuối

Biến môi trường suy ra từ `CONFIG.json` của lượt (945 cặp; tốc độ, PAD, bật–tắt, lệnh quản trị v6, LOTL, event-generator, diurnal):

```bash
cd /mnt/sentinel-pulse-archive/runtime-da78519-20261128/source
LAB_SSH_PASSWORD=<mật khẩu lab> RUN=pulse-live-diurnal-final-1128 SNAP=$PWD \
  TOKEN_BUILD=/home/dat/pulse-tokens-prog-bee57bf \
  TOKEN_MODELS=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/token/MODELS.json \
  TOKEN_SESSION=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/SESSION-S1a-A6.json \
  SECONDS_TOTAL=180000 ATTACK_RATES=0.1,0.5,1,3,6,12,24 ADMIN_COMMANDS=v6 RANDOM_ORDER=1 LOTL_ATTACK=1 \
  DILUTION_PADS=300 ON_OFF=10 EVENTGEN=/mnt/sentinel-pulse-archive/tools/event-generator-0.13.0-static \
  TRAFFIC_PROFILE=diurnal K8S_EVENTS=1 \
  bash scripts/launch_run.sh all          # plan → workers → rca → bridge → master
```

`launch_run.sh all` làm lần lượt:
- `plan`: `plan_run.py` dựng `CONFIG.json`, biên dịch fixture;
- `workers`: cài unit worker trên 3 node bằng `install_services.py --role worker`;
- `rca`: chờ worker chạy, cài unit `rca-<run>`;
- `bridge`: `scripts/alert_bridge.sh`;
- `master`: unit traffic và campaign.

Theo dõi:
- `STATUS.json` của từng worker trong `/mnt/sentinel-pulse-archive/<run>/workers/<node>/`;
- dashboard Grafana `sentinel-pulse-alerts`;
- trang case ở cổng 9478.

Không chạy job nặng cho tới khi lượt xong.


#### 12.4.8 Phân tích và biên nhận

Trên .234, root:

```bash
RUN=pulse-live-diurnal-final-1128 FIT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128 \
  PROTOCOL=sentinel_pulse/protocol/pulse-live-diurnal-final-v1.json \
  PROG=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/session-prog \
  bash scripts/analyze_live_run.sh
```

Script:
1. chờ `TERMINAL.json` của 3 worker;
2. để bridge và RCA xả 10 phút;
3. dừng các unit của lượt;
4. chạy song song:
   - `live_results.py`: H0–H10 trên cảnh báo live;
   - `native_stream.py`;
   - `burden_context.py`, `burden_labels.py`;
   - `bridge_delivery.py`, `alert_delivery_latency.py`;
   - `session_stream.py`: S0, S1a, S1a + A6, B2 trên cùng cửa sổ;
   - `rca_coverage.py`, `rca_rank_diff.py`, `rca_tree_quality.py`.

Lượt cuối thực tế chạy chuỗi này dưới unit `final-analysis-1130` (log `chain.log` trong biên nhận). `scripts/analyze_live_run.sh` là bản gom lại cùng các bước. Kết quả chép vào `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/`.


#### 12.4.9 Dataset

```bash
python scripts/lidds_fetch.py <URL chia sẻ> list                       # liệt kê archive LID-DS
python scripts/lidds_fetch.py <URL chia sẻ> get <tên archive>...       # tải
# nghiên cứu thiết kế (RQ2), development:
systemd-run --unit=token-study --uid=dat -p MemoryMax=30G -p OOMPolicy=continue -p Nice=10 \
  env SRC=/var/tmp/lid-ds-2021/source-<sha> bash $SRC/scripts/lidds_token_study_run.sh
# ma trận cross-fit theo kịch bản:
SRC=/var/tmp/lid-ds-2021/source-<sha> bash scripts/lidds_token_crossfit_run.sh
# chấm official một lần theo protocol:
PART=official OUT=.../token-study-official STEPS="cache official" SPEC_FROM=.../q1.json bash scripts/lidds_token_study_run.sh
# LID-DS 2019 development và chấm một lần 70 %:
bash scripts/lidds2019_dev_run.sh
bash scripts/lidds2019_amendment1_run.sh
systemd-run --unit lidds2019-v2 -p MemoryMax=24G -p OOMPolicy=continue --uid=dat --gid=dat \
  env SRC=/home/dat/eBPF-project bash /home/dat/eBPF-project/scripts/lidds2019_token_run.sh
```

Chấm trên dataset dùng `scripts/analysis/lidds_token_lm.py` (mô hình) và `scripts/analysis/lidds_scoring.py` (nhãn và chỉ số).


#### 12.4.10 Đo chi phí

```bash
# microbenchmark probe trên một worker, khi không có lượt chạy:
BENCH=.../syscall_bench LOADER=.../pulse_counter_tokens_loader OBJECT=.../pulse_counter_tokens.bpf.o \
  OUT=/var/tmp/overhead-ab/<node>.jsonl ROUNDS=5 bash scripts/overhead_ab.sh
python3 scripts/analysis/overhead_ab.py ...
# sức chứa map:
sudo python3 scripts/map_capacity_test.py --build <thư mục build> --out <thư mục kết quả> --levels 50000,100000,200000,300000,400000   # tải từ testbed/bench/gram_stress.c
# chi phí trên request của ứng dụng:
python3 scripts/app_overhead_ab.py ...
# chi phí toàn bộ worker theo mức tải (load-cost-v1):
LAB_SSH_PASSWORD=<mật khẩu lab> bash scripts/load_cost_run.sh all     # config → install → levels → cleanup
python3 scripts/analysis/load_cost.py ...
```


#### 12.4.11 Kiểm số, test và tài liệu

```bash
python3 scripts/audit/headline_numbers.py --markdown docs/AUDIT.md
uv run --with pytest --with numpy --with scikit-learn --with scipy python -m pytest -q tests
cd thesis && tectonic main.tex            # đồ án
cd paper/latex && tectonic paper.tex      # bài báo USENIX Security '27
```
