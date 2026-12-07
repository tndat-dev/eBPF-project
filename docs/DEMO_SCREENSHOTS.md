# Lệnh chụp ảnh demo

Mọi lệnh để chụp 45 ảnh đã đánh dấu trong PROJECT_DETAIL (**Ảnh 11.n, 12.n, 13.n**), gom theo nơi chạy. Mỗi ảnh ghi: mã ảnh, lệnh, và những gì phải thấy trên ảnh. Chụp xong, dán ảnh vào đúng chỗ có cùng mã trong PROJECT_DETAIL.

Thứ tự:
1. Chuẩn bị (mục 0).
2. Chụp được ngay: master (mục 1), `worker1` (mục 2), trình duyệt (mục 3), host (mục 4).
3. Sau khi fit `pulse-fit-newcluster-1207` xong: ảnh 13.7 lần hai, rồi lượt demo (mục 5).

## 0. Chuẩn bị

Vào lab qua VPN. Mỗi terminal chụp ảnh, nếu cần mật khẩu lab, đặt mật khẩu bằng `read -s` để nó không hiện trên ảnh:

```bash
read -s LAB_SSH_PASSWORD
export LAB_SSH_PASSWORD
```

Không chụp các lệnh in mật khẩu (Argo CD, Grafana).

## 1. Trên master (`ssh dat@10.1.16.234`)

```bash
cd ~/eBPF-project
git pull --ff-only
```

### Ảnh 11.2 — Bốn node Ready sau khi cài Cilium

```bash
kubectl get nodes
kubectl -n kube-system get pods -l k8s-app=cilium
```

Thấy: 4 node `Ready`; 4 pod `cilium` `Running`.

### Ảnh 11.3 — StorageClass trên NFS

```bash
kubectl get storageclass
```

Thấy: `nfs-aims (default)`, provisioner `nfs.csi.k8s.io`, reclaim `Retain`.

### Ảnh 11.4 — Các operator đã cài

```bash
helm list -A
kubectl get pods -A | grep -E 'operator|cnpg|cert-manager|rollouts'
```

Thấy: các release `deployed`; pod operator `Running`.

### Ảnh 11.5 — Istio ambient

```bash
kubectl -n istio-system get pods
kubectl -n kube-system get ds istio-cni-node
```

Thấy: `istiod` `Running`; `ztunnel` và `istio-cni-node` đủ 4/4.

### Ảnh 11.6 — Cơ sở dữ liệu AIMS đã khôi phục

```bash
kubectl -n production exec aims-postgres-cnpg-1 -c postgres -- \
  psql -U postgres -d aims -Atc "select count(*) from pg_tables where schemaname not in ('pg_catalog','information_schema')"
```

Thấy: `46`.

### Ảnh 11.7 — Kafka và các topic của AIMS

```bash
kubectl -n production get kafka,kafkatopic
```

Thấy: Kafka và mọi topic `READY` `True`.

### Ảnh 11.8 — Tài nguyên node và các pod giám sát

```bash
kubectl top nodes
kubectl -n monitoring get pods
```

Thấy: CPU và RAM của 4 node; Prometheus, Alertmanager, Grafana `Running`.

### Ảnh 11.9 — Tetragon trên bốn node

```bash
kubectl -n kube-system get ds tetragon
```

Thấy: `DESIRED 4`, `READY 4`.

### Ảnh 11.10 — Vault và External Secrets

```bash
kubectl get clustersecretstore vault
kubectl get externalsecret -A
```

Thấy: ClusterSecretStore `vault` `Valid`, `Ready`; mọi ExternalSecret `SecretSynced`, `True`.

### Ảnh 11.11 — Chính sách của AIMS

```bash
kubectl get clusterpolicy
kubectl get constraints
```

Thấy: các ClusterPolicy Kyverno `Ready`; ràng buộc Gatekeeper `production-runtime-hardening`.

### Ảnh 11.12 — 10 Rollout của AIMS

```bash
kubectl -n production get rollouts
```

Thấy: 10 Rollout, mỗi cái `4/4`.

### Ảnh 12.1 — Các node của cụm

```bash
kubectl get nodes -o wide
```

Thấy: 4 node `Ready`, IP `.234`–`.237`, `Ubuntu 26.04.1 LTS`, kernel `7.0.0-44-generic`, `containerd://2.2.2`.

### Ảnh 12.2 — Workload của AIMS trên ba worker

```bash
kubectl -n production get deploy,statefulset,rollout
kubectl -n production get cluster.postgresql.cnpg.io,kafka
kubectl -n production get pods -o custom-columns=NODE:.spec.nodeName --no-headers | sort | uniq -c
```

Thấy: mỗi workload một dòng, đều đủ pod (frontend 2/2, waypoint 3/3, 10 Rollout 4/4, các StatefulSet 2/2–3/3, PostgreSQL `Cluster in healthy state`, Kafka `True`); số pod trên `worker1`, `worker2`, `worker3`.

### Ảnh 13.1 — NFS của Pulse

```bash
ls /mnt/sentinel-pulse-archive
findmnt -T /mnt/sentinel-pulse-archive
```

Thấy: nguồn `10.1.16.233:/sentinel-pulse`, kiểu `nfs4`; các thư mục lượt chạy và fit.

### Ảnh 13.3 — TracingPolicy của Tetragon cho RCA

```bash
kubectl -n production get tracingpolicynamespaced
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra tracingpolicy list
```

Thấy: `sentinel-rca-runtime-v1`, `sentinel-rca-fork-v1`, `sentinel-rca-flow-v1`, `sentinel-pulse-exec-provenance` có `STATE` `enabled`, `MODE` `monitor_only`.

### Ảnh 13.6 — Kiểm lượt thu normal trên cụm mới

```bash
cd ~/eBPF-project/validation-evidence/results-20261207/newcluster-capture-1206
jq '.Q1_coverage.all_pass' capture-checks.json
jq '.Q3_regimes.hours' capture-checks.json
jq '.Q4_routine | {attempted, succeeded}' capture-checks.json
```

Thấy: Q1 `true`; số giờ của 6 chế độ tải so với kế hoạch; 142 lệnh vận hành, 127 thành công.

### Ảnh 13.7 — Fit trên cụm mới

Chụp ngay (đang chạy), chụp lại khi fit xong.

```bash
systemctl status pulse-fit-newcluster-1207 --no-pager
tail -n 12 /var/tmp/pulse-fit-newcluster-1207.log
ls /mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/
```

Thấy: khi đang chạy, unit `active (running)` và log có `start`, `end ... rc=0`; khi xong, mọi bước `rc=0` và thư mục có `token`, `session-pooled`, `session-prog`, `SESSION-S1a-A6.json`.

### Ảnh 13.8 — Ngưỡng của 21 workload model trong hệ thống cuối

```bash
cd /mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128
jq -r 'to_entries[] | [.key, .value.threshold] | @tsv' token/MODELS.json | column -t
jq . a6-scale.json
```

Thấy: 21 workload, mỗi cái một ngưỡng (14,27–23,13); hệ số noisy-workload threshold: 9 workload ồn dưới 1 (0,71–0,96), các workload khác 1.

### Ảnh 13.9 — Cấu hình đã khoá của lượt cuối

```bash
cd ~/eBPF-project/validation-evidence/results-20261201/pulse-live-diurnal-final-1128
jq '{run_id, seconds, source_commit, model_hash}' CONFIG.json
```

Thấy: lượt `pulse-live-diurnal-final-1128`, 180000 s (50 giờ), commit `da78519…`, mã băm của mô hình.

### Ảnh 13.22 — Một trial: từ sự kiện kernel tới cảnh báo

```bash
cd /mnt/sentinel-pulse-archive/pulse-live-diurnal-final-1128
jq '{kernel_event_at, pod_name, binary}' pulse-development-matrix/trials/0001/KERNEL_EVENT.json
zcat workers/k8s-worker1.local/segments/s00004/decisions.jsonl.gz | grep 24b7eeee | \
  jq -c 'select(.candidate_alert_preview and .window_end > 1795867192.77) | {window_end, token_score, token_threshold}' | head -n 3
cd ~/eBPF-project/validation-evidence/results-20261201/pulse-live-diurnal-final-1128
zcat alert-delivery.json.gz | jq '.trials[0] | {push: .push_kernel_to_recipient_seconds, pull_5s: ."pull-fast_kernel_to_recipient_seconds", pull_30s: ."pull-default_kernel_to_recipient_seconds"}'
```

Thấy: sự kiện kernel `1795867192.77`; cửa sổ báo đầu tiên đóng lúc `1795867193.118`, tức 0,35 s sau, điểm 41,9 so với ngưỡng 17,09; Alertmanager nhận sau 0,53 s theo đường đẩy (`push`), so với 5,9 s và 64,8 s theo hai đường kéo.

### Ảnh 13.23 — Kết quả theo kỳ vọng đăng ký (H0)

Ảnh 13.23–13.27 chạy trong cùng một terminal, sau lệnh `cd` này:

```bash
cd ~/eBPF-project/validation-evidence/results-20261201/pulse-live-diurnal-final-1128
```

```bash
jq -c '.arms.system.primary | {attack: (.attack | {hits, n}), control: (.control | {hits, n}), precision: (.precision | {hits, n}), p95_s: (.latency_p95 * 100 | round / 100)}' pulse-live-final.json
jq -r '.arms.system.expectations | to_entries[] | "\(.key)  \(.value)"' pulse-live-final.json
```

Thấy: `"attack":{"hits":311,"n":311}`, `"control":{"hits":0,"n":311}`, `"precision":{"hits":311,"n":311}`, `"p95_s":0.48`; năm dòng kỳ vọng đều `true`.

### Ảnh 13.24 — Recall theo tốc độ tấn công

```bash
jq -r '.arms.system.recall_by_rate | to_entries | sort_by(.key | tonumber)[] | "\(.key)/s  \(.value.hits)/\(.value.n)"' pulse-live-final.json
```

Thấy: 7 dòng từ `0.1/s  105/105` tới `24/s  104/104`; ở mọi tốc độ, số bắt được bằng số trial.

### Ảnh 13.25 — Độ trễ tới Alertmanager theo đường

```bash
zcat alert-delivery.json.gz | jq -r '.summary | {push, "pull-fast", "pull-default"} | to_entries[] | "\(.key)  p50 \(.value.p50 * 100 | round / 100) s  p95 \(.value.p95 * 100 | round / 100) s"'
```

Thấy: `push  p50 0.49 s  p95 0.75 s`, `pull-fast  p50 5.56 s  p95 7.85 s`, `pull-default  p50 59.54 s  p95 67.92 s`.

### Ảnh 13.26 — Gánh cảnh báo trên đuôi normal

```bash
jq -c '.arms.system.burden | {episodes, replica_hours: (.replica_hours * 10 | round / 10), per_replica_hour: (.value * 100 | round / 100)}' pulse-live-final.json
```

Thấy: `{"episodes":297,"replica_hours":850.2,"per_replica_hour":0.35}`.

### Ảnh 13.27 — RCA: thứ hạng binary tấn công

```bash
zcat ../rca-rank/rca-rank-pulse-live-diurnal-final-1128.json.gz | jq -c '.top1 | {cases, top1, share: (.share * 1000 | round / 1000)}'
zcat ../rca-rank/rca-rank-pulse-live-diurnal-final-1128.json.gz | jq '.rows[0]'
```

Thấy: `{"cases":846,"top1":550,"share":0.65}`; case của trial 0001: `rank` 1, binary `/tmp/sentinel-runtime-attack-blind`, lý do `novel_binary` và `started_in_window`, 11 nghi phạm.

### Ảnh 13.28 — Mọi con số khớp biên nhận

```bash
python3 scripts/audit/headline_numbers.py --markdown /tmp/audit.md
```

Thấy: `227/227 claims match their receipts`.

### Mật khẩu Argo CD cho ảnh 11.13 (không chụp)

```bash
kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d; echo
```

## 2. Trên `worker1` (`ssh dat@10.1.16.235`)

### Ảnh 11.1 — Ubuntu 26.04 và kernel 7.0

```bash
cat /etc/os-release
uname -r
hostname
```

Thấy: `Ubuntu 26.04.1`, `7.0.0-44-generic`, `worker1`.

### Ảnh 13.2 — Resolver trên worker

```bash
systemctl status sentinel-pulse-resolver --no-pager
sudo wc -l /run/sentinel-pulse/allowed-cgroups
```

Thấy: unit `active (running)`; số container production trên node mà probe được phép theo dõi.

### Ảnh 13.4 — Proof token của probe trên kernel 7.0

```bash
uname -r
jq '.valid, .checks' /home/dat/pulse-tokens-prog-efdf8c9/proof/RESULTS.json
```

Thấy: kernel `7.0.0-44-generic`; `true`; mọi kiểm tra `true`, gồm `one_token_per_syscall`, đường seccomp và 5 token mẫu.

### Ảnh 13.5 — Proof dòng dõi exec

```bash
jq '.valid, .checks' /home/dat/pulse-tokens-prog-efdf8c9/lineage-proof/RESULTS.json
```

Thấy: `true`; 12 kiểm tra dòng dõi đều `true`.

## 3. Trình duyệt (qua VPN)

### Ảnh 11.13 — Argo CD đồng bộ AIMS

Mở `http://10.1.16.234:30081`, user `admin`, mật khẩu lấy ở cuối mục 1. Chụp ứng dụng `aims-production`.

Thấy: `Synced`, `Healthy`, cây tài nguyên của AIMS.

### Ảnh 12.3 — Trang web AIMS

Mở `http://10.1.16.234:30573/`, chụp trang chủ.

Thấy: cửa hàng AIMS với danh sách sản phẩm.

## 4. Trên host (máy có repo và `uv`)

### Ảnh 13.29 — Test của code

Khoảng 4 phút.

```bash
cd ~/Downloads/eBPF-project
uv run --with pytest --with numpy --with scikit-learn --with scipy python -m pytest -q tests
```

Thấy: `375 passed, 7 skipped`.

## 5. Lượt demo (sau khi fit `pulse-fit-newcluster-1207` xong)

Lượt rehearsal 1 giờ, chỉ để chụp ảnh 13.10–13.21; không phải lượt đo, không đưa số vào kết quả. Trong lúc chạy không làm việc nặng nào khác.

### Kiểm fit đã xong (trên master)

```bash
tail -n 12 /var/tmp/pulse-fit-newcluster-1207.log
ls /mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/SESSION-S1a-A6.json
```

Mọi bước `rc=0` và có `SESSION-S1a-A6.json` thì chạy tiếp. Chụp lại ảnh 13.7 lúc này.

### Ảnh 13.10 — Khởi động lượt (trên master)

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

Thấy: các bước `plan`, `workers`, `rca`, `bridge`, `master` chạy xong, không lỗi. Trial đầu bắt đầu khoảng 4 phút sau.

### Mở giao diện (từ máy cá nhân)

Terminal riêng trên máy cá nhân:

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

Địa chỉ:
- Grafana `http://localhost:3000` (user `admin`), dashboard **Sentinel Pulse – operational alerts and RCA**, khoảng thời gian `Last 1 hour`;
- Alertmanager `http://localhost:9093`;
- Prometheus `http://localhost:9090`;
- trang case RCA `http://10.1.16.234:9478/cases`.

### Ảnh 13.11 — Worker đang chạy (trên `worker1`)

```bash
export RUN=pulse-demo-newcluster-<ngày>
systemctl status pulse-matched-worker-$RUN --no-pager
jq . /mnt/sentinel-pulse-archive/$RUN/workers/worker1/STATUS.json
```

Thấy: unit `active (running)`; số giây đã chạy và số frame tăng dần.

### Ảnh 13.12 — Chương trình eBPF đã nạp trong kernel (trên `worker1`)

```bash
sudo bpftool prog show | grep -A3 pulse_
```

Thấy: `pulse_sys_enter` (raw tracepoint `sys_enter`) và `pulse_seccomp_s…` (fexit `__seccomp_filter`).

### Ảnh 13.13 — Decision báo trên worker (trên worker có trial, ngay sau trial)

```bash
export RUN=pulse-demo-newcluster-<ngày>
sudo tail -q -n 2000 /var/lib/sentinel-pulse-live/$RUN/segments/*/decisions.jsonl | \
  jq -c 'select(.candidate_alert_preview) | {workload_key, window_end, token_score, token_threshold}' | tail -n 5
```

Thấy: các cửa sổ 0,5 s vượt ngưỡng (`token_score` > `token_threshold`) của workload đang có trial.

### Ảnh 13.14 — Dashboard Grafana, phần đầu (sau trial đầu)

Chụp hàng ô trên cùng: `Alerting now`, `Episodes`, `Immediate`, `p95 push`, `Streams up`, `RCA cases`.

Thấy: `Streams up` 3; `p95 push` dưới 2 s; có đợt cảnh báo và case RCA.

### Ảnh 13.15 — Độ trễ đường đẩy và đường kéo trên Grafana (cuối lượt)

Chụp panel `Preview → webhook latency by path`.

Thấy: `push` thấp hơn nhiều so với `pull-fast` và `pull-default`.

### Ảnh 13.16 — Bảng case RCA trên Grafana

Chụp panel `Recent RCA cases`.

Thấy: thời điểm, workload, node, binary nghi ngờ hàng đầu, lý do, số đích mạng; `Evidence` là `complete`.

### Ảnh 13.17 — Cảnh báo trong Alertmanager (trong lúc trial chạy)

Mở `http://localhost:9093`.

Thấy: `SentinelPulseAnomaly` và `SentinelPulseTriage`, nhãn `workload`, `node`, `container`, `episode`, `severity`, `rca_class`.

### Ảnh 13.18 — Trang case RCA

Bấm `open case` ở bảng của ảnh 13.16, hoặc mở `http://10.1.16.234:9478/cases` rồi chọn case của một trial tấn công.

Thấy: cây process từ 30 s trước tới 5 s sau cảnh báo, danh sách nghi ngờ theo thứ hạng, kết nối mạng.

### Ảnh 13.19 — Cây bằng chứng RCA cỡ lớn

Bấm `open tree` ở bảng của ảnh 13.16.

Thấy: binary của trial đứng hạng 1.

### Ảnh 13.20 — Sự kiện Tetragon của trial (trên master, trong lúc trial chạy)

```bash
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra getevents -o compact --namespace production | head -n 30
```

Thấy: sự kiện `process`, `exit` và kprobe của pod có trial.

### Ảnh 13.21 — Cảnh báo đường kéo trong Prometheus

Mở `http://localhost:9090/alerts`.

Thấy: `SentinelPulseAnomalyPull` của cùng trial, đến chậm hơn đường đẩy.

### Dừng lượt demo (trên master, sau khi chụp xong)

```bash
export RUN=pulse-demo-newcluster-<ngày>
systemctl list-units --all --plain --no-legend "*$RUN*"
sudo systemctl stop $(systemctl list-units --all --plain --no-legend "*$RUN*" | awk '{print $1}')
```

Worker trên ba node tự dừng sau `SECONDS_TOTAL`.
