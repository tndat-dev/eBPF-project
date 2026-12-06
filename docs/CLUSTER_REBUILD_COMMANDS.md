# Các lệnh đã chạy khi dựng cụm mới (05–06/12/2026)

Trích từ log của phiên đã dựng cụm (phiên Codex trên máy host, 05/12 13:43–18:41 UTC, tức 20:43 ngày 05/12 đến 01:41 ngày 06/12 giờ Việt Nam;
626 lần gọi công cụ). Ở đây chỉ giữ các lệnh **làm thay đổi** cụm, ở dạng chạy trực tiếp trên node, nhóm theo hạng mục; thứ tự
thời gian thật ở [bảng cuối](#thứ-tự-thời-gian-trong-log). Mọi lệnh và kết quả dưới đây đã đối chiếu với lệnh và output trong log. Trong log, phần lớn lệnh được gửi qua SSH bằng một script Python
(paramiko) và `sudo -S`; mật khẩu, token join và giá trị secret không ghi lại ở đây. Các lệnh chỉ đọc (kiểm tra trạng thái, `get`,
`logs`) và các lần thử lỗi đã bỏ, chỉ ghi lại bài học khi lần thử lỗi dẫn tới thay đổi cấu hình. Kết quả cuối: [CLUSTER_REBUILD_REPORT.md](../CLUSTER_REBUILD_REPORT.md).

Không có trong log: tạo VM trong vCenter và cài Ubuntu 24.04 ban đầu (chủ đồ án làm tay).

| Node | IP |
|---|---|
| `master` | 10.1.16.234 |
| `worker1` | 10.1.16.235 |
| `worker2` | 10.1.16.236 |
| `worker3` | 10.1.16.237 |
| NFS | 10.1.16.233 (không đổi cấu hình export; chỉ đọc `exportfs -v`) |

## 1. Nâng Ubuntu lên 26.04 (mọi node k8s)

```bash
# trên node bị hỏi chỗ cài grub (worker1, worker3, master): khai trước ổ EFI để bản nâng cấp không dừng hỏi
printf "grub-efi-amd64 grub-efi/install_devices multiselect /dev/disk/by-id/<ổ>-part1\n" | sudo debconf-set-selections
# chạy nâng cấp không tương tác dưới systemd (mỗi node một tên unit, ví dụ ubuntu-release-upgrade-26-w3, -master), rồi khởi động lại khi xong
sudo systemd-run --no-block --unit=ubuntu-release-upgrade-26 --property=Type=oneshot \
  /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/do-release-upgrade -m server -f DistUpgradeViewNonInteractive
sudo systemctl reboot
```

Trước nâng cấp các node chạy Ubuntu 24.04 (master 24.04.2, lên 24.04.5 sau `apt upgrade`). Lặp lại tới khi `/etc/os-release` ra
Ubuntu 26.04.1 (kernel `7.0.0-44-generic`). Đổi hostname chỉ có một lần trong log, ở `.237` (đang tên `worker2`):

```bash
sudo hostnamectl set-hostname worker3
sudo sed -i "s/worker2/worker3/g" /etc/hosts     # sửa dòng 127.0.1.1 theo tên mới
```

## 2. Chuẩn bị node cho Kubernetes 1.37 (cả 4 node)

```bash
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl gpg containerd open-iscsi nfs-common conntrack socat ethtool iptables ebtables ipset
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://pkgs.k8s.io/core:/stable:/v1.37/deb/Release.key | gpg --dearmor --yes -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
chmod 0644 /etc/apt/keyrings/kubernetes-apt-keyring.gpg
echo 'deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v1.37/deb/ /' > /etc/apt/sources.list.d/kubernetes.list
apt-get update -qq
KVER=$(apt-cache madison kubeadm | awk 'NR==1 {print $3}')
apt-get install -y -qq kubelet="$KVER" kubeadm="$KVER" kubectl="$KVER"
apt-mark hold kubelet kubeadm kubectl
install -d -m 0755 /etc/containerd
containerd config default > /etc/containerd/config.toml
sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
modprobe overlay; modprobe br_netfilter
printf '%s\n' overlay br_netfilter > /etc/modules-load.d/k8s.conf
cat > /etc/sysctl.d/99-kubernetes-cri.conf <<'EOF'
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward = 1
EOF
sysctl --system >/dev/null
swapoff -a
sed -ri '/\sswap\s/s/^#?/#/' /etc/fstab
systemctl enable --now containerd
systemctl enable --now iscsid || systemctl enable --now iscsid.socket || true
systemctl enable kubelet
```

(Lần đầu chạy với repo v1.36 trước khi nâng Ubuntu; bản cuối là v1.37 như trên.)

Bộ cài Ubuntu chỉ cấp khoảng một nửa volume group cho `/` (worker: 48 GB trên đĩa 100 GB; master: 98 GB trên đĩa 250 GB).
Ngày 07/12/2026 đã tăng `/` lên toàn bộ phần trống, chạy được khi máy đang chạy (worker 96 GB, master 243 GB):

```bash
vgs --units g -o vg_name,vg_free                       # còn trống: worker 48,47 GB, master 146,95 GB
lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv      # -r: resize2fs luôn
df -h /
```

## 3. Control-plane và join worker

Trên master:

```bash
kubeadm init --kubernetes-version=v1.37.3 --apiserver-advertise-address=10.1.16.234 \
  --pod-network-cidr=10.244.0.0/16 --cri-socket=unix:///run/containerd/containerd.sock --node-name=master
install -d -m 0700 /root/.kube && cp -f /etc/kubernetes/admin.conf /root/.kube/config
# xoá token bootstrap mặc định, tạo token 30 phút để join
for id in $(kubeadm token list | awk 'NR>1 {print $1}'); do kubeadm token delete "$id"; done
kubeadm token create --ttl 30m --print-join-command
```

Trên mỗi worker: chạy lệnh `kubeadm join …` vừa in ra, thêm `--cri-socket unix:///run/containerd/containerd.sock`.

Mọi lệnh `kubectl`/`helm` dưới đây chạy trên master với `export KUBECONFIG=/etc/kubernetes/admin.conf`.

## 4. Cilium 1.20.5

```bash
helm repo add cilium https://helm.cilium.io/ --force-update && helm repo update cilium
helm upgrade --install cilium cilium/cilium --version 1.20.5 --namespace kube-system \
  --set ipam.mode=kubernetes --set kubeProxyReplacement=false \
  --set k8sServiceHost=10.1.16.234 --set k8sServicePort=6443 \
  --set operator.replicas=1 --set hubble.relay.enabled=true --set hubble.ui.enabled=true \
  --wait --timeout 15m
# hubble-relay cần TLS phía server
helm upgrade cilium cilium/cilium --version 1.20.5 -n kube-system --reuse-values \
  --set hubble.relay.tls.server.enabled=true --set hubble.relay.tls.server.mtls=false --wait --timeout 10m
```

Sau khi cài Istio CNI (mục 7) thêm `--set cni.exclusive=false` để Cilium không ghi đè cấu hình CNI của Istio:

```bash
helm upgrade cilium cilium/cilium --version 1.20.5 -n kube-system --reuse-values --set cni.exclusive=false --wait --timeout 10m
```

Kiểm mạng giữa node: một pod busybox `httpd` trên worker2, một pod `wget` qua Service từ worker1 (namespace `net-smoke`, xoá sau khi đạt).

## 5. Lưu trữ: NFS CSI và StorageClass `nfs-aims`

Trên NFS `.233`: thư mục `/srv/nfs/aims` cho dữ liệu AIMS (không đụng thư mục dữ liệu cũ):

```bash
test -d /srv/nfs/aims || mkdir /srv/nfs/aims; chmod 0777 /srv/nfs/aims
```

Trên master:

```bash
helm repo add nfs-csi https://kubernetes-csi.github.io/csi-driver-nfs --force-update && helm repo update nfs-csi
helm upgrade --install csi-driver-nfs nfs-csi/csi-driver-nfs --version 4.13.6 -n kube-system --set controller.replicas=1 --wait --timeout 8m
cat <<'EOF' | kubectl apply -f -
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: nfs-aims
provisioner: nfs.csi.k8s.io
parameters:
  server: 10.1.16.233
  share: /
  subDir: "aims/${pvc.metadata.namespace}/${pvc.metadata.name}"
  mountPermissions: "0777"
reclaimPolicy: Retain
volumeBindingMode: Immediate
allowVolumeExpansion: true
mountOptions:
  - nfsvers=4.1
EOF
# kubelet không đổi được group trên export có root_squash ("applyFSGroup failed"), Postgres của CNPG không mount được ổ
kubectl patch csidriver nfs.csi.k8s.io --type=merge -p '{"spec":{"fsGroupPolicy":"None"}}'
```

Bài học: `share: /srv/nfs/aims` rồi `share: /srv/nfs` đều lỗi mount ("reason given by server: No such file or directory") vì export `/srv/nfs` của `.233` khai `fsid=0`,
nên với NFSv4.1 phải mount gốc `:/`. `share` là `/` và dữ liệu nằm ở `/srv/nfs/aims/<namespace>/<pvc>`. Không sửa export, không nới `root_squash`. Kiểm bằng một PVC thử (`nfs-smoke`), xoá sau khi đạt; một PV mồ côi của lần thử
được gỡ finalizer rồi xoá.

## 6. Operator và CRD

```bash
helm repo add cnpg https://cloudnative-pg.github.io/charts
helm repo add redis-operator https://ot-container-kit.github.io/helm-charts/
helm repo add argo https://argoproj.github.io/argo-helm
helm repo add minio https://operator.min.io/
helm repo update
helm upgrade --install cnpg cnpg/cloudnative-pg -n cnpg-system --create-namespace --wait --timeout 5m
helm upgrade --install redis-operator redis-operator/redis-operator -n redis-operator --create-namespace --wait --timeout 5m
helm upgrade --install argo-rollouts argo/argo-rollouts -n argo-rollouts --create-namespace --wait --timeout 5m
helm upgrade --install minio-operator minio/operator -n minio-operator --create-namespace --wait --timeout 5m
helm upgrade --install strimzi-operator oci://quay.io/strimzi-helm/strimzi-kafka-operator --version 0.51.0 \
  -n strimzi-system --create-namespace --wait --timeout 5m
helm upgrade strimzi-operator oci://quay.io/strimzi-helm/strimzi-kafka-operator --version 0.51.0 -n strimzi-system \
  --reuse-values --set watchAnyNamespace=true --wait --timeout 5m          # để operator thấy Kafka trong production
helm upgrade --install cert-manager oci://quay.io/jetstack/charts/cert-manager --version v1.21.3 \
  -n cert-manager --create-namespace --set crds.enabled=true --wait --timeout 5m
curl -fsSL -o /tmp/rabbitmq-cluster-operator-latest.yaml https://github.com/rabbitmq/cluster-operator/releases/latest/download/cluster-operator.yml
kubectl apply --server-side -f /tmp/rabbitmq-cluster-operator-latest.yaml
curl -fsSL -o /tmp/rabbitmq-topology-operator.yaml \
  https://github.com/rabbitmq/messaging-topology-operator/releases/latest/download/messaging-topology-operator-with-certmanager.yaml
kubectl apply --server-side -f /tmp/rabbitmq-topology-operator.yaml
```

Các chart không ghim `--version` (cnpg, redis-operator, argo-rollouts, minio) lấy bản mới nhất lúc cài; phiên bản thực tế ghi trong
báo cáo dựng lại. Hai manifest RabbitMQ lấy `latest`.

## 7. Gateway API và Istio ambient 1.32.0

```bash
curl -fsSL -o /tmp/gateway-api-standard.yaml https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
kubectl apply --server-side -f /tmp/gateway-api-standard.yaml
helm repo add istio https://blob.istio.io/istio-release/charts && helm repo update istio
helm upgrade --install istio-base istio/base --version 1.32.0 -n istio-system --create-namespace --set defaultRevision=default --wait --timeout 5m
helm upgrade --install istiod istio/istiod --version 1.32.0 -n istio-system --set profile=ambient --wait --timeout 5m
helm upgrade --install istio-cni istio/cni --version 1.32.0 -n kube-system --set profile=ambient --wait --timeout 5m
helm upgrade --install ztunnel istio/ztunnel --version 1.32.0 -n istio-system --wait --timeout 5m
kubectl create namespace istio-ingress --dry-run=client -o yaml | kubectl apply -f -
```

`istio-cni` lần đầu ghi `failed` vì hết thời gian chờ trước khi DaemonSet lên; chạy lại đúng lệnh trên với `--timeout 180s` sau khi
DaemonSet đủ 4/4 thì release về `deployed`.

## 8. AIMS: namespace, secret, dữ liệu

Manifest lấy từ repo AIMS (`/home/tndat/An-Internet-Media-Store/Programming/k8s`, đọc, không sửa).

```bash
kubectl apply -f platform/00-namespace.yaml
```

Secret khôi phục có chọn lọc từ `/home/tndat/lab-backup-20261204/k8s-master-234/cluster-export.tgz`
(`lab-export-1204/cluster/secrets/secrets.yaml`), chỉ các secret của `production`: `ghcr-pull`, `aims-runtime`,
`aims-rabbitmq-app-credentials`, `aims-redis-auth`, `aims-minio-env`, bỏ metadata cũ (uid, resourceVersion…), ghi ra file tạm quyền
0600 trên master, `kubectl apply -f` rồi xoá file. Không khôi phục secret của Vault, etcd hay PKI cũ.

```bash
kubectl label secret aims-rabbitmq-app-credentials -n production rabbitmq.com/topology-operator=true --overwrite
```

Dữ liệu và messaging: `platform/10-data-messaging.yaml` sau khi đổi mọi `storageClassName: longhorn` thành `nfs-aims` (đổi trên bản tạm,
không sửa repo):

```bash
kubectl apply --server-side --force-conflicts -f /tmp/aims-data-nfs.yaml
```

Database `aims`: lấy riêng phần `\connect aims` trong `aims-postgres-cnpg-pg_dumpall.sql.gz` (kiểm có đúng 46 `CREATE TABLE`), nạp vào
primary của CNPG; `DATABASE_URL` và mật khẩu Postgres trong `aims-runtime` được viết lại bằng mật khẩu của secret `aims-postgres-cnpg-app`
mới:

```bash
kubectl exec -i -n production aims-postgres-cnpg-1 -- psql -v ON_ERROR_STOP=1 -U postgres -d postgres < /tmp/aims-db.sql
kubectl exec -n production aims-postgres-cnpg-1 -- psql -U postgres -d aims -Atqc \
  "select count(*) from pg_tables where schemaname not in ('pg_catalog','information_schema')"     # 46
```

Kafka trong ambient: Kafka dùng TLS riêng, nên broker và Entity Operator ra khỏi mesh:

```bash
kubectl patch kafkanodepool -n production dual-role --type=merge \
  -p '{"spec":{"template":{"pod":{"metadata":{"labels":{"istio.io/dataplane-mode":"none"}}}}}}'
kubectl patch kafka -n production aims-kafka --type=merge \
  -p '{"spec":{"entityOperator":{"template":{"pod":{"metadata":{"labels":{"istio.io/dataplane-mode":"none"}}}}}}}'
kubectl rollout restart deployment -n production aims-kafka-entity-operator
```

Topic mà security-telemetry thực sự đọc (manifest nền chỉ tạo `aims-security-telemetry`):

```bash
cat <<'EOF' | kubectl apply -f -
apiVersion: kafka.strimzi.io/v1
kind: KafkaTopic
metadata:
  name: aims.security.telemetry.v1
  namespace: production
  labels:
    strimzi.io/cluster: aims-kafka
spec:
  topicName: aims.security.telemetry.v1
  partitions: 3
  replicas: 3
  config:
    min.insync.replicas: 2
    cleanup.policy: delete
    retention.ms: 604800000
EOF
```

## 9. AIMS: nền production và Helm chart

```bash
kubectl apply --server-side --force-conflicts -f platform/00-namespace.yaml
kubectl apply --server-side --force-conflicts -f platform/00-foundation.yaml
# chart đóng gói từ Programming/k8s/aims-chart (không sửa)
helm upgrade --install aims ./aims-chart -n production \
  --set workloadKind=Deployment --set autoscaling.enabled=false --set analysis.enabled=false --wait=false
# sau khi có Metrics Server: bật HPA
helm upgrade aims ./aims-chart -n production \
  --set workloadKind=Deployment --set autoscaling.enabled=true --set analysis.enabled=false --wait=false
```

`workloadKind=Deployment`: chưa dùng canary `Rollout`; `analysis.enabled=false`: chưa có truy vấn SLO đáng tin để làm cổng.
Pod microservice kẹt `Pending` hoặc khởi động trước Kafka được xoá cho tạo lại (`kubectl delete pod -n production …`).

## 10. Metrics Server và giám sát

```bash
kubectl apply -f https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.8.1/components.yaml
# certificate của kubelet không có IP SAN: nhượng bộ lab, cần thay bằng serving certificate hợp lệ
kubectl patch deployment metrics-server -n kube-system --type=json \
  -p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--kubelet-insecure-tls"}]'
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts && helm repo update prometheus-community
helm upgrade --install monitoring prometheus-community/kube-prometheus-stack --version 94.5.0 -n monitoring --create-namespace \
  --set prometheus.prometheusSpec.retention=24h --set prometheus.prometheusSpec.retentionSize=8GB \
  --set prometheus.prometheusSpec.resources.requests.cpu=200m --set prometheus.prometheusSpec.resources.requests.memory=512Mi \
  --set prometheus.prometheusSpec.resources.limits.cpu=1 --set prometheus.prometheusSpec.resources.limits.memory=2Gi \
  --set grafana.persistence.enabled=false --wait=false
```

Khác cụm cũ: Prometheus chỉ giữ 24 giờ (8 GB), Grafana không có ổ lưu, không đặt NodePort 32090/32300 như trước.

## Sau bước dựng cụm

Các công nghệ còn lại (Tetragon, Falco, Vault/External Secrets, Keycloak, Kyverno, Gatekeeper, Argo CD, Velero, Loki, Tempo, OpenSearch)
và MinIO (image Chainguard) đã khôi phục ngày 06/12 bằng các script trong `testbed/cluster-restore/`
([PROJECT_DETAIL.docx](PROJECT_DETAIL.docx) Phần II mục 12.2–12.3). Việc riêng cho Pulse: Phần II mục 13.

## Thứ tự thời gian trong log

Giờ UTC ngày 05/12 (giờ Việt Nam cộng 7). Mỗi dòng là lần chạy thành công cuối cùng của bước đó.

| Giờ | Bước | Mục |
|---|---|---|
| 13:43–13:51 | Kiểm node (Ubuntu 24.04.2), thử repo Kubernetes v1.36 | 2 |
| 13:53–15:20 | Nâng Ubuntu 26.04.1 từng node, khai grub cho worker1, worker3, master; đổi hostname `.237` (14:59) | 1 |
| 15:17–15:24 | Chuẩn bị node với repo v1.37 (cả 4 node) | 2 |
| 15:29–15:30 | `kubeadm init`, token 30 phút, 3 worker join | 3 |
| 15:31–15:40 | Cilium 1.20.5, TLS cho hubble-relay, thử mạng `net-smoke` | 4 |
| 15:45–15:55 | `/srv/nfs/aims` trên `.233`, NFS CSI 4.13.6, `nfs-aims` (sau hai lần mount lỗi), gỡ PV mồ côi | 5 |
| 17:00 | Khôi phục 5 secret của `production` | 8 |
| 17:01–17:05 | cnpg, redis-operator, argo-rollouts, minio-operator, Strimzi 0.51.0, cert-manager 1.21.3 | 6 |
| 17:06–17:08 | Gateway API v1.6.1, Istio base/istiod/cni/ztunnel 1.32.0 | 7 |
| 17:07–17:09 | RabbitMQ operator, nhãn secret RabbitMQ, `10-data-messaging.yaml` trên `nfs-aims` | 6, 8 |
| 17:11 | `fsGroupPolicy: None`, xoá pod Postgres cho tạo lại | 5 |
| 17:12–17:15 | Cilium `cni.exclusive=false` | 4 |
| 17:17 | Strimzi `watchAnyNamespace=true` | 6 |
| 17:20–17:21 | Viết lại `DATABASE_URL`, nạp database `aims` (`restore-ok`, 46 bảng) | 8 |
| 17:27 | Kafka node pool ra khỏi ambient | 8 |
| 17:28 | Namespace `istio-ingress`, Helm AIMS (HPA tắt) | 7, 9 |
| 17:29–17:32 | kube-prometheus-stack 94.5.0 (`deployed` 17:31), metrics-server v0.8.1 và `--kubelet-insecure-tls`, áp lại `00-namespace`/`00-foundation` | 9, 10 |
| 17:41 | Helm AIMS bật HPA | 9 |
| 17:45–17:50 | Entity Operator ra khỏi ambient, restart, xoá pod kẹt | 8, 9 |
| 17:53 | KafkaTopic `aims.security.telemetry.v1` | 8 |
| 17:55 | Chạy lại `istio-cni` với `--timeout 180s` (`Upgrade complete`) | 7 |
| 17:57–18:41 | Viết `CLUSTER_REBUILD_REPORT.md` | |
