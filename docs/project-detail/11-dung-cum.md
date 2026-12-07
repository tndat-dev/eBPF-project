## 11. Dựng cụm và cài nền tảng

### 11.0 Cách đọc

Mỗi bước gồm: việc cần làm và lý do (một câu), node chạy lệnh, các lệnh (mỗi dòng một lệnh), rồi lệnh kiểm tra và kết quả đúng. Dòng **Ảnh 11.n (cần chụp)** đánh dấu ảnh cần chụp ở đúng chỗ đó: chụp gì, lệnh nào, trên ảnh phải thấy gì.

1. **Dựng cụm** (11.1): Ubuntu, Kubernetes, Cilium, NFS, operator, Istio, AIMS lần đầu.
2. **Cài nền tảng** (11.2): Tetragon, bí mật, log và trace, GitOps, chính sách của AIMS.
3. **Kiểm tra** (11.3).

Chạy Pulse trên cụm này ở mục 13.

| Node | Địa chỉ IP | Hostname |
|---|---|---|
| Master | 10.1.16.234 | `master` |
| Worker 1 | 10.1.16.235 | `worker1` |
| Worker 2 | 10.1.16.236 | `worker2` |
| Worker 3 | 10.1.16.237 | `worker3` |
| NFS | 10.1.16.233 | (máy lưu trữ, không thuộc cụm) |

### 11.1 Dựng cụm (05–06/12/2026)

Tạo 4 VM trong vCenter và cài Ubuntu 24.04 làm tay (master đĩa 250 GB, mỗi worker đĩa 100 GB). Bước 1 và 2 chạy trên **tất cả 4 node**.

#### Bước 1. Nâng Ubuntu lên 26.04 và đặt hostname

Cập nhật bản 24.04 hiện có rồi khởi động lại:

```bash
sudo apt update
sudo apt upgrade -y
sudo reboot
```

Nâng lên Ubuntu 26.04 (khi được hỏi chỗ cài GRUB, chọn phân vùng EFI của ổ hệ thống), xong thì khởi động lại:

```bash
sudo do-release-upgrade
sudo reboot
```

Đặt hostname, mỗi node một lệnh:

```bash
sudo hostnamectl set-hostname master       # trên 10.1.16.234
sudo hostnamectl set-hostname worker1      # trên 10.1.16.235
sudo hostnamectl set-hostname worker2      # trên 10.1.16.236
sudo hostnamectl set-hostname worker3      # trên 10.1.16.237
```

Sửa dòng `127.0.1.1` trong `/etc/hosts` theo tên mới (ví dụ `127.0.1.1 worker3`):

```bash
sudo nano /etc/hosts
```

Kiểm tra:

```bash
cat /etc/os-release        # Ubuntu 26.04.1
uname -r                   # 7.0.0-44-generic
hostname
```

**Ảnh 11.1 — Ubuntu 26.04 và kernel 7.0 trên một node** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: `Ubuntu 26.04.1`, kernel `7.0.0-44-generic`, hostname đúng tên node.

#### Bước 2. Chuẩn bị node cho Kubernetes 1.37

**Dùng toàn bộ ổ cho `/`.** Bộ cài Ubuntu chỉ cấp cho `/` một nửa volume group; nới phần còn lại:

```bash
sudo vgs
sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
df -h /
```

Kết quả: `/` của worker 96 GB, của master 243 GB.

**Cài gói cần thiết:**

```bash
sudo apt update
sudo apt install -y ca-certificates curl gpg containerd open-iscsi nfs-common conntrack socat ethtool iptables ebtables ipset
```

**Tắt swap.** Kubernetes yêu cầu tắt swap để scheduler tính đúng bộ nhớ:

```bash
sudo swapoff -a
sudo nano /etc/fstab
```

Comment dòng swap trong file `fstab`:

```text
#/swap.img none swap sw 0 0
```

**Nạp kernel module cần cho mạng của container:**

```bash
sudo tee /etc/modules-load.d/k8s.conf <<EOF
overlay
br_netfilter
EOF
sudo modprobe overlay
sudo modprobe br_netfilter
```

**Cấu hình tham số kernel:**

```bash
sudo tee /etc/sysctl.d/99-kubernetes-cri.conf <<EOF
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward = 1
EOF
sudo sysctl --system
```

**Cấu hình containerd dùng systemd cgroup:**

```bash
sudo mkdir -p /etc/containerd
containerd config default | sudo tee /etc/containerd/config.toml > /dev/null
sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
sudo systemctl restart containerd
sudo systemctl enable containerd
sudo systemctl enable --now iscsid
```

**Cài kubelet, kubeadm, kubectl** từ repo Kubernetes v1.37 (bản mới nhất lúc cài là 1.37.3):

```bash
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://pkgs.k8s.io/core:/stable:/v1.37/deb/Release.key | sudo gpg --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
echo "deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v1.37/deb/ /" | sudo tee /etc/apt/sources.list.d/kubernetes.list
sudo apt update
sudo apt install -y kubelet kubeadm kubectl
sudo apt-mark hold kubelet kubeadm kubectl
sudo systemctl enable kubelet
```

Kiểm tra:

```bash
kubeadm version            # v1.37.3
containerd --version       # 2.2.2
swapon --show              # không in gì: swap đã tắt
```

#### Bước 3. Khởi tạo cụm và thêm worker

**Trên master**, khởi tạo control-plane:

```bash
sudo kubeadm init \
  --kubernetes-version=v1.37.3 \
  --apiserver-advertise-address=10.1.16.234 \
  --pod-network-cidr=10.244.0.0/16 \
  --cri-socket=unix:///run/containerd/containerd.sock \
  --node-name=master
```

Cấu hình kubectl cho user `dat`:

```bash
mkdir -p $HOME/.kube
sudo cp /etc/kubernetes/admin.conf $HOME/.kube/config
sudo chown $(id -u):$(id -g) $HOME/.kube/config
```

Token join mặc định sống 24 giờ; xoá nó và tạo token chỉ sống 30 phút, đủ để join 3 worker:

```bash
sudo kubeadm token list
sudo kubeadm token delete <token>
sudo kubeadm token create --ttl 30m --print-join-command
```

**Trên mỗi worker**, chạy lệnh join vừa in ra, thêm `--cri-socket`:

```bash
sudo kubeadm join 10.1.16.234:6443 --token <token> \
  --discovery-token-ca-cert-hash sha256:<hash> \
  --cri-socket unix:///run/containerd/containerd.sock
```

Kiểm tra trên master: 4 node, trạng thái `NotReady` cho tới khi có Cilium (bước 4).

```bash
kubectl get nodes
```

#### Bước 4. Cilium 1.20.5 (mạng của pod)

Cilium là plugin mạng cho pod, dùng eBPF. Trên master, cài Helm rồi cài Cilium qua Helm:

```bash
sudo snap install helm --classic
helm repo add cilium https://helm.cilium.io/
helm repo update
helm install cilium cilium/cilium --version 1.20.5 --namespace kube-system \
  --set ipam.mode=kubernetes \
  --set kubeProxyReplacement=false \
  --set k8sServiceHost=10.1.16.234 \
  --set k8sServicePort=6443 \
  --set operator.replicas=1 \
  --set hubble.relay.enabled=true \
  --set hubble.ui.enabled=true \
  --set hubble.relay.tls.server.enabled=true \
  --set hubble.relay.tls.server.mtls=false \
  --set cni.exclusive=false \
  --wait --timeout 15m
```

`cni.exclusive=false` để Cilium không ghi đè cấu hình CNI của Istio (bước 7).

Kiểm tra: 4 node `Ready`, 4 pod `cilium` `Running`.

```bash
kubectl get nodes
kubectl -n kube-system get pods -l k8s-app=cilium
```

**Ảnh 11.2 — Bốn node Ready sau khi cài Cilium** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: 4 node `Ready`; 4 pod `cilium` `Running`.

#### Bước 5. Lưu trữ trên NFS (StorageClass `nfs-aims`)

**Trên máy NFS 10.1.16.233**, tạo thư mục cho dữ liệu của cụm (không đổi cấu hình export):

```bash
sudo mkdir -p /srv/nfs/aims
sudo chmod 0777 /srv/nfs/aims
```

**Trên master**, cài driver NFS CSI:

```bash
helm repo add nfs-csi https://kubernetes-csi.github.io/csi-driver-nfs
helm repo update
helm install csi-driver-nfs nfs-csi/csi-driver-nfs --version 4.13.6 -n kube-system --set controller.replicas=1 --wait --timeout 8m
```

Tạo file `nfs-aims.yaml`. Export `/srv/nfs` của máy NFS là gốc NFSv4 (`fsid=0`), nên `share` là `/` và dữ liệu nằm ở `/srv/nfs/aims/<namespace>/<pvc>`:

```yaml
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
```

Áp file, rồi tắt việc đổi group của ổ (export dùng `root_squash` nên kubelet không đổi được group):

```bash
kubectl apply -f nfs-aims.yaml
kubectl patch csidriver nfs.csi.k8s.io --type=merge -p '{"spec":{"fsGroupPolicy":"None"}}'
```

Kiểm tra: có StorageClass `nfs-aims`.

```bash
kubectl get storageclass
```

**Ảnh 11.3 — StorageClass trên NFS** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: `nfs-aims (default)`, provisioner `nfs.csi.k8s.io`, reclaim `Retain`.

#### Bước 6. Operator cho dữ liệu và chứng chỉ

Operator quản lý PostgreSQL (CloudNativePG), Redis, Kafka (Strimzi), MinIO, RabbitMQ, canary (Argo Rollouts) và chứng chỉ (cert-manager).

```bash
helm repo add cnpg https://cloudnative-pg.github.io/charts
helm repo add redis-operator https://ot-container-kit.github.io/helm-charts/
helm repo add argo https://argoproj.github.io/argo-helm
helm repo add minio https://operator.min.io/
helm repo update
helm install cnpg cnpg/cloudnative-pg -n cnpg-system --create-namespace --wait
helm install redis-operator redis-operator/redis-operator -n redis-operator --create-namespace --wait
helm install argo-rollouts argo/argo-rollouts -n argo-rollouts --create-namespace --wait
helm install minio-operator minio/operator -n minio-operator --create-namespace --wait
```

Strimzi phải thấy Kafka ở mọi namespace (Kafka nằm trong `production`):

```bash
helm install strimzi-operator oci://quay.io/strimzi-helm/strimzi-kafka-operator --version 0.51.0 \
  -n strimzi-system --create-namespace --set watchAnyNamespace=true --wait
helm install cert-manager oci://quay.io/jetstack/charts/cert-manager --version v1.21.3 \
  -n cert-manager --create-namespace --set crds.enabled=true --wait
```

RabbitMQ cluster operator và topology operator (bản mới nhất):

```bash
kubectl apply --server-side -f https://github.com/rabbitmq/cluster-operator/releases/latest/download/cluster-operator.yml
kubectl apply --server-side -f https://github.com/rabbitmq/messaging-topology-operator/releases/latest/download/messaging-topology-operator-with-certmanager.yaml
```

Kiểm tra: các release ở trạng thái `deployed`, pod operator `Running`.

```bash
helm list -A
kubectl get pods -A | grep -E 'operator|cnpg|cert-manager|rollouts'
```

**Ảnh 11.4 — Các operator đã cài** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: các release `deployed`; pod của CloudNativePG, Strimzi, RabbitMQ, Redis, MinIO, cert-manager và Argo Rollouts `Running`.

#### Bước 7. Gateway API và Istio ambient 1.32.0

Istio ambient mã hoá traffic giữa pod (mTLS) qua ztunnel trên mỗi node, không cần sidecar.

```bash
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
helm repo add istio https://blob.istio.io/istio-release/charts
helm repo update
helm install istio-base istio/base --version 1.32.0 -n istio-system --create-namespace --set defaultRevision=default --wait
helm install istiod istio/istiod --version 1.32.0 -n istio-system --set profile=ambient --wait
helm install istio-cni istio/cni --version 1.32.0 -n kube-system --set profile=ambient --wait
helm install ztunnel istio/ztunnel --version 1.32.0 -n istio-system --wait
kubectl create namespace istio-ingress
```

Kiểm tra: `istiod` `Running`, DaemonSet `ztunnel` và `istio-cni-node` đủ 4/4.

```bash
kubectl -n istio-system get pods
kubectl -n kube-system get ds istio-cni-node
```

**Ảnh 11.5 — Istio ambient** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: `istiod` `Running`; `ztunnel` và `istio-cni-node` đủ 4/4.

#### Bước 8. AIMS: namespace, secret, dữ liệu

Trên master, clone repo AIMS và tạo namespace:

```bash
git clone https://github.com/tndat-dev/An-Internet-Media-Store ~/An-Internet-Media-Store
cd ~/An-Internet-Media-Store/Programming/k8s
kubectl apply -f platform/00-namespace.yaml
```

**Secret của `production`.** Lấy từ bản sao lưu cụm cũ (`cluster-export.tgz`, file `secrets.yaml`) đúng 5 secret: `ghcr-pull`, `aims-runtime`, `aims-rabbitmq-app-credentials`, `aims-redis-auth`, `aims-minio-env`. Bỏ metadata cũ (`uid`, `resourceVersion`, `creationTimestamp`), ghi ra file tạm quyền 600 trên master, áp rồi xoá:

```bash
kubectl apply -f /tmp/production-secrets.yaml
rm /tmp/production-secrets.yaml
kubectl -n production label secret aims-rabbitmq-app-credentials rabbitmq.com/topology-operator=true
```

**PostgreSQL, Kafka, RabbitMQ, Redis.** Manifest gốc dùng ổ Longhorn; cụm mới dùng `nfs-aims`, nên đổi tên StorageClass trên một bản tạm rồi áp:

```bash
sed 's/storageClassName: longhorn/storageClassName: nfs-aims/' platform/10-data-messaging.yaml > /tmp/aims-data-nfs.yaml
kubectl apply --server-side --force-conflicts -f /tmp/aims-data-nfs.yaml
```

**Database `aims`.** Lấy phần của database `aims` (bắt đầu từ dòng `\connect aims`) trong bản dump `aims-postgres-cnpg-pg_dumpall.sql.gz` của cụm cũ, ghi ra `/tmp/aims-db.sql`, rồi nạp vào primary:

```bash
kubectl -n production exec -i aims-postgres-cnpg-1 -- psql -v ON_ERROR_STOP=1 -U postgres -d postgres < /tmp/aims-db.sql
```

Sửa `DATABASE_URL` và mật khẩu Postgres trong secret `aims-runtime` theo mật khẩu của secret `aims-postgres-cnpg-app` mà CloudNativePG vừa sinh.

Kiểm tra: database có 46 bảng.

```bash
kubectl -n production exec aims-postgres-cnpg-1 -c postgres -- psql -U postgres -d aims -Atc "select count(*) from pg_tables where schemaname not in ('pg_catalog','information_schema')"
```

**Ảnh 11.6 — Cơ sở dữ liệu AIMS đã khôi phục** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: số `46`.

**Kafka ra khỏi mesh.** Kafka tự mã hoá TLS, nên broker và Entity Operator không đi qua Istio:

```bash
kubectl -n production patch kafkanodepool dual-role --type=merge \
  -p '{"spec":{"template":{"pod":{"metadata":{"labels":{"istio.io/dataplane-mode":"none"}}}}}}'
kubectl -n production patch kafka aims-kafka --type=merge \
  -p '{"spec":{"entityOperator":{"template":{"pod":{"metadata":{"labels":{"istio.io/dataplane-mode":"none"}}}}}}}'
kubectl -n production rollout restart deployment aims-kafka-entity-operator
```

**Topic Kafka mà `security-telemetry` đọc.** Tạo file `telemetry-topic.yaml`:

```yaml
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
```

```bash
kubectl apply -f telemetry-topic.yaml
```

Kiểm tra: Kafka và topic `Ready`.

```bash
kubectl -n production get kafka,kafkatopic
```

**Ảnh 11.7 — Kafka và các topic của AIMS** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: cluster Kafka và mọi topic `READY` là `True`.

#### Bước 9. AIMS: nền production và Helm chart

Trên master, trong `~/An-Internet-Media-Store/Programming/k8s`. Chart chạy dạng Deployment (canary `Rollout` bật sau, ở bước 10 của mục 12.2), HPA bật (cần Metrics Server ở bước 10):

```bash
kubectl apply --server-side --force-conflicts -f platform/00-namespace.yaml
kubectl apply --server-side --force-conflicts -f platform/00-foundation.yaml
helm install aims ./aims-chart -n production \
  --set workloadKind=Deployment \
  --set autoscaling.enabled=true \
  --set analysis.enabled=false
```

Kiểm tra: pod của frontend và 10 microservice `Running`.

```bash
kubectl -n production get pods
```

#### Bước 10. Metrics Server và giám sát

Metrics Server cho `kubectl top` và HPA:

```bash
kubectl apply -f https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.8.1/components.yaml
kubectl -n kube-system edit deployment metrics-server
```

Certificate của kubelet không có IP, nên thêm vào danh sách `args` của container:

```text
- --kubelet-insecure-tls
```

Prometheus và Grafana (kube-prometheus-stack): Prometheus giữ 24 giờ, tối đa 8 GB; Grafana không có ổ lưu. Tạo file `monitoring-values.yaml`:

```yaml
prometheus:
  prometheusSpec:
    retention: 24h
    retentionSize: 8GB
    resources:
      requests:
        cpu: 200m
        memory: 512Mi
      limits:
        cpu: 1
        memory: 2Gi
grafana:
  persistence:
    enabled: false
```

```bash
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo update
helm install monitoring prometheus-community/kube-prometheus-stack --version 94.5.0 -n monitoring --create-namespace -f monitoring-values.yaml
```

Kiểm tra:

```bash
kubectl top nodes
kubectl -n monitoring get pods
```

**Ảnh 11.8 — Tài nguyên node và các pod giám sát** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: CPU và RAM của 4 node; Prometheus, Alertmanager, Grafana `Running`.

### 11.2 Cài nền tảng (06/12/2026)

Các công nghệ còn lại mà AIMS và Pulse cần, mỗi bước một nhóm. Chạy trên master, trừ bước 07. Trước hết tạo thư mục cho các file đã sửa và vào thư mục manifest của AIMS:

```bash
mkdir -p ~/restore-1206
cd ~/An-Internet-Media-Store/Programming/k8s/platform
```

#### Bước 01. Helm repo

```bash
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts
helm repo add external-secrets https://charts.external-secrets.io
helm repo add hashicorp https://helm.releases.hashicorp.com
helm repo add grafana https://grafana.github.io/helm-charts
helm repo add open-telemetry https://open-telemetry.github.io/opentelemetry-helm-charts
helm repo add opensearch https://opensearch-project.github.io/helm-charts/
helm repo add codecentric https://codecentric.github.io/helm-charts
helm repo add minio-operator https://operator.min.io
helm repo update
```

#### Bước 02. Tetragon

Công cụ an ninh runtime dựa trên eBPF; Pulse dùng sự kiện của nó cho RCA:

```bash
helm install tetragon cilium/tetragon --version 1.8.0 -n kube-system --wait --timeout 10m
```

Kiểm tra: DaemonSet `tetragon` đủ 4/4.

```bash
kubectl -n kube-system get ds tetragon
```

**Ảnh 11.9 — Tetragon trên bốn node** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: DaemonSet `tetragon` `DESIRED 4`, `READY 4`.

#### Bước 03. Kyverno, Gatekeeper, External Secrets, OpenTelemetry

Manifest chính sách của AIMS (bước 08) chứa ClusterPolicy của Kyverno và ConstraintTemplate của Gatekeeper, nên cần hai công cụ này. Cụm mới không có node pool `system`, nên bỏ hai dòng `aims.io/node-pool` trong values của Gatekeeper. Kyverno dùng chart 3.9.2 (Kyverno 1.19), vì policy của AIMS viết theo `kyverno.io/v1`.

```bash
grep -v "aims.io/node-pool" gatekeeper-values.yaml > ~/restore-1206/gatekeeper-values.yaml
helm install kyverno kyverno/kyverno --version 3.9.2 -n kyverno --create-namespace \
  --set admissionController.replicas=2 \
  --set backgroundController.replicas=2 \
  --set cleanupController.replicas=2 \
  --set reportsController.replicas=2 \
  --wait --timeout 10m
helm install gatekeeper gatekeeper/gatekeeper --version 3.23.1 -n gatekeeper-system --create-namespace \
  -f ~/restore-1206/gatekeeper-values.yaml --set replicas=2 --wait
helm install external-secrets external-secrets/external-secrets --version 2.15.0 -n external-secrets --create-namespace \
  --set installCRDs=true --wait
helm install opentelemetry-operator open-telemetry/opentelemetry-operator --version 0.130.0 -n opentelemetry-operator --create-namespace \
  --set manager.collectorImage.repository=otel/opentelemetry-collector-k8s --wait
```

#### Bước 04. Loki, Tempo, OpenSearch, OpenTelemetry Collector

Values của AIMS dùng ổ Longhorn; đổi sang `nfs-aims`:

```bash
sed 's/longhorn/nfs-aims/' loki-values.yaml > ~/restore-1206/loki-values.yaml
sed 's/longhorn/nfs-aims/' tempo-values.yaml > ~/restore-1206/tempo-values.yaml
sed 's/longhorn/nfs-aims/' opensearch-values.yaml > ~/restore-1206/opensearch-values.yaml
helm install loki grafana/loki --version 7.1.0 -n observability --create-namespace -f ~/restore-1206/loki-values.yaml --wait --timeout 10m
helm install tempo grafana/tempo --version 1.24.4 -n observability -f ~/restore-1206/tempo-values.yaml --wait --timeout 10m
```

OpenSearch cần mật khẩu admin; sinh ngẫu nhiên và giữ trong Secret:

```bash
kubectl create namespace opensearch
kubectl -n opensearch create secret generic aims-opensearch-admin \
  --from-literal=OPENSEARCH_INITIAL_ADMIN_PASSWORD="$(openssl rand -base64 18 | tr -d '/+=')Aa1!"
helm install opensearch opensearch/opensearch --version 3.7.0 -n opensearch -f ~/restore-1206/opensearch-values.yaml --wait --timeout 15m
kubectl apply --server-side --force-conflicts -f 30-observability.yaml
```

Kiểm tra:

```bash
kubectl -n observability get pods
kubectl -n opensearch get pods
```

#### Bước 05. Vault và External Secrets

Vault giữ bí mật của AIMS; External Secrets chép chúng thành Secret của Kubernetes. Vault cụm mới được khởi tạo mới (không dùng lại khoá của cụm cũ).

**Cài Vault** (3 pod, lưu trữ raft):

```bash
grep -v "aims.io/" vault-values.yaml | sed 's/longhorn/nfs-aims/' > ~/restore-1206/vault-values.yaml
helm install vault hashicorp/vault --version 0.35.0 -n vault --create-namespace -f ~/restore-1206/vault-values.yaml --timeout 10m
kubectl -n vault get pods
```

Đợi `vault-0`, `vault-1`, `vault-2` ở `Running` (chưa Ready vì chưa unseal).

**Khởi tạo Vault** (chỉ lần đầu). File kết quả chứa 5 khoá unseal và root token: chỉ lưu trên master, quyền 600, ngoài repo.

```bash
umask 077
kubectl -n vault exec vault-0 -c vault -- vault operator init -key-shares=5 -key-threshold=3 -format=json > <file init Vault>
```

**Unseal.**

```bash
jq -r '.unseal_keys_b64[0]' <file init Vault>
```

Chạy lệnh unseal 3 lần, mỗi lần dán một khoá:

```bash
kubectl -n vault exec -it vault-0 -c vault -- vault operator unseal
```

`vault-1` và `vault-2` nhập vào cụm raft của `vault-0`, rồi unseal như trên (mỗi pod 3 lần):

```bash
kubectl -n vault exec vault-1 -c vault -- vault operator raft join http://vault-0.vault-internal:8200
kubectl -n vault exec -it vault-1 -c vault -- vault operator unseal
kubectl -n vault exec vault-2 -c vault -- vault operator raft join http://vault-0.vault-internal:8200
kubectl -n vault exec -it vault-2 -c vault -- vault operator unseal
```

**Cấu hình Vault.** Vào shell của `vault-0`:

```bash
kubectl -n vault exec -it vault-0 -c vault -- sh
```

Trong shell của pod: đăng nhập bằng root token (trong file init), bật kho `aims`, cho External Secrets đăng nhập bằng service account của nó và chỉ được đọc:

```bash
vault login
vault secrets enable -path=aims kv-v2
vault auth enable kubernetes
vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc:443
vault policy write external-secrets - <<EOF
path "aims/data/*" { capabilities = ["read"] }
path "aims/metadata/*" { capabilities = ["read","list"] }
EOF
vault write auth/kubernetes/role/external-secrets \
  bound_service_account_names=external-secrets \
  bound_service_account_namespaces=external-secrets \
  policies=external-secrets ttl=1h
rm ~/.vault-token
exit
```

**Nạp bí mật vào Vault** (`aims/production`): gộp các khoá của secret `aims-runtime`, tài khoản root của MinIO và mật khẩu admin OpenSearch vào một file tạm quyền 600, nạp, rồi xoá file:

```bash
umask 077
kubectl -n production get secret aims-runtime -o json | jq '.data | map_values(@base64d)' > /tmp/v-runtime.json
kubectl -n production get secret aims-minio-env -o jsonpath='{.data.config\.env}' | base64 -d \
  | sed -n 's/^export \(MINIO_ROOT_[A-Z]*\)="\(.*\)"$/\1 \2/p' | jq -R 'split(" ") | {(.[0]): .[1]}' > /tmp/v-minio.json
kubectl -n opensearch get secret aims-opensearch-admin -o json | jq '.data | map_values(@base64d)' > /tmp/v-opensearch.json
jq -s add /tmp/v-runtime.json /tmp/v-minio.json /tmp/v-opensearch.json > /tmp/aims-production.json
kubectl -n vault exec -i vault-0 -c vault -- env VAULT_TOKEN="$(jq -r .root_token <file init Vault>)" \
  vault kv put aims/production - < /tmp/aims-production.json
rm /tmp/v-runtime.json /tmp/v-minio.json /tmp/v-opensearch.json /tmp/aims-production.json
```

**Áp ExternalSecret của AIMS.** File còn một ExternalSecret `velero/cloud-credentials` cho công cụ sao lưu Velero, không cài trong hướng dẫn này; lệnh báo lỗi namespace `velero` không tồn tại cho riêng đối tượng đó, các đối tượng khác vẫn được tạo:

```bash
kubectl apply --server-side --force-conflicts -f 15-external-secrets.yaml
```

Kiểm tra: ClusterSecretStore `vault` `Ready`, mọi ExternalSecret `SecretSynced` / `True`.

```bash
kubectl get clustersecretstore vault
kubectl get externalsecret -A
```

**Ảnh 11.10 — Vault và External Secrets** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: ClusterSecretStore `vault` `Valid`/`Ready`; mọi ExternalSecret `SecretSynced`, `True`.

#### Bước 06. Argo CD và Keycloak

Argo CD (giao diện ở NodePort 30081):

```bash
grep -v "aims.io/" argocd-values.yaml > ~/restore-1206/argocd-values.yaml
helm install argocd argo/argo-cd --version 10.20.4 -n argocd --create-namespace -f ~/restore-1206/argocd-values.yaml --history-max 10 --wait --timeout 10m
```

Keycloak (đăng nhập OIDC cho AIMS) chạy `start-dev` như cụm cũ. Mật khẩu admin sinh ngẫu nhiên, giữ trong Secret:

```bash
kubectl create namespace keycloak
kubectl -n keycloak create secret generic keycloak-admin --from-literal=password="$(openssl rand -base64 24 | tr -d '/+=')"
```

Tạo file `~/restore-1206/keycloak-values.yaml`:

```yaml
args:
  - start-dev
extraEnv: |
  - name: KC_BOOTSTRAP_ADMIN_USERNAME
    value: admin
  - name: KC_BOOTSTRAP_ADMIN_PASSWORD
    valueFrom:
      secretKeyRef:
        name: keycloak-admin
        key: password
```

```bash
helm install keycloak codecentric/keycloakx --version 7.4.0 -n keycloak -f ~/restore-1206/keycloak-values.yaml --wait --timeout 10m
kubectl -n keycloak wait --for=condition=Ready pod/keycloak-keycloakx-0 --timeout=10m
```

Tạo realm `aims` và client `aims-app` bằng script của AIMS; client secret phải trùng `KEYCLOAK_CLIENT_SECRET` trong `aims-runtime`:

```bash
export KEYCLOAK_ADMIN_PASSWORD="$(kubectl -n keycloak get secret keycloak-admin -o jsonpath='{.data.password}' | base64 -d)"
export AIMS_CLIENT_SECRET="$(kubectl -n production get secret aims-runtime -o jsonpath='{.data.KEYCLOAK_CLIENT_SECRET}' | base64 -d)"
bash ../scripts/bootstrap-keycloak-realm.sh
unset KEYCLOAK_ADMIN_PASSWORD AIMS_CLIENT_SECRET
```

#### Bước 07. Profile AppArmor của AIMS

Chart AIMS bật `appArmorEnabled`, nên pod frontend chạy với profile AppArmor `aims-restricted`; thiếu profile này trên node thì pod không khởi động được.

**Trên từng worker, lần lượt worker1 → worker3** (script của AIMS khởi động lại containerd và kubelet, nên không làm song song):

```bash
git clone https://github.com/tndat-dev/An-Internet-Media-Store ~/An-Internet-Media-Store
cd ~/An-Internet-Media-Store/Programming/k8s
cp node-profiles/aims-restricted.apparmor /tmp/aims-restricted.apparmor
nano /tmp/aims-restricted.apparmor
```

Thêm hai dòng sau dòng `  /proc/** r,`, để kubelet dừng được container chạy với profile này (Ubuntu 26.04 chạy `runc` dưới profile AppArmor `runc`):

```text
  signal (receive) peer=runc,
  signal (receive) peer=unconfined,
```

Cài profile:

```bash
sudo bash scripts/install-node-security-profiles.sh node-profiles/aims-runtime.json /tmp/aims-restricted.apparmor
```

**Trên master**, sau mỗi worker (ví dụ `worker1`): đợi node Ready, rồi tạo lại pod `istio-cni` của node để pod trên node trở lại ambient mesh sau khi containerd khởi động lại:

```bash
kubectl wait --for=condition=Ready node/worker1 --timeout=5m
kubectl -n kube-system delete pod -l k8s-app=istio-cni-node --field-selector spec.nodeName=worker1
kubectl -n kube-system rollout status ds/istio-cni-node
```

Kiểm tra: 4 node `Ready`.

```bash
kubectl get nodes
```

#### Bước 08. RBAC và policy

Trên master, trong thư mục `platform` của AIMS. Policy của Tetragon 1.8 cần `returnArg` khi có `return: true`; sửa trên một bản sao:

```bash
cp 20-policy-security.yaml ~/restore-1206/20-policy-security.yaml
nano ~/restore-1206/20-policy-security.yaml
```

Dưới mỗi dòng `      return: true` thêm:

```text
      returnArg:
        index: 0
        type: int
```

Áp theo thứ tự (RBAC, policy bảo mật gồm NetworkPolicy của Cilium và TracingPolicy của Tetragon, ràng buộc Gatekeeper, chế độ bắt buộc của production):

```bash
kubectl apply --server-side --force-conflicts -f 05-rbac.yaml
kubectl apply --server-side --force-conflicts -f ~/restore-1206/20-policy-security.yaml
kubectl wait --for=jsonpath='{.status.created}'=true constrainttemplate/k8srequiredruntimehardening --timeout=2m
kubectl apply --server-side --force-conflicts -f 21-gatekeeper-constraint.yaml
```

Tạo lại waypoint để policy gắn seccomp `RuntimeDefault` cho nó (production chạy Pod Security `restricted`), rồi áp phần còn lại:

```bash
kubectl -n production rollout restart deployment/aims-waypoint
kubectl -n production rollout status deployment/aims-waypoint --timeout=5m
kubectl apply --server-side --force-conflicts -f 40-production-enforcement.yaml
```

Kiểm tra: ClusterPolicy Kyverno của AIMS `Ready`, ràng buộc Gatekeeper có mặt.

```bash
kubectl get clusterpolicy
kubectl get constraints
```

**Ảnh 11.11 — Chính sách của AIMS** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: các ClusterPolicy Kyverno `Ready`; ràng buộc Gatekeeper `production-runtime-hardening`.

#### Bước 09. Nhãn mesh và MinIO

**Đưa các namespace operator và giám sát vào ambient mesh**, như cụm cũ. Production dùng mTLS bắt buộc, nên các thành phần gọi vào production phải ở trong mesh:

```bash
kubectl label ns cnpg-system minio-operator observability opensearch rabbitmq-system redis-operator strimzi-system istio.io/dataplane-mode=ambient
kubectl label ns default istio-injection=enabled
kubectl label ns istio-system istio-injection=disabled
```

Service bootstrap của Kafka không đi qua waypoint, để Strimzi nói chuyện thẳng với broker (vẫn mTLS qua ztunnel):

```bash
kubectl -n production patch kafka aims-kafka --type merge \
  -p '{"spec":{"kafka":{"template":{"bootstrapService":{"metadata":{"labels":{"istio.io/use-waypoint":"none"}}}}}}}'
```

**MinIO** (kho đối tượng S3 của AIMS). Operator nối với Prometheus theo values của AIMS:

```bash
helm upgrade minio-operator minio-operator/operator --version 7.1.1 -n minio-operator --reuse-values -f minio-operator-values.yaml --wait
```

Tenant dùng image MinIO của Chainguard, ghim digest (MinIO RELEASE.2026-11-23):

```bash
MINIO_IMAGE=cgr.dev/chainguard/minio@sha256:7cba7a29c46ea160cf4680fec4071732fb46837c2ef403bd322cd8ed8a7c2589
kubectl -n production patch tenant aims-minio --type merge -p "{\"spec\":{\"image\":\"$MINIO_IMAGE\"}}"
kubectl -n production set image sts/aims-minio-pool-0 minio=$MINIO_IMAGE
kubectl -n production delete pod -l v1.min.io/tenant=aims-minio
kubectl -n production rollout status sts/aims-minio-pool-0 --timeout=10m
```

Kiểm tra: Tenant ở `Initialized`.

```bash
kubectl -n production get tenant aims-minio
```

#### Bước 10. GitOps cho AIMS

Argo CD theo dõi nhánh `main` của repo AIMS và thay các Deployment của bước 9 (mục 11.1) bằng 10 Argo Rollout canary 20 % → 50 % → 100 %:

```bash
kubectl apply --server-side --force-conflicts -f argocd-application.yaml
kubectl -n argocd get application aims-production
```

Đợi cột SYNC STATUS `Synced` và HEALTH STATUS `Healthy`. Khi mọi Rollout đã có pod Available, xoá các Deployment cũ cùng tên (chúng không thuộc Argo CD nên không tự bị xoá, và chiếm quota CPU của production):

```bash
kubectl -n production get rollouts
kubectl -n production delete deploy api-gateway auth-service cart-service catalog-service inventory-service \
  notification-service order-service payment-service search-recommendation-service security-telemetry-service
```

Kiểm tra: 10 Rollout, mỗi cái 4/4.

```bash
kubectl -n production get rollouts
```

**Ảnh 11.12 — 10 Rollout của AIMS** (cần chụp). Chụp kết quả của lệnh kiểm tra ngay trên. Trên ảnh: 10 Rollout, mỗi cái `4/4`.

**Ảnh 11.13 — Argo CD đồng bộ AIMS** (cần chụp). Mở `http://10.1.16.234:30081` (user `admin`, mật khẩu lấy bằng lệnh dưới, không chụp lệnh này), chụp ứng dụng `aims-production`.

```bash
kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d; echo
```

Trên ảnh: ứng dụng `aims-production` `Synced` và `Healthy`, cây tài nguyên của AIMS.

### 11.3 Kiểm tra (06/12/2026, 07:45 UTC)

Chạy trên master; mọi lệnh chỉ đọc.

- **Node**: `kubectl get nodes -o wide` → 4/4 `Ready`, v1.37.3, Ubuntu 26.04.1.
- **Helm**: `helm list -A` → mọi release `deployed` (phiên bản ở mục 12.3).
- **Pod lỗi**: `kubectl get pods -A | grep -vE 'Running|Completed'` → không có; không pod `Running` nào chưa Ready.
- **Vault**: `kubectl -n vault exec vault-0 -c vault -- vault status` (cả `vault-1`, `vault-2`) → `Sealed false`, HA bật.
- **External Secrets**: `kubectl get clustersecretstore,externalsecret -A` → ClusterSecretStore `vault` Ready; mọi ExternalSecret của AIMS `True`.
- **Dữ liệu**: `kubectl -n production get cluster.postgresql.cnpg.io,kafka,rabbitmqcluster,statefulset` → CNPG `Cluster in healthy state` (3/3, primary `aims-postgres-cnpg-2`); Kafka `True`; RabbitMQ 3/3; Redis 3/3 và Sentinel 3/3; MinIO 2/2, Tenant `Initialized`.
- **Chính sách**: `kubectl get clusterpolicy`, `kubectl get constraints`, `kubectl -n production get tracingpolicynamespaced` → các ClusterPolicy Kyverno của AIMS `Ready`; Gatekeeper `production-runtime-hardening` ở chế độ `deny`; TracingPolicy `aims-sensitive-exec` và 4 TracingPolicy của Pulse (mục 13.1); `kubectl get ns production --show-labels` có `pod-security.kubernetes.io/enforce=restricted`.
- **GitOps**: `kubectl -n argocd get application` và `kubectl -n production get rollouts` → `aims-production` `Synced` / `Healthy`; 10 Rollout đều 4/4.
- **HTTP qua Gateway** (NodePort 30573): `curl -s -o /dev/null -w "%{http_code}\n" http://10.1.16.234:30573/api/health/` → `/`, `/api/health/`, `/api/products/` đều 200.
