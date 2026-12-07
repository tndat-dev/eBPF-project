## 12. Cụm hiện tại và công nghệ chạy AIMS

### 12.1 Hạ tầng

Một host ESXi 256 GB RAM, quản lý bằng vCenter; vào lab qua VPN. Cụm dựng lại ngày 05–06/12/2026 bằng kubeadm: một control-plane và ba worker.

| Node | IP | Vai trò | Hệ điều hành / kernel | Tài nguyên cấp phát được |
|---|---|---|---|---|
| `master` | 10.1.16.234 | control-plane, etcd; nơi chạy lệnh quản trị | Ubuntu 26.04.1 / 7.0.0-44-generic | 16 CPU, 31,7 GB RAM |
| `worker1` | 10.1.16.235 | worker | Ubuntu 26.04.1 / 7.0.0-44-generic | 16 CPU, 31,7 GB RAM |
| `worker2` | 10.1.16.236 | worker | Ubuntu 26.04.1 / 7.0.0-44-generic | 16 CPU, 31,7 GB RAM |
| `worker3` | 10.1.16.237 | worker | Ubuntu 26.04.1 / 7.0.0-44-generic | 16 CPU, 31,7 GB RAM |
| `k8s-nfs` (hostname `tndat`) | 10.1.16.233 | NFS server, export `/srv/nfs` (685 GB) | | |

**Ảnh 12.1 — Các node của cụm** (cần chụp). Chụp trên master:

```bash
kubectl get nodes -o wide
```

Trên ảnh: 4 node `Ready`, địa chỉ `.234`–`.237`, `Ubuntu 26.04.1 LTS`, kernel `7.0.0-44-generic`, `containerd://2.2.2`.


- Kubernetes v1.37.3, containerd 2.2.2.
- **Lưu trữ:** mọi PVC nằm trên NFS `.233`, qua NFS CSI driver và StorageClass mặc định `nfs-aims`:
  - thư mục con `aims/<namespace>/<pvc>`;
  - `mountPermissions 0777`, reclaim `Retain`.

  Đây là một NFS server đơn, không phải lưu trữ HA. Cụm cũ dùng Longhorn.
- **Dữ liệu cũ của Pulse** vẫn nằm ở `/srv/nfs/sentinel-pulse` trên cùng NFS. Không xoá và không dời thư mục đó.

### 12.2 Ứng dụng AIMS

AIMS (An Internet Media Store) là cửa hàng bán sách, CD, DVD và báo tự xây dựng.
- Nguồn: https://github.com/tndat-dev/An-Internet-Media-Store.
- Kiến trúc và lý do chọn công nghệ: `AIMS_KUBERNETES_DEPLOYMENT_REPORT.md` trong repo đó.

| Service | Trách nhiệm | Dữ liệu chính | Bất đồng bộ |
|---|---|---|---|
| `api-gateway` | Điểm vào API, routing | Redis | Kafka |
| `auth-service` | Đăng nhập, phân quyền, OIDC với Keycloak | PostgreSQL | Kafka audit |
| `catalog-service` | Sản phẩm, metadata media | PostgreSQL | Kafka |
| `cart-service` | Giỏ hàng | Redis, PostgreSQL | Kafka |
| `order-service` | Vòng đời đơn hàng | PostgreSQL | Kafka |
| `payment-service` | Điều phối thanh toán (PayPal, VietQR) | PostgreSQL | Kafka → RabbitMQ `payment.tasks` |
| `inventory-service` | Tồn kho, giữ hàng | PostgreSQL | Kafka |
| `notification-service` | Email, thông báo | PostgreSQL | Kafka → RabbitMQ `notification.tasks` |
| `search-recommendation-service` | Tìm kiếm, gợi ý | PostgreSQL | Kafka |
| `security-telemetry-service` | Audit, đặc trưng bất thường | OpenSearch, Kafka | Topic `aims.security.telemetry.v1` |

- Frontend Next.js; 10 microservice. Image `ghcr.io/tndat-dev/aims-*` ghim theo digest, ký bằng Cosign.
- Dữ liệu:
  - PostgreSQL (CloudNativePG, 3 instance), 46 bảng;
  - Redis (3 replica, 3 Sentinel);
  - Kafka KRaft (3 broker/controller, qua Strimzi);
  - RabbitMQ (3 node);
  - OpenSearch (3 node);
  - MinIO (2 server, image Chainguard).
- Ingress: Gateway `aims-ingress`, NodePort HTTP 30573 và HTTPS 32161 trên mọi node.

**Ảnh 12.2 — Workload của AIMS trên ba worker** (cần chụp). Chụp trên master:

```bash
kubectl -n production get deploy,statefulset,rollout
kubectl -n production get cluster.postgresql.cnpg.io,kafka
kubectl -n production get pods -o custom-columns=NODE:.spec.nodeName --no-headers | sort | uniq -c
```

Trên ảnh: mỗi workload một dòng, đều đủ pod (frontend 2/2, waypoint 3/3, 10 Rollout 4/4, các StatefulSet 2/2–3/3, PostgreSQL `Cluster in healthy state`, Kafka `True`); số pod trên `worker1`, `worker2`, `worker3`.

**Ảnh 12.3 — Trang web AIMS** (cần chụp). Mở `http://10.1.16.234:30573/` trên trình duyệt, chụp trang chủ. Trên ảnh: cửa hàng AIMS với danh sách sản phẩm.

### 12.3 Các công nghệ trên cụm và phiên bản

| Nhóm | Công nghệ (phiên bản) | Namespace | Vai trò |
|---|---|---|---|
| Nền | kubeadm / Kubernetes 1.37.3, containerd 2.2.2 | | Control-plane, kubelet, container runtime |
| Mạng | Cilium 1.20.5 (chart 1.20.5), Hubble relay | `kube-system` | CNI, NetworkPolicy L3/L4, quan sát luồng mạng |
| Lưu trữ | NFS CSI 4.13.6, StorageClass `nfs-aims` | `kube-system` | PVC trên NFS `.233` |
| Service mesh | Istio ambient 1.32.0 (base, istiod, istio-cni, ztunnel), Gateway API 1.6.1 | `istio-system`, `kube-system` | mTLS STRICT qua ztunnel (HBONE 15008), waypoint L7, Gateway `aims-ingress` |
| Chứng chỉ | cert-manager 1.21.3 | `cert-manager` | Chứng chỉ TLS nội bộ |
| Operator dữ liệu | CloudNativePG 1.30.2 (chart 0.29.2), Strimzi 0.51.0, RabbitMQ cluster operator 2.23.3, Redis operator 0.27.0, MinIO operator 7.1.1 | các ns `*-system` | Quản lý PostgreSQL, Kafka, RabbitMQ, Redis, MinIO |
| Dữ liệu | PostgreSQL 17 (3 instance), Kafka 4.2.0 KRaft (3), RabbitMQ 4.3.4 (3), Redis 8.2.1 (3 + 3 Sentinel), OpenSearch 3.7.0 (3), MinIO RELEASE.2026-11-23 (2) | `production`, `opensearch` | Dữ liệu của AIMS |
| Ứng dụng | AIMS chart `aims-0.3.0`, 10 Argo Rollout × 4 replica | `production` | Frontend và 10 microservice |
| GitOps, triển khai | Argo CD 3.6.4 (chart 10.20.4), Argo Rollouts 1.10.2 (chart 2.43.12) | `argocd`, `argo-rollouts` | Đồng bộ chart AIMS từ GitHub `main`; canary có phân tích |
| Danh tính | Keycloak 26.8.1 (keycloakx 7.4.0) | `keycloak` | OIDC cho `auth-service`, realm AIMS |
| Bí mật | Vault 2.2.2 (chart 0.35.0, HA raft 3 pod), External Secrets 2.15.0 | `vault`, `external-secrets` | Vault giữ bí mật ở kv-v2 `aims`; ESO đồng bộ 6 ExternalSecret về Kubernetes Secret |
| Chính sách | Kyverno 1.19.2 (chart 3.9.2), Gatekeeper 3.23.1, Pod Security Admission `restricted` | `kyverno`, `gatekeeper-system` | Policy baseline và hardening cho production, seccomp cho waypoint; ràng buộc Gatekeeper `deny` |
| Runtime security | Tetragon 1.8.0, AppArmor `aims-restricted` | `kube-system` | Sự kiện runtime cho RCA của Pulse, theo dõi exec nhạy cảm (TracingPolicy `aims-sensitive-exec`); profile AppArmor cho frontend của AIMS |
| Giám sát | kube-prometheus-stack 94.5.0 (Prometheus operator 0.95.2, Grafana 13.3.2), Metrics Server 0.8.1 | `monitoring`, `kube-system` | Metric, dashboard, HPA |
| Log, trace | Loki 3.6.8 (chart 7.1.0), Tempo 2.9.0 (chart 1.24.4), OpenTelemetry operator 0.164.0 (chart 0.130.0) | `observability`, `opentelemetry-operator` | Log, trace và collector OTel của AIMS |

Cụm còn chạy một số công cụ của AIMS không liên quan đến đồ án: Falco, Trivy operator, kube-bench, gVisor, audit log của kube-apiserver, Velero. Tài liệu không ghi cách cài chúng; chúng vẫn được giữ trên cụm.
