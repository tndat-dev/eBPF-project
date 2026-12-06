## 11. Cụm hiện tại và công nghệ chạy AIMS

### 11.1 Hạ tầng

Một host ESXi 256 GB RAM, quản lý bằng vCenter; vào lab qua VPN. Cụm dựng lại ngày 05–06/12/2026 bằng kubeadm: một control-plane và ba worker. Đây **không** phải cụm HA, vì chỉ có một control-plane.

| Node | IP | Vai trò | Hệ điều hành / kernel | Tài nguyên cấp phát được |
|---|---|---|---|---|
| `master` | 10.1.16.234 | control-plane, etcd; nơi chạy lệnh quản trị | Ubuntu 26.04.1 / 7.0.0-44-generic | 16 CPU, 31,7 GB RAM |
| `worker1` | 10.1.16.235 | worker | Ubuntu 26.04.1 / 7.0.0-44-generic | 16 CPU, 31,7 GB RAM |
| `worker2` | 10.1.16.236 | worker | Ubuntu 26.04.1 / 7.0.0-44-generic | 16 CPU, 31,7 GB RAM |
| `worker3` | 10.1.16.237 | worker | Ubuntu 26.04.1 / 7.0.0-44-generic | 16 CPU, 31,7 GB RAM |
| `k8s-nfs` (hostname `tndat`) | 10.1.16.233 | NFS server, export `/srv/nfs` (685 GB) | | |

- Kubernetes v1.37.3, containerd 2.2.2. Người dùng lab là `dat`.
- **Lưu trữ:** mọi PVC nằm trên NFS `.233`, qua NFS CSI driver và StorageClass mặc định `nfs-aims`:
  - thư mục con `aims/<namespace>/<pvc>`;
  - `mountPermissions 0777`, reclaim `Retain`.

  Đây là một NFS server đơn, không phải lưu trữ HA. Cụm cũ dùng Longhorn.
- **Dữ liệu cũ của Pulse** vẫn nằm ở `/srv/nfs/sentinel-pulse` trên cùng NFS. Không xoá và không dời thư mục đó.

### 11.2 Ứng dụng AIMS

AIMS (An Internet Media Store) là cửa hàng bán sách, CD, DVD và báo, do nhóm môn ISD.20252-18 (HUST) xây dựng.
- Nguồn: `https://github.com/tndat-dev/An-Internet-Media-Store`; bản dùng để dựng lại là commit `4b79184`, clone tại `/home/dat/An-Internet-Media-Store` trên master.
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
  - PostgreSQL (CloudNativePG, 3 instance), khôi phục từ dump ngày 04/12 (46 bảng);
  - Redis (3 replica, 3 Sentinel);
  - Kafka KRaft (3 broker/controller, qua Strimzi);
  - RabbitMQ (3 node);
  - OpenSearch (3 node);
  - MinIO (2 server, image Chainguard, xem 11.3).
- Ingress: Gateway `aims-ingress`, NodePort HTTP 30573 và HTTPS 32161 trên mọi node.

### 11.3 Các công nghệ trên cụm và phiên bản

Phiên bản lấy từ `helm list -A` và image đang chạy, ngày 06/12/2026 (`testbed/cluster-restore/12-verify.sh`). Cột "Cài ở" chỉ mục lệnh trong mục 12.

| Nhóm | Công nghệ (phiên bản) | Namespace | Vai trò | Cài ở |
|------|----------------|--------|-------------|-----|
| Nền | kubeadm / Kubernetes 1.37.3, containerd 2.2.2 | | Control-plane, kubelet, container runtime | 12.1 (2–3) |
| Mạng | Cilium 1.20.5 (chart 1.20.5), Hubble relay | `kube-system` | CNI, NetworkPolicy L3/L4, quan sát luồng mạng | 12.1 (4) |
| Lưu trữ | NFS CSI 4.13.6, StorageClass `nfs-aims` | `kube-system` | PVC trên NFS `.233` | 12.1 (5) |
| Service mesh | Istio ambient 1.32.0 (base, istiod, istio-cni, ztunnel), Gateway API 1.6.1 | `istio-system`, `kube-system` | mTLS STRICT qua ztunnel (HBONE 15008), waypoint L7, Gateway `aims-ingress` | 12.1 (7) |
| Chứng chỉ | cert-manager 1.21.3 | `cert-manager` | Chứng chỉ TLS nội bộ | 12.1 (6) |
| Operator dữ liệu | CloudNativePG 1.30.2 (chart 0.29.2), Strimzi 0.51.0, RabbitMQ cluster operator 2.23.3, Redis operator 0.27.0, MinIO operator 7.1.1 | các ns `*-system` | Quản lý PostgreSQL, Kafka, RabbitMQ, Redis, MinIO | 12.1 (6) |
| Dữ liệu | PostgreSQL 17 (3 instance), Kafka 4.2.0 KRaft (3), RabbitMQ 4.3.4 (3), Redis 8.2.1 (3 + 3 Sentinel), OpenSearch 3.7.0 (3), MinIO RELEASE.2026-11-23 (2) | `production`, `opensearch` | Dữ liệu của AIMS | 12.1 (8–9), 12.2 (04, 09) |
| Ứng dụng | AIMS chart `aims-0.3.0`, 10 Argo Rollout × 4 replica | `production` | Frontend và 10 microservice | 12.1 (9), 12.2 (10) |
| GitOps, triển khai | Argo CD 3.6.4 (chart 10.20.4), Argo Rollouts 1.10.2 (chart 2.43.12) | `argocd`, `argo-rollouts` | Đồng bộ chart AIMS từ GitHub `main`; canary có phân tích | 12.2 (06, 10) |
| Danh tính | Keycloak 26.8.1 (keycloakx 7.4.0) | `keycloak` | OIDC cho `auth-service`, realm AIMS | 12.2 (06) |
| Bí mật | Vault 2.2.2 (chart 0.35.0, HA raft 3 pod), External Secrets 2.15.0 | `vault`, `external-secrets` | Vault giữ bí mật ở kv-v2 `aims`; ESO đồng bộ 6 ExternalSecret về Kubernetes Secret | 12.2 (05) |
| Chính sách | Kyverno 1.19.2 (chart 3.9.2), Gatekeeper 3.23.1, Pod Security Admission `restricted` | `kyverno`, `gatekeeper-system` | Chỉ nhận image ký Cosign/SLSA, baseline và hardening production, seccomp cho waypoint; ràng buộc Gatekeeper `deny` | 12.2 (03, 08) |
| Runtime security | Tetragon 1.8.0, Falco 0.45.2 (chart 9.2.2, `modern_ebpf`), gVisor `runsc` release-20261130.0 (RuntimeClass `sandbox`), AppArmor `aims-restricted` | `kube-system`, `falco` | Theo dõi exec nhạy cảm (TracingPolicy `aims-sensitive-exec`), luật Falco, sandbox cho pod chọn chạy gVisor | 12.2 (02, 07, 08) |
| Quét cấu hình | Trivy operator 0.36.1 (chart 0.38.1), kube-bench (DaemonSet control-plane và worker) | `trivy-system`, `security-system` | Trivy quét image và cấu hình workload; kube-bench chấm node theo CIS Benchmark | 12.2 (03, 08) |
| Audit | Audit log của kube-apiserver | node `master` | `/var/log/kubernetes/audit/audit.log` theo `audit-policy.yaml` của AIMS | 12.2 (07) |
| Giám sát | kube-prometheus-stack 94.5.0 (Prometheus operator 0.95.2, Grafana 13.3.2), Metrics Server 0.8.1 | `monitoring`, `kube-system` | Metric, dashboard, HPA | 12.1 (10) |
| Log, trace | Loki 3.6.8 (chart 7.1.0), Tempo 2.9.0 (chart 1.24.4), OpenTelemetry operator 0.164.0 (chart 0.130.0) | `observability`, `opentelemetry-operator` | Log, trace và collector OTel của AIMS | 12.2 (03, 04) |
| Sao lưu | Velero 1.18.2 (chart 12.2.5), lịch `production-daily` 02:00 | `velero` | Sao lưu namespace production lên bucket `velero` của MinIO | 12.2 (09) |

**Khác với cụm cũ.**
- Một control-plane thay vì HA; NFS thay Longhorn.
- Phiên bản chart mới hơn, trừ Kyverno: ghim chart 3.9.2, vì bản 1.20 bỏ `kyverno.io/v1 ClusterPolicy` mà chính sách AIMS còn dùng.
- Vault được khởi tạo lại, nên có root token và unseal key mới (file `600` trên master, ngoài repo).
- Mật khẩu admin Keycloak và OpenSearch sinh mới, và chỉ nằm trong Secret.
- **MinIO dùng image Chainguard** (`cgr.dev/chainguard/minio`, ghim digest, MinIO RELEASE.2026-11-23; chủ đồ án chọn ngày 06/12). Lý do: image `quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z` của AIMS kéo về bị từ chối (401), và Docker Hub, `dl.min.io` cũng không còn phát bản này.
- Bucket `velero` tạo qua `spec.buckets` của Tenant, thay cho Job `minio-create-velero-bucket`: Job đó dùng `quay.io/minio/mc`, cũng bị 401.
