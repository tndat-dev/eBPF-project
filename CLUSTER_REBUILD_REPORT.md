# Báo cáo dựng lại cluster và triển khai AIMS

**Cập nhật:** 06-12-2026 (Asia/Bangkok)  
**Nguồn xác minh:** SSH trực tiếp vào master `10.1.16.234`, NFS `10.1.16.233`, Kubernetes API, Helm, HTTP smoke test và repo AIMS ở chế độ chỉ đọc.  
**Giới hạn thay đổi:** Không sửa repo `/home/tndat/An-Internet-Media-Store` hoặc thư mục backup. Trong workspace eBPF chỉ tạo file báo cáo này; các thay đổi khác được nêu dưới đây là tài nguyên runtime trong cluster.

## Tóm tắt hiện trạng

Cluster mới gồm một control plane và ba worker, tất cả đang `Ready`. AIMS đã được triển khai trong namespace `production`; PostgreSQL, Kafka, Redis/Sentinel, RabbitMQ, các microservice, Istio Ambient, ingress và monitoring hoạt động. Hai request kiểm tra từ master tới ingress trả HTTP 200: `/` mất khoảng 12 ms và `/api/health/` khoảng 13 ms trong lần đo gần nhất.

Chưa thể kết luận toàn bộ AIMS đã sẵn sàng: **40 pod Ready; 2 pod MinIO chưa chạy do registry trả `401 Unauthorized`; 2 pod cũ của security-telemetry đang `Terminating` sau rollout và được thay bằng replica Ready.** Vì vậy MinIO là blocker còn lại đối với mục tiêu mọi pod đều Ready. Không xóa PVC MinIO và không thay image bằng một image không được xác minh.

## Cluster và phần cứng quan sát được

| Node | Vai trò | IP | Kubernetes | OS / kernel | Allocatable gần đúng |
|---|---|---:|---|---|---|
| `master` | control-plane | `10.1.16.234` | `v1.37.3` | Ubuntu 26.04.1 / `7.0.0-44-generic` | 16 CPU, 31.7 GB RAM, 94.6 GB ephemeral |
| `worker1` | worker | `10.1.16.235` | `v1.37.3` | Ubuntu 26.04.1 / `7.0.0-44-generic` | 16 CPU, 31.7 GB RAM, 45.8 GB ephemeral |
| `worker2` | worker | `10.1.16.236` | `v1.37.3` | Ubuntu 26.04.1 / `7.0.0-44-generic` | 16 CPU, 31.7 GB RAM, 45.8 GB ephemeral |
| `worker3` | worker | `10.1.16.237` | `v1.37.3` | Ubuntu 26.04.1 / `7.0.0-44-generic` | 16 CPU, 31.7 GB RAM, 45.8 GB ephemeral |

`kubectl top nodes` tại lần kiểm tra: master 692m CPU / 2579 MiB; worker1 1318m / 2445 MiB; worker2 1559m / 2287 MiB; worker3 1683m / 3252 MiB. Đây là mức sử dụng tức thời, không phải benchmark tải cực đại.

## NFS và storage

- NFS server: `10.1.16.233`, export gốc `/srv/nfs`, service `nfs-server` đang active; export có `root_squash`.
- Filesystem quan sát tại NFS: 685 GB tổng, 378 GB đã dùng, 308 GB còn trống (56%). Export đang phục vụ các IP lab; ngoài AIMS còn có đường dẫn Sentinel Pulse cũ. Không xóa dữ liệu cũ trong lần triển khai này.
- StorageClass `nfs-aims`, provisioner `nfs.csi.k8s.io`, reclaim policy `Retain`, expansion bật. PVC của PostgreSQL, Redis, Kafka, RabbitMQ và MinIO đều `Bound`.
- Đây là một NFS server đơn, không phải storage HA. Các PVC database hiện được cấp qua NFS; cần kiểm thử hiệu năng, durability, backup/restore và hành vi khi NFS mất trước khi gọi cấu hình này production-grade. Không suy ra RWO trên PVC đồng nghĩa NFS có tính nhất quán/HA như block storage chuyên dụng.

## Phiên bản và nền tảng đã cài

| Thành phần | Phiên bản xác minh |
|---|---:|
| Kubernetes | `1.37.3` |
| containerd | `2.2.2` trên các node |
| Cilium | `1.20.5` |
| Istio base / istiod / CNI / ztunnel | `1.32.0` |
| Gateway API CRDs | `v1.6.1` |
| NFS CSI driver | `4.13.6` |
| CloudNativePG operator | chart `0.29.2`, app `1.30.2` |
| Strimzi Kafka operator | `0.51.0`; Kafka broker `4.2.0` |
| Redis operator | `0.27.0` |
| MinIO operator | `7.1.1` |
| Prometheus stack | chart `94.5.0`, operator/app `0.95.2` |
| cert-manager | `1.21.3` |
| Argo Rollouts | chart `2.43.12`, app `1.10.2` |

Các DaemonSet Cilium, Cilium Envoy, Istio CNI, ztunnel và NFS CSI hiện đủ 4 node. Helm release `istio-cni` ban đầu ghi `failed` do timeout trước khi DaemonSet lên; đã chạy lại upgrade cùng chart `1.32.0`, hiện release `deployed`, và DaemonSet Ready `4/4`. Metrics Server hoạt động. Để scrape kubelet, cấu hình hiện có `--kubelet-insecure-tls` vì certificate kubelet không có IP SAN; đây là nhượng bộ lab, nên thay bằng kubelet serving certificate hợp lệ trước triển khai production.

Đây **không phải** cluster HA: chỉ có một control-plane. Phiên bản đã kiểm tra tại thời điểm triển khai, nhưng chưa xác minh mọi chart/operator đều là bản stable mới nhất toàn cầu. Không nâng Strimzi chỉ để khớp nhãn “latest”: cần xác định trạng thái CRD/storage version và làm theo migration/upgrade sequence trước.

## AIMS đã triển khai

- Namespace `production` chứa frontend, API gateway, auth, cart, catalog, inventory, notification, order, payment, search/recommendation và security telemetry; các service chính đang có 2 replica Ready.
- PostgreSQL qua CloudNativePG chạy 3 pod; Redis 3 pod và Sentinel 3 pod; RabbitMQ 3 pod; Kafka chạy 3 broker KRaft dual-role cùng Entity Operator 2/2.
- Đã khôi phục database `aims` từ dump backup: import thành công, có 46 bảng trong database `aims`. Không khôi phục etcd snapshot/PKI cũ hay secret Vault có khóa bootstrap/seal không tương thích cluster mới.
- Các secret runtime được khôi phục có chọn lọc từ backup; `DATABASE_URL` được cập nhật để dùng credential của CNPG mới. Không đưa nội dung hoặc giá trị secret vào báo cáo.
- KafkaUser `aims-services` hiện Ready. Trong quá trình chạy phát hiện manifest nền tạo topic `aims-security-telemetry`, nhưng security-telemetry service subscribe `aims.security.telemetry.v1`. Đã tạo KafkaTopic đúng tên ứng dụng cần trong cluster (3 partitions, replication factor 3); Kafka topic Ready và các consumer service đã lên Ready. **Không sửa manifest trong repo AIMS**, nên cần hợp nhất/chỉnh nguồn manifest ở một lượt được phép chỉnh code sau này.
- Kafka broker và Entity Operator được gắn `istio.io/dataplane-mode=none` để tránh TLS/native Kafka traffic bị Ambient interception trong cấu hình hiện tại. Đây là runtime workaround có chủ đích; cần kiểm tra lại bằng test kết nối và policy trước khi coi đây là cấu hình cuối.
- AIMS Helm release đang dùng `Deployment` thay vì canary `Rollout`, và `analysis.enabled=false`: các SLO query/telemetry chưa được xác minh đủ để dùng làm gate an toàn. HPA đang hoạt động; các service đặt min 2, max 4 replica, target CPU khoảng 75% (waypoint 70%). Chưa tuyên bố đã kiểm chứng Argo canary.
- Istio Ambient: ingress Gateway `aims-ingress` và waypoint `aims-waypoint` đều Programmed; HTTPRoute `aims-web` Accepted, ResolvedRefs và ResolvedWaypoints. Ingress NodePort HTTP `30573`, HTTPS `32161`, health `30109`.
- Prometheus, Alertmanager, Grafana, operator và exporters đang Running. Metrics Server trả metrics để HPA hoạt động. Chưa xác nhận dashboard/alert rules là SLO đã hiệu chỉnh cho tải AIMS.

## Kiểm tra thực nghiệm gần nhất

| Kiểm tra | Kết quả |
|---|---|
| 4 Kubernetes nodes | `Ready`, `v1.37.3` |
| Kafka CR / KafkaUser / topic telemetry đúng tên | `Ready=True` |
| AIMS pod | 40 Ready; 2 MinIO không Ready; 2 pod security-telemetry cũ đang kết thúc rollout |
| PVC thuộc AIMS | Tất cả PVC liệt kê trong production `Bound` với `nfs-aims` |
| HPA | Metrics CPU có giá trị cho các service; min/max replica như trên |
| `GET http://10.1.16.234:30573/` | HTTP 200, khoảng 0.012 s |
| `GET http://10.1.16.234:30573/api/health/` | HTTP 200, khoảng 0.013 s |
| MinIO image pull | `401 Unauthorized` từ `quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z` |

HTTP health smoke test chỉ chứng minh đường ingress và health endpoint phản hồi; nó **không** chứng minh luồng đặt hàng/thanh toán, Kafka end-to-end, phục hồi node, HA storage hay khả năng chịu tải production.

## Lệnh thao tác và xác minh

Các lệnh dưới đây là lệnh remote đã dùng hoặc nội dung tương đương để tái hiện các thao tác đã xác minh. Kết nối được thực hiện qua SSH/Paramiko tới master và NFS; mật khẩu không ghi trong tài liệu. Một số lệnh chỉ đọc được ghép trong cùng một remote shell.

### Xác minh cluster, workload và storage

```bash
# Trên master; KUBECONFIG đặt trong remote shell có sudo
export KUBECONFIG=/etc/kubernetes/admin.conf
kubectl get nodes -o wide
kubectl top nodes
kubectl get pods -n production -o wide
kubectl get pvc -n production
kubectl get sc
helm list -A -o table
kubectl get kafka,kafkauser,kafkatopic -n production
kubectl get hpa -n production

# Trên NFS server
df -h /srv/nfs
sudo exportfs -v
systemctl is-active nfs-server
```

### Thay đổi runtime đã thực hiện

Đã cập nhật pod template của Kafka Entity Operator để không bị đưa vào Istio Ambient. Lệnh patch áp dụng:

```bash
kubectl patch kafka -n production aims-kafka --type=merge \
  -p '{"spec":{"entityOperator":{"template":{"pod":{"metadata":{"labels":{"istio.io/dataplane-mode":"none"}}}}}}}'
```

Sau patch, operator tạo lại pod Entity Operator; trạng thái được xác minh bằng:

```bash
kubectl rollout status deployment/aims-kafka-entity-operator \
  -n production --timeout=150s
kubectl get pods -n production \
  -l strimzi.io/name=aims-kafka-entity-operator -o wide
kubectl get kafka,kafkauser -n production
```

Topic mà security-telemetry service subscribe bị thiếu trong các KafkaTopic đang có. Đã apply resource sau vào namespace `production` (manifest tương đương với object đã tạo; repo nguồn không bị sửa):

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

Các pod stateless của inventory, notification, order, payment và security telemetry được tạo lại để kubelet mount Kafka secret vừa được Entity Operator tạo. Không xóa PVC hoặc pod StatefulSet/database.

Helm release Istio CNI trước đó bị đánh dấu `failed` vì lần cài đặt timeout khi DaemonSet chưa Ready. Sau khi kiểm tra DaemonSet đã `4/4`, chạy lại cùng phiên bản để Helm ghi nhận trạng thái release:

```bash
sudo helm upgrade --install istio-cni istio/cni \
  --version 1.32.0 -n kube-system \
  --set profile=ambient --wait --timeout 180s
helm status istio-cni -n kube-system
kubectl get ds istio-cni-node -n kube-system
```

Kết quả quan sát sau các thao tác trên: Kafka CR, KafkaUser và topic mới `Ready=True`; Entity Operator `2/2`; các microservice consumer Ready; Helm release Istio CNI `deployed`, DaemonSet `4/4`.

### HTTP smoke test đã chạy

```bash
curl -sS -o /dev/null -w 'HTTP %{http_code} elapsed=%{time_total}s\n' \
  http://10.1.16.234:30573/
curl -sS -o /dev/null -w 'API HTTP %{http_code} elapsed=%{time_total}s\n' \
  http://10.1.16.234:30573/api/health/
```

## Blocker và việc tiếp theo

1. **MinIO image:** upstream image hiện tại trả `401` từ Quay; hai MinIO pod không lên dù PVC đã Bound. Cần cung cấp image/registry credential được cấp phép hoặc quyết định một S3-compatible backend thay thế. Không dùng fork/tag ngẫu nhiên và không xóa bốn PVC 50 GiB.
2. **Đồng bộ manifest Kafka:** hợp nhất topic `aims.security.telemetry.v1` vào nguồn IaC/repo AIMS ở một lượt được cho phép; hiện runtime có topic bổ sung để unblock service nhưng source tree chưa được sửa theo chỉ thị giới hạn.
3. **Storage và database:** kiểm tra restore checksum/row counts nghiệp vụ sâu hơn; dựng backup schedule và thử restore định kỳ. Đánh giá NFS đơn về mất kết nối, latency, fsync và recovery.
4. **Production validation:** chạy test luồng đăng nhập → catalog → cart → order/payment; xác nhận dữ liệu và message trên Kafka/RabbitMQ; tạo tải có kiểm soát, đo p95/p99, error rate, CPU/RAM và HPA scale. Chưa chạy trong lượt này.
5. **Canary/observability:** instrument service metrics và xác nhận query SLO trước khi bật Argo Rollouts analysis; giữ Deployment hiện tại cho tới khi có tín hiệu đo đáng tin.
6. **Hardening:** thay `--kubelet-insecure-tls`, cấu hình TLS ingress tin cậy, xác minh secret rotation/Vault/ESO, network policies và RBAC; cân nhắc control plane thứ hai/thứ ba nếu cần HA.
7. **Version lifecycle:** kiểm tra ma trận tương thích và migration chính thức trước khi nâng các operator. Đặc biệt Strimzi `0.51.0` và các CRD `kafka.strimzi.io/v1` cần audit storage-version/migration trước khi nâng major/minor.

## Tính toàn vẹn và giới hạn thao tác

- Repo AIMS được đọc ở commit `4b79184`; trạng thái được ghi nhận là clean. Không có file nguồn AIMS hoặc backup nào bị sửa.
- Workspace eBPF ban đầu đã có thay đổi chưa commit. Những thay đổi này được giữ nguyên; báo cáo này là file mới duy nhất được tạo trong workspace.
- Thay đổi runtime trong lượt tiếp tục: thêm metadata label opt-out Ambient cho Kafka Entity Operator; thêm KafkaTopic `aims.security.telemetry.v1`; retry Helm upgrade Istio CNI cùng phiên bản `1.32.0` để release state phản ánh DaemonSet đã Ready. Không có PVC/database bị xóa.
- Không commit/push.
