## 12. Các lệnh, từ dựng cụm tới kết quả

### 12.0 Thứ tự

1. **Dựng cụm** (12.1): nâng hệ điều hành, kubeadm, Cilium, NFS CSI, operator, Istio, AIMS lần đầu.
2. **Khôi phục nền tảng** (12.2): các công nghệ còn thiếu so với cụm cũ, mỗi bước một script.
3. **Kiểm tra** (12.3).
4. **Pulse** (12.4): build probe, thu normal, fit, lượt live, phân tích ra con số cuối.

Quy ước: mật khẩu lab ghi `<mật khẩu lab>`; secret sinh trên cụm và không in ra.

### 12.1 Dựng cụm (05–06/12/2026)

<<REBUILD>>

### 12.2 Khôi phục nền tảng (06/12/2026)

<<RESTORE>>

### 12.3 Kiểm tra sau khôi phục (06/12/2026, 07:45 UTC)

Chạy trên master: `bash ~/restore-1206/12-verify.sh` (nội dung ở 12.2). Kết quả:

| Hạng mục | Kết quả |
|-----|---------------|
| Node | 4/4 `Ready`, v1.37.3, Ubuntu 26.04.1 |
| Helm | 28 release, tất cả `deployed` (phiên bản ở mục 11.3) |
| Pod lỗi | Không có; không pod `Running` nào chưa Ready |
| Vault | vault-0/1/2 `sealed=false`, HA |
| External Secrets | ClusterSecretStore `vault` Ready; 6/6 ExternalSecret `True` |
| Dữ liệu | CNPG `Cluster in healthy state` (3/3, primary `aims-postgres-cnpg-2`); Kafka `True`; RabbitMQ 3/3; Redis 3/3 và Sentinel 3/3; MinIO 2/2, Tenant `Initialized` |
| Chính sách | 4 ClusterPolicy Kyverno `Ready`; Gatekeeper `production-runtime-hardening` ở chế độ `deny`; TracingPolicy `aims-sensitive-exec` và 4 TracingPolicy của Pulse (mục 13); PSA `enforce=restricted` |
| GitOps | Argo CD `aims-production` `Synced` / `Healthy`; 10 Rollout đều 4/4 |
| gVisor | Pod `runtimeClassName: sandbox` trên `worker3` in `Starting gVisor...` |
| Audit | kube-apiserver chạy với `--audit-policy-file=/etc/kubernetes/audit-policy.yaml` và ghi `/var/log/kubernetes/audit/audit.log` |
| Velero | BackupStorageLocation `Available`; lịch `production-daily` `Enabled`; bản sao lưu thử ns `minio-operator` `Completed` (56 đối tượng, 0 lỗi), đã xoá sau khi kiểm |
| HTTP qua Gateway (NodePort 30573) | `/`, `/api/health/`, `/api/products/` đều 200 |

#### 12.3.1 Sự cố gặp khi khôi phục và cách xử lý

Cách xử lý đã nằm sẵn trong các script ở 12.2. Chạy lại theo thứ tự thì không gặp lại.

| Sự cố | Nguyên nhân | Cách xử lý (script) |
|-------|----------|----------|
| Gatekeeper `Pending` | Values của AIMS chọn node `aims.io/node-pool: system`; cụm mới không có nhãn này | Bỏ các dòng `aims.io/node-pool` khỏi values (`03`) |
| PVC của Trivy `Pending` | Cụm chưa có StorageClass mặc định | Đặt `nfs-aims` làm mặc định (12.1, mục 5) |
| Kyverno từ chối `ClusterPolicy` | Kyverno 1.20 bỏ `kyverno.io/v1 ClusterPolicy` | Ghim chart 3.9.2 / v1.19.2 (`03`) |
| TracingPolicy bị từ chối | Tetragon 1.8 bắt buộc `returnArg` khi `return: true` | Sinh bản manifest có `returnArg: {index: 0, type: int}` (`08`) |
| Pod kẹt `Terminating` | Ubuntu 26.04 giam `runc` trong profile AppArmor `runc`; profile `aims-restricted` không cho nhận signal từ `runc` | Thêm `signal (receive) peer=runc` vào profile dẫn xuất (`07`) |
| Postgres đổi primary và một replica không lên lại | Restart containerd/kubelet ở bước `07` làm CNPG failover; `pg_rewind` thiếu quyền trên hàm hệ thống | Cấp quyền cho `streaming_replica` (`cnpg-rewind-grants.sql`, `11`) |
| Service lỗi kết nối Postgres, `/api/products/` trả 500 | Sau restart containerd, pod rời ambient mesh (ztunnel báo `:15008 Connection refused`) | Xoá pod `istio-cni-node` trên từng node để enroll lại; xoá pod đang crash (`07`, `11`) |
| Rollout kẹt 2/4 | Deployment cũ của Helm chưa bị xoá, nên quota `limits.cpu` 70 đã đầy | Xoá 10 Deployment cũ khi Rollout tương ứng đã có pod sẵn sàng (`10`) |
| ExternalSecret `False` | Vault bị seal lại sau khi pod khởi động lại | Chạy `vault-unseal.sh`, rồi annotate `force-sync` cho ClusterSecretStore và các ExternalSecret |
| MinIO `ImagePullBackOff` | Image `quay.io/minio/minio` của AIMS bị từ chối (401); Docker Hub và `dl.min.io` cũng không phát bản này | Dùng `cgr.dev/chainguard/minio` ghim digest. Operator chỉ đổi image khi MinIO đang chạy, nên đổi image trực tiếp trên StatefulSet rồi xoá pod (`09`) |
| Tenant báo không thấy Prometheus | Operator thiếu `PROMETHEUS_NAMESPACE` / `PROMETHEUS_NAME` | `helm upgrade` operator với `minio-operator-values.yaml` của AIMS (`09`) |
| Tenant kẹt `Waiting for Tenant to be healthy`, Velero không tới được MinIO | Cụm cũ gắn ambient cho 8 namespace ngoài production (`cnpg-system`, `minio-operator`, `observability`, `opensearch`, `rabbitmq-system`, `redis-operator`, `strimzi-system`, `velero`); cụm mới thiếu. Production chạy mTLS STRICT nên reset kết nối plaintext từ ngoài mesh | Gắn lại nhãn `istio.io/dataplane-mode=ambient` như cụm cũ (`09`) |
| Kafka CR `NotReady`, operator Strimzi restart vì probe quá 1 s (phát hiện 07/12) | Strimzi 0.51 gọi Kafka qua service bootstrap cổng 9091; `production` dùng waypoint nên broker thấy IP của waypoint, mà NetworkPolicy của Kafka chỉ cho operator vào 9091: khoảng 11.650 kết nối bị cắt mỗi giờ | Service bootstrap không dùng waypoint: patch `template.bootstrapService` của Kafka CR với `istio.io/use-waypoint=none` (`09`). Kafka `Ready` ngay sau đó, không còn kết nối bị cắt |
| Pod kiểm gVisor kẹt `PodInitializing` | Ns `default` có `istio-injection=enabled` (như cụm cũ), nên pod kiểm bị chèn sidecar | Pod kiểm gắn `sidecar.istio.io/inject=false` (`12`) |

#### 12.3.2 Sau khi một node hoặc cả cụm khởi động lại

```bash
# trên master
VAULT_INIT_FILE=<file init Vault, quyền 600, ngoài repo> bash ~/restore-1206/vault-unseal.sh
kubectl annotate clustersecretstore vault force-sync=$(date +%s) --overwrite
kubectl annotate es -A --all force-sync=$(date +%s) --overwrite
bash ~/restore-1206/11-recover-after-node-restart.sh   # grant CNPG, enroll lại ambient, xoá pod crash, thử HTTP
bash ~/restore-1206/12-verify.sh
```

### 12.4 Chạy Pulse và lấy kết quả

<<PULSE>>
