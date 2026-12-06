## 12. Các lệnh, từ dựng cụm tới kết quả

### 12.0 Thứ tự

1. **Dựng cụm** (12.1): nâng hệ điều hành, kubeadm, Cilium, NFS CSI, operator, Istio, AIMS lần đầu.
2. **Khôi phục nền tảng** (12.2): các công nghệ còn thiếu so với cụm cũ, mỗi bước một script trong `testbed/cluster-restore/`.
3. **Kiểm tra** (12.3).
4. **Pulse** (12.4): build probe, thu normal, fit, lượt live, phân tích ra con số cuối.

Quy ước: mật khẩu lab ghi `<mật khẩu lab>`; secret sinh trên cụm và không in ra.

### 12.1 Dựng cụm (05–06/12/2026)

<<REBUILD>>

### 12.2 Khôi phục nền tảng (06/12/2026)

<<RESTORE>>

### 12.3 Kiểm tra sau khôi phục (06/12/2026, 06:35 UTC)

Chạy trên master: `bash ~/restore-1206/12-verify.sh` (nội dung ở 12.2). Kết quả:

| Hạng mục | Kết quả |
|-----|---------------|
| Node | 4/4 `Ready`, v1.37.3, Ubuntu 26.04.1 |
| Helm | 28 release, tất cả `deployed` (phiên bản ở mục 11.3) |
| Pod lỗi | Chỉ `aims-minio-pool-0-0` và `-0-1` (`ImagePullBackOff`); không pod `Running` nào chưa Ready |
| Vault | vault-0/1/2 `sealed=false`, HA |
| External Secrets | ClusterSecretStore `vault` Ready; 6/6 ExternalSecret `True` |
| Dữ liệu | CNPG `Cluster in healthy state` (3/3, primary `aims-postgres-cnpg-2`); Kafka `True`; RabbitMQ 3/3; Redis 3/3 và Sentinel 3/3; MinIO 0/2 |
| Chính sách | 4 ClusterPolicy Kyverno `Ready`; Gatekeeper `production-runtime-hardening` ở chế độ `deny`; TracingPolicy `aims-sensitive-exec`; PSA `enforce=restricted` |
| GitOps | Argo CD `aims-production` `Synced` / `Healthy`; 10 Rollout đều 4/4 |
| gVisor | Pod `runtimeClassName: sandbox` trên `worker1` in `Starting gVisor...` |
| Audit | kube-apiserver chạy với `--audit-policy-file=/etc/kubernetes/audit-policy.yaml` và ghi `/var/log/kubernetes/audit/audit.log` (16 MB lúc kiểm tra) |
| Velero | Lịch `production-daily` `Enabled`; BackupStorageLocation `Unavailable` vì MinIO chưa chạy |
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
| MinIO `ImagePullBackOff` | Image `quay.io/minio/minio` của chart AIMS bị từ chối (401); Docker Hub và `dl.min.io` cũng không phát bản này | **Chưa xử lý:** chủ đồ án cần chọn nguồn image hoặc một S3 khác |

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
