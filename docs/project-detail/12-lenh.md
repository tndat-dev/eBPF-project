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

#### 12.3.1 Sau khi một node hoặc cả cụm khởi động lại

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
