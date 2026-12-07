### 13.13 Dữ liệu và bản sao lưu

- **NFS `.233`** (`/srv/nfs/sentinel-pulse`, 378 GiB) giữ dữ liệu của cụm cũ: lượt cuối 1128, fit 1128, các lượt thu 1119/1121/1124/1127, các
  lượt sau 1128 (`pulse-live-b3-audit-1201`, `pulse-live-rca-ring-1202`, `pulse-live-rca-stream-1203`, `pulse-rca-rehearsal-1203`,
  `falco-logs-1203`), snapshot `runtime-*` của chúng, `pulse-live-v7-fit-1118`, `pulse-next-run-model`, `tools` (event-generator),
  `references`. Từ 06/12 cùng NFS này còn chứa PVC của AIMS trên cụm mới, nên không xoá hay dời thư mục dữ liệu cũ.
- **Bản sao lưu cụm cũ trên host** `/home/tndat/lab-backup-20261204/` (1,7 GB, ngoài repo):

| File | Nội dung |
|---|---|
| `k8s-master-234/cluster-export.tgz` | Helm (values, manifest, lịch sử của 34 release, danh sách repo), 274 loại tài nguyên k8s dạng YAML, secret tách riêng, danh sách node, pod, image |
| `k8s-master-234/etcd-snapshot-and-pki.tgz` | Snapshot etcd 04/12, `/etc/kubernetes/pki`, `admin.conf`, các bản sao lưu cụm cũ |
| `k8s-master-234/home-dat.tgz` | Home của .234 (gồm repo AIMS và `aims-deploy-20260729`), không có venv và cache |
| `k8s-master-234/var-tmp-outputs.tgz` | Kết quả phân tích trong `/var/tmp` của .234, CB-DS |
| `k8s-master-234/var-tmp-exploit-scripts.tgz` | 12 script và log verify-exploit cũ |
| `aims-data/aims-postgres-cnpg-pg_dumpall.sql.gz` | Dump toàn bộ PostgreSQL của AIMS (đã dùng để khôi phục trên cụm mới) |
| `nodes/etc-10.1.16.23x.tgz`, `nodes/info-10.1.16.23x.txt` | fstab, netplan, unit systemd, cấu hình kubelet và containerd, static pod; uname, lsblk, df của từng node cũ |
| `worker-23x/pulse-and-home.tgz` | `/opt/sentinel-pulse` (không venv), `sentinel-pulse-deploy`, `sentinel-pulse-stage`, probe `pulse-tokens-prog-bee57bf` (build cho 6.8), `aims-backend-prod-sim.tar` |

- **Không sao lưu:** LID-DS 2021/2019 (công khai, phải tải lại để chạy lại), các bản Velero trong MinIO và `/srv/longhorn-backup` (sao lưu
  của chính cụm cũ), venv.
- **Đường lab → host qua VPN** đo được khoảng 1 MB/s (200 MB trong 191 s, 04/12), nên dataset để lại trên `.233`. Mô hình, CONFIG và
  snapshot runtime (khoảng 1 GB) nên được chép về host làm bản dự phòng.
- Mọi số của đồ án vẫn kiểm được từ biên nhận trong repo; tính lại từ dữ liệu thô hay huấn luyện lại mô hình thì cần `.233`.
