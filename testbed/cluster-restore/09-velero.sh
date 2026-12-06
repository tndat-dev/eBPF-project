#!/usr/bin/env bash
# 09: Velero (backup production vào MinIO, hằng ngày 02:00, giữ 720 h).
# MinIO chưa chạy (image quay.io/minio/minio trả 401), nên BackupStorageLocation sẽ Unavailable
# và Job tạo bucket (50-backup.yaml) chưa áp cho tới khi MinIO có image.
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
kubectl create namespace velero --dry-run=client -o yaml | kubectl apply -f -
kubectl apply --server-side --force-conflicts -f $P/15-external-secrets.yaml   # thêm ExternalSecret velero/cloud-credentials
kubectl -n velero wait --for=condition=Ready externalsecret/cloud-credentials --timeout=2m
helm upgrade --install velero vmware-tanzu/velero --version 12.2.5 -n velero \
  -f $P/velero-values.yaml --wait --timeout 10m
kubectl apply --server-side --force-conflicts -f $P/60-backup-schedule.yaml
kubectl -n velero get backupstoragelocation,schedule
