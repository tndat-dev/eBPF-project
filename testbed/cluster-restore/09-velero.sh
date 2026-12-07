#!/usr/bin/env bash
# 09: MinIO (S3 cho Velero) và Velero (backup production vào MinIO, hằng ngày 02:00, giữ 720 h).
# - Nhãn mesh như cụm cũ: các namespace operator/backup/observability ở ambient. Production STRICT mTLS reset mọi
#   kết nối plaintext từ ngoài mesh, nên thiếu nhãn này thì operator MinIO không kiểm được health (Tenant kẹt
#   "Waiting for Tenant to be healthy") và Velero không tới được MinIO.
# - Image quay.io/minio/* trả 401 từ 2026, nên Tenant dùng cgr.dev/chainguard/minio ghim digest
#   (MinIO RELEASE.2026-11-23, chủ đồ án chọn 06/12). Operator chỉ đổi image "online" khi MinIO đang chạy,
#   nên StatefulSet được đổi image trực tiếp rồi xoá pod.
# - Bucket velero tạo qua spec.buckets của Tenant (Job 50-backup.yaml dùng quay.io/minio/mc nên không chạy được).
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
MINIO_IMAGE=cgr.dev/chainguard/minio@sha256:7cba7a29c46ea160cf4680fec4071732fb46837c2ef403bd322cd8ed8a7c2589

for ns in cnpg-system minio-operator observability opensearch rabbitmq-system redis-operator strimzi-system velero; do
  kubectl create namespace $ns --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl label ns $ns istio.io/dataplane-mode=ambient --overwrite
done
kubectl label ns default istio-injection=enabled --overwrite
kubectl label ns istio-system istio-injection=disabled --overwrite

# Strimzi 0.51 gọi Kafka qua service bootstrap (cổng 9091). Production dùng waypoint, nên khi strimzi-system ở ambient
# kết nối đi qua waypoint và broker thấy IP của waypoint; NetworkPolicy của Kafka chỉ cho operator vào 9091 nên kết nối
# bị cắt ("terminated during authentication"), Kafka CR NotReady, probe của operator quá 1 s. Service bootstrap không
# dùng waypoint (vẫn mTLS qua ztunnel và chứng chỉ client của Kafka). Sửa ngày 07/12/2026.
kubectl -n production patch kafka aims-kafka --type merge \
  -p '{"spec":{"kafka":{"template":{"bootstrapService":{"metadata":{"labels":{"istio.io/use-waypoint":"none"}}}}}}}'

# Operator nối tới Prometheus CR (minio-operator-values.yaml); thiếu thì Tenant báo "no Prometheus ... in namespace default".
helm upgrade --install minio-operator minio-operator/operator --version 7.1.1 -n minio-operator \
  --reuse-values -f $P/minio-operator-values.yaml --wait --timeout 5m
kubectl -n production patch tenant aims-minio --type merge \
  -p "{\"spec\":{\"image\":\"$MINIO_IMAGE\",\"buckets\":[{\"name\":\"velero\"}]}}"
if [[ $(kubectl -n production get sts aims-minio-pool-0 -o jsonpath='{.spec.template.spec.containers[?(@.name=="minio")].image}') != "$MINIO_IMAGE" ]]; then
  kubectl -n production set image sts/aims-minio-pool-0 minio=$MINIO_IMAGE
  kubectl -n production delete pod -l v1.min.io/tenant=aims-minio
fi
kubectl -n production rollout status sts/aims-minio-pool-0 --timeout=10m
for _ in $(seq 1 60); do
  s=$(kubectl -n production get tenant aims-minio -o jsonpath='{.status.currentState}/{.status.provisionedBuckets}')
  echo "$(date -u +%T) tenant $s"; [[ $s == Initialized/true ]] && break; sleep 10
done

kubectl apply --server-side --force-conflicts -f $P/15-external-secrets.yaml   # thêm ExternalSecret velero/cloud-credentials
kubectl -n velero wait --for=condition=Ready externalsecret/cloud-credentials --timeout=2m
helm upgrade --install velero vmware-tanzu/velero --version 12.2.5 -n velero \
  -f $P/velero-values.yaml --wait --timeout 10m
kubectl apply --server-side --force-conflicts -f $P/60-backup-schedule.yaml
for _ in $(seq 1 30); do
  [[ $(kubectl -n velero get backupstoragelocation default -o jsonpath='{.status.phase}') == Available ]] && break; sleep 10
done
kubectl -n velero get backupstoragelocation,schedule
