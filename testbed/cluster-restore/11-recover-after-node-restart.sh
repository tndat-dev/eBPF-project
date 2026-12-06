#!/usr/bin/env bash
# 11: Phục hồi sau khi restart containerd/kubelet trên worker (đã gặp ở bước 07 ngày 06/12).
# Triệu chứng: CNPG failover; replica cũ kẹt vì pg_rewind "permission denied for function
# pg_read_binary_file"; service crash vì Postgres "server closed the connection unexpectedly"
# (log ztunnel: dst :15008 "Connection refused", tức pod rơi khỏi ambient mesh dù vẫn Ready).
set -euo pipefail
R=~/restore-1206
# 1) Quyền pg_rewind cho streaming_replica (mất sau khi khôi phục pg_dumpall), chạy trên primary
PRIMARY=$(kubectl -n production get cluster.postgresql.cnpg.io aims-postgres-cnpg -o jsonpath='{.status.currentPrimary}')
kubectl -n production exec -i "$PRIMARY" -c postgres -- psql -U postgres -v ON_ERROR_STOP=1 < $R/cnpg-rewind-grants.sql
# 2) Đưa pod ambient trở lại ztunnel: restart istio-cni từng node
for n in $(kubectl get nodes -o name | cut -d/ -f2); do
  kubectl -n kube-system delete pod -l k8s-app=istio-cni-node --field-selector spec.nodeName=$n --wait
  kubectl -n kube-system rollout status ds/istio-cni-node --timeout=3m
done
# 3) Tạo lại pod đang crash, rồi kiểm tra
kubectl -n production get pods --no-headers | awk '/CrashLoop|Error/{print $1}' | xargs -r kubectl -n production delete pod --wait=false
kubectl -n production get cluster.postgresql.cnpg.io
for u in / /api/health/ /api/products/; do
  curl -sS -o /dev/null -w "$u HTTP %{http_code} %{time_total}s\n" http://10.1.16.234:30573$u
done
