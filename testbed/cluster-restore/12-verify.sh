#!/usr/bin/env bash
# 12: Kiểm tra sau khôi phục (chỉ đọc, trừ một pod thử gVisor được xoá ngay). Chạy trên master.
set -uo pipefail
echo "== node";          kubectl get nodes -o wide --no-headers | awk '{print $1, $2, $5, $6, $9}'
echo "== helm";          helm list -A --no-headers | awk '{print $2"/"$1, $8, $9, $10}' | column -t
echo "== pod chưa Running/Completed"; kubectl get pods -A --no-headers | grep -vE 'Running|Completed' || echo "(không có)"
echo "== pod Running nhưng chưa Ready"; kubectl get pods -A --no-headers | awk '$4=="Running" {split($3,a,"/"); if (a[1]!=a[2]) print}' || true
echo "== Vault";         for i in 0 1 2; do kubectl -n vault exec vault-$i -c vault -- vault status -format=json | jq -r '"vault-'$i' sealed=\(.sealed) ha=\(.ha_enabled)"'; done
echo "== ESO";           kubectl get clustersecretstore,externalsecret -A --no-headers | awk '{print $1, $2, $(NF-1), $NF}'
echo "== dữ liệu";       kubectl -n production get cluster.postgresql.cnpg.io,kafka,rabbitmqcluster --no-headers 2>/dev/null
kubectl -n production get statefulset --no-headers | awk '{print "statefulset", $1, $2}'
echo "== policy";        kubectl get clusterpolicy --no-headers | awk '{print "kyverno", $1, $4}'; kubectl get constraints --no-headers 2>/dev/null | awk '{print "gatekeeper", $1, $2}'
kubectl get tracingpolicy,tracingpolicynamespaced -A --no-headers 2>/dev/null | awk '{print "tetragon", $1, $2}'
kubectl get ns production -o jsonpath='{"PSA enforce="}{.metadata.labels.pod-security\.kubernetes\.io/enforce}{"\n"}'
echo "== GitOps";        kubectl -n argocd get application --no-headers 2>/dev/null; kubectl -n production get rollouts --no-headers 2>/dev/null | awk '{print "rollout", $1, $2, $3, $4}'
echo "== Velero";        kubectl -n velero get backupstoragelocation,schedule --no-headers
echo "== gVisor";        kubectl -n default delete pod gvisor-check --ignore-not-found >/dev/null
kubectl -n default run gvisor-check --restart=Never --image=busybox:1.37 \
  --labels=sidecar.istio.io/inject=false \
  --overrides='{"spec":{"runtimeClassName":"sandbox","nodeSelector":{"runtime.gvisor.dev/enabled":"true"}}}' -- dmesg >/dev/null
kubectl -n default wait --for=jsonpath='{.status.phase}'=Succeeded pod/gvisor-check --timeout=120s >/dev/null
echo "node $(kubectl -n default get pod gvisor-check -o jsonpath='{.spec.nodeName}'): $(kubectl -n default logs gvisor-check | head -1)"
kubectl -n default delete pod gvisor-check --wait=false >/dev/null
echo "== audit";         kubectl -n kube-system get pod -l component=kube-apiserver -o jsonpath='{.items[0].spec.containers[0].command}' \
  | tr ',' '\n' | grep -E 'audit-(policy-file|log-path)' | tr -d '"'
echo "== HTTP";          for u in / /api/health/ /api/products/; do curl -sS -o /dev/null -w "$u HTTP %{http_code} %{time_total}s\n" http://10.1.16.234:30573$u; done
