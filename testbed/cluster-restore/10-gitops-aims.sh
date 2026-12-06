#!/usr/bin/env bash
# 10: GitOps cho AIMS như cụm cũ: Argo CD Application aims-production theo dõi nhánh main của repo AIMS
# (Programming/k8s/aims-chart, mặc định workloadKind=Rollout, analysis bật). Argo CD thay Helm release
# "aims" (Deployment, analysis tắt) bằng 10 Argo Rollout canary 20 % -> 50 % -> 100 %.
set -euo pipefail
K=~/An-Internet-Media-Store/Programming/k8s
kubectl -n argocd rollout status deployment/argocd-server --timeout=5m
kubectl -n argocd rollout status deployment/argocd-repo-server --timeout=5m
kubectl apply --server-side --force-conflicts -f $K/platform/argocd-application.yaml
for _ in $(seq 1 60); do
  s=$(kubectl -n argocd get application aims-production -o jsonpath='{.status.sync.status}/{.status.health.status}')
  echo "$(date -u +%T) $s"; [[ $s == Synced/Healthy ]] && break; sleep 20
done
kubectl -n production get rollouts
kubectl -n production get deploy
# Deployment cũ của Helm release "aims" (workloadKind=Deployment) không mang nhãn của Argo CD nên không bị
# prune; chúng chiếm quota production-guardrails (limits.cpu 70/70) và chặn Rollout scale. Xoá từng cái
# khi Rollout cùng tên đã có pod Available (Service chọn pod theo nhãn nên traffic chuyển sang pod Rollout).
for d in api-gateway auth-service cart-service catalog-service inventory-service notification-service \
         order-service payment-service search-recommendation-service security-telemetry-service; do
  kubectl -n production get deploy $d >/dev/null 2>&1 || continue
  [[ $(kubectl -n production get rollout $d -o jsonpath='{.status.availableReplicas}') -ge 1 ]] || { echo "rollout $d chưa sẵn sàng"; exit 1; }
  kubectl -n production delete deploy $d
done
for r in $(kubectl -n production get rollouts -o name); do kubectl -n production wait --for=condition=Available $r --timeout=10m; done
kubectl -n production get rollouts
