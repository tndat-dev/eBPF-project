#!/usr/bin/env bash
# 08: RBAC, Kyverno/Gatekeeper/Cilium/Tetragon policy, supply-chain policy, kube-bench,
# PSA restricted Enforce cho production và namespace CKS lab (thứ tự như deploy-aims-platform.sh).
set -euo pipefail
K=~/An-Internet-Media-Store/Programming/k8s
P=$K/platform
ap(){ kubectl apply --server-side --force-conflicts -f "$1"; }
ap $P/05-rbac.yaml
# Tetragon 1.8 đòi returnArg khi return: true (1.6 của cụm cũ không đòi): bản dẫn xuất thêm returnArg int.
sed 's/^      return: true$/&\n      returnArg:\n        index: 0\n        type: int/' $P/20-policy-security.yaml \
  > ~/restore-1206/20-policy-security.yaml
ap ~/restore-1206/20-policy-security.yaml
ap $P/22-supply-chain-policy.yaml
ap $P/25-kube-bench.yaml
for _ in $(seq 1 40); do
  [[ "$(kubectl get constrainttemplate k8srequiredruntimehardening -o jsonpath='{.status.created}' 2>/dev/null)" == true ]] && break
  sleep 3
done
ap $P/21-gatekeeper-constraint.yaml
# waypoint tạo lại để policy production-waypoint-seccomp gắn seccomp RuntimeDefault (PSA restricted)
kubectl -n production rollout restart deployment/aims-waypoint
kubectl -n production rollout status deployment/aims-waypoint --timeout=5m
ap $P/40-production-enforcement.yaml
ap $K/cks-lab/00-lab-guardrails.yaml
kubectl get clusterpolicy
kubectl get constraints
