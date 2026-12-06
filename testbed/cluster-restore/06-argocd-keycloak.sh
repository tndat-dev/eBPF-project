#!/usr/bin/env bash
# 06: Argo CD (UI NodePort 30081) và Keycloak (keycloakx, start-dev như cụm cũ) + realm aims.
# Mật khẩu admin Keycloak sinh mới, giữ trong Secret keycloak/keycloak-admin (không in ra).
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
S=~/An-Internet-Media-Store/Programming/k8s/scripts
R=~/restore-1206
grep -v "aims.io/" $P/argocd-values.yaml > $R/argocd-values.yaml
helm upgrade --install argocd argo/argo-cd --version 10.20.4 -n argocd --create-namespace \
  -f $R/argocd-values.yaml --history-max 10 --wait --timeout 10m
kubectl create namespace keycloak --dry-run=client -o yaml | kubectl apply -f -
kubectl -n keycloak get secret keycloak-admin >/dev/null 2>&1 || \
  kubectl -n keycloak create secret generic keycloak-admin \
    --from-literal=password="$(openssl rand -base64 24 | tr -d '/+=')"
cat > $R/keycloak-values.yaml <<'V'
args:
  - start-dev
extraEnv: |
  - name: KC_BOOTSTRAP_ADMIN_USERNAME
    value: admin
  - name: KC_BOOTSTRAP_ADMIN_PASSWORD
    valueFrom:
      secretKeyRef:
        name: keycloak-admin
        key: password
V
helm upgrade --install keycloak codecentric/keycloakx --version 7.4.0 -n keycloak \
  -f $R/keycloak-values.yaml --wait --timeout 10m
kubectl -n keycloak wait --for=condition=Ready pod/keycloak-keycloakx-0 --timeout=10m
# Realm aims + client aims-app dùng đúng KEYCLOAK_CLIENT_SECRET của aims-runtime
KEYCLOAK_ADMIN_PASSWORD="$(kubectl -n keycloak get secret keycloak-admin -o jsonpath='{.data.password}' | base64 -d)" \
AIMS_CLIENT_SECRET="$(kubectl -n production get secret aims-runtime -o jsonpath='{.data.KEYCLOAK_CLIENT_SECRET}' | base64 -d)" \
  bash $S/bootstrap-keycloak-realm.sh
