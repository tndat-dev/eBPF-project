#!/usr/bin/env bash
# 04: Loki, Tempo, OpenSearch và OpenTelemetry Collector (platform/30-observability.yaml).
# Values của repo AIMS; cụm mới không có Longhorn nên storageClass longhorn -> nfs-aims (NFS .233).
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
R=~/restore-1206
for f in loki tempo opensearch; do sed 's/longhorn/nfs-aims/' $P/$f-values.yaml > $R/$f-values.yaml; done
helm upgrade --install loki grafana/loki --version 7.1.0 -n observability --create-namespace \
  -f $R/loki-values.yaml --wait --timeout 10m
helm upgrade --install tempo grafana/tempo --version 1.24.4 -n observability \
  -f $R/tempo-values.yaml --wait --timeout 10m
# Mật khẩu admin OpenSearch: sinh mới trên cụm (không in ra, không ghi vào tài liệu)
kubectl create namespace opensearch --dry-run=client -o yaml | kubectl apply -f -
kubectl -n opensearch get secret aims-opensearch-admin >/dev/null 2>&1 || \
  kubectl -n opensearch create secret generic aims-opensearch-admin \
    --from-literal=OPENSEARCH_INITIAL_ADMIN_PASSWORD="$(openssl rand -base64 18 | tr -d '/+=')Aa1!"
helm upgrade --install opensearch opensearch/opensearch --version 3.7.0 -n opensearch --create-namespace \
  -f $R/opensearch-values.yaml --wait --timeout 15m
kubectl apply --server-side --force-conflicts -f $P/30-observability.yaml
