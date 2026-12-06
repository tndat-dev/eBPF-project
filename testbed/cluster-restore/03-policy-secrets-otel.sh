#!/usr/bin/env bash
# 03: Kyverno, Gatekeeper, External Secrets, OpenTelemetry operator, Trivy operator.
# Giá trị theo cụm cũ và repo AIMS. Cụm mới không có pool aims.io/node-pool=system,
# nên gatekeeper-values.yaml dùng bản của repo AIMS bỏ hai dòng "aims.io/node-pool: system".
# Kyverno chart 3.9.2 (v1.19.2): v1.20 không còn nhận kyverno.io/v1 ClusterPolicy mà repo AIMS dùng.
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
R=~/restore-1206
grep -v "aims.io/node-pool" $P/gatekeeper-values.yaml > $R/gatekeeper-values.yaml
helm upgrade --install kyverno kyverno/kyverno --version 3.9.2 -n kyverno --create-namespace \
  --set admissionController.replicas=2 --set backgroundController.replicas=2 \
  --set cleanupController.replicas=2 --set reportsController.replicas=2 --wait --timeout 10m
helm upgrade --install gatekeeper gatekeeper/gatekeeper --version 3.23.1 -n gatekeeper-system --create-namespace \
  -f $R/gatekeeper-values.yaml --set replicas=2 --wait --timeout 5m
helm upgrade --install external-secrets external-secrets/external-secrets --version 2.15.0 \
  -n external-secrets --create-namespace --set installCRDs=true --wait --timeout 5m
helm upgrade --install opentelemetry-operator open-telemetry/opentelemetry-operator --version 0.130.0 \
  -n opentelemetry-operator --create-namespace \
  --set manager.collectorImage.repository=otel/opentelemetry-collector-k8s --wait --timeout 5m
helm upgrade --install trivy-operator aqua/trivy-operator --version 0.38.1 -n trivy-system --create-namespace \
  -f $P/trivy-operator-values.yaml --history-max 10 --wait --timeout 5m
