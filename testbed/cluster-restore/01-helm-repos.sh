#!/usr/bin/env bash
# 01: Helm repo cho các thành phần còn thiếu (theo danh sách repo của cụm cũ)
set -euo pipefail
helm repo add kyverno https://kyverno.github.io/kyverno/ --force-update
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts --force-update
helm repo add external-secrets https://charts.external-secrets.io --force-update
helm repo add hashicorp https://helm.releases.hashicorp.com --force-update
helm repo add cilium https://helm.cilium.io --force-update
helm repo add falcosecurity https://falcosecurity.github.io/charts --force-update
helm repo add grafana https://grafana.github.io/helm-charts --force-update
helm repo add open-telemetry https://open-telemetry.github.io/opentelemetry-helm-charts --force-update
helm repo add opensearch https://opensearch-project.github.io/helm-charts/ --force-update
helm repo add argo https://argoproj.github.io/argo-helm --force-update
helm repo add codecentric https://codecentric.github.io/helm-charts --force-update
helm repo add aqua https://aquasecurity.github.io/helm-charts/ --force-update
helm repo add vmware-tanzu https://vmware-tanzu.github.io/helm-charts --force-update
helm repo add minio-operator https://operator.min.io --force-update
helm repo update
