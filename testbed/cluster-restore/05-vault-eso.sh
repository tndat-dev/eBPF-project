#!/usr/bin/env bash
# 05: Vault HA (raft, 3 pod) + nạp secret AIMS + ExternalSecrets (platform/15-external-secrets.yaml).
# Không khôi phục Vault cũ (khoá unseal của cụm cũ không dùng lại); khởi tạo Vault mới.
# Kết quả "vault operator init" chỉ lưu trên master, quyền 600, không ghi vào repo hay tài liệu.
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
R=~/restore-1206
INIT=${VAULT_INIT_FILE:?đặt VAULT_INIT_FILE tới file 600 ngoài repo}
grep -v "aims.io/" $P/vault-values.yaml | sed 's/longhorn/nfs-aims/' > $R/vault-values.yaml
helm upgrade --install vault hashicorp/vault --version 0.35.0 -n vault --create-namespace \
  -f $R/vault-values.yaml --timeout 10m
for i in 0 1 2; do kubectl -n vault wait --for=jsonpath='{.status.phase}'=Running pod/vault-$i --timeout=10m; done
v(){ kubectl -n vault exec -i "$1" -c vault -- "${@:2}"; }
if ! v vault-0 vault status -format=json | jq -e .initialized >/dev/null; then
  umask 077; v vault-0 vault operator init -key-shares=5 -key-threshold=3 -format=json > "$INIT"
fi
unseal(){ for k in 0 1 2; do v "$1" vault operator unseal "$(jq -r ".unseal_keys_b64[$k]" "$INIT")" >/dev/null; done; }
unseal vault-0
for i in 1 2; do
  v vault-$i vault status -format=json | jq -e '.initialized' >/dev/null || \
    v vault-$i vault operator raft join http://vault-0.vault-internal:8200 >/dev/null
  unseal vault-$i
done
T=$(jq -r .root_token "$INIT")
vt(){ kubectl -n vault exec -i vault-0 -c vault -- env VAULT_TOKEN="$T" vault "$@"; }
vt secrets list -format=json | jq -e '."aims/"' >/dev/null || vt secrets enable -path=aims kv-v2
vt auth list -format=json | jq -e '."kubernetes/"' >/dev/null || vt auth enable kubernetes
vt write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc:443 >/dev/null
printf 'path "aims/data/*" { capabilities = ["read"] }\npath "aims/metadata/*" { capabilities = ["read","list"] }\n' \
  | vt policy write external-secrets -
vt write auth/kubernetes/role/external-secrets bound_service_account_names=external-secrets \
  bound_service_account_namespaces=external-secrets policies=external-secrets ttl=1h >/dev/null
# Nạp aims/production từ secret đang chạy (giá trị đi qua pipe, không in ra)
{
  kubectl -n production get secret aims-runtime -o json | jq '.data | map_values(@base64d)'
  kubectl -n production get secret aims-minio-env -o json | jq -r '.data["config.env"] | @base64d' \
    | sed -n 's/^export \(MINIO_ROOT_[A-Z]*\)="\(.*\)"$/\1 \2/p' | jq -R 'split(" ") | {(.[0]): .[1]}'
  kubectl -n opensearch get secret aims-opensearch-admin -o json | jq '.data | map_values(@base64d)'
} | jq -s 'add' | vt kv put aims/production - >/dev/null
vt kv metadata get -format=json aims/production | jq '{current_version: .data.current_version}'
kubectl apply --server-side --force-conflicts -f $P/15-external-secrets.yaml
kubectl wait --for=condition=Ready clustersecretstore/vault --timeout=2m
kubectl get externalsecret -A
