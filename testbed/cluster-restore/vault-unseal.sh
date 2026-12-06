#!/usr/bin/env bash
# Unseal Vault sau khi pod khởi động lại (Vault không tự unseal). Chạy trên master.
# VAULT_INIT_FILE: file kết quả "vault operator init" của bước 05 (quyền 600, ngoài repo).
set -euo pipefail
INIT=${VAULT_INIT_FILE:?}
for i in 0 1 2; do
  if kubectl -n vault exec vault-$i -c vault -- vault status -format=json | jq -e '.sealed == false' >/dev/null; then
    echo "vault-$i: đã unseal"; continue
  fi
  for k in 0 1 2; do
    kubectl -n vault exec vault-$i -c vault -- vault operator unseal "$(jq -r ".unseal_keys_b64[$k]" "$INIT")" >/dev/null || true
  done
  kubectl -n vault exec vault-$i -c vault -- vault status -format=json | jq -r '"vault-'$i': sealed=\(.sealed)"'
done
