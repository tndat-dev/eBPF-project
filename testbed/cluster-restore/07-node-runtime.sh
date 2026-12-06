#!/usr/bin/env bash
# 07: gVisor (runsc) trên 3 worker và audit log kube-apiserver trên master, như cụm cũ.
# Chạy từ máy trạm (ssh key tới 10.1.16.234-237); sudo đọc mật khẩu từ LAB_SUDO_PASSWORD.
# Script nút lấy từ repo AIMS: configure-gvisor-worker.sh, configure-audit-node.sh + audit/audit-policy.yaml.
# (configure-kube-apiserver-audit.sh của AIMS đòi >= 3 control-plane nên gọi thẳng script nút.)
set -euo pipefail
: "${LAB_SUDO_PASSWORD:?}"
K=An-Internet-Media-Store/Programming/k8s
rs(){ local ip=$1; shift; printf '%s\n' "$LAB_SUDO_PASSWORD" | ssh "10.1.16.$ip" "sudo -S -p '' $*"; }
# Ubuntu 26.04 chạy runc dưới profile AppArmor "runc"; profile aims-restricted của repo AIMS không cho nhận
# tín hiệu từ peer đó, nên kubelet không dừng được container (pod kẹt Terminating, dmesg: apparmor DENIED
# operation="signal" profile="aims-restricted" peer="runc"). Bản dẫn xuất thêm hai quy tắc nhận tín hiệu.
AA=/tmp/aims-restricted.apparmor
for ip in 235 236 237; do
  ssh 10.1.16.$ip "test -d $K || git clone -q https://github.com/tndat-dev/An-Internet-Media-Store; \
    sed 's#^  /proc/\*\* r,#&\n\n  signal (receive) peer=runc,\n  signal (receive) peer=unconfined,#' \
    $K/node-profiles/aims-restricted.apparmor > $AA"
  rs $ip bash $K/scripts/install-node-security-profiles.sh $K/node-profiles/aims-runtime.json $AA
done
declare -A NODE=([235]=worker1 [236]=worker2 [237]=worker3)
for ip in 235 236 237; do                       # lần lượt từng worker (restart containerd + kubelet)
  ssh 10.1.16.$ip "test -d $K || git clone -q https://github.com/tndat-dev/An-Internet-Media-Store"
  rs $ip bash $K/scripts/configure-gvisor-worker.sh
  ssh 10.1.16.234 "kubectl wait --for=condition=Ready node/${NODE[$ip]} --timeout=5m && \
    kubectl label node ${NODE[$ip]} runtime.gvisor.dev/enabled=true --overwrite"
  # restart containerd làm ztunnel mất pod của node (HBONE 15008 "Connection refused"): cho istio-cni
  # đồng bộ lại pod ambient với ztunnel (chi tiết: 11-recover-after-node-restart.sh)
  ssh 10.1.16.234 "kubectl -n kube-system delete pod -l k8s-app=istio-cni-node --field-selector spec.nodeName=${NODE[$ip]} --wait && \
    kubectl -n kube-system rollout status ds/istio-cni-node --timeout=3m"
done
rs 234 bash $K/scripts/configure-audit-node.sh /home/dat/$K/audit/audit-policy.yaml
for _ in $(seq 1 60); do ssh 10.1.16.234 'kubectl get --raw=/readyz' >/dev/null 2>&1 && break; sleep 5; done
ssh 10.1.16.234 'kubectl get --raw=/readyz; echo; kubectl get nodes'
