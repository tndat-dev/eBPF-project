#!/usr/bin/env bash
# 02: Tetragon và Falco (cụm cũ: tetragon 1.6.1, falco 9.1.0 driver modern_ebpf).
# Cụm mới kernel 7.0 nên dùng chart mới nhất.
set -euo pipefail
helm upgrade --install tetragon cilium/tetragon --version 1.8.0 -n kube-system --wait --timeout 10m
helm upgrade --install falco falcosecurity/falco --version 9.2.2 -n falco --create-namespace \
  --set driver.kind=modern_ebpf --set falcosidekick.enabled=false --set tty=true --wait --timeout 10m
