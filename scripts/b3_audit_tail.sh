#!/bin/bash
# b3-audit-v1: giữ mọi bản ghi audit pods/exec của API server trong suốt lượt B3 (log gốc chỉ giữ khoảng 16 giờ).
# Chạy bằng root trên mỗi master (log 0600 root): tail -F theo tên nên vẫn đọc tiếp khi log xoay vòng; chỉ lọc dòng, rất nhẹ.
#   b3_audit_tail.sh OUTPUT.jsonl
set -u
out=$1
mkdir -p "$(dirname "$out")"
exec tail -n0 -F /var/log/kubernetes/audit/audit.log 2>/dev/null | grep --line-buffered '"subresource":"exec"' >> "$out"
