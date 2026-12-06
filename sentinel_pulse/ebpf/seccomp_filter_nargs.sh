#!/bin/sh
# In số tham số của hàm kernel __seccomp_filter, đọc từ BTF của kernel đang chạy (Linux 6.8: 3, Linux 7.0: 2).
# Makefile dùng số này để chọn chữ ký fexit của pulse_seccomp_skip. Không in gì nếu không đọc được BTF.
btf=/sys/kernel/btf/vmlinux
raw=$(bpftool btf dump file "$btf" format raw 2>/dev/null) || exit 0
id=$(printf '%s\n' "$raw" | sed -n "s/^\[[0-9]*\] FUNC '__seccomp_filter' type_id=\([0-9]*\) .*/\1/p")
[ -n "$id" ] || exit 0
printf '%s\n' "$raw" | sed -n "s/^\[$id\] FUNC_PROTO '(anon)' ret_type_id=[0-9]* vlen=\([0-9]*\)$/\1/p"
