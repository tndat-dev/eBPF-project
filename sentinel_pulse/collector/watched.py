"""What the probe watches: the namespace whose containers are scored, the workload key of a container and the syscalls that
the kernel program counts apart (pulse_counter_ids.h holds the same ids in the same order)."""
# Namespace được theo dõi, khoá workload và danh sách syscall mà probe đếm riêng (thứ tự trùng pulse_counter_ids.h).

# The resolver decides which containers are watched on a node (--namespace).
WATCHED_NAMESPACES = ('production',)

# x86-64 syscall ids (Linux v6.8, arch/x86/entry/syscalls/syscall_64.tbl); every other call is in the full histogram.
TRACKED_SYSCALLS = {
    0: "read",
    1: "write",
    2: "open",
    3: "close",
    9: "mmap",
    10: "mprotect",
    41: "socket",
    42: "connect",
    43: "accept",
    44: "sendto",
    45: "recvfrom",
    56: "clone",
    59: "execve",
    90: "chmod",
    101: "ptrace",
    105: "setuid",
    106: "setgid",
    126: "capset",
    155: "pivot_root",
    165: "mount",
    257: "openat",
    272: "unshare",
    288: "accept4",
    299: "recvmmsg",
    307: "sendmmsg",
    308: "setns",
    317: "seccomp",
    322: "execveat",
    435: "clone3",
}


def workload_key(metadata: dict) -> str:
    namespace = metadata.get("namespace", "unknown")
    workload = metadata.get("workload_name") or metadata.get("role", "unknown")
    container = metadata.get("container_name", "unknown")
    return f"{namespace}/{workload}:{container}"
