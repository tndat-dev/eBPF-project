"""Functional groups of x86-64 syscalls for DeSFAM's 'categorical frequencies' (paper section IV.D.3: 'file I/O, memory,
network, ...'). The paper names three groups and gives no table; the ten groups here are registered in amendment 8 of
baseline-comparison-v1. Names not listed (and unknown names) are 'other'."""
# Nhóm chức năng của syscall x86-64 cho đặc trưng tần suất theo nhóm của DeSFAM (bài chỉ nêu ví dụ, bảng này tự đặt).
from __future__ import annotations

GROUPS = ('file', 'memory', 'network', 'process', 'ipc_sync', 'signal', 'time', 'identity', 'system', 'other')

_TABLE = {
    'file': """read write open openat openat2 close close_range creat lseek llseek pread64 pwrite64 readv writev preadv
        preadv2 pwritev pwritev2 stat fstat lstat newfstatat statx fstatfs statfs access faccessat faccessat2 truncate
        ftruncate fsync fdatasync sync syncfs sync_file_range rename renameat renameat2 mkdir mkdirat rmdir unlink
        unlinkat link linkat symlink symlinkat readlink readlinkat chmod fchmod fchmodat fchmodat2 chown fchown lchown
        fchownat utime utimes utimensat futimesat getdents getdents64 dup dup2 dup3 fcntl ioctl flock fallocate
        fadvise64 sendfile splice tee vmsplice copy_file_range getcwd chdir fchdir umask mknod mknodat getxattr
        lgetxattr fgetxattr setxattr lsetxattr fsetxattr listxattr llistxattr flistxattr removexattr lremovexattr
        fremovexattr inotify_init inotify_init1 inotify_add_watch inotify_rm_watch fanotify_init fanotify_mark
        name_to_handle_at open_by_handle_at io_setup io_destroy io_submit io_cancel io_getevents io_pgetevents
        io_uring_setup io_uring_enter io_uring_register readahead""",
    'memory': """mmap munmap mremap mprotect pkey_mprotect pkey_alloc pkey_free brk madvise process_madvise mlock mlock2
        munlock mlockall munlockall mincore msync remap_file_pages mbind get_mempolicy set_mempolicy
        set_mempolicy_home_node migrate_pages move_pages membarrier memfd_create memfd_secret userfaultfd
        process_vm_readv process_vm_writev map_shadow_stack""",
    'network': """socket socketpair bind listen accept accept4 connect getsockname getpeername sendto recvfrom sendmsg
        recvmsg sendmmsg recvmmsg shutdown setsockopt getsockopt""",
    'process': """fork vfork clone clone3 execve execveat exit exit_group wait4 waitid kill tkill tgkill getpid getppid
        gettid getpgid setpgid getpgrp getsid setsid prctl arch_prctl set_tid_address sched_yield sched_setparam
        sched_getparam sched_setscheduler sched_getscheduler sched_get_priority_max sched_get_priority_min
        sched_rr_get_interval sched_setaffinity sched_getaffinity sched_setattr sched_getattr getpriority
        setpriority ptrace getrlimit setrlimit prlimit64 getrusage times set_robust_list get_robust_list rseq
        pidfd_open pidfd_send_signal pidfd_getfd kcmp personality vhangup uname getcpu seccomp""",
    'ipc_sync': """pipe pipe2 futex futex_waitv futex_wait futex_wake futex_requeue poll ppoll select pselect6 epoll_create
        epoll_create1 epoll_ctl epoll_wait epoll_pwait epoll_pwait2 eventfd eventfd2 msgget msgsnd msgrcv msgctl
        semget semop semtimedop semctl shmget shmat shmdt shmctl mq_open mq_unlink mq_timedsend mq_timedreceive
        mq_notify mq_getsetattr""",
    'signal': """rt_sigaction rt_sigprocmask rt_sigreturn rt_sigpending rt_sigtimedwait rt_sigqueueinfo
        rt_tgsigqueueinfo rt_sigsuspend sigaltstack signalfd signalfd4 pause alarm""",
    'time': """nanosleep clock_nanosleep clock_gettime clock_settime clock_getres clock_adjtime gettimeofday
        settimeofday time adjtimex getitimer setitimer timer_create timer_settime timer_gettime timer_getoverrun
        timer_delete timerfd_create timerfd_settime timerfd_gettime""",
    'identity': """getuid geteuid getgid getegid setuid setgid setreuid setregid setresuid setresgid getresuid getresgid
        setfsuid setfsgid getgroups setgroups capget capset keyctl add_key request_key""",
    'system': """mount umount2 mount_setattr move_mount open_tree fsopen fsconfig fsmount fspick pivot_root chroot
        unshare setns init_module finit_module delete_module kexec_load kexec_file_load bpf perf_event_open reboot
        swapon swapoff sethostname setdomainname syslog sysinfo acct quotactl quotactl_fd iopl ioperm
        lookup_dcookie open_tree_attr landlock_create_ruleset landlock_add_rule landlock_restrict_self
        cachestat""",
}

GROUP_OF = {name: g for g, names in _TABLE.items() for name in names.split()}


def group_index(name: str) -> int:
    return GROUPS.index(GROUP_OF.get(name, 'other'))


# Paper Table 2 (MITRE ATT&CK mapping). 'userns' is not a syscall name and is left out.
SEVERITY = {'ptrace': 9, 'execve': 8, 'clone': 7, 'setuid': 8, 'mprotect': 7, 'socket': 6, 'kill': 5, 'unshare': 9,
            'mount': 8, 'chroot': 8, 'setns': 9, 'bpf': 7}
