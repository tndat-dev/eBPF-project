#!/usr/bin/env bash
# 13: Chuẩn bị node cho Pulse trên cụm mới (Phần II mục 12.4.1). Chạy từ máy trạm, cần LAB_SUDO_PASSWORD.
# Mọi node: gói nfs-common, python3-venv; NFS 10.1.16.233:/sentinel-pulse automount ở /mnt/sentinel-pulse-archive.
# Worker: /etc/sentinel-pulse (config worker của lượt), /opt/sentinel-pulse (bản sao sentinel_pulse/ từ checkout ~/eBPF-project, venv cho resolver, runtime-venv có numpy
# theo sentinel_pulse/requirements-lock.txt), unit sentinel-pulse-resolver.
# Master: gcc (plan_run biên dịch fixture tĩnh), sshpass, /home/dat/ml-venv (launch_run.sh, install_services) và
# /home/dat/.venvs/sentinel-pulse (fit_final_models.sh, analyze_live_run.sh) theo requirements-lock.txt; known_hosts của
# dat có 3 worker (launch_run.sh dùng StrictHostKeyChecking=yes).
# Probe build và proof làm riêng (mục 12.4.2); unit của lượt chạy do launch_run.sh cài.
set -euo pipefail
: "${LAB_SUDO_PASSWORD:?đặt LAB_SUDO_PASSWORD}"
MASTER=234
WORKERS=(235 236 237)
FSTAB='10.1.16.233:/sentinel-pulse /mnt/sentinel-pulse-archive nfs4 noauto,x-systemd.automount,x-systemd.idle-timeout=0,_netdev,hard,timeo=600 0 0'

rs() { local ip=$1; shift; printf '%s\n' "$LAB_SUDO_PASSWORD" | ssh "10.1.16.$ip" "sudo -S -p '' bash -c $(printf '%q' "$*")"; }

nfs() {
  local ip=$1
  rs "$ip" "DEBIAN_FRONTEND=noninteractive apt-get install -y -q nfs-common python3-venv >/dev/null
    mkdir -p /mnt/sentinel-pulse-archive
    grep -q ' /mnt/sentinel-pulse-archive ' /etc/fstab || echo '$FSTAB' >> /etc/fstab
    systemctl daemon-reload
    u=\$(systemd-escape --path --suffix=automount /mnt/sentinel-pulse-archive)
    systemctl restart \"\$u\"
    ls /mnt/sentinel-pulse-archive >/dev/null && findmnt -n -o SOURCE,FSTYPE -T /mnt/sentinel-pulse-archive"
}

worker() {
  local ip=$1
  ssh "10.1.16.$ip" 'git -C ~/eBPF-project pull -q --ff-only'
  rs "$ip" "set -e
    install -d -m 0755 /opt/sentinel-pulse
    install -d -m 0755 /etc/sentinel-pulse   # install_services.py ghi config worker của lượt vào đây
    rm -rf /opt/sentinel-pulse/sentinel_pulse
    cp -r /home/dat/eBPF-project/sentinel_pulse /opt/sentinel-pulse/sentinel_pulse
    git -C /home/dat/eBPF-project rev-parse HEAD > /opt/sentinel-pulse/SOURCE_COMMIT
    test -x /opt/sentinel-pulse/venv/bin/python || python3 -m venv /opt/sentinel-pulse/venv
    test -x /opt/sentinel-pulse/runtime-venv/bin/python || python3 -m venv /opt/sentinel-pulse/runtime-venv
    /opt/sentinel-pulse/runtime-venv/bin/pip install -q --disable-pip-version-check \$(grep -E '^numpy==' /opt/sentinel-pulse/sentinel_pulse/requirements-lock.txt)
    install -m 0644 /opt/sentinel-pulse/sentinel_pulse/systemd/sentinel-pulse-resolver.service /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable -q sentinel-pulse-resolver.service
    systemctl restart sentinel-pulse-resolver.service
    for _ in \$(seq 30); do test -s /run/sentinel-pulse/allowed-cgroups && break; sleep 1; done
    echo \"\$(hostname): commit \$(cut -c1-7 /opt/sentinel-pulse/SOURCE_COMMIT), numpy \$(/opt/sentinel-pulse/runtime-venv/bin/python -c 'import numpy; print(numpy.__version__)'), \$(wc -l < /run/sentinel-pulse/allowed-cgroups) cgroup production\""
}

master() {
  rs "$MASTER" "DEBIAN_FRONTEND=noninteractive apt-get install -y -q gcc libc6-dev sshpass graphviz >/dev/null"
  ssh "10.1.16.$MASTER" 'set -e; git -C ~/eBPF-project pull -q --ff-only
    lock=~/eBPF-project/sentinel_pulse/requirements-lock.txt
    for v in ~/ml-venv ~/.venvs/sentinel-pulse; do
      test -x $v/bin/python || python3 -m venv $v
      $v/bin/pip install -q --disable-pip-version-check -r $lock
    done
    install -d -m 700 ~/.ssh; touch ~/.ssh/known_hosts
    for w in '"${WORKERS[*]}"'; do ssh-keygen -F 10.1.16.$w >/dev/null || ssh-keyscan -t ed25519 10.1.16.$w 2>/dev/null >> ~/.ssh/known_hosts; done
    echo "master: gcc $(gcc -dumpversion), $(~/ml-venv/bin/python -c "import numpy, scipy; print(\"numpy\", numpy.__version__, \"scipy\", scipy.__version__)"), known_hosts $(grep -c . ~/.ssh/known_hosts)"'
}

for ip in "$MASTER" "${WORKERS[@]}"; do echo "== NFS .$ip"; nfs "$ip"; done
echo "== master .$MASTER"; master
for ip in "${WORKERS[@]}"; do echo "== worker .$ip"; worker "$ip"; done
