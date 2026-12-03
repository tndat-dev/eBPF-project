#!/usr/bin/env python3
"""Application request latency with and without the Pulse probe (protocol app-overhead-v1).

Runs on k8s-master (.234) as dat, standard library only:
  python3 app_overhead_ab.py --credential /home/dat/.pulse-recovery-credential-20261005 --output /var/tmp/app-overhead
An open-loop client sends 8 requests/s through the Istio ingress NodePort for the whole run while the probe is
attached to / detached from the three workers in 300 s blocks (off-probe in odd rounds, probe-off in even rounds).
Writes requests.jsonl (one line per request) and blocks.jsonl (one line per block, with worker CPU and memory).

load-cost-v1 adds --rate (requests/s of the open loop) and --worker-unit: instead of the bare probe, the 'probe' condition
starts the complete Pulse worker unit of a run (loader + scoring worker, as deployed) and stops it at the end of the block;
--worker-status gives that run's STATUS.json path with {node} for the node name, read on the NFS to know the worker scores.
"""
# Đo độ trễ request của ứng dụng có/không có probe (thiết kế app-overhead-v1; chi phí trên request chưa đo trong đồ án).
import argparse
import concurrent.futures
import json
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

WORKERS = ['10.1.16.237', '10.1.16.238', '10.1.16.239']
ENDPOINTS = ['/', '/api/health/', '/api/products/', '/api/products/?page=1']
PORT = 31088
LOADER = '/home/dat/pulse-matched-20261015/build/pulse_counter_extended_loader'
OBJECT = '/home/dat/pulse-matched-20261015/build/pulse_counter_extended.bpf.o'
UNIT = 'pulse-app-overhead-probe'
LOADER_ARGS = ''      # improvement-round-v1 D7: '--tokens grams' for the token probe
MIN_AVAILABLE_KB = 4 << 20
MAX_ERROR_SHARE = 0.20
WORKER_UNIT = None    # load-cost-v1: the complete worker unit instead of the bare probe
WORKER_STATUS = None  # its STATUS.json path on the NFS, with {node}
NODE_NAMES = {'10.1.16.237': 'k8s-worker1.local', '10.1.16.238': 'k8s-worker4.local', '10.1.16.239': 'k8s-worker3.local'}
WORKER_READY_SECONDS = 120


class Lab:
    def __init__(self, credential):
        self.credential = credential

    def run(self, host, cmd, root=False, timeout=60):
        if root:
            cmd = "sudo -S -p '' sh -c " + json.dumps(cmd)
        with open(self.credential) as pw:   # sudo reads the password on stdin, as launch_run.sh does
            r = subprocess.run(['sshpass', '-f', self.credential, 'ssh', '-o', 'StrictHostKeyChecking=yes',
                                '-o', 'UserKnownHostsFile=/home/dat/.ssh/known_hosts', f'dat@{host}', cmd],
                               stdin=pw if root else subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip()

    def each(self, fn):
        with concurrent.futures.ThreadPoolExecutor(len(WORKERS)) as ex:
            return dict(zip(WORKERS, ex.map(fn, WORKERS)))


def node_state(lab, host):
    """(cpu jiffies busy, total) from /proc/stat, MemAvailable kB."""
    _, out = lab.run(host, "head -1 /proc/stat; grep MemAvailable /proc/meminfo")
    cpu, mem = out.splitlines()
    v = [int(x) for x in cpu.split()[1:]]
    total = sum(v[:8]); idle = v[3] + v[4]
    return dict(busy=total - idle, total=total, mem_available_kb=int(mem.split()[1]))


def precheck(lab, host):
    _, out = lab.run(host, "systemctl list-units --no-legend --plain --state=active 'pulse-matched-worker-*' "
                           "'sentinel-pulse-collector*' | wc -l; ps -eo comm= | grep -c '^pulse_counter' || true")
    units, loaders = (int(x) for x in out.split())
    return units == 0 and loaders == 0


def worker_status(host):
    try:
        return json.loads(Path(WORKER_STATUS.format(node=NODE_NAMES[host])).read_text())
    except (OSError, ValueError):
        return {}


def attach_worker(lab, host):
    """Start the worker unit; ready once its STATUS reports a new segment running (models loaded, loader attached)."""
    before = worker_status(host).get('current_segment'); t0 = time.time()
    lab.run(host, f'systemctl reset-failed {WORKER_UNIT} 2>/dev/null; systemctl start {WORKER_UNIT}', root=True)
    while time.time() - t0 < WORKER_READY_SECONDS:
        st = worker_status(host)
        if st.get('state') == 'running' and st.get('current_segment') != before and st.get('updated_at_unix', 0) > t0:
            return True
        time.sleep(2)
    return False


def attach(lab, host):
    if WORKER_UNIT:
        return attach_worker(lab, host)
    lab.run(host, f'systemctl reset-failed {UNIT} 2>/dev/null; systemd-run --unit={UNIT} --property=CPUAccounting=yes '
                  f'--property=StandardOutput=null {LOADER} --object {OBJECT} '
                  f'--allow-cgroup-file /run/sentinel-pulse/allowed-cgroups --interval-ms 500 {LOADER_ARGS}', root=True)
    time.sleep(3)
    return lab.run(host, f'systemctl is-active {UNIT}')[1] == 'active'


def unit_cpu(lab, host):
    """CPU nanoseconds used so far by the worker unit (loader child included)."""
    out = lab.run(host, f'systemctl show -p CPUUsageNSec --value {WORKER_UNIT}')[1]
    return int(out) if out.isdigit() else None


def detach(lab, host):
    """Stop the probe (or worker) unit; returns its CPU nanoseconds (None when it was not running)."""
    unit = WORKER_UNIT or UNIT
    _, out = lab.run(host, f'systemctl show -p CPUUsageNSec --value {unit}; systemctl stop {unit} 2>/dev/null; '
                           f'systemctl reset-failed {unit} 2>/dev/null; true', root=True, timeout=150)
    first = out.splitlines()[0] if out else ''
    return int(first) if first.isdigit() else None


class Client:
    def __init__(self, path, rate=8.0, threads=32, timeout=5.0):
        self.out = open(path, 'a'); self.lock = threading.Lock(); self.rate = rate; self.timeout = timeout
        self.pool = concurrent.futures.ThreadPoolExecutor(threads); self.stop = threading.Event()
        self.thread = threading.Thread(target=self.schedule, daemon=True)

    def one(self, k, scheduled):
        endpoint = ENDPOINTS[k % len(ENDPOINTS)]; host = WORKERS[(k // len(ENDPOINTS)) % len(WORKERS)]
        sent = time.time(); status = None; error = None; size = 0
        try:
            with urllib.request.urlopen(f'http://{host}:{PORT}{endpoint}', timeout=self.timeout) as r:
                size = len(r.read()); status = r.status
        except urllib.error.HTTPError as e:
            status = e.code
        except Exception as e:   # timeouts, resets: counted as errors, never retried
            error = type(e).__name__
        row = dict(k=k, endpoint=endpoint, host=host, scheduled=scheduled, sent=sent, done=time.time(),
                   status=status, error=error, bytes=size)
        with self.lock:
            self.out.write(json.dumps(row) + '\n')

    def schedule(self):
        t0 = time.time(); k = 0
        while not self.stop.is_set():
            at = t0 + k / self.rate
            delay = at - time.time()
            if delay > 0:
                time.sleep(delay)
            self.pool.submit(self.one, k, at); k += 1

    def flush_errors(self, start, end):
        """Share of failed requests scheduled in [start, end) (read back from the file)."""
        with self.lock:
            self.out.flush()
        n = bad = 0
        for line in open(self.out.name):
            d = json.loads(line)
            if start <= d['scheduled'] < end:
                n += 1; bad += d['status'] != 200
        return bad / n if n else 1.0

    def close(self):
        self.stop.set()
        if self.thread.ident:
            self.thread.join()
        self.pool.shutdown(wait=True)
        with self.lock:
            self.out.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--credential', required=True); ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--rounds', type=int, default=12); ap.add_argument('--block-seconds', type=float, default=300)
    ap.add_argument('--warmup-seconds', type=float, default=60)
    ap.add_argument('--loader', help='loader path on the workers (default: the matched probe of app-overhead-v1)')
    ap.add_argument('--object', help='BPF object path on the workers')
    ap.add_argument('--loader-args', default='', help="extra loader arguments, e.g. '--tokens grams'")
    ap.add_argument('--rate', type=float, default=8.0, help='open-loop requests per second (load-cost-v1 levels)')
    ap.add_argument('--threads', type=int, default=32)
    ap.add_argument('--worker-unit', help='complete worker unit started in the probe condition (load-cost-v1)')
    ap.add_argument('--worker-status', help='STATUS.json path of that run on the NFS, with {node}')
    a = ap.parse_args()
    global LOADER, OBJECT, LOADER_ARGS, WORKER_UNIT, WORKER_STATUS
    LOADER, OBJECT, LOADER_ARGS = a.loader or LOADER, a.object or OBJECT, a.loader_args
    WORKER_UNIT, WORKER_STATUS = a.worker_unit, a.worker_status
    if bool(WORKER_UNIT) != bool(WORKER_STATUS):
        ap.error('--worker-unit and --worker-status go together')
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))   # systemctl stop -> finally detaches the probe
    lab = Lab(a.credential); a.output.mkdir(parents=True, exist_ok=True)
    blocks = open(a.output / 'blocks.jsonl', 'a')
    def log(**row):
        blocks.write(json.dumps(dict(row, at=time.time())) + '\n'); blocks.flush()
    if not all(lab.each(lambda h: precheck(lab, h)).values()):
        log(event='refused', reason='a live worker, the collector or a Pulse loader is active'); sys.exit(3)
    client = Client(a.output / 'requests.jsonl', rate=a.rate, threads=a.threads)
    log(event='start', rounds=a.rounds, block_seconds=a.block_seconds, rate=client.rate, endpoints=ENDPOINTS, workers=WORKERS,
        worker_unit=WORKER_UNIT, loader=None if WORKER_UNIT else LOADER)
    client.thread.start()
    try:
        time.sleep(a.warmup_seconds)
        for rnd in range(1, a.rounds + 1):
            for cond in (('off', 'probe') if rnd % 2 else ('probe', 'off')):
                before = lab.each(lambda h: node_state(lab, h))
                low = [h for h, s in before.items() if s['mem_available_kb'] < MIN_AVAILABLE_KB]
                if low:
                    log(event='stopped', reason='MemAvailable below 4 GiB', hosts=low); return
                if cond == 'probe' and not all(lab.each(lambda h: attach(lab, h)).values()):
                    log(event='stopped', reason='probe did not start on every worker'); return
                if WORKER_UNIT:   # load-cost-v1: CPU counted from the moment every worker scores to the block end,
                    before = lab.each(lambda h: node_state(lab, h))   # so start-up and segment sealing stay out
                    cpu0 = lab.each(lambda h: unit_cpu(lab, h)) if cond == 'probe' else None
                start = time.time(); time.sleep(a.block_seconds); end = time.time()
                if WORKER_UNIT:
                    after = lab.each(lambda h: node_state(lab, h))
                    cpu_ns = None
                    if cond == 'probe':
                        cpu1 = lab.each(lambda h: unit_cpu(lab, h)); lab.each(lambda h: detach(lab, h))
                        cpu_ns = {h: None if cpu0[h] is None or cpu1[h] is None else cpu1[h] - cpu0[h] for h in WORKERS}
                else:
                    cpu_ns = lab.each(lambda h: detach(lab, h)) if cond == 'probe' else None
                    after = lab.each(lambda h: node_state(lab, h))
                errors = client.flush_errors(start, end - client.timeout)
                log(event='block', round=rnd, condition=cond, start=start, end=end, probe_cpu_ns=cpu_ns,
                    nodes={h: dict(busy=after[h]['busy'] - before[h]['busy'], total=after[h]['total'] - before[h]['total'],
                                   mem_available_kb=after[h]['mem_available_kb']) for h in WORKERS}, error_share=errors)
                if errors > MAX_ERROR_SHARE:
                    log(event='stopped', reason='more than 20 % of the block failed'); return
        log(event='finished')
    finally:
        lab.each(lambda h: detach(lab, h))
        client.close()
        log(event='closed')


if __name__ == '__main__':
    main()
