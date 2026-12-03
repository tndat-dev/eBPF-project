"""Per-node worker of a live run: the token probe's windows scored by the token models, every 0.5 s.

The loader prints one frame every 0.5 s: a cumulative count snapshot per watched container, the token windows
(``token_grams``) that closed, the program names of exec sessions and the gram-map counters, then ``snapshot_end``.
For every frame the worker writes

- ``decisions.jsonl``: a ``token-score`` row per scored token window (the alert path: ``candidate_alert_preview`` is
  the token branch's alarm) and a ``container-window`` row per watched container whose counters advanced (its
  identity and syscall total: the replica time that burden is divided by, idle containers included);
- ``tokens.jsonl``: every token window with its grams, for learning and offline rescoring;
- a local copy of ``decisions.jsonl`` under the worker's ``stream_root`` for the alert bridge and RCA.

Segments close every 30 min with SHA-256 seals of their files (``TERMINAL.json``).
"""
# ==============================================================================================================
# live_worker.py — WORKER CHẠY TRÊN MỖI NODE TRONG SUỐT MỘT LƯỢT (unit systemd pulse-matched-worker-<run>).
#   1) Kiểm toàn vẹn trước khi chạy: kernel đúng bản đã có proof; loader/object eBPF đúng SHA-256; proof hợp lệ;
#      mô hình token đúng SHA-256 (trong TokenBranch). Sai bất kỳ thứ gì → dừng.
#   2) Chạy loader làm process con (--interval-ms 500), đọc stdout từng dòng JSON.
#   3) Mỗi frame (kết thúc bằng snapshot_end): kiểm bộ đếm của từng container, ghi một dòng `container-window` cho mỗi
#      container có bộ đếm tăng (để tính replica-giờ); chấm từng cửa sổ token đã đóng bằng TokenBranch và ghi decision
#      `token-score` (cảnh báo thật); ghi tokens.jsonl.
#   4) Mỗi 30 phút đóng segment (sXXXXX) với SHA-256 từng file, mở segment mới.
#   5) Nhịp lệch ngoài 0,35–0,8 s → issue "cadence_gap"; loader im 30 s hoặc chết → issue và segment mới.
# ==============================================================================================================
from __future__ import annotations

import argparse
import fcntl
import json
import os
from pathlib import Path
import platform
import select
import signal
import subprocess
import time

from ..collector.watched import TRACKED_SYSCALLS, WATCHED_NAMESPACES, workload_key
from ..collector.token_capture import MapOverflow, token_window
from ..common import atomic_json
from ..detector.token_model import TokenBranch
from ..integrity import sha256_file
from .async_sink import AsyncSink, AsyncState

SNAPSHOT_CONTRACT = 'pulse-entered-plus-seccomp-skip-v1'     # the loader's count snapshot (cgroup_snapshot_extended)
TOKEN_FIELDS = ('token_alert_whole', 'token_native_score', 'token_native_threshold', 'token_session_score',
                'token_session_threshold', 'token_alert_stream', 'token_alert_program', 'token_alert_reason', 'token_incomplete',
                'session_events')


class NullSink:
    """Stands in for a file that a run does not write."""
    def write(self, _): pass
    def flush(self): pass
    def __enter__(self): return self
    def __exit__(self, *_): return False


# Kiểm một ảnh chụp bộ đếm (tổng khớp, 29 cột tracked khớp, 64 ô băm khớp) và tính HIỆU so với ảnh chụp trước của
# cùng container → số syscall trong 0,5 s vừa qua. Bộ đếm giảm (loader khởi động lại) → không có hiệu cho frame này.
def full_delta(row, previous):
    """(current counts, delta since the previous snapshot or None) of one count snapshot, after checking that the full
    histogram, the tracked counts and the 64 hash bins describe the same counts."""
    if row.get('telemetry_contract') != SNAPSHOT_CONTRACT:
        raise ValueError('wrong count snapshot contract')
    current = {int(k): int(v) for k, v in row['full_counts'].items()} 
    if any(not 0 <= k < 1024 or v < 0 for k, v in current.items()): #Phạm vi hợp lệ của ID và bộ đếm
        raise ValueError('invalid full-ID count')
    if sum(current.values()) != row['total']: #Khớp tổng số syscall
        raise ValueError('full-ID sum differs from Pulse total')
    for k in TRACKED_SYSCALLS:
        if current.get(k, 0) != int(row['counts'][str(k)]):
            raise ValueError('explicit count differs from full-ID word')
    bins = [0] * 64
    for k, v in current.items():
        bins[((k * 2654435761) & 0xffffffff) >> 26] += v
    if bins != row['syscall_bins']:
        raise ValueError('hash bins differ from full-ID projection')
    if previous is None or any(current.get(k, 0) < v for k, v in previous.items()):
        return current, None
    return current, {k: v - previous.get(k, 0) for k, v in current.items() if v - previous.get(k, 0)}


def container_identity(item):
    """Identity of a watched container from the resolver's metadata row, or None (not watched or incomplete)."""
    if not item or item.get('namespace') not in WATCHED_NAMESPACES:
        return None
    ident = {k: item.get(k) for k in ('node_name', 'pod_uid', 'container_name', 'workload_revision')}
    if not all(ident.values()) or 'unknown' in ident.values():
        return None
    return dict(ident, workload_key=workload_key(item))


def container_windows(pending, previous, metadata, boundary, window_start):
    """`container-window` rows of one frame: one per watched container whose counters advanced since the last frame.
    previous: {cgroup identity: counts}, updated in place."""
    rows = []
    for snap in pending:
        cg = str(snap['cgroup_id'])
        ident = container_identity(metadata.get(cg))
        current, delta = full_delta(snap, previous.get((cg, *(ident or {}).values())))
        if ident is None:
            continue
        previous[(cg, *ident.values())] = current
        if delta is None or window_start is None:
            continue
        rows.append(dict(status='container-window', cgroup_id=cg, window_start=window_start, window_end=boundary,
                         exact_total=sum(delta.values()), **ident))
    return rows


def token_decision(window, scored, binding):
    """The `token-score` decision of one scored token window."""
    return dict(status='token-score', branch='token', candidate_alert_preview=scored['token_alert'],
                window_start=window['window_end'] - .5, interval_ms=500, preview_emitted_at=window['token_scored_at'],
                **binding,
                **{k: window[k] for k in ('node_name', 'window_end', 'workload_key', 'pod_uid', 'container_name',
                                          'workload_revision', 'cgroup_id', 'run_id', 'capture_segment', 'token_score',
                                          'token_threshold', 'events')},
                **{k: window[k] for k in TOKEN_FIELDS if k in window})

#kiểm tra ràng buộc toàn vẹn (integrity & provenance binding) trước khi worker chạy thu thập dữ liệu
def check_binding(cfg):
    """Stop unless the kernel, the compiled probe and its proof are the ones the run registered."""
    if platform.release() != cfg['kernel']:
        raise ValueError('kernel differs from validated proof')
    for path, digest in cfg['artifacts'].items():
        if sha256_file(Path(path)) != digest:
            raise ValueError('compiled artifact changed')
    proof = Path(cfg['proof'])
    start, result = (json.loads((proof / name).read_text()) for name in ('START.json', 'RESULTS.json'))
    if (not result.get('valid') or start['kernel'] != platform.release()
            or any(start['artifact_sha256'].get(Path(p).name) != h for p, h in cfg['artifacts'].items())):
        raise ValueError('collector proof does not bind this kernel/build')


# Vòng đời của worker: kiểm toàn vẹn → lặp segment (mỗi segment một lần chạy loader) → hết `seconds` thì kết thúc.
def run(config_path):
    cfg = json.loads(config_path.read_text()); root = Path(cfg['output'])
    root.mkdir(parents=True, exist_ok=True)
    lock = (root / 'worker.lock').open('a'); fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    config_hash = sha256_file(config_path)
    state_path = root / 'STATUS.json'
    state: dict = json.loads(state_path.read_text()) if state_path.exists() else dict(
        state='registered', config_sha256=config_hash, completed_seconds=0., segments=0, frames=0, container_windows=0,
        issues=0, token_windows=0, token_scored=0, token_alerts=0, started_at_unix=time.time())
    if state['config_sha256'] != config_hash:
        raise ValueError('worker checkpoint binding changed')
    if (root / 'TERMINAL.json').exists():
        return
    check_binding(cfg)
    tokens_cfg = cfg['tokens']
    # Có `models` → chấm và báo; không có (lượt thu normal) → chỉ ghi tokens.jsonl để học sau.
    token_branch = TokenBranch(tokens_cfg['models'], sha256_file, session=tokens_cfg.get('session')) \
        if tokens_cfg.get('models') else None
    binding = dict(model_sha256=(tokens_cfg.get('models_document') or {}).get('sha256'),
                   session_sha256=(tokens_cfg.get('session_document') or {}).get('sha256'))
    stream_root = Path(cfg['stream_root'])
    status_writer = AsyncState(state_path, atomic_json)
    stop = False

#thiết lập cơ chế bắt tín hiệu dừng tiến trình (graceful shutdown) cho worker
    def stopped(*_):
        nonlocal stop
        stop = True
#bật stop = True giúp worker thoát khỏi vòng lặp đọc loader, đi vào khối finally để tắt tiến trình con child, đóng/flush các file log/stream
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stopped)
    # Vòng SEGMENT: completed_seconds chỉ cộng các nhịp đúng hạn, nên lượt chạy đủ `seconds` giây dữ liệu thật.
    while not stop and state['completed_seconds'] < cfg['seconds']:
        if os.statvfs(root).f_bavail * os.statvfs(root).f_frsize < cfg['minimum_free_bytes']:
            state.update(state='waiting_for_storage_recovery', updated_at_unix=time.time())
            status_writer.put(state); time.sleep(15); continue
        state['segments'] += 1; segment = root / 'segments' / f"s{state['segments']:05d}"
        while segment.exists():
            state['segments'] += 1; segment = root / 'segments' / f"s{state['segments']:05d}"
        segment.mkdir(parents=True)
        local_segment = stream_root / 'segments' / segment.name; local_segment.mkdir(parents=True, exist_ok=True)
        previous, metadata, mtime, pending, token_pending, buffer, last = {}, {}, None, [], [], b'', None
        programs = {}                 # exec-identity-v1: program hash -> command name (the loader prints every new hash)
        overflow = MapOverflow()      # D1: gram map full -> alert on the heaviest window (loader counters reset per segment)
        segment_begin = time.monotonic(); last_data = segment_begin; checkpoint = segment_begin
        child = None #tham chiếu tới tiến trình con loader sắp được khởi chạy.
        with AsyncSink(segment / 'decisions.jsonl') as decisions, AsyncSink(segment / 'tokens.jsonl') as tokens, \
             (segment / 'issues.jsonl').open('x') as issues, (segment / 'loader.log').open('x') as errors, \
             (local_segment / 'decisions.jsonl').open('x') as local:
            def issue(reason):
                state['issues'] += 1
                issues.write(json.dumps(dict(at=time.time(), reason=reason, not_normal=True)) + '\n'); issues.flush()
            try:
                # Khởi động loader; allow-list và metadata do cgroup_resolver ghi ở /run/sentinel-pulse/.
                child = subprocess.Popen([cfg['loader'], '--object', cfg['object'], '--allow-cgroup-file',
                                          '/run/sentinel-pulse/allowed-cgroups', '--interval-ms', '500', '--tokens',
                                          tokens_cfg.get('mode', 'grams')], stdout=subprocess.PIPE, stderr=errors)
                stdout = child.stdout
                assert stdout is not None
                while not stop and state['completed_seconds'] < cfg['seconds']:
                    if not select.select([stdout], [], [], 1)[0]: #Chờ dữ liệu có sẵn tối đa 1 giây
                        if child.poll() is not None or time.monotonic() - last_data > 30:
                            issue('loader_no_data_or_exit; recover_in_new_segment'); break
                        continue
                    chunk = os.read(stdout.fileno(), 65536) #64 KiB
                    if not chunk:
                        issue('loader_eof'); break
                    buffer += chunk; last_data = time.monotonic()
                    if len(buffer) > 8 * 1024 ** 2:
                        issue('oversized_frame'); break
                    while b'\n' in buffer:
                        line, buffer = buffer.split(b'\n', 1)
                        try:
                            row = json.loads(line)
                            kind = row['type']
                            if kind == 'cgroup_snapshot_extended':
                                pending.append(row); continue
                            if kind == 'stat':
                                state.setdefault('collector_stats', {})[row['name']] = int(row['cumulative']); continue
                            if kind == 'token_grams':
                                token_pending.append(row); continue
                            if kind == 'prog_names':                          # exec-identity-v1
                                programs.update(row['names']); tokens.write(line.decode() + '\n'); continue
                            if kind == 'token_drain':
                                state['token_drain'] = {k: row[k] for k in ('drain_seconds', 'entries_cumulative',
                                    'grams_cumulative', 'insert_fail_cumulative', 'dir_fail_cumulative')}; continue
                            # Hết frame: kiểm nhịp, nạp lại metadata nếu resolver vừa ghi, rồi xử lý mọi dòng đã gom.
                            if kind != 'snapshot_end':
                                raise ValueError('unexpected frame record')
                            boundary = float(row['observed_at']); now = time.time()
                            window_start = None
                            if last is not None:
                                gap = boundary - last
                                if .35 <= gap <= .8:
                                    state['completed_seconds'] += gap; window_start = last
                                else:
                                    issue('cadence_gap'); previous.clear()
                            last = boundary
                            meta = Path('/run/sentinel-pulse/cgroups.json')
                            if meta.stat().st_mtime_ns != mtime:
                                doc = json.loads(meta.read_text()); metadata = doc['cgroups']; mtime = meta.stat().st_mtime_ns
                                issues.write(json.dumps(dict(at=now, event='resolver_metadata', document=doc)) + '\n')
                            if len(pending) != int(row['targets']) or len(pending) != int(row['snapshots']):
                                raise ValueError('frame target cardinality differs')
                            if len({p['cgroup_id'] for p in pending}) != len(pending):
                                raise ValueError('duplicate cgroup')
                            for decision in container_windows(pending, previous, metadata, boundary, window_start):
                                decision.update(run_id=cfg['run_id'], capture_segment=segment.name, emitted_at=now)
                                out = json.dumps(decision, separators=(',', ':'), allow_nan=False) + '\n'
                                decisions.write(out); local.write(out); state['container_windows'] += 1
                            # PHẦN TOKEN — đường cảnh báo thật: chấm từng cửa sổ token đã đóng, ghi decision và tokens.jsonl.
                            heavy, incomplete = overflow.frame(state.get('token_drain'), token_pending)
                            if incomplete:
                                issue('gram_map_overflow')
                            for index, token_row in enumerate(token_pending):
                                window = token_window(token_row, metadata)
                                if window is None:
                                    continue
                                window.update(run_id=cfg['run_id'], capture_segment=segment.name, emitted_at=now)
                                scored = token_branch.score(window) if token_branch is not None else None
                                if scored is not None:
                                    if incomplete:
                                        scored['token_incomplete'] = True
                                    if index == heavy:
                                        scored.update(token_alert=True, token_alert_reason='gram_map_overflow')
                                    if 'token_alert_program' in scored:            # the name, not the hash, joins RCA's processes
                                        scored['token_alert_program'] = programs.get(str(scored['token_alert_program']))
                                    window.update(scored, token_scored_at=time.time())
                                    out = json.dumps(token_decision(window, scored, binding), separators=(',', ':'),
                                                     allow_nan=False) + '\n'
                                    decisions.write(out); local.write(out)
                                    state['token_scored'] += 1; state['token_alerts'] += scored['token_alert']
                                tokens.write(json.dumps(window, separators=(',', ':')) + '\n'); state['token_windows'] += 1
                            token_pending, pending = [], []
                            state['frames'] += 1
                            # Frame flush makes each alert available without waiting for later windows.
                            decisions.flush(); local.flush(); tokens.flush()
                        # Dữ liệu frame lỗi → ghi issue, bỏ frame, xoá lịch sử (không chấm trên dữ liệu nghi ngờ).
                        except (ValueError, KeyError, TypeError, OverflowError) as exc:
                            issue(str(exc)); pending, token_pending, last = [], [], None; previous.clear()
                    if time.monotonic() - checkpoint >= 5:
                        state.update(state='running', updated_at_unix=time.time(), current_segment=segment.name,
                                     node_name=platform.node(), shared_writes={s.path.name: dict(s.stats)
                                                                                for s in (decisions, tokens)})
                        status_writer.put(state); checkpoint = time.monotonic()
                        if (time.monotonic() - segment_begin >= 1800 or
                                os.statvfs(root).f_bavail * os.statvfs(root).f_frsize < cfg['minimum_free_bytes']):
                            break
            finally:
                if child is not None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill(); child.wait()
                decisions.close(); tokens.close()
                for sink in (issues, local):
                    sink.flush(); os.fsync(sink.fileno())
                # Niêm phong segment: SHA-256 của mọi file, để phân tích sau phát hiện file bị sửa.
                atomic_json(segment / 'TERMINAL.json', dict(finished_at_unix=time.time(), trailing_bytes=len(buffer),
                            trailing_snapshots=len(pending), seals={p.name: sha256_file(p) for p in segment.iterdir()
                                                                    if p.is_file()}))
                state.update(state='segment_closed', updated_at_unix=time.time()); status_writer.put(state)
        if not stop and state['completed_seconds'] < cfg['seconds']:
            time.sleep(2)
    status_writer.close()
    if not stop:
        state.update(state='completed_capture', finished_at_unix=time.time())
        atomic_json(state_path, state); atomic_json(root / 'TERMINAL.json', state)
    else:
        raise SystemExit(1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--config', type=Path, required=True)
    run(parser.parse_args().config)
