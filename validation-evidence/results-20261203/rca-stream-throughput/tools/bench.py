import sys,json,time,os,subprocess,tempfile,random,cProfile,pstats,pathlib,datetime as dt
sys.path.insert(0,sys.argv[1]); W=pathlib.Path('/var/tmp/rca-bench'); N=int(sys.argv[2]); prof=len(sys.argv)>3
from sentinel_pulse.rca import service as S
raw=[json.loads(l) for f in W.glob('raw-*.jsonl') for l in open(f) if l.startswith('{')]
raw=[r for r in raw if 'process_exec' in r or 'process_exit' in r or 'process_kprobe' in r or 'process_tracepoint' in r]
import collections
print('sample',len(raw),collections.Counter(k for r in raw for k in r if k.startswith('process')),'mean bytes',sum(len(json.dumps(r)) for r in raw)//len(raw))
cfg=json.load(open('/etc/sentinel-pulse-rca/rca-pulse-live-rca-ring-1202.json'))
d=pathlib.Path(tempfile.mkdtemp(dir=W)); svc=S.Service.__new__(S.Service)
svc.cfg=cfg; svc.root=d; svc.db=S.database(d/'context.sqlite3'); svc.counts={}; svc.index={}; svc.streams={}; svc.stop=False; svc.inventory={}; svc.target_inventory={}
svc.decision_streams={}
now=float(os.environ.get("BENCH_T0") or time.time()); rnd=random.Random(1)
nodes=sorted({r['node_name'] for r in raw}); files=[]
for s in range(6):
    node=nodes[s%len(nodes)]; pool=[r for r in raw if r['node_name']==node]; p=d/f's{s}.jsonl'
    with p.open('w') as o:
        for i in range(N//6):
            r=pool[i%len(pool)]; r['time']=dt.datetime.fromtimestamp(now+i*1e-3,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')+'%03dZ'%(i%1000); o.write(json.dumps(r)+'\n')
    files.append((node,p))
for s,(node,p) in enumerate(files):
    c=subprocess.Popen(["cat",str(p)],stdout=subprocess.PIPE,**(dict(pipesize=S.STREAM_PIPE_BYTES) if hasattr(S,"STREAM_PIPE_BYTES") else {})); svc.streams[f'{node}#{s}']=dict(child=c,buffer=b'',started_at=now,last_event_at=None,normalized_events=0,sensor='x',node_name=node,channel='policy')
def loop(sleep=.05):
    ck=0; t0=time.time(); tm=0; ts=0; it=0
    while svc.counts.get('runtime_events',0)+svc.counts.get('invalid_or_unjoinable_events',0)+svc.counts.get('runtime_missing_identity',0) < N//6*6*0.999 and time.time()-t0<240:
        svc.drain_streams(); it+=1
        if time.time()>ck: a=time.time(); svc.maintenance(); tm+=time.time()-a; ck=time.time()+5
        a=time.time(); time.sleep(sleep); ts+=time.time()-a
        if it>50 and all(s['child'].poll() is not None for s in svc.streams.values()) and svc.counts.get('_n')==svc.counts.get('runtime_events'): break
        svc.counts['_n']=svc.counts.get('runtime_events')
    return time.time()-t0,tm,ts,it
if prof:
    p=cProfile.Profile(); p.enable(); r=loop(); p.disable(); pstats.Stats(p).sort_stats('tottime').print_stats(14)
else: r=loop()
n=svc.counts.get('runtime_events',0); print('events',n,'wall %.1f s  maintenance %.1f s  sleep %.1f s  iterations %d'%r,'=> %.0f events/s, %.0f KB per pipe per iteration'%(n/r[0],sum(f.stat().st_size for _,f in files)/6/r[3]/1024)); print(svc.counts)
import hashlib; print("hashes",hashlib.sha256("".join(h for (h,) in svc.db.execute("select hash from events order by hash")).encode()).hexdigest()[:16]); import shutil; shutil.rmtree(d)
