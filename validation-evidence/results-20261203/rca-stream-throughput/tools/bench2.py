import sys,json,time,tempfile,pathlib,shutil
sys.path.insert(0,'/var/tmp/rca-new'); from sentinel_pulse.rca import service as S, event_reader as R
W=pathlib.Path('/var/tmp/rca-bench'); cfg=json.load(open('/etc/sentinel-pulse-rca/rca-pulse-live-rca-ring-1202.json')); rc=S.reader_config(cfg)
rows=[]; t=time.perf_counter(); n=0
for f in W.glob('raw-*.jsonl'):
    for l in open(f,'rb'):
        try: node=json.loads(l)['node_name']
        except Exception: continue
        n+=1; o=R.convert(l,node,rc)
        if b'\t' in o: h,_,d=o.partition(b'\t'); rows.append((node,json.loads(h),d.rstrip(b'\n')))
print('parser (with one extra json.loads): %.0f raw/s; rows %d, mean document %d B'%(n/(time.perf_counter()-t),len(rows),sum(len(d) for _,_,d in rows)/len(rows)))
RATE=4800
for cap,ring in ((120000,180),(400000,60)):
    d=pathlib.Path(tempfile.mkdtemp(dir=W)); svc=S.Service.__new__(S.Service); svc.cfg=dict(cfg,max_ring_events=cap,ring_seconds=ring); svc.root=d; svc.counts={}; svc.streams={}; svc.index={}
    svc.db=S.database(d/'context.sqlite3'); i=0; clock=[time.time()]; real=time.time; print('== cap',cap,'ring_seconds',ring)
    for step in range(24):                       # 24 x 5 s of events at RATE, event time simulated
        lines=[]
        for k in range(RATE*5):
            node,h,doc=rows[i%len(rows)]; lines.append((R.json.dumps(dict(h,hash=f'{i:064x}',at=clock[0]+k/RATE)).encode()+b'\t'+doc,node)); i+=1
        a=time.perf_counter()
        for l,node in lines: svc.store_line(l,node)
        store=time.perf_counter()-a; clock[0]+=5; T={}
        S.time.time=lambda:clock[0]
        db=svc.db
        class P:
            def __getattr__(s,x): return getattr(db,x)
            def execute(s,q,*p):
                a=time.perf_counter(); r=db.execute(q,*p)
                if q.lstrip().lower().startswith('select'): r=r.fetchall(); r=type('R',(),dict(fetchall=lambda s,r=r:r,fetchone=lambda s,r=r:r[0]))()
                k=q.strip()[:34]; T[k]=T.get(k,0)+time.perf_counter()-a; return r
            def executemany(s,q,p):
                a=time.perf_counter(); r=db.executemany(q,p); T[q[:34]]=T.get(q[:34],0)+time.perf_counter()-a; return r
            def commit(s): a=time.perf_counter(); db.commit(); T['commit']=time.perf_counter()-a
        svc.db=P(); svc.issue=lambda *a,**k:None; a=time.perf_counter(); svc.maintenance(); m=time.perf_counter()-a; svc.db=db; S.time.time=real
        if step in (0,4,8,12,18,23): print('step %2d store %.2f s of 5 s, maintenance %.2f s:'%(step,store,m),{k:round(v,2) for k,v in T.items() if v>.02})
    print('db MB',sum(f.stat().st_size for f in d.glob('context*'))//2**20); db.close(); shutil.rmtree(d)
