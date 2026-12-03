import sys,json,time,datetime as dt,collections
g=collections.defaultdict(list)
for l in sys.stdin.buffer:
    now=time.time(); i=l.rfind(b'"time":"')
    if i<0: continue
    s=l[i+8:i+34].decode().rstrip('Z'); g['x'].append(now-dt.datetime.fromisoformat(s[:26]+'+00:00').timestamp())
v=sorted(g['x']); print(sys.argv[1],len(v),'p50 %.2f p95 %.2f p99 %.2f max %.1f'%(v[len(v)//2],v[int(len(v)*.95)],v[int(len(v)*.99)],v[-1]))
