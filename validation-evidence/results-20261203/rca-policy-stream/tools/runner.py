import sys,time,collections,json
sys.path.insert(0,'/home/dat/eBPF-project'); from sentinel_pulse.rca import service as S
lag=collections.defaultdict(list); man=[]; t0=time.time(); mark=[t0+30]
store=S.Service.store; maint=S.Service.maintenance
def st(self,row,doc,node):
    r=store(self,row,doc,node)
    if r is not None: lag[node[4:11],row['operation'] if row['operation'] in('exec','exit','fork') else row['category']].append(time.time()-r)
    return r
def mt(self):
    a=time.time(); maint(self); man.append(time.time()-a)
    if time.time()>mark[0]:
        mark[0]+=30; print('--- t+%d maintenance s: median %.2f max %.2f'%(time.time()-t0,sorted(man)[len(man)//2],max(man)),flush=True)
        for k in sorted(lag):
            v=sorted(lag[k]); print('  ',*k,len(v),'p50 %.2f p95 %.2f p99 %.2f max %.1f'%(v[len(v)//2],v[int(len(v)*.95)],v[int(len(v)*.99)],v[-1]),flush=True)
        lag.clear(); man.clear()
S.Service.store=st; S.Service.maintenance=mt; S.Service.tail_decisions=lambda self:None
S.main()
