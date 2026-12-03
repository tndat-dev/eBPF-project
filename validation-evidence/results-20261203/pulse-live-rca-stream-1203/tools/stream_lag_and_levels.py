import json,glob,collections
R="pulse-live-rca-stream-1203"; V=f"/var/lib/sentinel-pulse-rca/rca-{R}"; tr=json.load(open(f"/mnt/sentinel-pulse-archive/{R}/CONFIG.json"))["traffic_schedule"]
reg=lambda t:next((x["regime"] for x in tr if x["start"]<=t<x["end"]),"?")
g=collections.defaultdict(list); L=[]
for p in glob.glob(V+"/cases/*.json"):
    t=json.load(open(p)); s=next(n["trigger"] for n in t["nodes"] if n["kind"]=="signal"); c=t["coverage"]
    k=(s["node_name"][4:11],reg(float(s["window_end"]))); g[k].append((c.get("lifecycle_stream_lag_seconds"),c.get("policy_stream_lag_seconds"))); L.append(c.get("lifecycle_stream_lag_seconds"))
q=lambda v:[len(v)]+[round(sorted(v)[min(len(v)-1,int(len(v)*f))],2) for f in (.5,.95)]+[round(max(v),2)] if v else None
L=[x for x in L if x is not None]
out=dict(run=R,columns="n, p50, p95, max (seconds, over cases)",lifecycle_all=q(L),by_node_regime={f"{n}/{r}":dict(lifecycle=q([a for a,_ in v if a is not None]),policy=q([b for _,b in v if b is not None])) for (n,r),v in sorted(g.items())})
s=json.load(open(V+"/STATUS.json")); out["ring"]=dict(events=s["ring_events"],counts={k:v for k,v in s["counts"].items()})
b=json.load(open(f"/var/lib/sentinel-pulse-alert-bridge/{R}/STATUS.json")); out["bridge_counters"]=b.get("counters") or b.get("counts")
ep=[json.loads(l) for l in open(f"/var/lib/sentinel-pulse-alert-bridge/{R}/episodes.jsonl")]
out["episode_events"]=dict(collections.Counter(e["event"] for e in ep))
print(json.dumps(out,indent=1))
