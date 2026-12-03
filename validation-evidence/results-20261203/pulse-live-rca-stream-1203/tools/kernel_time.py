import json,collections,os
def q(v,f): v=sorted(v); return round(v[min(len(v)-1,int(len(v)*f))],3) if v else None
for R in ("pulse-live-diurnal-final-1128","pulse-live-rca-ring-1202","pulse-live-rca-stream-1203"):
    b="/mnt/sentinel-pulse-archive/"+R
    tr=json.load(open(b+"/CONFIG.json"))["traffic_schedule"]; reg=lambda t:next((x["regime"] for x in tr if x["start"]<=t<x["end"]),"?")
    a=[o for o in json.load(open(b+"/pulse-development-matrix/RESULTS.json"))["outcomes"] if o["trial_id"].endswith(":attack") and "start_at" in o]
    miss=[o for o in a if not o.get("kernel_event_at")]
    print(R,"attacks",len(a),"without kernel time",len(miss),dict(collections.Counter(o["node_name"][4:11]+"/"+reg(o["start_at"]) for o in miss)))
    ep=f"/var/lib/sentinel-pulse-alert-bridge/{R}/episodes.jsonl"
    if not os.path.exists(ep): print("  no local episodes"); continue
    E=[json.loads(l) for l in open(ep)]; E=[e for e in E if e["event"]=="start"]
    def first(o):
        w=[e["window_end"] for e in E if e.get("pod_uid")==o["pod_uid"] and e.get("container")==o["container_name"] and o["start_at"]<=e["window_end"]<=o["start_at"]+30]
        return min(w) if w else None
    d=[]; 
    for o in a:
        w=first(o)
        if w is None: continue
        d.append((o["trial_id"],round(w-o["injected_at"],3),round(w-o["kernel_event_at"],3) if o.get("kernel_event_at") else None))
    off=[o["kernel_event_at"]-o["injected_at"] for o in a if o.get("kernel_event_at")]
    print("  episode matched",len(d),"| window end - injected_at: p50",q([x[1] for x in d],.5),"p95",q([x[1] for x in d],.95),"max",max(x[1] for x in d),"| of the missing:",[x[:2] for x in d if x[2] is None])
    print("  kernel - injected p50",q(off,.5),"max",q(off,1))
