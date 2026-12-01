import json,collections
def drops(run):
    out=[]
    for l in open(f"/var/lib/sentinel-pulse-rca/rca-{run}/issues.jsonl"):
        d=json.loads(l)
        if d.get("reason")=="event_ring_count_cap": out.append((d["at"],d["dropped_oldest"]))
    return out
c=json.load(open("/mnt/sentinel-pulse-archive/pulse-live-diurnal-final-1128/CONFIG.json"))
s=c["traffic_schedule"]; reg=lambda t: next((p["regime"] for p in s if p["start"]<=t<p["end"]),None)
d=drops("pulse-live-diurnal-final-1128"); per=collections.Counter(); n=collections.Counter(); hours=collections.Counter()
for t,k in d: per[reg(t)]+=k; n[reg(t)]+=1
for p in s[:-1]: hours[p["regime"]]+=(p["end"]-p["start"])/3600
print("1128 drop events",len(d),"dropped",sum(k for _,k in d))
print({r:(n[r],per[r],round(n[r]/hours[r],1)) for r in hours})
d2=drops("pulse-live-final-1119"); print("1119 drop events",len(d2),"dropped",sum(k for _,k in d2))
