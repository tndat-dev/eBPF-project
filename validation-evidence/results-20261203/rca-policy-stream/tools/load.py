"""Mean load of the workers in the three bursts, from Prometheus: load.py NAME OVERFLOW_LOG ..."""
import json,sys,urllib.parse,urllib.request
Q={"busy cores":'sum by(instance)(rate(node_cpu_seconds_total{mode!~"idle|iowait",instance=~"10.1.16.23[789]:.*"}[1m]))',
"load1":'node_load1{instance=~"10.1.16.23[789]:.*"}',
"cpu pressure":'rate(node_pressure_cpu_waiting_seconds_total{instance=~"10.1.16.23[789]:.*"}[1m])',
"tetragon cores":'sum by(node)(rate(container_cpu_usage_seconds_total{namespace="kube-system",pod=~"tetragon-.....",container="tetragon",node=~"k8s-worker.*"}[2m]))'}
W={"10.1.16.237:9100":"worker1","10.1.16.239:9100":"worker3","10.1.16.238:9100":"worker4"}
for name,f in zip(sys.argv[1::2],sys.argv[2::2]):
    t=[float(l.split()[0]) for l in open(f) if l[0].isdigit()]; a,b=t[0]+60,t[-1]
    for n,q in Q.items():
        r=json.load(urllib.request.urlopen("http://10.1.16.234:32090/api/v1/query_range?"+urllib.parse.urlencode(dict(query=q,start=a,end=b,step=15)),timeout=30))["data"]["result"]
        print(name,n,{W.get(s["metric"].get("instance"),s["metric"].get("node","")[4:11]):round(sum(float(v) for _,v in s["values"])/len(s["values"]),2) for s in r})
