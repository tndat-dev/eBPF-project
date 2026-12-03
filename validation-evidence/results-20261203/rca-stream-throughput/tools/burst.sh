set -u; export KUBECONFIG=/home/dat/.kube/config PYTHONDONTWRITEBYTECODE=1; umask 077
L=/var/tmp/rca-burst; mkdir -p $L; cd $L; exec > $L/out.log 2>&1
OLD=$(kubectl -n production get deploy aims-sentinel-loadgen -o jsonpath='{.metadata.annotations.sentinel\.openai\.dev/traffic-regime}'); echo "regime before: $OLD"
trap 'bash /home/dat/eBPF-project/testbed/traffic/set_aims_traffic_regime.sh "$OLD"; echo "restored $OLD $(date +%T)"; echo END' EXIT
bash /home/dat/eBPF-project/testbed/traffic/set_aims_traffic_regime.sh burst; date +%T; sleep 90
POL=sentinel-rca-runtime-v1,sentinel-rca-fork-v1,sentinel-rca-flow-v1
for s in zj9sp wx6db th29h; do
 (kubectl exec -n kube-system tetragon-$s -c tetragon -- timeout 30 tetra getevents -o json --policy-names $POL --event-types PROCESS_KPROBE,PROCESS_TRACEPOINT 2>/dev/null | wc -lc | sed "s/^/$s policy /") &
 (kubectl exec -n kube-system tetragon-$s -c tetragon -- timeout 30 tetra getevents -o json --namespace production --event-types PROCESS_EXEC,PROCESS_EXIT 2>/dev/null | wc -lc | sed "s/^/$s lifecycle /") &
done; wait; echo "^ lines and bytes in 30 s at burst"
run() { # name source
 python3 - $1 <<'P'
import json,sys
c=json.load(open('/etc/sentinel-pulse-rca/rca-pulse-live-rca-ring-1202.json')); c.update(output='/var/tmp/rca-burst/'+sys.argv[1]); c.pop('alert_trigger_file',None); c.pop('decision_stream',None); c.pop('binary_baseline_seed',None)
for w in c['workers']: w['output']='/var/tmp/rca-burst/none'
json.dump(c,open(f'/var/tmp/rca-burst/{sys.argv[1]}.json','w'))
P
 PYTHONPATH=$2 timeout -s TERM $3 python3 -u -m sentinel_pulse.rca.service --config $L/$1.json > $L/$1.err 2>&1 &
 local pid=$! t0=$(date +%s)
 while sleep 30 && kill -0 $pid 2>/dev/null; do python3 - $1 $t0 <<'P'
import json,sys,time,sqlite3
n=sys.argv[1]; s=json.load(open(f'/var/tmp/rca-burst/{n}/STATUS.json'))
d=sqlite3.connect(f'file:/var/tmp/rca-burst/{n}/context.sqlite3?mode=ro',uri=True); now=time.time()
lag=sorted(r-a for a,r in d.execute('select at,received from exec_log where received>?',(now-30,)))
print(n,'t+%d'%(now-int(sys.argv[2])),'events',s['counts'].get('runtime_events'),'exec lag last 30 s: n',len(lag),'p50 %.2f p95 %.2f max %.2f'%((lag[len(lag)//2],lag[int(len(lag)*.95)],lag[-1]) if lag else (0,0,0)))
P
 done; wait $pid; ps -o cputime= -p $$ >/dev/null; echo "$1 done"
}
run old /opt/sentinel-pulse-rca/rca-pulse-live-rca-ring-1202/source 240
run new /var/tmp/rca-new 240
