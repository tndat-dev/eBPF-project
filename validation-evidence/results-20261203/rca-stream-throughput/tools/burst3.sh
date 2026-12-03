export KUBECONFIG=/home/dat/.kube/config PYTHONDONTWRITEBYTECODE=1; umask 077; L=/var/tmp/rca-burst3; mkdir -p $L; cd $L; exec > $L/out.log 2>&1
trap 'bash /home/dat/eBPF-project/testbed/traffic/set_aims_traffic_regime.sh steady | tail -1; echo END' EXIT
bash /home/dat/eBPF-project/testbed/traffic/set_aims_traffic_regime.sh burst | tail -1; sleep 90
P=sentinel-rca-runtime-v1,sentinel-rca-fork-v1,sentinel-rca-flow-v1
for s in zj9sp wx6db th29h; do
 kubectl exec -n kube-system tetragon-$s -c tetragon -- timeout 30 tetra getevents -o json --namespace production --policy-names $P --event-types PROCESS_KPROBE,PROCESS_TRACEPOINT 2>/dev/null | python3 /var/tmp/floor.py "floor $s policy" &
 kubectl exec -n kube-system tetragon-$s -c tetragon -- timeout 30 tetra getevents -o json --namespace production --event-types PROCESS_EXEC,PROCESS_EXIT 2>/dev/null | python3 /var/tmp/floor.py "floor $s lifecycle" &
done; wait
python3 - <<'Q'
import json
c=json.load(open('/etc/sentinel-pulse-rca/rca-pulse-live-rca-ring-1202.json')); c.update(output='/var/tmp/rca-burst3/new')
for k in ('alert_trigger_file','decision_stream','binary_baseline_seed'): c.pop(k,None)
json.dump(c,open('/var/tmp/rca-burst3/new.json','w'))
Q
PYTHONPATH=/var/tmp/rca-new timeout 130 python3 -u /var/tmp/runner.py --config $L/new.json
