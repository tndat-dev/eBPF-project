#!/usr/bin/env bash
# burst check of the RCA event streams: burst4.sh NAME SECONDS (protocol rca-policy-stream-v1)
export PYTHONPATH=/home/dat/eBPF-project KUBECONFIG=/home/dat/.kube/config PYTHONDONTWRITEBYTECODE=1; umask 077; L=/var/tmp/rca-burst4-$1; rm -rf $L; mkdir -p $L; cd $L; exec > $L/out.log 2>&1
trap 'bash /home/dat/eBPF-project/testbed/traffic/set_aims_traffic_regime.sh steady | tail -1; echo END' EXIT
date; bash /home/dat/eBPF-project/testbed/traffic/set_aims_traffic_regime.sh burst | tail -1; sleep 90
python3 - "$L" <<'Q'
import json,sys
c=json.load(open('/etc/sentinel-pulse-rca/rca-pulse-live-rca-stream-1203.json')); c.update(output=sys.argv[1]+'/new')
for k in ('alert_trigger_file','decision_stream','binary_baseline_seed'): c.pop(k,None)
json.dump(c,open(sys.argv[1]+'/new.json','w'))
Q
(while :; do python3 - <<'Q'
import re,time,urllib.request
o={}
for n,h in (("worker1","10.1.16.237"),("worker3","10.1.16.239"),("worker4","10.1.16.238")):
    o[n]=float(re.search(rb"^tetragon_notify_overflowed_events_total (\S+)",urllib.request.urlopen(f"http://{h}:2112/metrics",timeout=8).read(),re.M).group(1))
print(time.time(),o,flush=True)
Q
sleep 15; done) > $L/overflow.log 2>&1 & O=$!
date; timeout $2 python3 -u /var/tmp/runner.py --config $L/new.json; kill $O; date
