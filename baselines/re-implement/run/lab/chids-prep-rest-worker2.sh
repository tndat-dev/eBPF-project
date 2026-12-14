#!/bin/bash
# Amendment 14 full run: the 7 other CB-DS scenarios, one at a time (worker2 disk): extract from the checked release,
# store the pinned sysdig image output, then keep each scap as a sparse file of the same size (CHIDS only checks the
# size; the shim serves the stored output; the release zip stays for any re-extraction)
set -eu
cd /var/tmp/chids
IMG=docker.io/sysdig/sysdig@sha256:740a122ba3ab923467c09a25725cdc5b530d93345f00cc1ced1b4a32bd9c52a9
for s in CVE-2022-0492 M-MKNOD M-NET M-SYS_ADMIN M-SYS_MOD M_SOCKET M_UHELPER; do
  if [ -f data/CB-DS/$s/.prepared ]; then continue; fi
  venv/bin/python -I -c "import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); [z.extract(n, sys.argv[2]) for n in z.namelist() if n.startswith(\"CB-DS/\"+sys.argv[3]+\"/\")]" dl/CB-DS.zip data $s
  ctr -n chids run --rm --mount type=bind,src=/var/tmp/chids/data/CB-DS/$s,dst=/d,options=rbind:rw $IMG chids-sysdig-$s sh -c "find /d -name \"*.scap\" | xargs -P 6 -I{} sh -c \"sysdig -r {} 2>&1 | gzip -1 > {}.txt.gz\""
  for f in data/CB-DS/$s/*.scap; do
    gzip -t "$f.txt.gz"
    n=$(stat -c%s "$f"); rm "$f"; truncate -s "$n" "$f"
  done
  touch data/CB-DS/$s/.prepared
  echo "$s $(ls data/CB-DS/$s/*.scap | wc -l) scaps $(date -u +%T)"
done
chown -R dat:dat data
