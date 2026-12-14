#!/bin/sh
# CHIDS runs "sysdig -r <scap>"; print the output stored from the pinned sysdig image (amendment 14)
exec gzip -dc "$2.txt.gz"
