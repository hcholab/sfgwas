#!/usr/bin/env bash
# Block C (runbook section 6): the candidate SNPs this party's Tractor files cover, as covered.$PARTY.txt, with
# chrN names whatever this party's VCFs use.
# usage: bash blockC.sh <your settings.sh>     log: $W/blockC.log
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/common.sh"

main() {
export LC_ALL=C
cd $W/prep
for c in $CHROMS; do
  f=tractor_out/chr$c/r001.anc0.hapcount.txt.gz
  [ -f $f ] || { echo "chr$c: no Tractor output"; exit 1; }
  zcat $f | tail -n +2 | cut -f3
done | chr_names | sort > covered.$PARTY.txt
echo "not in the candidate list (must be 0): $(chr_names $LIST | sort | comm -13 - covered.$PARTY.txt | wc -l)"
wc -l covered.$PARTY.txt; md5sum covered.$PARTY.txt
}

main 2>&1 | tee $W/blockC.log
exit ${PIPESTATUS[0]}
