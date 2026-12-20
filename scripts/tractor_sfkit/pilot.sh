#!/usr/bin/env bash
# The pilot slice (runbook section 8), after Block A: the middle SNPs of each chromosome's candidate list.
# usage: bash pilot.sh <your pilot settings.sh> [SNPs per chromosome, default 2000]     log: $W/pilot.log
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/common.sh"
PER_CHROM=${ARGS[0]:-2000}
[ -n "${PILOT:-}" ] && [ "$LIST" = "$W/prep/pilot_ids.txt" ] \
  || { echo "$SETTINGS: set PILOT=1 and LIST=\$W/prep/pilot_ids.txt for a pilot (section 8)" >&2; exit 2; }

main() {
cd $W/prep && python3 -I $REPO/scripts/tractor_prep.py pilot --list cv_list.txt --per-chrom $PER_CHROM \
  --out pilot_ids.txt --ranges-out pilot_ranges.tsv && chr_md5 pilot_ids.txt
}

main 2>&1 | tee $W/pilot.log
exit ${PIPESTATUS[0]}
