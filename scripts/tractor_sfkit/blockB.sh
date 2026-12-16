#!/usr/bin/env bash
# Block B (runbook section 5): tract extraction of the listed SNPs, one job per chromosome. Hours: run it in tmux.
# usage: bash blockB.sh <your settings.sh> [chromosome ...]     log: $W/blockB.log (appended)
# Chromosome numbers, if given, replace CHROMS: e.g. "5" reruns only chr5 after its folder was moved aside.
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/common.sh"
[ ${#ARGS[@]} -eq 0 ] || CHROMS="${ARGS[*]}"

main() {
cd $W/prep && mkdir -p tractor_out
md5sum $LIST
for c in $CHROMS; do
  if [ -n "${PILOT:-}" ]; then awk -F'\t' -v c=$c '$1 == c {print $1, "-b", $3, "-e", $4}' pilot_ranges.tsv; else echo $c; fi
done > extract_jobs.txt
xargs -P $JOBS -L 1 bash -c 'c=$1; shift
  $REPO/scripts/tractor_extract_regions.sh -v $IN/$(printf "$VCF_PATTERN" $c) -m msp2/chr$c.sub.tsv \
    -s split/all.ids -t $TRACTOR -o tractor_out/chr$c -q 0 -w 1000000000 -j 1 -i -k $LIST "$@" \
    > tractor_out/chr$c.log 2>&1 && echo "chr$c: $(grep "listed IDs" tractor_out/chr$c.log)" \
    || { echo "chr$c FAILED: see tractor_out/chr$c.log"; exit 255; }' _ < extract_jobs.txt
}

main 2>&1 | tee -a $W/blockB.log
exit ${PIPESTATUS[0]}
