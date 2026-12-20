#!/usr/bin/env bash
# Block B (runbook section 5): tract extraction of the listed SNPs, JOBS chromosomes at a time. Hours: run it in tmux.
# Each chromosome is cut into windows of WINDOW bp, WJOBS of them extracted at a time (so up to JOBS x WJOBS
# processes, one core each), then joined into tractor_out/chr<N>/r001 by tractor_merge_windows.sh.
# Without WINDOW/WJOBS in the settings: one window per chromosome.
# usage: bash blockB.sh <your settings.sh> [chromosome ...]     log: $W/blockB.log (appended)
# Chromosome numbers, if given, replace CHROMS: e.g. "5" reruns only chr5 after its folder was moved aside.
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/common.sh"
[ ${#ARGS[@]} -eq 0 ] || CHROMS="${ARGS[*]}"
export WINDOW=${WINDOW:-1000000000} WJOBS=${WJOBS:-1}

main() {
cd $W/prep && mkdir -p tractor_out
chr_md5 $LIST
for c in $CHROMS; do
  if [ -n "${PILOT:-}" ]; then awk -F'\t' -v c=$c '$1 == c {print $1, "-b", $3, "-e", $4}' pilot_ranges.tsv; else echo $c; fi
done > extract_jobs.txt
echo "windows of $WINDOW bp; $JOBS chromosomes x $WJOBS windows at a time"
xargs -P $JOBS -L 1 bash -c 'c=$1; shift; d=tractor_out/chr$c
  [ ! -e $d ] || { echo "chr$c: $d already exists: move it aside to rerun this chromosome"; exit 255; }
  mkdir $d
  { $REPO/scripts/tractor_extract_regions.sh -v $IN/$(printf "$VCF_PATTERN" $c) -m msp2/chr$c.sub.tsv \
      -s split/all.ids -t $TRACTOR -o $d/win -q 0 -w $WINDOW -j $WJOBS -i -k $LIST "$@" \
    && $REPO/scripts/tractor_merge_windows.sh $d/win $d; } > tractor_out/chr$c.log 2>&1 \
    && echo "chr$c: $(grep "listed IDs" tractor_out/chr$c.log)" \
    || { echo "chr$c FAILED: see tractor_out/chr$c.log"; exit 255; }' _ < extract_jobs.txt
}

main 2>&1 | tee -a $W/blockB.log
exit ${PIPESTATUS[0]}
