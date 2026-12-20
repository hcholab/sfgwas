#!/usr/bin/env bash
# The intersection (runbook section 6), run by AoU: the other party's covered list ∩ this party's -> shared_snps.txt.
# usage: bash intersect.sh <your settings.sh> <the other party's covered file, e.g. covered.mvp.txt>
#        a relative file name is read from $W/prep.     log: $W/intersect.log
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/common.sh"
[ ${#ARGS[@]} -eq 1 ] || { echo "usage: bash $0 <your settings.sh> <the other party's covered file>" >&2; exit 2; }
OTHER=${ARGS[0]}

main() {
cd $W/prep && md5sum $OTHER
export LC_ALL=C
comm -12 <(chr_names $OTHER | sort) <(chr_names covered.$PARTY.txt | sort) > shared_snps.txt
[ -s shared_snps.txt ] || { echo "the two lists share no SNP: compare their first lines"; head -n 2 $OTHER covered.$PARTY.txt; exit 1; }
wc -l shared_snps.txt; md5sum shared_snps.txt
}

main 2>&1 | tee $W/intersect.log
exit ${PIPESTATUS[0]}
