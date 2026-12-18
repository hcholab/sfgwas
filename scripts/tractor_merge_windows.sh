#!/usr/bin/env bash
# Joins the windows of one chromosome's tractor_extract_regions.sh run into one Tractor prefix and
# one VCF, the layout a one-window run gives, which Blocks C and D and convert_tractor_to_blocks.py
# read:
#   OUT_DIR/r001.anc{0,1}.{hapcount,dosage}.txt.gz   (one header line, then the windows' rows in order)
#   OUT_DIR/vcf/r001.vcf.gz                          (the windows' VCFs, bcftools concat --naive)
# The windows are WIN_DIR/prefixes.txt's, in genomic order. After checking the result (same header
# in every window, the same IDs in all four files and in the order of the windows, no ID twice,
# every VCF record), it removes the windows' Tractor files and VCFs; their logs stay in WIN_DIR.
# A single window is moved, not rewritten.
#
# usage: scripts/tractor_merge_windows.sh WIN_DIR OUT_DIR
set -euo pipefail
[ $# -eq 2 ] || { sed -n '2,12p' "$0"; exit 2; }
WIN=$1 OUT=$2
STREAMS="anc0.hapcount anc0.dosage anc1.dosage anc1.hapcount"
[ -f "$WIN/prefixes.txt" ] && [ -f "$WIN/windows.txt" ] || { echo "$WIN: no prefixes.txt/windows.txt (not a finished run?)"; exit 2; }
mapfile -t P < "$WIN/prefixes.txt"
[ ${#P[@]} -gt 0 ] || { echo "$WIN: no window has SNPs"; exit 1; }
vcf_of() { echo "$WIN/vcf/$(basename "$1").vcf.gz"; }
for p in "${P[@]}"; do
  for s in $STREAMS; do [ -f "$p.$s.txt.gz" ] || { echo "missing $p.$s.txt.gz"; exit 1; }; done
  [ -f "$(vcf_of "$p")" ] || { echo "missing $(vcf_of "$p")"; exit 1; }
done
mkdir -p "$OUT/vcf"
for f in "$OUT"/r001.*.txt.gz "$OUT/vcf/r001.vcf.gz"; do
  [ ! -e "$f" ] || { echo "$f already exists"; exit 1; }
done

if [ ${#P[@]} -eq 1 ]; then
  for s in $STREAMS; do mv "${P[0]}.$s.txt.gz" "$OUT/r001.$s.txt.gz"; done
  mv "$(vcf_of "${P[0]}")" "$OUT/vcf/r001.vcf.gz"
  echo "1 window: moved to $OUT/r001"
  exit 0
fi

tmp=$(mktemp -d "$OUT/merge.XXXXXX")
# every window's header line (samples) must be the first one's, in each file
for s in $STREAMS; do
  h0=$(head -1 < <(zcat "${P[0]}.$s.txt.gz"))
  for p in "${P[@]:1}"; do
    [ "$(head -1 < <(zcat "$p.$s.txt.gz"))" = "$h0" ] || { echo "$p.$s.txt.gz: header differs from ${P[0]}'s"; exit 1; }
  done
done
hv=$(bcftools view -h "$(vcf_of "${P[0]}")" | grep -v '^##bcftools_' | md5sum)
for p in "${P[@]:1}"; do
  [ "$(bcftools view -h "$(vcf_of "$p")" | grep -v '^##bcftools_' | md5sum)" = "$hv" ] \
    || { echo "$(vcf_of "$p"): VCF header differs from the first window's"; exit 1; }
done

# the four files and the VCF in parallel: each file is the windows' rows after one header
pids=()
for s in $STREAMS; do
  { zcat "${P[0]}.$s.txt.gz"; for p in "${P[@]:1}"; do zcat "$p.$s.txt.gz" | tail -n +2; done; } \
    | gzip -6 > "$tmp/r001.$s.txt.gz" &
  pids+=($!)
done
# headers checked above, so --naive-force only skips bcftools' own check of the ##bcftools_ lines
bcftools concat --naive-force -Oz -o "$tmp/r001.vcf.gz" $(for p in "${P[@]}"; do vcf_of "$p"; done) &
pids+=($!)
# meanwhile, the IDs the windows hold, in window order
for p in "${P[@]}"; do zcat "$p.anc0.hapcount.txt.gz" | tail -n +2 | cut -f3; done > "$tmp/windows.ids"
for pid in "${pids[@]}"; do wait "$pid" || { echo "merging failed"; exit 1; }; done

# checks: each merged file holds exactly the windows' IDs, in their order, none twice
pids=()
for s in $STREAMS; do
  zcat "$tmp/r001.$s.txt.gz" | tail -n +2 | cut -f3 > "$tmp/out.$s.ids" &
  pids+=($!)
done
for pid in "${pids[@]}"; do wait "$pid" || { echo "reading the merged files failed"; exit 1; }; done
for s in $STREAMS; do
  cmp -s "$tmp/windows.ids" "$tmp/out.$s.ids" || { echo "r001.$s.txt.gz: its IDs differ from the windows'"; exit 1; }
done
dup=$(sort "$tmp/windows.ids" | uniq -d | head -3)
[ -z "$dup" ] || { echo "IDs in more than one window: $dup"; exit 1; }
bcftools query -f '%ID\n' "$tmp/r001.vcf.gz" > "$tmp/vcf.ids"
want=$(awk '{s += $3} END {print s + 0}' "$WIN/windows.txt")
[ "$(wc -l < "$tmp/vcf.ids")" = "$want" ] || { echo "r001.vcf.gz: $(wc -l < "$tmp/vcf.ids") records, the windows hold $want"; exit 1; }
dup=$(sort "$tmp/vcf.ids" | uniq -d | head -3)
[ -z "$dup" ] || { echo "VCF IDs in more than one window: $dup"; exit 1; }

rows=$(wc -l < "$tmp/windows.ids")
for s in $STREAMS; do mv "$tmp/r001.$s.txt.gz" "$OUT/r001.$s.txt.gz"; done
mv "$tmp/r001.vcf.gz" "$OUT/vcf/r001.vcf.gz"
rm -r "$tmp"
for p in "${P[@]}"; do rm "$p".anc*.txt.gz; done
rm "$WIN"/vcf/r*.vcf.gz
echo "${#P[@]} windows with SNPs merged into $OUT/r001: $want VCF records, $rows Tractor rows"
