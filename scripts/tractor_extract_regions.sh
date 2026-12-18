#!/usr/bin/env bash
# Runs the variant/sample filter (bcftools) and Tractor's extract_tracts.py on consecutive
# windows of one chromosome, several windows at a time. Both steps are single-threaded, and
# extract_tracts.py's time per variant grows faster than linearly with the number of
# samples, so this is what makes whole-chromosome runs practical.
#
# usage: scripts/tractor_extract_regions.sh -v VCF -m MSP -s SAMPLES -t TRACTOR_DIR -o OUTDIR
#            [-b START] [-e END] [-w WINDOW] [-j JOBS] [-q MAF] [-i] [-k IDS]
#
#   -v  phased VCF, bgzipped and indexed (all samples; -s picks the ones to keep)
#   -m  two-way MSP whose haplotype columns follow SAMPLES' order
#       (tractor_prep.py split --msp-out)
#   -s  sample IDs to keep, in the MSP's order (split/all.ids); bcftools view -S puts the
#       samples in this order, so the VCF and MSP columns line up
#   -t  Tractor checkout (uses scripts/extract_tracts.py)
#   -o  output directory (must not exist yet); gets r<NNN>.anc*.txt.gz per non-empty window,
#       vcf/, logs/, windows.txt (window, region, SNPs after filtering) and prefixes.txt
#   -b/-e  range to cover (default: the MSP's first window start to its last window end).
#       Always clipped to the MSP's range: extract_tracts.py skips sites before the first
#       window but gives sites after the last one that window's ancestry calls.
#   -w  window length in bp (default 1000000); a record goes to the window holding its POS
#   -j  windows processed at once (default 12)
#   -q  minor allele frequency cutoff, computed on the kept samples (default 0.05)
#   -i  set every variant's ID to CHROM:POS:REF:ALT, in the filtered VCFs and so in the Tractor
#       files (sfkit's convert_tractor_to_blocks.py matches variants by ID, so every party
#       needs the same IDs, and it rejects missing "." IDs)
#   -k  keep only variants whose ID (as -i sets it, so -k needs -i) is listed in IDS: one
#       CHROM:POS:REF:ALT per line, with the VCF's chromosome naming; lines for other
#       chromosomes are ignored; REF and ALT must match exactly (A:G does not match G:A).
#       Multiallelic records are split first (bcftools norm -m-any), as such lists name each
#       ALT allele on its own: a listed C:T is taken from a C -> G,T record, with the G calls
#       as reference. Writes this chromosome's IDs to OUTDIR/keep.ids and reports how many
#       were found.
#
# The chromosome name is taken from the MSP and must match the VCF's. Variants kept:
# biallelic SNPs with MAF >= -q (and, with -k, listed in IDS). prefixes.txt lists the non-empty
# windows' output prefixes in genomic order, for tractor_plaintext.py /
# tractor_prep.py --hapdose $(cat OUTDIR/prefixes.txt).
# Set PYTHON to choose the Python that runs extract_tracts.py (default python3).
set -euo pipefail

VCF="" MSP="" SAMPLES="" TRACTOR="" OUT="" START="" END="" WINDOW=1000000 JOBS=12 MAF=0.05 SETID=0 IDS=""
while getopts "v:m:s:t:o:b:e:w:j:q:ik:h" opt; do
  case $opt in
    v) VCF=$OPTARG ;; m) MSP=$OPTARG ;; s) SAMPLES=$OPTARG ;; t) TRACTOR=$OPTARG ;; o) OUT=$OPTARG ;;
    b) START=$OPTARG ;; e) END=$OPTARG ;; w) WINDOW=$OPTARG ;; j) JOBS=$OPTARG ;; q) MAF=$OPTARG ;;
    i) SETID=1 ;; k) IDS=$OPTARG ;;
    *) sed -n '2,39p' "$0"; exit 2 ;;
  esac
done
for v in VCF MSP SAMPLES TRACTOR OUT; do
  [ -n "${!v}" ] || { echo "missing -${v:0:1} (see -h)"; exit 2; }
done
[ -e "$OUT" ] && { echo "$OUT already exists: pick another -o"; exit 2; }
for f in "$VCF" "$MSP" "$SAMPLES" "$TRACTOR/scripts/extract_tracts.py" ${IDS:+"$IDS"}; do
  [ -f "$f" ] || { echo "missing $f"; exit 2; }
done
[ -z "$IDS" ] || [ "$SETID" = 1 ] || { echo "-k needs -i: IDS are matched against the CHROM:POS:REF:ALT IDs that -i sets"; exit 2; }
PY=${PYTHON:-python3}
for tool in bcftools "$PY"; do
  command -v "$tool" > /dev/null || { echo "$tool not found on PATH (an alias or shell function is not visible to scripts)"; exit 2; }
done

# the MSP's chromosome and covered range [first window start, last window end)
read -r CHROM MSP_START _ < <(awk -F'\t' '!/^#/ {print $1, $2, $3; exit}' "$MSP")
MSP_END=$(tail -n 1 "$MSP" | cut -f3)
[ -n "$CHROM" ] && [ -n "$MSP_END" ] || { echo "$MSP: no data rows"; exit 2; }
if ! bcftools index -s "$VCF" | cut -f1 | grep -qx "$CHROM"; then
  echo "chromosome $CHROM (from the MSP) is not in $VCF's index; names must match (e.g. chr22 vs 22)"; exit 2
fi
LO=${START:-$MSP_START}; HI=${END:-$((MSP_END - 1))}
[ "$LO" -lt "$MSP_START" ] && LO=$MSP_START
[ "$HI" -gt $((MSP_END - 1)) ] && HI=$((MSP_END - 1))
[ "$LO" -le "$HI" ] || { echo "empty range $LO-$HI after clipping to the MSP's $MSP_START-$((MSP_END - 1))"; exit 2; }

chrom_ids() { # this chromosome's IDs from IDS, without duplicates
  awk -F: -v c="$CHROM" '{sub(/[ \t\r]+$/, "")} $1 == c' "$IDS" | sort -u
}
if [ -n "$IDS" ]; then
  bad=$(awk '{sub(/[ \t\r]+$/, "")} NF && !/^[^: \t]+:[0-9]+:[^: \t]+:[^: \t]+$/ {print NR ": " $0; exit}' "$IDS")
  [ -z "$bad" ] || { echo "$IDS line $bad is not CHROM:POS:REF:ALT"; exit 2; }
  NIDS=$(chrom_ids | wc -l)
  [ "$NIDS" -gt 0 ] || { echo "$IDS has no IDs on $CHROM (the MSP's and VCF's name); write them as $CHROM:POS:REF:ALT"; exit 2; }
fi

mkdir -p "$OUT/vcf" "$OUT/logs"
OUT=$(cd "$OUT" && pwd)
if [ -n "$IDS" ]; then # keep.pos: the listed positions, for bcftools -T
  chrom_ids > "$OUT/keep.ids"
  awk -F: -v OFS='\t' '{print $1, $2}' "$OUT/keep.ids" | sort -u -k2,2n > "$OUT/keep.pos"
fi
echo "$CHROM:$LO-$HI in windows of $WINDOW bp, $JOBS at a time, MAF >= $MAF, $(wc -l < "$SAMPLES") samples${IDS:+, $NIDS listed IDs}"

one() { # id start end
  local tag v n log dup
  tag=$(printf 'r%03d' "$1"); v="$OUT/vcf/$tag.vcf.gz"; log="$OUT/logs/$tag.bcftools.log"
  if [ -n "$IDS" ]; then
    # Streams the window (-T drops unlisted positions early). -R would jump to the listed
    # positions instead, but a tabix index resolves only 16 kb, thousands of records in a
    # dense cohort VCF, so it re-reads them for every position: 30x slower in a test.
    # Multiallelic records are split, then the SNPs listed with their exact alleles kept.
    # ID=@ is read relative to OUT: bcftools cannot parse a path with spaces there.
    # -r also returns a record that starts in the previous window and overlaps this one (a long
    # REF); POS>=start keeps each record in the one window holding its POS.
    bcftools view -S "$SAMPLES" -r "$CHROM:$2-$3" -T "$OUT/keep.pos" -i "POS>=$2" "$VCF" -Ou 2> "$log" \
      | bcftools norm -m-any -Ou 2>> "$log" \
      | bcftools view -m2 -M2 -v snps -q "$MAF:minor" -Ou 2>> "$log" \
      | bcftools annotate --set-id '%CHROM:%POS:%REF:%ALT' -Ou 2>> "$log" \
      | (cd "$OUT" && bcftools view -i 'ID=@keep.ids' -Oz -o "$v") 2>> "$log"
  elif [ "$SETID" = 1 ]; then
    bcftools view -S "$SAMPLES" -r "$CHROM:$2-$3" -m2 -M2 -v snps "$VCF" -Ou 2> "$OUT/logs/$tag.bcftools.log" \
      | bcftools view -q "$MAF:minor" -Ou 2>> "$OUT/logs/$tag.bcftools.log" \
      | bcftools annotate --set-id '%CHROM:%POS:%REF:%ALT' -Oz -o "$v" 2>> "$OUT/logs/$tag.bcftools.log"
  else
    bcftools view -S "$SAMPLES" -r "$CHROM:$2-$3" -m2 -M2 -v snps "$VCF" -Ou 2> "$OUT/logs/$tag.bcftools.log" \
      | bcftools view -q "$MAF:minor" -Oz -o "$v" 2>> "$OUT/logs/$tag.bcftools.log"
  fi
  n=$(bcftools query -f '\n' "$v" | wc -l)
  if [ "$SETID" = 1 ]; then # e.g. a site both as a biallelic and inside a multiallelic record
    dup=$(bcftools query -f '%ID\n' "$v" | sort | uniq -d | wc -l)
    [ "$dup" -eq 0 ] || { echo "$tag FAILED: $dup IDs occur more than once in $v (duplicate records in the VCF)" >&2; return 1; }
  fi
  if [ "$n" -gt 0 ]; then
    "$PY" "$TRACTOR/scripts/extract_tracts.py" --vcf "$v" --msp "$MSP" --num-ancs 2 \
      --output-dir "$OUT" --compress-output > "$OUT/logs/$tag.extract.log" 2>&1 \
      || { echo "$tag FAILED in extract_tracts.py (see $OUT/logs/$tag.extract.log)" >&2; return 1; }
  fi
  echo "$tag $CHROM:$2-$3 $n"
}
export -f one
export VCF MSP SAMPLES OUT CHROM MAF PY TRACTOR SETID IDS

id=0
for ((a = LO; a <= HI; a += WINDOW)); do
  b=$((a + WINDOW - 1)); [ "$b" -gt "$HI" ] && b=$HI
  id=$((id + 1)); echo "$id $a $b"
done > "$OUT/windows.todo"
status=0
xargs -P "$JOBS" -L 1 bash -c 'set -eo pipefail; one "$@"' _ < "$OUT/windows.todo" > "$OUT/windows.unsorted" || status=1
sort "$OUT/windows.unsorted" > "$OUT/windows.txt" && rm "$OUT/windows.unsorted" "$OUT/windows.todo"
awk -v d="$OUT" '$3 > 0 {print d "/" $1}' "$OUT/windows.txt" > "$OUT/prefixes.txt"

nwin=$(wc -l < "$OUT/windows.txt"); nsnp=$(awk '{s += $3} END {print s + 0}' "$OUT/windows.txt")
echo "$nwin/$id windows done, $(wc -l < "$OUT/prefixes.txt") with SNPs; $nsnp SNPs after filtering"
[ -z "$IDS" ] || echo "$nsnp of the $NIDS listed IDs on $CHROM kept; the rest are outside $LO-$HI, absent from the VCF (multiallelic records split), not SNPs or below MAF $MAF"
echo "(extract_tracts.py drops sites between MSP windows, so the Tractor files can hold a few fewer)"
[ $status -eq 0 ] || { echo "some windows FAILED: see the messages above and $OUT/logs"; exit 1; }
echo "prefixes: $OUT/prefixes.txt"
