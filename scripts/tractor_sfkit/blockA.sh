#!/usr/bin/env bash
# Block A (runbook section 5): checks, two-way MSPs, sample choice. Minutes; stops at the first problem.
# usage: bash blockA.sh <your settings.sh>     log: $W/blockA.log
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/common.sh"

main() {
cd $W/prep
# step 0: the candidate SNP list = the common-variant run's SNPs that passed its QC, the same file at every party.
# Its IDs take this party's VCF naming (chr22:... or 22:..., from the CHROM column), whatever the .pvar files use:
# extraction matches them against the VCF's CHROM:POS:REF:ALT. The md5 is of the list with chrN names, so it is the
# same at every party.
vc1=$(bcftools index -s $IN/$(printf "$VCF_PATTERN" 1) | cut -f1 | head -1)
case $vc1 in chr1) pre=chr ;; 1) pre= ;; *) echo "chr1's VCF names its chromosome '$vc1', not chr1 or 1"; exit 1 ;; esac
for c in $(seq 1 22); do grep -v '^#' $IN/$(printf "$CV_PVAR_PATTERN" $c) | cut -f3; done | sed "s/^chr//; s/^/$pre/" > cv_all.txt
[ "$(wc -l < cv_all.txt)" = "$(wc -l < $GKEEP)" ] || { echo "gkeep.txt needs one line per .pvar SNP: wrong run?"; exit 1; }
paste cv_all.txt $GKEEP | awk '$2 != "0" && $2 != "1" {bad = 1; exit} $2 == "1" {print $1} END {exit bad}' > cv_list.txt \
  || { echo "gkeep.txt must hold only 0 and 1 lines"; exit 1; }
echo "candidate SNPs: $(wc -l < cv_list.txt) of the $(wc -l < cv_all.txt) in the .pvar files, as ${pre}N:POS:REF:ALT (the VCFs' naming)"; chr_md5 cv_list.txt
# step 1: checks
ref=$(bcftools query -l $IN/$(printf "$VCF_PATTERN" 1) | md5sum)
for c in $CHROMS; do
  v=$IN/$(printf "$VCF_PATTERN" $c); m=$IN/$(printf "$MSP_PATTERN" $c)
  [ "$(bcftools query -l $v | md5sum)" = "$ref" ] || { echo "chr$c: VCF samples differ from chr1's"; exit 1; }
  [ "$(zcat $m | head -2 | grep -c '^#')" = 2 ] || { echo "chr$c: the MSP must have exactly 2 header lines"; exit 1; }
  hdr=$(zcat $m | head -1 || true)
  echo "$hdr" | grep -q "AFR=$AFR_CODE\b" || { echo "chr$c: AFR is not code $AFR_CODE in: $hdr"; exit 1; }
  echo "chr$c  VCF chromosome: $(bcftools index -s $v | cut -f1 | head -1)  MSP chromosome: $(zcat $m | awk -F'\t' '!/^#/ {print $1; exit}')"
done
echo "$hdr"
# step 2: two-way MSPs (AFR -> 0, every other code -> 1), chromosome renamed to the VCF's
TO=$(for d in 0 1 2 3 4 5 6 7 8 9; do [ $d = $AFR_CODE ] && printf 0 || printf 1; done)
mkdir -p msp2
for c in $CHROMS; do
  v=$IN/$(printf "$VCF_PATTERN" $c); m=$IN/$(printf "$MSP_PATTERN" $c)
  vc=$(bcftools index -s $v | cut -f1 | head -1)
  { printf '#Subpopulation order/codes: AFR=0\tnonAFR=1\n'
    zcat $m | sed -n 2p
    paste <(zcat $m | tail -n +3 | cut -f1-6 | awk -F'\t' -v OFS='\t' -v c=$vc '{$1 = c; print}') \
          <(zcat $m | tail -n +3 | cut -f7- | tr 0123456789 $TO)
  } > msp2/chr$c.tsv
done
echo "MSP chromosomes now: $(grep -hv '^#' msp2/chr*.tsv | cut -f1 | sort -u | tr '\n' ' ')"
# step 3: pheno/cov table keyed by sample ID; samples = in the VCF with a complete row
python3 -I $REPO/scripts/tractor_prep.py table --psam $PSAM --keep $KEEP --pheno $PHENO --cov $COV --qpc $QPC \
  --out pheno_cov.tsv
source pheno_cov.tsv.cols.sh
bcftools query -l $IN/$(printf "$VCF_PATTERN" 1) > vcf_samples.txt && mkdir -p split
for c in $CHROMS; do
  python3 -I $REPO/scripts/tractor_prep.py split --vcf-samples vcf_samples.txt --table pheno_cov.tsv \
    --phenocol $PHENOS --covarcollist $COVS --n 0 --parties 1 --out-dir split \
    --msp msp2/chr$c.tsv --msp-out msp2/chr$c.sub.tsv > split/chr$c.log
done
cat split/chr1.log
}

main 2>&1 | tee $W/blockA.log
exit ${PIPESTATUS[0]}
