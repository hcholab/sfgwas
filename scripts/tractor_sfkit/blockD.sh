#!/usr/bin/env bash
# Block D (runbook section 7): the sfkit data folder $W/prep/data from shared_snps.txt and scales.tsv.
# usage: bash blockD.sh <your settings.sh>     log: $W/blockD.log
# Memory: each of the JOBS parallel jobs runs bcftools sort (up to 2 GB), then plink2 --memory 4000: allow JOBS x 4 GB.
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/common.sh"

main() {
cd $W/prep
md5sum $LIST shared_snps.txt scales.tsv
# step 7: per chromosome, a VCF of exactly the shared SNPs in position/REF/ALT order, then the PGEN from it
mkdir -p shared_vcf data/geno
printf '%s\n' $CHROMS | xargs -P $JOBS -I{} bash -c '
  python3 -I $REPO/scripts/tractor_prep.py shared-vcf --vcf tractor_out/chr{}/vcf/r001.vcf.gz \
    --tractor-prefix tractor_out/chr{}/r001 --shared shared_snps.txt --out shared_vcf/chr{}.vcf.gz \
    > shared_vcf/chr{}.log 2>&1 || { echo "chr{}: shared-vcf FAILED (see shared_vcf/chr{}.log)"; exit 255; }
  plink2 --threads 1 --memory 4000 --vcf shared_vcf/chr{}.vcf.gz --make-pgen --out data/geno/ch{} > /dev/null \
    || { echo "chr{}: plink2 FAILED (see data/geno/ch{}.log)"; exit 255; }'
for c in $CHROMS; do cmp -s data/geno/ch$c.psam data/geno/ch1.psam || { echo "chr$c: samples differ from chr1"; exit 1; }; done
cmp <(sort shared_snps.txt) <(grep -hv '^#' data/geno/ch*.pvar | cut -f3 | sort) \
  || { echo "the PGENs don't hold exactly the shared SNPs"; exit 1; }
echo "the PGENs hold the $(wc -l < shared_snps.txt) shared SNPs"
# step 8: sample_keep.txt (= the PGEN samples), pheno.txt / cov.txt in that order, scaled
awk 'NR > 1 {print $1}' data/geno/ch1.psam > data/sample_keep.txt
cmp data/sample_keep.txt split/all.ids || { echo "sample_keep.txt differs from split/all.ids"; exit 1; }
python3 -I $REPO/scripts/tractor_prep.py scale --table pheno_cov.tsv --scales scales.tsv \
  --samples data/sample_keep.txt --pheno-out data/pheno.txt --cov-out data/cov.txt
# step 9: SNP info files, and genotype counts (read only by QC, which this study skips; both scripts loop over chromosomes 1-22)
python3 $REPO/scripts/createSnpInfoFiles.py data/geno/ch%d data | tail -1
python3 $REPO/scripts/computeGenoCounts.py data/geno/ch%d data/sample_keep.txt data > data/computeGenoCounts.log 2>&1
ls -l data/all.gcount.transpose.bin
# step 10: Tractor streams in sfkit's layout, data/tractor/anc{0.hapcount,0.dosage,1.dosage}.<block>.bin
python3 -I $CONVERTER --tractor-prefix tractor_out/chr%d/r001 --geno-prefix data/geno/ch%d \
  --data-path data --anc1-hapcount | tail -4
# step 11: numbers for the study form, and fingerprints to compare with the other parties
echo "NUM_INDS=$(wc -l < data/sample_keep.txt)  num_snps=$(wc -l < data/snp_ids.txt)" \
     " num_covs=$(awk '{print NF; exit}' data/cov.txt)  phenotypes=$(awk '{print NF; exit}' data/pheno.txt)"
md5sum shared_snps.txt scales.tsv data/snp_ids.txt data/chrom_sizes.txt
}

main 2>&1 | tee $W/blockD.log
exit ${PIPESTATUS[0]}
