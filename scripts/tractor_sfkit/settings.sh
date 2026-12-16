# Settings for the Secure Tractor prep scripts (TRACTOR_SFKIT_RUNBOOK.md, section 4).
# Copy this file into your work folder, edit the lines marked EDIT, and give its path to every script:
#   mkdir -p ~/tractor_real && cp ~/sfgwas/scripts/tractor_sfkit/settings.sh ~/tractor_real/settings.sh
#   bash ~/sfgwas/scripts/tractor_sfkit/blockA.sh ~/tractor_real/settings.sh
# To use these variables in a terminal yourself: source ~/tractor_real/settings.sh
export REPO=~/sfgwas TRACTOR=~/Tractor
export W=~/tractor_real; export IN=$W/input
export PARTY=aou                                                       # EDIT: short name for this party
export CHROMS="$(seq 1 22)"
export VCF_PATTERN='AFR.chr%d.aou.v9.phased.vcf.gz' MSP_PATTERN='AFR.chr%d.gnomix.msp.tsv.gz'   # EDIT: your file names
export PSAM=$(ls $IN/*.psam | head -1) KEEP=$IN/sample_keep.txt PHENO=$IN/pheno.txt COV=$IN/cov.txt
export AFR_CODE=3                                                      # EDIT: AFR's code in your MSP header
export CV_PVAR_PATTERN='cv.chr%d.pvar' QPC=$IN/Qpc.txt GKEEP=$IN/gkeep.txt   # EDIT: the common-variant run's .pvar names
export LIST=$W/prep/cv_list.txt JOBS=12
export CONVERTER=$REPO/scripts/convert_tractor_to_blocks.py
export PATH=$HOME/libs/plink:$PATH                                     # EDIT: wherever plink2 lives, if not on PATH
# Pilot (section 8): set W above to a separate folder (W=~/tractor_pilot), then uncomment:
# export PILOT=1 LIST=$W/prep/pilot_ids.txt
