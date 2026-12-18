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
export CV_PVAR_PATTERN='chr%d.pvar' QPC=$IN/Qpc.txt GKEEP=$IN/gkeep.txt   # the common-variant run's .pvar names
export LIST=$W/prep/cv_list.txt JOBS=12
export WINDOW=1000000000 WJOBS=1   # Block B: window length in bp, and windows per chromosome at once (JOBS x WJOBS cores)
export CONVERTER=$REPO/scripts/convert_tractor_to_blocks.py
export PATH=$HOME/libs/plink:$PATH                                     # EDIT: wherever plink2 lives, if not on PATH
# Optional: only these samples (one VCF sample name per line) enter the study, applied by Block D step 8:
# export TRACTOR_KEEP=$W/sample_keep_tractor.txt
# Pilot (section 8): in a copy of this file, change the W line to
#   export W=~/tractor_pilot; export IN=~/tractor_real/input       (the same inputs, separate outputs)
# then uncomment:
# export PILOT=1 LIST=$W/prep/pilot_ids.txt
