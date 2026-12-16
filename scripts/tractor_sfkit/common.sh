# Sourced by the block scripts: reads the party's settings file (first argument) and checks it.
# Afterwards ARGS holds the remaining arguments.
[ $# -ge 1 ] && [ -f "$1" ] || { echo "usage: bash $0 <your settings.sh> ..." >&2; exit 2; }
SETTINGS=$(readlink -f "$1"); shift; ARGS=("$@")
source "$SETTINGS"
for v in REPO TRACTOR W IN PARTY CHROMS VCF_PATTERN MSP_PATTERN PSAM PHENO COV AFR_CODE CV_PVAR_PATTERN QPC GKEEP \
         LIST JOBS CONVERTER; do
  [ -n "${!v:-}" ] || { echo "$SETTINGS: $v is empty (only KEEP may be)" >&2; exit 2; }
done
for tool in bcftools plink2 python3; do # an alias or shell function is not visible to scripts
  command -v $tool > /dev/null || { echo "$tool not found on PATH: see section 4 of the runbook" >&2; exit 2; }
done
mkdir -p "$W/prep"
