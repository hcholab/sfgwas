#!/usr/bin/env bash
# Runs the 3-party Tractor protocol on synthetic scenarios and checks each one against
# the plaintext oracle (TestTractorOracle) and the reference notebook
# (scripts/compare_tractor_notebook.py).
#
# usage: scripts/run_tractor_scenarios.sh [-o OUTROOT] [-b BINARY] [-p PYTHON] [-j JOBS] [SCENARIO...]
#
#   -o  where scenario directories go (default: ./tractor_scenarios under the repo)
#   -b  sfgwas binary to run (default: build one into OUTROOT)
#   -p  Python with numpy+scipy for the notebook check (default: .venv/bin/python;
#       the check is skipped if it is missing)
#   -j  scenarios run concurrently (default 3; each uses 3 processes x local_num_threads)
#
# Scenarios (default: all):
#   a  n=40, 1 block                       (the historical tractor_fixture), thresholds 5 / 1e-9
#   b  n=40, 2 blocks                      5 / 1e-9
#   c  n=1,000                             5 / 1e-9
#   d  n=10,000, ~standardized phenotype   20 / 1e-6 (the notebook's values)
#   e  n=10,000, phenotype mean ~170, sd ~10 (height-like)   20 / 1e-6
#   f  n=1,000, 1% missing calls           5 / 1e-9
#   g  n=1,000, 2 blocks, QC on (SNP missingness/MAF and sample missingness filters,
#      exercised by extra missing calls and low-frequency SNPs)   5 / 1e-9
#   h  n=1,000 with low-frequency SNPs, 20 / 1e-6 (counts near the threshold)
#   i  as g, plus PCA (2 PCs as covariates)
#   j  as g, but SNP QC from precomputed genotype counts (use_precomputed_geno_count, the
#      path pgen inputs use; it has no sample filter)
#   k  pgen: what an sfkit SF-Tractor party registers. Main genotypes are per-chromosome
#      PGEN files (22 chromosomes, one per block) made by plink2 from the generator's VCFs;
#      snp_ids/snp_pos/chrom_sizes from scripts/createSnpInfoFiles.py and the genotype
#      counts from scripts/computeGenoCounts.py; the Tractor streams converted by
#      scripts/convert_tractor_to_blocks.py from Tractor-format text files (decoy samples,
#      shuffled sample columns, an extra variant per chromosome, FID_IID sample names at
#      party 2) and checked byte for byte against the generator's own streams. QC on with
#      use_precomputed_geno_count = true, n=1,000   5 / 1e-9
#   l  as k, plus PCA (2 PCs; sfgwas reads the PGEN files with plink2)
#   m  as k, but party 2 lacks 11 SNPs (no rows in its Tractor files), as when one site's data
#      doesn't cover the shared list: IDs set to CHROM:POS:REF:ALT, each party's VCF made by
#      tractor_prep.py shared-vcf (party 2 with all-missing placeholder records), the converter
#      run with --fill-missing-variants at party 2. Checks that the placeholders are exactly
#      the all-missing SNPs of party 2's genotype counts and that QC removes every one of them
#      (gmiss 0.1 < party 2's share of the samples)   5 / 1e-9
#   n  chunk boundaries: n=1,000, 40,000 SNPs in 9 blocks of ~4,400 (smaller than a chunk),
#      3 phenotypes, QC on as in g, block 5 skipped (blocks_for_assoc_test), and
#      tractor_chunk_snps = 8192 (one ciphertext), so ~29k kept SNPs run as 3 full chunks
#      and a partial one, each spanning 2-3 blocks; count threshold 30 so that some SNPs in
#      every chunk fail the prefilter   30 / 1e-6
#   o  the real SF-Tractor run's shape: pgen inputs prepared as in k, QC skipped, n=1,000,
#      22,000 SNPs in 22 blocks of 1,000, 3 phenotypes, tractor_chunk_snps = 8192, so the
#      PGEN-read SNPs run as 2 full chunks and a partial one, each spanning 6-9 blocks
#      20 / 1e-6
#   p  as o, but with QC on as in k and disable_hwe = true (the real run since 2026-12-21:
#      missingness and MAF filters from precomputed counts, no HWE test) before the chunks
#      20 / 1e-6
#
# Each scenario directory holds fixture/, config/tractor/, a scripts symlink (QC/PCA
# shell out to scripts/ relative to the working directory), party logs, oracle.log and
# notebook.log; the pgen scenarios also data/party*/, laid out as sfkit registers it, and
# prepare.log. The pgen scenarios need plink2, and python3 with numpy (which sfgwas itself
# calls to read PGEN files), on the PATH; m also needs bcftools, and pandas for
# tractor_prep.py. The script exits non-zero if any run or check fails.
set -uo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUTROOT="$REPO/tractor_scenarios"
BIN=""
PY="$REPO/.venv/bin/python"
JOBS=3
while getopts "o:b:p:j:h" opt; do
  case $opt in
    o) OUTROOT=$OPTARG ;;
    b) BIN=$OPTARG ;;
    p) PY=$OPTARG ;;
    j) JOBS=$OPTARG ;;
    *) sed -n '2,53p' "$0"; exit 2 ;;
  esac
done
shift $((OPTIND - 1))
SCENARIOS=("$@")
[ ${#SCENARIOS[@]} -eq 0 ] && SCENARIOS=(a b c d e f g h i j k l m n o p)

mkdir -p "$OUTROOT"
OUTROOT=$(cd "$OUTROOT" && pwd)
if [ -z "$BIN" ]; then
  BIN="$OUTROOT/sfgwas"
  (cd "$REPO" && go build -o "$BIN" .) || { echo "build failed"; exit 1; }
fi
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")

# name -> "generator flags|count_threshold|det_tol|qc|npcs[|tractor_chunk_snps[|blocks_for_assoc_test]]"
spec() {
  case $1 in
    a) echo "-n1 20 -n2 20 -m 30|5|1e-9|off|0" ;;
    b) echo "-n1 20 -n2 20 -m 30 -nblocks 2|5|1e-9|off|0" ;;
    c) echo "-n1 500 -n2 500 -m 30|5|1e-9|off|0" ;;
    d) echo "-n1 5000 -n2 5000 -m 30 -ymean -0.9 -yscale 0.55|20|1e-6|off|0" ;;
    e) echo "-n1 5000 -n2 5000 -m 30 -ymean 170 -yscale 10|20|1e-6|off|0" ;;
    f) echo "-n1 500 -n2 500 -m 30 -missing 0.01|5|1e-9|off|0" ;;
    g) echo "-n1 500 -n2 500 -m 40 -nblocks 2 -missing 0.005 -bad-inds 0.05 -bad-snps 0.1 -rare 0.15|5|1e-9|blocks|0" ;;
    h) echo "-n1 500 -n2 500 -m 40 -rare 0.35 -seed 7|20|1e-6|off|0" ;;
    i) echo "-n1 500 -n2 500 -m 40 -nblocks 2 -missing 0.005 -bad-inds 0.05 -bad-snps 0.1 -rare 0.15|5|1e-9|blocks|2" ;;
    j) echo "-n1 500 -n2 500 -m 40 -nblocks 2 -missing 0.005 -bad-snps 0.1 -rare 0.15|5|1e-9|counts|0" ;;
    k) echo "-n1 500 -n2 500 -m 66 -nblocks 22 -missing 0.005 -bad-snps 0.1 -rare 0.15 -pgen-inputs|5|1e-9|pgen|0" ;;
    l) echo "-n1 500 -n2 500 -m 66 -nblocks 22 -missing 0.005 -bad-snps 0.1 -rare 0.15 -pgen-inputs|5|1e-9|pgen|2" ;;
    m) echo "-n1 500 -n2 500 -m 66 -nblocks 22 -missing 0.005 -bad-snps 0.1 -rare 0.15 -pgen-inputs|5|1e-9|pgen|0" ;;
    p) echo "-n1 500 -n2 500 -m 22000 -nblocks 22 -npheno 3 -missing 0.005 -bad-snps 0.1 -rare 0.15 -pgen-inputs|20|1e-6|pgen-nohwe|0|8192" ;;
    o) echo "-n1 500 -n2 500 -m 22000 -nblocks 22 -npheno 3 -missing 0.005 -rare 0.15 -pgen-inputs|20|1e-6|pgen-noqc|0|8192" ;;
    n) echo "-n1 500 -n2 500 -m 40000 -nblocks 9 -npheno 3 -missing 0.005 -bad-inds 0.05 -bad-snps 0.1 -rare 0.15|30|1e-6|blocks|0|8192|[0, 1, 2, 3, 5, 6, 7, 8]" ;;
    *) return 1 ;;
  esac
}

write_configs() { # dir index flags thr tol qc npcs [chunk] [blocks]
  local dir=$1 idx=$2 thr=$4 tol=$5 qc=$6 npcs=$7 chunk=${8:-} bfat=${9:-[]}
  local fix="$dir/fixture" base=$((63000 + 100 * idx))
  local n1 n2 m nb
  n1=$(wc -l < "$fix/party1/pheno.txt"); n2=$(wc -l < "$fix/party2/pheno.txt")
  m=$(paste -sd+ "$fix/party1/geno_block_sizes.txt" | bc); nb=$(wc -l < "$fix/party1/geno_block_sizes.txt")
  local skip_qc=true gmiss=1.0 maf=0.0 imiss=1.0 precomp=false format=blocks
  if [ "$qc" = blocks ]; then skip_qc=false; gmiss=0.1; maf=0.05; imiss=0.1; fi
  if [ "$qc" = counts ]; then skip_qc=false; gmiss=0.1; maf=0.05; precomp=true; fi
  if [ "$qc" = pgen ]; then skip_qc=false; gmiss=0.1; maf=0.05; precomp=true; format=pgen; fi
  if [ "$qc" = pgen-noqc ]; then precomp=true; format=pgen; fi
  local nohwe=false
  if [ "$qc" = pgen-nohwe ]; then skip_qc=false; gmiss=0.1; maf=0.05; precomp=true; format=pgen; nohwe=true; fi
  local skip_pca=true
  [ "$npcs" -gt 0 ] && skip_pca=false
  mkdir -p "$dir/config/tractor"
  cat > "$dir/config/tractor/configGlobal.toml" <<EOF
num_main_parties = 2
hub_party_id = 1
debug = false
ckks_params = "PN14QP438"
phase = ""
mpc_num_threads = 4
mpc_field_size = 256
mpc_data_bits = 60
mpc_frac_bits = 30
div_sqrt_max_len = 1000000
mpc_boolean_shares = true
num_inds = [0, $n1, $n2]
num_snps = $m
num_covs = 2
cov_all_ones = false
geno_file_format = "$format"
use_precomputed_geno_count = $precomp
geno_num_blocks = $nb
use_cached_qc = false
skip_qc = $skip_qc
imiss_ub = $imiss
het_lb = 0.0
het_ub = 1.0
gmiss = $gmiss
maf_lb = $maf
hwe_ub = 1e9
disable_hwe = $nohwe
snp_dist_thres = 1
use_cached_pca = false
skip_pca = $skip_pca
iter_per_eigenval = 2
num_pcs_to_remove = $npcs
num_oversampling = 5
num_power_iters = 3
use_cached_combined_q = false
blocks_for_assoc_test = $bfat
pgen_batch_nsnp = 8192
use_plain_mult_phase_3 = true
use_eigen_cov_ortho = false
use_high_prec_cov_ortho = false
use_tractor_phase_3 = true
tractor_count_threshold = $thr
tractor_det_tol = $tol
$([ -n "$chunk" ] && echo "tractor_chunk_snps = $chunk")
# not an sfgwas setting: sfkit adds it for its post-processing, and sfgwas must ignore it
tractor_ancestry_labels = ["AMR", "EUR"]
binding_ipaddr = "0.0.0.0"

[servers.party0]
ipaddr = "127.0.0.1"
ports = { party1 = "$((base + 20))", party2 = "$((base + 40))" }

[servers.party1]
ipaddr = "127.0.0.1"
ports = { party2 = "$((base + 60))" }

[servers.party2]
ipaddr = "127.0.0.1"
ports = {}
EOF
  for p in 0 1 2; do
    {
      echo "shared_keys_path = \"$REPO/example_data/keys\""
      if [ $p -gt 0 ] && [ "$format" = pgen ]; then
        # as sfkit writes it for a party that registered data/party<p>
        local d="$dir/data/party$p"
        cat <<EOF
geno_binary_file_prefix = "$d/geno/ch%d"
geno_block_size_file = "$d/chrom_sizes.txt"
pheno_file = "$d/pheno.txt"
covar_file = "$d/cov.txt"
snp_position_file = "$d/snp_pos.txt"
sample_keep_file = "$d/sample_keep.txt"
snp_ids_file = "$d/snp_ids.txt"
geno_count_file = "$d/all.gcount.transpose.bin"
tractor_geno_prefix_a = "$d/tractor/anc0.hapcount"
tractor_geno_prefix_amr = "$d/tractor/anc0.dosage"
tractor_geno_prefix_eur = "$d/tractor/anc1.dosage"
assoc_num_blocks_parallel = 1
EOF
      elif [ $p -gt 0 ]; then
        local d="$fix/party$p"
        cat <<EOF
geno_binary_file_prefix = "$d/geno"
geno_block_size_file = "$d/geno_block_sizes.txt"
pheno_file = "$d/pheno.txt"
covar_file = "$d/cov.txt"
snp_position_file = "$d/snp_pos.txt"
tractor_geno_prefix_a = "$d/tractor_a"
tractor_geno_prefix_amr = "$d/tractor_amr"
tractor_geno_prefix_eur = "$d/tractor_eur"
geno_count_file = "$d/all.gcount.transpose.bin"
assoc_num_blocks_parallel = 1
EOF
      fi
      echo "output_dir = \"out/party$p\""
      echo "cache_dir = \"cache/party$p\""
      echo "local_num_threads = 4"
      echo "memory_limit = 4000000000"
    } > "$dir/config/tractor/configLocal.Party$p.toml"
  done
}

# Builds data/party<p> for a pgen scenario the way an sfkit participant does: PGEN files
# from VCFs, sfgwas's SNP info and genotype count scripts, and the Tractor converter. The
# converted streams must equal the ones the generator wrote for the same samples.
# With "placeholders" (scenario m), party 2 lacks some SNPs and adds placeholders for them,
# as the runbook's Block D does: its streams are then checked only through the run.
prepare_pgen() { # dir [placeholders]
  local dir=$1 ph=${2:-} p c b src data delim tprefix fill
  local nchr
  nchr=$(ls "$dir/fixture/party1"/vcf/chr*.vcf | wc -l)
  if [ -n "$ph" ]; then
    # IDs as tractor_extract_regions.sh -i sets them, in the VCFs and the Tractor files. Party 2
    # lacks the second SNP of every odd chromosome; the shared list is party 1's SNPs.
    for p in 1 2; do
      src="$dir/fixture/party$p"; mkdir -p "$dir/prep/party$p/tractor"
      for c in $(seq 1 "$nchr"); do
        bcftools annotate --set-id '%CHROM:%POS:%REF:%ALT' "$src/vcf/chr$c.vcf" -Oz -o "$dir/prep/party$p/chr$c.vcf.gz" || return 1
      done
    done
    for c in $(seq 1 "$nchr"); do bcftools query -f '%ID\n' "$dir/prep/party1/chr$c.vcf.gz"; done > "$dir/prep/shared_snps.txt"
    for c in $(seq 1 "$nchr" | awk '$1 % 2'); do
      bcftools query -f '%ID\n' "$dir/prep/party2/chr$c.vcf.gz" | sed -n 2p
    done > "$dir/prep/lacking.txt"
    for p in 1 2; do
      for f in "$dir/fixture/party$p"/tractor_text/chr*.anc*.txt*; do
        b=$(basename "$f" .gz)
        zcat -f "$f" | awk -F'\t' -v OFS='\t' -v p=$p 'NR == FNR {lack[$1] = 1; next}
          FNR > 1 {$3 = $1 ":" $2 ":" $4 ":" $5; if (p == 2 && ($3 in lack)) next} {print}' \
          "$dir/prep/lacking.txt" - > "$dir/prep/party$p/tractor/$b" || return 1
      done
    done
  fi
  for p in 1 2; do
    src="$dir/fixture/party$p"; data="$dir/data/party$p"
    mkdir -p "$data/geno"
    delim=""
    [ $p = 2 ] && delim="--id-delim _"  # party 2's samples are named <FID>_<IID>
    tprefix="$src/tractor_text/chr%d" fill=""
    for c in $(seq 1 "$nchr"); do
      v="$src/vcf/chr$c.vcf"
      if [ -n "$ph" ]; then
        v="$dir/prep/party$p/shared.chr$c.vcf.gz"
        # shellcheck disable=SC2046
        python3 -I "$REPO/scripts/tractor_prep.py" shared-vcf --vcf "$dir/prep/party$p/chr$c.vcf.gz" \
          --tractor-prefix "$dir/prep/party$p/tractor/chr$c" --shared "$dir/prep/shared_snps.txt" --out "$v" \
          $([ $p = 2 ] && echo --placeholders) || return 1
      fi
      # shellcheck disable=SC2086
      plink2 --vcf "$v" $delim --make-pgen --out "$data/geno/ch$c" > /dev/null || return 1
    done
    cp "$src/pheno.txt" "$src/cov.txt" "$src/sample_keep.txt" "$data/" || return 1
    python3 "$REPO/scripts/createSnpInfoFiles.py" "$data/geno/ch%d" "$data" || return 1
    python3 "$REPO/scripts/computeGenoCounts.py" "$data/geno/ch%d" "$data/sample_keep.txt" "$data" || return 1
    if [ -n "$ph" ]; then
      tprefix="$dir/prep/party$p/tractor/chr%d"
      cmp "$data/snp_ids.txt" "$dir/prep/shared_snps.txt" || { echo "party $p: snp_ids.txt is not the shared list"; return 1; }
      if [ $p = 2 ]; then
        fill=--fill-missing-variants
        cat "$dir/prep/party2"/shared.chr*.placeholders.txt | sort > "$dir/prep/placeholders.txt"
        sort "$dir/prep/lacking.txt" | cmp - "$dir/prep/placeholders.txt" || { echo "placeholders differ from the SNPs party 2 lacks"; return 1; }
        # the runbook's check: exactly the placeholders are missing in every sample
        awk -v n="$(wc -l < "$data/sample_keep.txt")" '
          FILENAME == ARGV[1] {ph[$1] = 1; np++; next}
          FNR == 1 {for (i = 1; i <= NF; i++) {if ($i == "ID") id = i; if ($i == "MISSING_CT") m = i}; next}
          ($id in ph) {seen++; if ($m != n) bad++; next}
          $m == n {other++}
          END {printf "placeholders: %d listed, %d in the counts, %d not missing in all %d samples; other all-missing SNPs: %d\n", np, seen, bad, n, other
               exit !(np > 0 && seen == np && bad == 0 && other == 0)}' "$dir/prep/placeholders.txt" "$data"/chr*.gcount || return 1
      fi
    fi
    # shellcheck disable=SC2086
    python3 -I "$REPO/scripts/convert_tractor_to_blocks.py" --tractor-prefix "$tprefix" \
      --geno-prefix "$data/geno/ch%d" --data-path "$data" --anc1-hapcount --jobs 4 $fill || return 1
    [ -n "$fill" ] && continue
    for b in $(seq 0 $(( $(wc -l < "$data/chrom_sizes.txt") - 1 ))); do
      cmp "$data/tractor/anc0.hapcount.$b.bin" "$src/tractor_a.$b.bin" &&
        cmp "$data/tractor/anc0.dosage.$b.bin" "$src/tractor_amr.$b.bin" &&
        cmp "$data/tractor/anc1.dosage.$b.bin" "$src/tractor_eur.$b.bin" || return 1
    done
  done
}

run_one() { # name index
  local name=$1 idx=$2 s flags thr tol qc npcs chunk bfat
  s=$(spec "$name") || { echo "$name: unknown scenario"; return 1; }
  IFS='|' read -r flags thr tol qc npcs chunk bfat <<< "$s"
  local dir="$OUTROOT/$name"
  rm -rf "$dir"; mkdir -p "$dir"
  # shellcheck disable=SC2086
  (cd "$REPO" && go run ./scripts/gen_tractor_fixture -out "$dir/fixture" $flags) > "$dir/fixture.log" 2>&1 || { echo "$name: fixture generation failed"; return 1; }
  if [ "${qc%-*}" = pgen ] || [ "$qc" = pgen ]; then
    local ph=""
    [ "$name" = m ] && ph=placeholders
    prepare_pgen "$dir" $ph > "$dir/prepare.log" 2>&1 || { echo "$name: pgen data preparation FAILED; see $dir/prepare.log"; return 1; }
    if [ -n "$ph" ]; then
      echo "$name: pgen data prepared with tractor_prep.py shared-vcf; $(grep '^placeholders:' "$dir/prepare.log"); party 1's streams match the generator's"
    else
      echo "$name: pgen data prepared by plink2, createSnpInfoFiles.py, computeGenoCounts.py and the converter; streams match the generator's"
    fi
  fi
  write_configs "$dir" "$idx" "$flags" "$thr" "$tol" "$qc" "$npcs" "$chunk" "$bfat"
  ln -sfn "$REPO/scripts" "$dir/scripts"

  local start rc=0 pids=()
  start=$(date +%s)
  for p in 0 1 2; do
    (cd "$dir" && PID=$p PROTOCOL=tractor RUN_STAGE=all timeout 30m "$BIN" > "party$p.log" 2>&1) &
    pids+=($!)
  done
  for pid in "${pids[@]}"; do wait "$pid" || rc=$?; done
  local elapsed=$(( $(date +%s) - start ))
  if [ $rc -ne 0 ]; then echo "$name: protocol run FAILED (exit $rc, ${elapsed}s); see $dir/party*.log"; return 1; fi

  local phrc=0
  if [ "$name" = m ]; then
    # QC must remove every placeholder: gkeep.txt is over the shared list, in snp_ids.txt order.
    paste "$dir/data/party1/snp_ids.txt" "$dir/cache/party1/gkeep.txt" | awk -F'\t' '
      NR == FNR {ph[$1] = 1; np++; next} ($1 in ph) {seen++; kept += $2}
      END {printf "    QC: %d of %d placeholders removed\n", seen - kept, np; exit !(np > 0 && seen == np && kept == 0)}' \
      "$dir/prep/placeholders.txt" - || phrc=1
  fi
  local orc=0
  (cd "$REPO" && SFGWAS_TRACTOR_RUN_DIR="$dir" go test ./tests/e2e_tests/ -run 'TestTractorOracle$' -count=1 -v) > "$dir/oracle.log" 2>&1 || orc=1
  if grep -q -- "--- SKIP" "$dir/oracle.log"; then orc=1; echo "$name: oracle SKIPPED (no output?)"; fi
  local nrc=0 nb="skipped"
  if [ -x "$PY" ]; then
    "$PY" -I "$REPO/scripts/compare_tractor_notebook.py" "$dir" --notebook "$REPO/tractor.ipynb" > "$dir/notebook.log" 2>&1 || nrc=1
    nb=$([ $nrc -eq 0 ] && echo PASS || echo FAIL)
  fi
  echo "$name: run ${elapsed}s, oracle $([ $orc -eq 0 ] && echo PASS || echo FAIL), notebook $nb"
  grep -h "phenotype .*compared" "$dir/oracle.log" | sed 's/^ *tractor_oracle_test.go:[0-9]*: /    oracle: /'
  [ -f "$dir/notebook.log" ] && grep -h "pheno " "$dir/notebook.log" | sed 's/^/    notebook:/'
  [ $orc -eq 0 ] && [ $nrc -eq 0 ] && [ $phrc -eq 0 ]
}

status=0
running=0
i=0
for name in "${SCENARIOS[@]}"; do
  run_one "$name" "$i" > "$OUTROOT/$name.summary" 2>&1 &
  i=$((i + 1)); running=$((running + 1))
  if [ $running -ge "$JOBS" ]; then wait -n || status=1; running=$((running - 1)); fi
done
while [ $running -gt 0 ]; do wait -n || status=1; running=$((running - 1)); done
for name in "${SCENARIOS[@]}"; do cat "$OUTROOT/$name.summary"; done
exit $status
