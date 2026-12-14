# Secure Tractor on sfkit (SF-Tractor): data prep and run prep

This runbook is for a real multi-party run through sfkit: each data party on its own VM, study type `SF-GWAS-TRACTOR`. It collects everything learned from the AoU workbench tests of Nov 16–26, 2026, and the sfkit integration of Nov 12, 2026.

Sections 2–6 are written for whoever prepares one data party's inputs; each party follows them independently. Sections 0, 1 and 7 are for the study lead.

**What has been rehearsed (Nov 30, 2026, on the lab server):**
- Steps 1–11 as written below ran on a mock two-party dataset: 22 chromosomes, five-way G-nomix-style MSPs, and SF-GWAS-style `.psam`/`pheno.txt`/`cov.txt`.
- One party's MSP said `22` while its VCF said `chr22`, and its VCF IDs were `.`.
- Both data folders then went through sfkit's own `register_data`, config writing, three-party sfgwas run and post-processing.
- The results matched a pooled plaintext Tractor run on the same samples: 0 validity mismatches on 9,878 SNPs, |Δbeta|/SE ≤ 2.4e-4, |ΔSE|/SE ≤ 1.4e-5.

**Not rehearsed:**
- The Docker image.
- Real machines talking through sfkit and the website.
- Secure PCA together with Tractor on real data.
- Genome-wide scale. The largest real run so far was all of chr22 (117,409 SNPs, 23,018 samples, 8 min 20 s).

---

## 0. Before anyone preps: code and image (study lead)

The pieces exist but are spread over branches (state on 2026-12-11):

| Repo | Where | What it holds |
|---|---|---|
| sfgwas | `tractor-fixes` (pushed, 35dfd23) plus uncommitted edits | Tractor fixes, AoU test scripts. The uncommitted edits are: safe default ports in `tractor_prep.py`; the `bcftools` check and the new `-i` (set variant IDs) option in `tractor_extract_regions.sh` |
| sfgwas | `tractor-sfkit` (748d9d0, **local only**, branched from 6ef6552) | `convert_tractor_to_blocks.py` + tests, README Tractor section, pgen scenarios k/l. A trial merge into `tractor-fixes` was clean: the two share no changed files |
| sfgwas | `origin/effect-sizes` (4 commits) | effect sizes. A trial merge into `tractor-fixes` conflicts in `gwas/assoc.go` (3 hunks) and `gwas/gwas.go` (1 hunk). Both branches fixed the zero-PC case separately, so keep one version of each hunk |
| sfgwas | `mvp-aou` (860a0ad, "Ind filtering skip added") | the commit the **current** sfkit image runs, and it is not in `tractor-fixes`. It adds `skip_ind_filt = true` to `config/gwas/configGlobal.toml`, and sfkit doesn't set that flag. Merge it too, or the new image changes SF-GWAS studies. A trial merge conflicts only in `.gitignore` and that config file; the Go code merges cleanly |
| sfkit | `tractor` = `origin/skat` (b7a4cc4) + uncommitted changes. `origin/dev` has 8 commits that `tractor` lacks | SF-GWAS-TRACTOR study type; see the list below |
| sfkit-website | `tractor` = `origin/dev-yale` + uncommitted changes | study type and parameters |
| sfkit-react | `tractor` = `origin/firebase-auth` + uncommitted changes | workflow, instructions, results page |

**Uncommitted sfkit changes.** All 107 sfkit tests passed on 2026-12-11.
- `Dockerfile`: moves the sfgwas pin from 860a0ad to 6ef6552 and builds the 20-sample Tractor demo fixture (`scripts/gen_tractor_fixture`).
- `sfkit/utils/tractor_helper_functions.py` (new):
  - stream file names;
  - parsing of the Tractor parameters (ancestry labels, count threshold, determinant tolerance);
  - the `chrom_sizes.txt` reader;
  - the per-party results table (`make_tractor_results`).
- `sfkit/protocol/register_data.py`: `validate_sftractor`. It checks the usual SF-GWAS pgen inputs, plus the three Tractor stream files for every chromosome block, and names the converter in its error message.
- `sfkit/protocol/run_protocol.py`: sends SF-GWAS-TRACTOR to `run_sfgwas_protocol(..., protocol="tractor")`.
- `sfkit/utils/sfgwas_protocol.py`:
  - writes `configGlobal.toml` from fixed production defaults (debug off, QC and PCA on), then applies the study parameters;
  - Tractor config: pgen with precomputed counts, `geno_num_blocks` from `chrom_sizes.txt`, and the stream paths;
  - demo mode on the fixture.
- `sfkit/utils/sfgwas_helper_functions.py`: Tractor post-processing. It writes `tractor_results.tsv` for each data party, sends it to the website when `send_results` = Yes, and makes no Manhattan plot.
- `sfkit/utils/helper_functions.py`: copies `Qpc.txt` only if it exists (the no-PC case).
- Tests: 5 test files changed, 1 new (`tests/utils/test_tractor_helper_functions.py`).

**Uncommitted website changes.** All 88 website tests passed on 2026-12-11.
- `src/utils/constants.py`: the SF-GWAS-TRACTOR study type, with the SF-GWAS parameters plus:
  - `tractor_count_threshold` (20) and `tractor_det_tol` (1e-6);
  - `tractor_ancestry_labels`, which defaults to `AMR,EUR`, so set `AFR,nonAFR` for this study;
  - advanced `mpc_data_bits` 60;
  - demo `NUM_INDS` 20.
- `src/utils/schemas/parameters.py`: validation of the three Tractor parameters.
- `src/web/web.py`: no plot for Tractor.
- Tests: 1 file changed, 5 new.

**Uncommitted React changes** (type-checked on 2026-11-12, not rechecked since):
- SF-Tractor in the workflow chooser and on the Workflows page;
- an "SF-Tractor data" instructions tab, including the converter's `docker run` command;
- tutorial sections;
- a results area without a Manhattan plot.

To do:
1. **sfgwas:**
   - Commit the uncommitted script edits.
   - Merge `tractor-sfkit`, `mvp-aou` (860a0ad) and `origin/effect-sizes` into `tractor-fixes`, resolving the conflicts noted above.
   - Push to GitHub: the Dockerfile clones `hcholab/sfgwas`, so the pinned commit must be there.
   - Rerun `scripts/run_tractor_scenarios.sh` (a–l) and `python3 -m unittest discover -s tests/scripts`.
2. **sfkit:**
   - Move the Dockerfile's sfgwas pin to that commit. The current pin, 6ef6552, **does not contain the converter**, but the participant instructions run it from the image.
   - Commit, and merge with the branch the image is built from (`origin/dev` has 8 commits that `tractor` lacks).
3. **Image and websites:**
   - Build `ghcr.io/hcholab/sfkit:tractor`.
   - Commit and deploy the website and React changes.
   - Set the website's `SFKIT_CLI_IMAGE` to that image. The default is `ghcr.io/hcholab/sfkit`.
4. **Every party, CP0 included, must run the same image.** The Tractor branch changed the CKKS key setup, so mixed builds fail.

Outside Docker, each data party also needs:
- the sfgwas checkout at that commit, for the prep scripts;
- `bcftools` and `plink2`;
- Python 3 with numpy, scipy and pandas;
- a clone of `https://github.com/Atkinson-Lab/Tractor`, for `extract_tracts.py`.

## 1. Agree across parties before prepping (study lead + every party)

Write these down and give every party the same copy:

1. **Ancestry coding.** Ancestry 0 is AFR and ancestry 1 is everything else; use the study label `AFR,nonAFR`. Each party collapses its own MSP to this coding, using the AFR code from its own MSP header. AoU's G-nomix header is `EUR=0 EAS=1 NAT=2 AFR=3 SAS=4`. Secure Tractor is two-way only: Latino/AMR cohorts would need a k-way extension.
2. **Variant naming.** Use the same genome build, the same chromosome naming in the VCFs (`chr1` vs `1`), and variant IDs `CHROM:POS:REF:ALT`, which step 4 sets. Only biallelic SNPs are used.
3. **SNP set.**
   - Each party extracts SNPs with local MAF ≥ `MAF_LOCAL` (0.005) and sends the list of variant IDs to the study lead.
   - The study lead intersects the lists (step 6) and sends back `shared_snps.txt`.
   - The exact pooled filter is applied inside the protocol by QC (`maf_lb` = 0.01, plus `gmiss` and `hwe_ub`).
   - A SNP must pass the loose local filter in every party to be tested.
   - The lists are aggregate data, but check that your data use agreement allows sharing them (AoU dissemination policy).
4. **Phenotypes and covariates.**
   - Every party uses the same columns, in the same order, with the same definitions and units.
   - No column may be constant across all parties, and do not add an intercept column (sfkit adds one).
5. **Scaling constants** (`scales.tsv`, identical for every party). The protocol's accuracy depends on input scale, and the error grows with cohort size.
   - **Public constants only.** Every shift and factor must be fixed in advance from public information: the trait's units and published reference values. Never compute one from any party's data, so no site mean, no pooled mean, and no rounded per-site summary.
   - **Phenotypes:** subtract a public reference value for the trait, e.g. 170 for height in cm, or 0 if the trait is already centred (z-scores, log-ratios, residuals). Then multiply by a power of 10 chosen from the units, so the SD is about 10–100. The shift only has to bring |mean|/SD below about 10, not to 0: at n = 20k the error was 2.6e-4 at a ratio of 0, 5.4e-4 at 10, and 5.4e-3 at 100.
   - **Covariates:** values within about ±10, and SD at least 5% of |mean|. For example, use age/10; for a birth year, subtract 1950 first.
   - The evidence for these rules is in the appendix. Shifting changes no result, because the intercept absorbs it.
   - Scaling only changes the units: SNP betas and SEs come out multiplied by the phenotype's factor.
6. **Global ancestry adjustment.** PCs must mean the same thing in every party. Two options:
   - **Secure PCA** (`num_pcs_to_remove` > 0) inside the protocol. It costs a ~16 GB cache per party and hours of run time, and Tractor + PCA is tested only on synthetic data.
   - **Shared loadings:** PCs that every party computes by projecting onto the same reference loadings, included as covariates, with `num_pcs_to_remove` = 0.

   PCs computed separately in each cohort (e.g. AoU's own PCs) are not comparable across parties, so they must not be used as a shared covariate. The single-cohort AoU tests used them, which was fine there.
7. **Study parameters** (website, SF-Tractor):

   | Parameter | Value |
   |---|---|
   | `num_snps` | lines of `shared_snps.txt` (step 11 prints it) |
   | `num_covs` | columns of `cov.txt` |
   | `num_pcs_to_remove` | see item 6 |
   | QC | `maf_lb` 0.01, `gmiss` 0.1, `hwe_ub` 28.374 (website defaults; the pgen QC path filters SNPs, not samples) |
   | `tractor_count_threshold` | 20 |
   | `tractor_det_tol` | 1e-6 |
   | `tractor_ancestry_labels` | `AFR,nonAFR` |
   | advanced `mpc_data_bits` / `mpc_frac_bits` | 60 / 30 (all Tractor validation used these) |

   Per party, on the website:
   - **`NUM_INDS`:** step 11 prints it.
   - **`NUM_CPUS`:** the VM's vCPUs. sfkit sets sfgwas's GC target to 8 GB × NUM_CPUS.
   - **`PORTS`:** keep them outside 32768–60999, the Linux range for outgoing connections. A listening port in that range crashed the chr22 rerun with "address already in use". The defaults 3110/7320 are fine; open them between the VMs.

## 2. Size the VM (each data party)

Per party, with N samples and M SNPs. The AoU column is for all 23,018 AFR samples, with M ≈ 8 million at local MAF ≥ 0.5% (chr22 gave 117,409 SNPs at MAF ≥ 1%, and chr22 is about 1.6% of the genome):

| Item | Size | AoU AFR estimate |
|---|---|---|
| Local copies of the phased VCFs + MSPs | their sizes in the bucket listing | the whole LAI folder is ~367 GB, but posteriors, QC and AMR files aren't needed |
| Tractor text output (gzipped, 4 files per chromosome) | ≈ 0.8 × N × M bytes | ~150 GB |
| Filtered VCFs kept by step 4 | phased GT, bgzipped | tens of GB |
| Two-way MSPs (full + sample-subset, uncompressed) | 2 × MSP size | ~10–20 GB |
| PGENs | ≤ N × M / 4 bytes | ≤ 45 GB |
| **Tractor streams for sfkit** | **exactly 3 × N × M bytes** | **~550 GB** |
| sfgwas cache (PCA, if on) | ~16 GB | |

Plan about 1.2 TB of disk for AoU at full scale. The workbench VM had 92 GB free. After sfkit has registered the data, `tractor_out/` and `msp2/` can be removed by hand, saving about 200 GB. The VCFs inside `tractor_out/chr*/vcf/` are needed again only to rebuild the PGENs.

Time, at AoU scale (rough):
- **Step 4, extraction:** `extract_tracts.py` took 0.03 s per variant at 10k samples and 0.22 s at 40k (measured on the lab server). At 23k samples that is ~0.1 s, so ~8 M variants ≈ 230 job-hours: about 15–20 h on 16 vCPUs, bounded by chr1/chr2.
- **Step 10, converter:** about 2 h. Measured: 3,000 SNPs × 23,018 samples × 3 streams in 2.7 s, 0.9 GB RAM.
- **Secure run:** about 8–9 h by linear extrapolation from chr22. Memory: see the note at the end of section 7.

Use `tmux` so the jobs survive a closed browser tab.

## 3. Inputs (each data party)

Copy these by hand into one local input folder, then make it read-only. On AoU, never point commands at the bucket or at the original folders.

| File | Notes |
|---|---|
| `AFR.chr<N>.aou.v9.phased.vcf.gz` + `.tbi`, N = 1..22 | phased VCF per chromosome |
| `AFR.chr<N>.gnomix.msp.tsv.gz`, N = 1..22 | local ancestry (MSP), gzipped is fine |
| one `.psam`, `sample_keep.txt`, `pheno.txt`, `cov.txt` | the SF-GWAS inputs, **unscaled**; used only to key `pheno.txt`/`cov.txt` rows by sample ID (rows follow `.psam` order filtered by `sample_keep.txt`) |

```
mkdir -p ~/tractor_real/input        # copy the files above into it, then:
touch ~/tractor_real/input/*.tbi     # silences bcftools' "index is older than the data file"
chmod -R a-w ~/tractor_real/input && ls -lh ~/tractor_real/input
```
`posterior.npz`, `qc.zip` and the QC summaries are not needed.

## 4. Settings (paste in every new terminal; edit the marked lines)

```
export REPO=~/sfgwas TRACTOR=~/Tractor
export W=~/tractor_real; export IN=$W/input
export PARTY=aou                                                       # EDIT: short name for this party
export CHROMS="$(seq 1 22)"
export VCF_PATTERN='AFR.chr%d.aou.v9.phased.vcf.gz' MSP_PATTERN='AFR.chr%d.gnomix.msp.tsv.gz'   # EDIT: your file names
export PSAM=$(ls $IN/*.psam | head -1) KEEP=$IN/sample_keep.txt PHENO=$IN/pheno.txt COV=$IN/cov.txt
export AFR_CODE=3                                                      # EDIT: AFR's code in your MSP header
export MAF_LOCAL=0.005 JOBS=12
export CONVERTER=$REPO/scripts/convert_tractor_to_blocks.py
export PATH=$HOME/libs/plink:$PATH                                     # EDIT: wherever plink2 lives, if not on PATH
mkdir -p $W/prep && cd $W/prep
bash -c 'command -v bcftools plink2 python3'                           # all three must print a path
```
- **`KEEP`:** set `KEEP=` (empty) if `pheno.txt` has a row for every `.psam` sample.
- **`bcftools` missing from the last line's output:** the scripts can't see it, typically because it's an alias. Run `type -a bcftools` and add its directory to `PATH`.
- **`CONVERTER`:** until the branches are merged, write the converter out of `tractor-sfkit` with `git -C $REPO show 748d9d0:scripts/convert_tractor_to_blocks.py > $W/convert_tractor_to_blocks.py`, then set `CONVERTER` to that file.

## 5. Phase 1: checks, two-way MSPs, samples, tract extraction (each data party)

**Block A: checks, MSP recoding, sample choice** (minutes). It stops at the first problem.
```
bash <<'BLOCK_A' 2>&1 | tee $W/blockA.log
set -euo pipefail
cd $W/prep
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
python3 -I $REPO/scripts/tractor_prep.py table --psam $PSAM --keep $KEEP --pheno $PHENO --cov $COV --out pheno_cov.tsv
source pheno_cov.tsv.cols.sh
bcftools query -l $IN/$(printf "$VCF_PATTERN" 1) > vcf_samples.txt && mkdir -p split
for c in $CHROMS; do
  python3 -I $REPO/scripts/tractor_prep.py split --vcf-samples vcf_samples.txt --table pheno_cov.tsv \
    --phenocol $PHENOS --covarcollist $COVS --n 0 --parties 1 --out-dir split \
    --msp msp2/chr$c.tsv --msp-out msp2/chr$c.sub.tsv > split/chr$c.log
done
cat split/chr1.log
BLOCK_A
```
What to check in the output:
- **Chromosome names:** each line shows the VCF's and the MSP's. Either form is fine, because step 2 rewrites the MSP's to match the VCF's (a mismatch would silently give every SNP the last window's ancestry).
- **Sample count:** `in both` is the number of usable samples. `split/all.ids` lists them in VCF order, and `msp2/chr*.sub.tsv` holds the MSPs cut to them. `split` stops if an MSP's sample order doesn't match the VCF.
- **Constant columns:** `tractor_prep.py table` reports them. Step 8 still writes every `cov.txt` column, so the column count stays equal across parties.
- **Different population names:** if your MSP header uses other names (e.g. `YRI=…`), the AFR check in step 1 stops the block. Set `AFR_CODE` to the code of the African reference group and edit that one check.

**Block B: tract extraction**, one job per chromosome (hours). Run it in `tmux`.
```
bash <<'BLOCK_B' 2>&1 | tee -a $W/blockB.log
set -euo pipefail
cd $W/prep && mkdir -p tractor_out
for c in $CHROMS; do
  if [ -n "${PILOT_BP:-}" ]; then
    s=$(awk -F'\t' '!/^#/ {print $2; exit}' msp2/chr$c.sub.tsv); echo "$c -e $((s + PILOT_BP))"
  else echo "$c"; fi
done > extract_jobs.txt
xargs -P $JOBS -L 1 bash -c 'c=$1; shift
  $REPO/scripts/tractor_extract_regions.sh -v $IN/$(printf "$VCF_PATTERN" $c) -m msp2/chr$c.sub.tsv \
    -s split/all.ids -t $TRACTOR -o tractor_out/chr$c -q $MAF_LOCAL -w 1000000000 -j 1 -i "$@" \
    > tractor_out/chr$c.log 2>&1 && echo "chr$c: $(grep "SNPs after" tractor_out/chr$c.log)" \
    || { echo "chr$c FAILED: see tractor_out/chr$c.log"; exit 255; }' _ < extract_jobs.txt
BLOCK_B
```
- **What one job does:** subsets its chromosome's VCF to `split/all.ids` (in that order, matching the MSP), keeps biallelic SNPs with local MAF ≥ `MAF_LOCAL`, and sets IDs to `CHROM:POS:REF:ALT`. It then runs `extract_tracts.py --num-ancs 2`, giving `tractor_out/chr<N>/r001.anc{0,1}.{hapcount,dosage}.txt.gz` and the filtered VCF `tractor_out/chr<N>/vcf/r001.vcf.gz`.
- **Subsetting first matters:** `extract_tracts.py` slows down faster than linearly with sample count.
- **If a chromosome fails:** read its log, then move its `tractor_out/chr<N>` folder aside by hand, because the script won't overwrite it. Rerun only that chromosome with `CHROMS="<N>"` set in front of the block.
- **Pilot:** see section 8.

**Block C: this party's variant list**, to send to the study lead.
```
cd $W/prep
for c in $(seq 1 22); do
  f=tractor_out/chr$c/r001.anc0.hapcount.txt.gz
  [ -f $f ] || { echo "chr$c: no Tractor output"; break; }
  zcat $f | tail -n +2 | cut -f3
done > variants.$PARTY.txt
wc -l variants.$PARTY.txt; head -2 variants.$PARTY.txt
```
Send `variants.<party>.txt` to the study lead. It holds only variant IDs.

## 6. The shared SNP list (study lead)

Put every party's `variants.<party>.txt` into one folder:
```
cd ~/tractor_coord
head -1 variants.*.txt                          # the IDs must look alike, e.g. chr1:10583:G:A in every list
cat variants.*.txt | sort | uniq -c | awk -v n=$(ls variants.*.txt | wc -l) '$1 == n {print $2}' > shared_snps.txt
wc -l variants.*.txt shared_snps.txt; md5sum shared_snps.txt
```
Send `shared_snps.txt` and `scales.tsv` to every party. `scales.tsv` is a tab-separated file. Its rows name columns of the step-3 table (`pheno1`…, `cov1`…, by position in `pheno.txt`/`cov.txt`), and the scaled value is (value − shift) × factor. Columns it doesn't list stay as they are. For example:
```
column	shift	factor
pheno1	0	100
pheno2	170	1
cov1	0	0.1
```
Here `pheno1` is a z-scored trait with SD below 1, `pheno2` is height in cm (public reference 170, SD about 10), and `cov1` is age in years.

Choose every constant from public information only (section 1.5): the trait's units, its definition, and published reference values. Do not use any party's data, so no site mean, no pooled mean and no per-site summary.

**AoU:** don't carry over the constants from the chr22 tests. Those were chosen by looking at the AoU data. Use the tests only as a guide to the target ranges, and pick new values from public references.

## 7. Phase 2: build the sfkit data folder (each data party)

Copy `shared_snps.txt` and `scales.tsv` into `$W/prep` first: run `chmod u+w $W/prep` if needed, and never write them into the read-only input folder. Then:
```
bash <<'BLOCK_D' 2>&1 | tee $W/blockD.log
set -euo pipefail
cd $W/prep
md5sum shared_snps.txt scales.tsv
# step 7: per-chromosome PGEN from the filtered VCFs, restricted to the shared SNPs
mkdir -p data/geno
printf '%s\n' $CHROMS | xargs -P $JOBS -I{} bash -c '
  plink2 --threads 1 --memory 4000 --vcf tractor_out/chr{}/vcf/r001.vcf.gz --extract shared_snps.txt \
    --make-pgen --out data/geno/ch{} > /dev/null || { echo "chr{}: plink2 FAILED (see data/geno/ch{}.log)"; exit 255; }'
for c in $CHROMS; do cmp -s data/geno/ch$c.psam data/geno/ch1.psam || { echo "chr$c: samples differ from chr1"; exit 1; }; done
n=$(cat data/geno/ch*.pvar | grep -vc '^#'); echo "SNPs in the PGENs: $n, shared list: $(wc -l < shared_snps.txt)"
[ "$n" = "$(wc -l < shared_snps.txt)" ] || { echo "some shared SNPs are missing here"; exit 1; }
# step 8: sample_keep.txt (= the PGEN samples), pheno.txt / cov.txt in that order, scaled
awk 'NR > 1 {print $1}' data/geno/ch1.psam > data/sample_keep.txt
cmp data/sample_keep.txt split/all.ids || { echo "sample_keep.txt differs from split/all.ids"; exit 1; }
python3 -I - <<'PY'
import pandas as pd
t = pd.read_csv("pheno_cov.tsv", sep="\t", dtype={"IID": str}).set_index("IID")
ph = [c for c in t.columns if c.startswith("pheno")]
cv = [c for c in t.columns if c.startswith("cov")]     # every cov.txt column, in order
ids = [l.strip() for l in open("data/sample_keep.txt") if l.strip()]
t = t.loc[ids, ph + cv].apply(pd.to_numeric, errors="raise")
if t.isna().any().any():
    raise SystemExit("missing values among the kept samples")
s = pd.read_csv("scales.tsv", sep="\t", dtype={"column": str}).set_index("column")
unknown = sorted(set(s.index) - set(t.columns))
if unknown:
    raise SystemExit(f"scales.tsv names columns that are not in the table: {unknown}")
for c in s.index:
    t[c] = (t[c] - s.at[c, "shift"]) * s.at[c, "factor"]
t[ph].to_csv("data/pheno.txt", sep="\t", header=False, index=False, float_format="%.10g")
t[cv].to_csv("data/cov.txt", sep="\t", header=False, index=False, float_format="%.10g")
print(f"pheno.txt: {len(t)} x {len(ph)}, cov.txt: {len(t)} x {len(cv)}")
for c in ph + cv:
    v = t[c]; mu, sd, p99 = v.mean(), v.std(), v.abs().quantile(0.99)
    if c in ph:
        ok = sd >= 10 and abs(mu) <= 10 * sd and p99 <= 1000
        hint = "pick a public reference shift closer to the trait's typical value, and a power-of-10 factor for SD 10-100"
    else:
        ok = sd > 0 and p99 <= 10 and sd >= 0.05 * abs(mu)
        hint = "constant" if sd == 0 else ("divide by a power of 10 to get within +-10" if p99 > 10 else "subtract a public reference value")
    print(f"  {c:8s} mean {mu:9.3g}  sd {sd:9.3g}  99th pct |x| {p99:9.3g}  {'OK' if ok else 'CHECK: ' + hint}")
PY
# step 9: SNP info files and genotype counts for sfgwas's QC (both scripts loop over chromosomes 1-22)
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
BLOCK_D
```
Before registering:
- **Range check:** the check runs on this party's data only, and its numbers stay on this machine. Every line should say OK. If one says CHECK, the public constants don't suit this cohort. Agree on new public constants with the other parties, update everyone's `scales.tsv`, and rerun block D. Asking for new constants tells the others that something was out of range here, so settle the constants carefully before anyone runs the check. That is safe in place when only `scales.tsv` changed. If `shared_snps.txt` changed, move `data/` aside first, because `computeGenoCounts.py` silently reuses existing `data/chr*.gcount` files.
- **Fingerprints:** compare the four `md5sum` lines of step 11 with every other party's. All four must be identical; they contain only the shared list and constants.
- **Study form:** `num_snps` and `num_covs` must be the same for every party; `NUM_INDS` is this party's own.
- **Missing variants:** never add `--fill-missing-variants` to the converter. Its missing calls are imputed as 0 in all three streams, which reads as "two non-AFR haplotypes, no alt allele", and QC doesn't see them. The shared list guarantees nothing is missing.

`data/` is the folder to register. It holds:
- `geno/ch<N>.{pgen,pvar,psam}`;
- `sample_keep.txt`, `pheno.txt`, `cov.txt`;
- `snp_ids.txt`, `snp_pos.txt`, `chrom_sizes.txt`, `all.gcount.transpose.bin`;
- `tractor/` with 66 stream files.

**Running it on sfkit.** Use the study page's `docker run ... ghcr.io/hcholab/sfkit:tractor all --data_path /data ...` command with `-v $W/prep/data:/data`. Inside Docker the genotype prefix defaults to `/data/geno/ch%d`.
- **Keeping local outputs:** with `--rm`, local outputs disappear with the container unless `SEND_RESULTS` is Yes or `RESULTS_PATH` is set. To keep them, also mount a host folder at `/sfkit/.sfkit`.
- **Registration checks:** `register_data` checks `NUM_INDS`, `num_snps`, `num_covs`, the labels, every chromosome's PGEN, and every stream file's size (`NUM_INDS` × chromosome size).

**Results**, per data party: `out/party<N>/tractor_results.tsv`, one row per SNP and phenotype:
- `CHROM POS ID PHENO` (PHENO is the 0-based column of `pheno.txt`);
- `LAeff/LAse/LApval_AFR`: the local-ancestry term, per AFR haplotype;
- `beta/se/pval_AFR` and `beta/se/pval_nonAFR`;
- `valid`.

Statistics are NaN where `valid` is false, which happens when a SNP fails the count-20 or det filter. QC-removed SNPs are absent. Divide betas and SEs by the phenotype's factor to get original units; t and p don't change. The raw sfgwas outputs (`tractor_<k>.txt`, `tractor_snp_index.txt`) stay next to it. On AoU, the rule against reporting counts below 20 applies to anything exported.

**Memory of the secure run** (measured on synthetic data, 5 phenotypes, 14 covariates):
- **Data party:** peak RSS was 13–13.6 GB at 99k SNPs and 15.3–16.5 GB at 198k. Making all 198k SNPs one block raised it to 19–22 GB.
- **CP0:** 4 → 7 GB over the same range.
- **Extrapolation:** about 10 GB + ~30 KB per SNP in the study, plus ~30 KB per SNP of the largest chromosome. At ~8M SNPs genome-wide that is hundreds of GB per party, so one genome-wide study won't fit a 62 GB VM.
- **Cause:** the solve after the per-block loop runs on all SNPs at once. A pilot (section 8) is small enough.

## 8. Pilot first (recommended)

The real run is ~70× larger than anything tested. A pilot exercises the same machinery on a slice of every chromosome. That covers sfkit, two independent parties, 22 chromosome blocks and QC; secure PCA too, if planned.
1. Use a separate folder (`W=~/tractor_pilot`).
2. Run sections 4–7 with `export PILOT_BP=1000000` set before block B. Each chromosome is then extracted only over the first 1 Mb of its MSP range: roughly 4,000 SNPs per chromosome at AoU density, ~90k in all.
3. Make it a separate sfkit study with the pilot's `num_snps`.

The sfkit helper scripts need all 22 chromosomes, so a pilot must take a slice of every chromosome, not one whole chromosome.

---

## Appendix: why each step is there (from the AoU tests)

- **Five-way MSP.** `extract_tracts.py --num-ancs 2` on AoU's five-way MSP silently keeps codes 0/1 (EUR/EAS) and drops every AFR haplotype, with exit code 0. Collapse to AFR/non-AFR first (step 2).
- **mawk.** On the workbench, `awk` is mawk, which rebuilt each 46,000-column MSP line on every field change, taking minutes per row. Step 2 recodes with `cut | tr` and only edits the 6 leading columns with awk.
- **Chromosome names.** AoU's MSP says `22` and the VCF `chr22`. With a mismatch, `extract_tracts.py` gives every SNP the last window's calls without any error. Step 2 copies the VCF's name.
- **Sample order.** `extract_tracts.py` matches the VCF and MSP samples by position. `split` checks the order and cuts both to the same list.
- **Subset first.** Extraction time per variant grows faster than linearly with samples (0.03 s at 10k, 0.22 s at 40k).
- **MSP range.** Sites outside the MSP's windows are dropped, or given the last window's calls past its end; the script clips to the MSP range. Downstream, everything takes its SNP list from the Tractor files.
- **Variant IDs.** The converter matches variants by ID and rejects `.`. Rsids could differ between parties, so `-i` sets `CHROM:POS:REF:ALT` before extraction, and the PGENs are built from the same filtered VCFs.
- **Scripts can't see aliases.** The chr22 test first failed with `bcftools: command not found` inside the script, because an alias isn't visible to scripts.
- **Input scale** (all measured with real AoU data or synthetic admixed data):
  - Raw covariates (age, BMI) gave |Δbeta|/SE up to 0.09; constant-scaled covariates fixed most of it.
  - Phenotypes with SD 0.05–0.45 still failed, and multiplying by powers of 10 fixed them.
  - At 23k samples the error roughly doubled versus 10k (error ∝ n / SD(y)).
  - One phenotype stayed at 0.011 until shifted near 0: the error grows linearly with |mean|/SD.
    In the real run the shift must be a public constant, so it moves the mean only roughly towards 0; |mean|/SD up to about 10 is fine.
  - Final full-chr22 run: |Δbeta|/SE ≤ 2.2e-3, |ΔSE|/SE ≤ 2.9e-4, 0 validity mismatches.
- **Ports.** Listening ports in 32768–60999 can be taken by the parties' own outgoing connections during start-up ("bind: address already in use").
- **`bash -e`.** A command negated with `!` (e.g. `! grep ...`) doesn't stop the script; use `if grep ...; then exit 1; fi`.
- **Large-scale checks.** `compare_tractor_notebook.py` loads everything densely, so skip it at scale. `tractor_prep.py compare` and `tractor_plaintext.py` work in chunks, but they need pooled data, so they only apply to single-site tests like the AoU split.
- **R cross-check.** The workbench R library is read-only, so install into `R_LIBS_USER=~/R/library` if you want the optional `run_tractor.R` cross-check.
