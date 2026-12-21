# Secure Tractor on sfkit (SF-Tractor): data prep and run prep

This runbook is for a real multi-party run through sfkit: each data party on its own VM, study type `SF-GWAS-TRACTOR`. It collects everything learned from the AoU workbench tests of Nov 16–26, 2026, and the sfkit integration of Nov 12, 2026.

Sections 2–5 and 7 are for whoever prepares one data party's inputs; each party follows them independently. Sections 0 and 1 are for the study lead. Section 6 is the only exchange between the parties: MVP sends the list of candidate SNPs its files cover, and AoU sends back the intersection. Until then neither party needs anything from the other: the candidate list comes from the common-variant run's own outputs, identical at both, so each party can run Blocks A–C (and the pilot) on its own schedule.

**What has been rehearsed (Nov 30, 2026, on the lab server):**
- Steps 1–11 as written below ran on a mock two-party dataset: 22 chromosomes, five-way G-nomix-style MSPs, and SF-GWAS-style `.psam`/`pheno.txt`/`cov.txt`.
- One party's MSP said `22` while its VCF said `chr22`, and its VCF IDs were `.`.
- Both data folders then went through sfkit's own `register_data`, config writing, three-party sfgwas run and post-processing.
- The results matched a pooled plaintext Tractor run on the same samples: 0 validity mismatches on 9,878 SNPs, |Δbeta|/SE ≤ 2.4e-4, |ΔSE|/SE ≤ 1.4e-5.
- The SNP-list flow of sections 5–7 (2026-12-15) is checked on synthetic data only:
  - `tests/scripts` covers `-k`, `table --qpc`, `shared-vcf` and `pilot`.
  - Blocks A–D as written, the intersection included, ran on the mock parties of Nov 30, with candidate lists from fake common-variant `.pvar` files and random PCs. One party lacked 20 of the other's SNPs. The pilot path was run too.
  - Both data folders then went through sfkit's `register_data`, config writing and three-party run. The fingerprints matched, and the 7,992 valid SNPs matched a pooled plaintext fit: |Δbeta|/SE ≤ 2.2e-4, |ΔSE|/SE ≤ 1.9e-5.
  - The placeholder alternative (appendix) passed scenario m of `scripts/run_tractor_scenarios.sh` and the same sfkit run.
- Parties whose VCFs name chromosomes differently (2026-12-20): pilot, Blocks A–D and the intersection on two mock parties, 22 chromosomes, one with `chr1` in its VCFs and one with `1`. The candidate, pilot and shared-list md5s and all step 11 fingerprints matched. `snp_pos.txt` was the same file at both, because plink2 writes the PGEN's chromosome as `1` either way, the form sfgwas needs. Before this change the same two parties' intersection was empty.
- The full run's protocol shape (2026-12-20, sfgwas 8572b8c): scenario o of `scripts/run_tractor_scenarios.sh`, PGEN inputs prepared as an sfkit party does, QC skipped, 22 blocks, 3 phenotypes, and 22,000 SNPs in 3 chunks (`tractor_chunk_snps` = 8192, so each chunk spans several blocks). It matched the plaintext oracle and the notebook: 0 validity mismatches, max |Δbeta|/SE 3.7e-5.
- The block scripts of `scripts/tractor_sfkit/` (2026-12-16) replaced the inline blocks unchanged, apart from the wrappers that read the settings and write the logs. On the same mock parties as the `gkeep.txt` rehearsal below, Blocks A–D and the intersection gave byte-identical outputs: the same fingerprints, and data files equal apart from bcftools header lines naming paths and dates. A rerun of one chromosome (`blockB.sh <settings> 21`) and the pilot path also ran.
- Candidates filtered by the common-variant run's `gkeep.txt`, with `skip_qc` true (2026-12-15): Blocks A–D on the same mock parties with a mock `gkeep.txt`, then sfkit's `register_data`, config writing and three-party run. Step 0 kept exactly the IDs marked 1, with the same md5 at both parties, and stopped on a `gkeep.txt` of the wrong length or with other values. The study skipped QC, all 7,808 shared SNPs came back, and the 6,852 valid ones matched a pooled plaintext fit: |Δbeta|/SE ≤ 2.2e-4, |ΔSE|/SE ≤ 1.9e-5.
- QC, PGEN inputs and several chunks together (2026-12-21, sfgwas c010b9f): scenario p, as o but with QC on from precomputed counts and `disable_hwe = true`. QC kept 18,314 of 22,000 SNPs, the HWE step was skipped, and the 18,314 ran in 3 chunks. It matched the plaintext oracle and the notebook: 0 validity mismatches, max |Δbeta|/SE 1.7e-5. Scenario k, rerun with `disable_hwe = false` written into its config, still passed.
- QC without the HWE test (2026-12-21, `disable_hwe`, sfgwas c010b9f): scenarios g, j and k of `scripts/run_tractor_scenarios.sh`, with `disable_hwe = true` added to their configs, matched the plaintext oracle and the notebook. All three run QC, and k prepares PGEN inputs as an sfkit party does. Their logs show the HWE step skipped. This hasn't been run through sfkit yet; the pilot will be the first time.

**Not rehearsed:**
- The Docker image.
- Real machines talking through sfkit and the website.
- Secure PCA together with Tractor on real data.
- Genome-wide scale. The largest real run so far was all of chr22 (117,409 SNPs, 23,018 samples, 8 min 20 s).

---

## 0. Before anyone preps: code and image (study lead)

State on 2026-12-14 (image updated 2026-12-21):
- **sfgwas:** branch `tractor-fixes` on GitHub; a7d7f53 has `tractor_extract_regions.sh -k` with multiallelic splitting. The list flow below also needs `tractor_prep.py table --qpc`, `shared-vcf` and `pilot`, which are in e11a26d (2026-12-15). Every party checks out the same commit, at or after e11a26d; the study lead says which. The block scripts in `scripts/tractor_sfkit/` (section 4) came after 852beb7, on 2026-12-16: the commit must include them.
- **Image (2026-12-21):** `ghcr.io/hcholab/sfkit@sha256:650179d0192b20c65edf1c010c4a0c7691ccca8b1703da63958f3248e94951c2`. It was built by sfkit PR #67 from `tractor` 46d8096, which pins sfgwas c010b9f (`disable_hwe` and the chunked Tractor protocol). Use the digest: the `:tractor` tag is rebuilt on every push to that branch. This image replaces `sha256:39947749a9ee6d776672443dd5707e7ab25a60872f9fed18c4f5cab394068116` (sfkit 7b90550, sfgwas 7a5649c), which has neither.
- **QC switch:** section 1 item 3 needs `disable_hwe`, which the image above has. The old image doesn't: with it, QC would run the HWE test with the website's `hwe_ub`. Check at the start of the run that each data party's output shows "SNP Hardy-Weinberg equilibrium filter disabled (disable_hwe)" right after "Number of SNPs remaining after MAF filter". sfkit echoes sfgwas's log to the `docker run` terminal and keeps it as `stdout_party<N>.txt` in its output folder.
- **Every party, CP0 included, must run the same image**, because the Tractor branch changed the CKKS key setup. CP0 takes the website's image, `:tractor`, so nobody pushes to sfkit `tractor` while the study runs.
- **Website:** dev.yale.sfkit.org. Its `SFKIT_CLI_IMAGE` is `:tractor`, set by hand; a push to `dev-yale` resets it to `:dev`. The site's instructions show other images and `install.sh` (the latest release, without Tractor), so participants use the digest above.
- **Demo:** the SF-Tractor demo study passed on 2026-12-14, with the old image. It hasn't been rerun with the new one. Outside Docker, the new image's sfgwas build steps passed (a fresh clone of c010b9f, its build and the demo fixture), and so did a three-party run of the demo configuration.

The image's sfgwas runs the protocol and the converter. The prep scripts run from the sfgwas checkout, outside Docker.

**Docker on a data party's machine** (learned from the demo):
- `chmod 777` the host folder mounted at `/sfkit/.sfkit`: the container's user isn't you.
- Pass `-e SFKIT_API_URL=<the site's API URL>` on the `docker run` line itself: `sudo` drops exported variables.
- The demo also needed `-e SFKIT_PROXY_ON=false`, because its server sits behind a symmetric NAT, which sfkit's proxy check rejects. Networking between two real sites is untested; settle it with the study lead before the run.

Outside Docker, each data party also needs:
- the sfgwas checkout, for the prep scripts;
- `bcftools` and `plink2` (`shared-vcf` relies on `bcftools sort` ordering the SNPs at one position by allele, as 1.13 does, and stops if it doesn't);
- Python 3 with numpy, scipy and pandas;
- a clone of `https://github.com/Atkinson-Lab/Tractor`, for `extract_tracts.py`.

## 1. Agree across parties before prepping (study lead + every party)

Write these down and give every party the same copy:

1. **Ancestry coding.** Ancestry 0 is AFR and ancestry 1 is everything else; use the study label `AFR,nonAFR`. Each party collapses its own MSP to this coding, using the AFR code from its own MSP header. AoU's G-nomix header is `EUR=0 EAS=1 NAT=2 AFR=3 SAS=4`. Secure Tractor is two-way only: Latino/AMR cohorts would need a k-way extension.
2. **Variant naming.** Use the same genome build and variant IDs `CHROM:POS:REF:ALT`, which Block B sets. Chromosome names may differ: AoU's VCFs use `chr22`, MVP's `22`. Each party's own files (`cv_list.txt`, the Tractor files, the PGENs) follow its VCFs, whatever its `.pvar` files use. The lists the parties exchange (`covered.*.txt`, `shared_snps.txt`) always use `chr22`, and so do the md5s to compare, which the scripts mark "with chrN names". Multiallelic records are split into one SNP per ALT allele, as the list names them: a listed `C:T` is taken from a `C → G,T` record, with the G calls as reference. Only SNPs are used.
3. **SNP set.** AoU doesn't let its variant list leave the workbench, but it may send back the intersection with MVP's list (decided 2026-12-15).
   - **Candidates:** the SNPs that passed the common-variant SF-GWAS run's QC: the IDs of its 22 `.pvar` files whose line in that run's `gkeep.txt` is 1 (Block A step 0). The `.pvar` files alone list that run's input before QC, tens of millions of variants, because sfgwas applies QC inside the protocol. Every party holds the same `gkeep.txt`, because sfgwas reveals the QC filter to all of them, so the list is the same at every party, up to the chromosome naming. Compare the md5 that Block A prints.
   - **Extraction:** every party extracts only the listed SNPs (`-k`), with no local MAF filter (`-q 0`).
   - **Intersection** (section 6):
     - Each party lists the candidate SNPs its own Tractor files cover.
     - MVP sends its list to AoU. AoU intersects it with its own and sends the result back as `shared_snps.txt`, with its md5.
     - The intersection shows MVP which of its SNPs AoU lacks. Nothing else derived from AoU's data leaves the workbench: only "md5 matches" and the OK/CHECK verdicts.
   - **Block D** builds every party's data on exactly `shared_snps.txt`. It stops if a party's Tractor files lack one of those SNPs.
   - **QC in this study, without the HWE test** (decided 2026-12-21; this replaces the 2026-12-15 plan of `skip_qc` true). The candidates passed the common-variant run's pooled QC, but this study's samples are a different set (only those in `TRACTOR_KEEP`), so the study reruns pooled SNP QC on them:
     - **Filters:** missingness at most `gmiss` = 0.1 and MAF at least `maf_lb` = 0.01, from the genotype counts that Block D computes on `sample_keep.txt`.
     - **No HWE test:** HWE doesn't hold in admixed samples, where SNPs whose frequencies differ between ancestries deviate from it. sfgwas's `disable_hwe` switch skips it. `config/tractor/configGlobal.toml` sets it to true, sfkit leaves that setting as it is, and the website's `hwe_ub` field is then ignored. The image must include the switch (section 0).
     - **No sample filter:** sfgwas has none for PGEN inputs with precomputed counts.
     - **Results:** SNPs that QC removes have no result row. As in the common-variant run, each SNP's pass/fail is revealed to every party.
     - **Cost:** about 10–20 min at ~13M SNPs, against a secure run of ~9–11 h. In a benchmark (2026-12-21: 100k SNPs, 2 × 1,000 samples, 4 threads, all parties on one machine), QC took 3 s and sent 78 MB each way without HWE, and 35 s and 1.02 GB with it.
     - Tractor's own filters still mark a SNP invalid when an ancestry's count is below `tractor_count_threshold` or the det check fails.
4. **Phenotypes and covariates.**
   - Every party uses the same columns, in the same order, with the same definitions and units.
   - No column may be constant across all parties, and do not add an intercept column (sfkit adds one).
5. **Scaling constants** (`scales.tsv`, identical for every party). The protocol's accuracy depends on input scale, and the error grows with cohort size.
   - **Public constants only.** Every shift and factor must be fixed in advance from public information: the trait's units and published reference values. Never compute one from any party's data, so no site mean, no pooled mean, and no rounded per-site summary.
   - **Phenotypes:** subtract a public reference value for the trait, e.g. 170 for height in cm, or 0 if the trait is already centred (z-scores, log-ratios, residuals). Then multiply by a power of 10 chosen from the units, so the SD is about 10–100. The shift has to bring |mean|/SD to about 1 or below, not to 0. At n = 20k the error was 2.6e-4 at a ratio of 0, 5.4e-4 at 10 and 5.4e-3 at 100. At n = 43k, about this study's size, a ratio of 10 gave 2.6 times the tolerance (synthetic scaling test, 2026-12-14). Block D's range check still flags only ratios above 10.
   - **Covariates:** values within about ±10, and SD at least 5% of |mean|. For example, use age/10; for a birth year, subtract 1950 first.
   - The evidence for these rules is in the appendix. Shifting changes no result, because the intercept absorbs it.
   - Scaling only changes the units: SNP betas and SEs come out multiplied by the phenotype's factor.
6. **Global ancestry adjustment.** PCs must mean the same thing in every party.
   - **This study** uses the 10 PCs of the common-variant SF-GWAS run. Its secure PCA ran on the pooled samples, so the PCs are comparable across parties. Each party has its own samples' PCs in that run's `Qpc.txt`. Block A appends them to the covariates (`table --qpc`), and `num_pcs_to_remove` = 0.
   - **Scaling:** in the scaling test, unit-norm PCs (entries ~0.005) and PCs × √N (SD ~1) gave the same accuracy. This study's `Qpc.txt` turned out larger than both (AoU pilot Block D, 2026-12-20: every PC failed the covariate check, with 99th percentiles in the tens to hundreds), so `scales.tsv` multiplies the PCs by 0.01, a power of ten for the joint PCA's output scale, the same at every party.
   - **Format:** `Qpc.txt` has one comma-separated row per PC and one column per sample of that run, in its `pheno.txt`/`cov.txt` row order. So Block A must get the same `.psam`, `sample_keep.txt`, `pheno.txt` and `cov.txt` that the run used. `table --qpc` stops if the counts differ, e.g. when that run's QC dropped samples.
   - **Other options:**
     - Secure PCA inside this study (`num_pcs_to_remove` > 0). It costs a ~16 GB cache per party and hours of run time, and Tractor + PCA is tested only on synthetic data.
     - PCs computed separately in each cohort (e.g. AoU's own PCs) are not comparable across parties, so they must not be used as a shared covariate. The single-cohort AoU tests used them, which was fine there.
7. **Study parameters** (website, SF-Tractor):

   | Parameter | Value |
   |---|---|
   | `num_snps` | lines of `shared_snps.txt` (step 11 prints it) |
   | `num_covs` | columns of `cov.txt`, PCs included (5 + 10 = 15 here: four covariates, the cohort indicator, then the PCs) |
   | `num_pcs_to_remove` | 0 (item 6) |
   | `skip_qc` | false, the website's default: leave "Skip Quality Control" unticked (item 3) |
   | `use_cached_qc` | false (the default) |
   | `gmiss` | 0.1 (the default) |
   | `maf_lb` | 0.01 (the default) |
   | `hwe_ub` | ignored: the image's `disable_hwe` skips the HWE test |
   | `imiss_ub`, `het_lb`, `het_ub`, `snp_dist_thres` | unused (no sample filter with PGEN inputs, and no PCA) |
   | `tractor_count_threshold` | 20 |
   | `tractor_det_tol` | 1e-6 |
   | `tractor_ancestry_labels` | `AFR,nonAFR` |
   | advanced `mpc_data_bits` / `mpc_frac_bits` | 60 / 30 (all Tractor validation used these) |

   Per party, on the website:
   - **`NUM_INDS`:** step 11 prints it.
   - **`NUM_CPUS`:** not editable on the study page; it defaults to 16. sfkit sets `local_num_threads` from it, then sfgwas's GC target to 8 GB × `local_num_threads` and `assoc_num_blocks_parallel` to `local_num_threads` / 8. To change it, write `local_num_threads = N` in a TOML, mount it into the container and pass `--config_toml_path <its path in the container>` to `sfkit all`. sfkit applies that file's keys after NUM_CPUS, but only keys already in sfgwas's configLocal, so `NUM_CPUS` there is ignored. `memory_limit` and `assoc_num_blocks_parallel` set there are overwritten, since sfkit computes them afterwards. The file never reaches configGlobal.
   - **`PORTS`:** keep them outside 32768–60999, the Linux range for outgoing connections. A listening port in that range crashed the chr22 rerun with "address already in use". The defaults 3110/7320 are fine; open them between the VMs.

## 2. Size the VM (each data party)

Per party, with N samples and M SNPs. M is now the size of `shared_snps.txt`, the candidate SNPs that both parties' data cover; Block A prints the candidate count. That count also decides the secure run's memory, about 30 KB per SNP per party (end of section 7), so a list of millions needs several studies or a shorter list. The AoU column below predates the shared list: it is for all 23,018 AFR samples, with M ≈ 8 million at local MAF ≥ 0.5% (chr22 gave 117,409 SNPs at MAF ≥ 1%, and chr22 is about 1.6% of the genome):

| Item | Size | AoU AFR estimate |
|---|---|---|
| Local copies of the phased VCFs + MSPs | their sizes in the bucket listing | the whole LAI folder is ~367 GB, but posteriors, QC and AMR files aren't needed |
| Tractor text output (gzipped, 4 files per chromosome) | ≈ 0.8 × N × M bytes | ~150 GB |
| Filtered VCFs kept by Block B, and Block D's `shared_vcf/` copies | phased GT, bgzipped | tens of GB each |
| Two-way MSPs (full + sample-subset, uncompressed) | 2 × MSP size | ~10–20 GB |
| PGENs | ≤ N × M / 4 bytes | ≤ 45 GB |
| **Tractor streams for sfkit** | **exactly 3 × N × M bytes** | **~550 GB** |
| sfgwas cache (PCA, if on) | ~16 GB | |

Plan about 1.2 TB of disk for AoU at full scale. The workbench VM had 92 GB free. After sfkit has registered the data, `tractor_out/` and `msp2/` can be removed by hand, saving about 200 GB. The VCFs inside `tractor_out/chr*/vcf/` are needed again only to rebuild the PGENs.

Time, at AoU scale (rough):
- **Block B, extraction:** `extract_tracts.py` took 0.03 s per variant at 10k samples and 0.22 s at 40k (measured on the lab server). At 23k samples that is ~0.1 s, so ~8 M variants ≈ 230 job-hours: about 15–20 h on 16 vCPUs, bounded by chr1/chr2.
  - A synthetic test on 2026-12-16, on the same server, measured about 4× more: 0.11 s per variant at 10k samples and 0.43 s at 23k. Time the pilot's Block B on your own VM (its log has each chromosome's SNP count) before sizing the full run.
  - The AoU pilot (2026-12-18, real data, 23,018 samples, one window per chromosome) took 14–17 min per ~2,000 SNPs: 0.42–0.51 s per SNP. At ~13M SNPs that is ~1,600 job-hours.
  - With one window per chromosome, chr1 (about 8% of the SNPs) alone takes ~5 days on one core. Windows spread the work over every core (section 5, Block B).
  - The AoU pilot in 100 kb windows, 64 processes at once on 64 vCPUs, took 690 s: about 0.65–0.7 s per SNP per process, as hyperthreaded vCPUs share cores. That is still ~2× the throughput of 22 processes. At ~13M SNPs: ~40 h, with chr1 ~12 h at `WJOBS=16`. The full AoU run (2026-12-20, `JOBS=4 WINDOW=1000000 WJOBS=16`) took 39 h and about 260 GB of disk.
- **Step 10, converter:** `JOBS` chromosomes at once (`--jobs`, sfgwas 7c88d45, 2026-12-21; before that, one after another; the full run's Block D uses 7c88d45 at both sites). Measured: 3,000 SNPs × 23,018 samples × 3 streams in 2.7 s, 0.9 GB RAM, on the lab server. The AoU pilot's Block D (2026-12-20, 43,580 SNPs, four files read with `--anc1-hapcount`, one chromosome at a time) took 98.7 s, 2.3 ms per SNP: about 8 h at 13M SNPs. On a synthetic pilot-sized set on the lab server (23,018 samples in the Tractor files, 17,140 kept, 43,582 SNPs in real chromosome proportions), one job took 55 s, 8 jobs 8.1 s and 16 jobs 5.7 s, with byte-identical outputs. 16 jobs is close to the bound set by chr1 (~8% of the SNPs). Under 1 GB per job at that size. At full scale that is about chr1's share of 8 h, 40–60 min, unless the disk is slower: the converter reads the gzipped Tractor files and writes 3 × N × M bytes, ~700 GB at AoU.
  - **Disk at the peak:** with `--anc1-hapcount` each chromosome also writes a temporary anc1.hapcount stream of the same size, deleted when that chromosome is done. With every chromosome converting at once, the peak is about 4 × N × M bytes, plus the PGENs (≤ PGEN samples × M / 4) and `shared_vcf/` (tens of GB). At M = 13M: about 1.03 TB at AoU (N = 17,140, 23,018 PGEN samples) and 0.82 TB at MVP (13,312, 21,128). Formula used in the instructions: M × (4 × N + PGEN samples / 4) bytes + 60 GB.
- **Secure run:** about 8–9 h by linear extrapolation from chr22. Memory: see the note at the end of section 7.

Memory, per party (measured 2026-12-16 on synthetic data with 23,018 samples and chr1's share of the list, 1.2M IDs):
- **Block B:** under 0.5 GB per chromosome job, so a few GB at `JOBS` = 12. `extract_tracts.py` streams one VCF line at a time and stayed at 20 MB, whatever the SNP count. The bcftools stages took at most 80 MB each, the largest being the ID filter, and sorting the ID list up to 170 MB. A machine with 8–16 GB of RAM is enough for Block B; its cost is CPU time.
- **Block D:** each of the `JOBS` parallel jobs runs `bcftools sort` (up to 2 GB), then `plink2 --memory 4000`, so allow `JOBS` × 4 GB. On a smaller machine, lower `JOBS` in the settings file before Block D. The converter streams through memory maps and runs `JOBS` chromosomes at once, each under 1 GB plus that chromosome's variant IDs (at full scale chr1 has ~1.1M, a few hundred MB more).

Use `tmux` so the jobs survive a closed browser tab.

## 3. Inputs (each data party)

Copy these by hand into one local input folder, then make it read-only. On AoU, never point commands at the bucket or at the original folders.

| File | Notes |
|---|---|
| `AFR.chr<N>.aou.v9.phased.vcf.gz` + `.tbi`, N = 1..22 | phased VCF per chromosome |
| `AFR.chr<N>.gnomix.msp.tsv.gz`, N = 1..22 | local ancestry (MSP), gzipped is fine |
| one `.psam`, `sample_keep.txt`, `pheno.txt`, `cov.txt` | the common-variant SF-GWAS run's inputs, **unscaled**; used only to key `pheno.txt`/`cov.txt` rows by sample ID (rows follow `.psam` order filtered by `sample_keep.txt`) |
| `Qpc.txt` | that run's PCs for this party's samples (section 1.6) |
| that run's 22 `.pvar` files | for the candidate SNP list (Block A step 0) |
| that run's `gkeep.txt` | its SNP QC filter, one `1`/`0` line per SNP of those `.pvar` files in chromosome order; in the run's cache folder (`cache/party<N>/`), next to `Qpc.txt` |

```
mkdir -p ~/tractor_real/input        # copy the files above into it, then:
touch ~/tractor_real/input/*.tbi     # silences bcftools' "index is older than the data file"
chmod -R a-w ~/tractor_real/input && ls -lh ~/tractor_real/input
```
`posterior.npz`, `qc.zip` and the QC summaries are not needed.

## 4. Settings (one file per party; edit the marked lines)

The prep runs as scripts from the sfgwas checkout, in `scripts/tractor_sfkit/`: `blockA.sh` to `blockD.sh`, `intersect.sh` and `pilot.sh`. Each takes this party's settings file as its first argument and writes its log into `$W`. Every party runs the same scripts from the same commit (section 0), so only the settings file is party-specific. Copy the template once, then edit the lines marked `EDIT`:
```
mkdir -p ~/tractor_real && cp ~/sfgwas/scripts/tractor_sfkit/settings.sh ~/tractor_real/settings.sh
```
The template:
```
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
```
- **`KEEP`:** set `KEEP=` (empty) if `pheno.txt` has a row for every `.psam` sample.
- **Tools:** every script first checks that `bcftools`, `plink2` and `python3` are on `PATH`. If one isn't found though it works in your terminal, it is typically an alias, which scripts can't see. Run `type -a bcftools` and add its directory to `PATH` in the settings file.
- **In a terminal:** `source ~/tractor_real/settings.sh` gives you the same variables (`$W`, `$PARTY`, …) for the commands outside the scripts.
- **`LIST`:** the SNPs to extract. The pilot (section 8) points it at `pilot_ids.txt`.

## 5. Phase 1: checks, two-way MSPs, samples, tract extraction (each data party)

**Block A: checks, MSP recoding, sample choice** (minutes). It stops at the first problem.
```
bash ~/sfgwas/scripts/tractor_sfkit/blockA.sh ~/tractor_real/settings.sh
```
Log: `$W/blockA.log`. Its steps, as commented in the script:
- **Step 0:** the candidate list `cv_list.txt`, the `.pvar` IDs whose `gkeep.txt` line is 1, with their chromosome written as the VCFs write it (`chr22:…` or `22:…`).
- **Step 1:** per chromosome, checks that the VCF has chr1's samples, that the MSP has two header lines, and that its header gives AFR the code `AFR_CODE`.
- **Step 2:** the two-way MSPs `msp2/chr*.tsv` (AFR → 0, every other code → 1), with the VCF's chromosome name.
- **Step 3:** the pheno/cov table `pheno_cov.tsv` with the PCs appended, and the sample choice: `split/all.ids` and the MSPs cut to it, `msp2/chr*.sub.tsv`.
What to check in the output:
- **Candidate list:** the md5 printed must match every other party's. It is of the list with `chrN` names; a plain `md5sum cv_list.txt` gives another value where the VCFs use `1`. The line before it says which naming this party's IDs got (`as chrN:POS:REF:ALT` or `as N:POS:REF:ALT`). The count is the SNPs that passed the common-variant run's QC, a fraction of the `.pvar` total; it decides the run's size (section 2).
- **PCs:** `table` says which covariate columns hold the PCs (here `cov6`..`cov15`). It stops if `Qpc.txt` doesn't have one value per sample.
- **Chromosome names:** each line shows the VCF's and the MSP's. Either form is fine, because step 2 rewrites the MSP's to match the VCF's (a mismatch would silently give every SNP the last window's ancestry).
- **Sample count:** `in both` is the number of usable samples. `split/all.ids` lists them in VCF order, and `msp2/chr*.sub.tsv` holds the MSPs cut to them. `split` stops if an MSP's sample order doesn't match the VCF.
- **Constant columns:** `tractor_prep.py table` reports them. Step 8 still writes every `cov.txt` column, so the column count stays equal across parties. In this study `cov5`, the cohort indicator, is constant within each party and differs between them, so it stays; Block D's range check flags it as "constant in this party", which is expected.
- **Different population names:** if your MSP header uses other names (e.g. `YRI=…`), the AFR check in step 1 stops the block. Set `AFR_CODE` to the code of the African reference group and edit that one check.

**Block B: tract extraction** of the listed SNPs, `JOBS` chromosomes at a time (hours to days). Run it in `tmux`.
```
bash ~/sfgwas/scripts/tractor_sfkit/blockB.sh ~/tractor_real/settings.sh
```
Log: `$W/blockB.log`, appended at every run.
- **What one chromosome's job does:**
  - It cuts the chromosome into windows of `WINDOW` bp and works on `WJOBS` of them at a time, each on one core, in `tractor_out/chr<N>/win`.
  - Per window, it subsets the VCF to `split/all.ids` (in that order, matching the MSP), splits multiallelic records, keeps the SNPs listed in `$LIST` (no MAF filter: `-q 0`), sets IDs to `CHROM:POS:REF:ALT`, and runs `extract_tracts.py --num-ancs 2`. A record belongs to the window holding its POS.
  - `tractor_merge_windows.sh` then joins the windows into `tractor_out/chr<N>/r001.anc{0,1}.{hapcount,dosage}.txt.gz` and the filtered VCF `tractor_out/chr<N>/vcf/r001.vcf.gz`, the files Blocks C and D read. It checks that every window has the same samples, that all four files hold the windows' IDs in order, that no ID comes twice and that the VCF has every record, then removes the windows' data files (their logs stay in `win/`). With one window it just moves the files.
- **Windows and cores:** up to `JOBS` × `WJOBS` processes run at once. The template's `WINDOW=1000000000 WJOBS=1` is one window per chromosome, as before. For the full run on a large VM, make `JOBS` × `WJOBS` the vCPU count, with few chromosomes at once and many windows each: a chromosome takes (its SNPs × seconds per SNP) / `WJOBS`, whatever the window size, so chr1 sets the pace unless `WJOBS` is large. On 64 vCPUs: `JOBS=4 WINDOW=1000000 WJOBS=16`. 1 Mb windows leave few cores idle at each chromosome's end. Block D also reads `JOBS` (its jobs need ~4 GB each), so it can be raised again before Block D.
- **Windows change no result:** on mock data (`tests/scripts/test_tractor_merge_windows.py`) and on the AoU pilot (2026-12-18, 100 kb windows), the joined Tractor files and VCF records were identical to a one-window run.
- **The per-chromosome line** says how many listed IDs were found. At AoU these counts stay on the workbench.
- **Subsetting first matters:** `extract_tracts.py` slows down faster than linearly with sample count.
- **If a chromosome fails:** read its log, then move its `tractor_out/chr<N>` folder aside by hand, because the script won't overwrite it. Rerun only that chromosome by naming it after the settings file: `bash ~/sfgwas/scripts/tractor_sfkit/blockB.sh ~/tractor_real/settings.sh <N>`.
- **Pilot:** see section 8.

## 6. The shared SNP list (both parties, after Block B)

**Block C: the candidate SNPs this party's Tractor files cover.** Every party runs it.
```
bash ~/sfgwas/scripts/tractor_sfkit/blockC.sh ~/tractor_real/settings.sh
```
It writes `covered.$PARTY.txt` in `$W/prep`, with `chrN` names whatever the VCFs use, and its count and md5 to `$W/blockC.log`.
The list is taken from the Tractor files, not the VCF, because `extract_tracts.py` leaves out sites that no MSP window covers. At AoU its count stays on the workbench.

**MVP** sends `covered.<party>.txt`, which holds only variant IDs, and its md5 to AoU.

**AoU** copies it into `$W/prep` (`chmod u+w $W/prep` if needed), and intersects. The script prints the received file's md5 first, to compare with MVP's:
```
bash ~/sfgwas/scripts/tractor_sfkit/intersect.sh ~/tractor_real/settings.sh covered.mvp.txt      # EDIT: MVP's file name, in $W/prep
```
AoU sends `shared_snps.txt` and its md5 back to MVP. MVP copies it into `$W/prep` and checks the md5.

Both parties must hold the same `scales.tsv`. This study's covers LDL, HDL, total cholesterol, ln(TG) and non-HDL in mg/dL, age and age², and the 10 PCs (`cov6`..`cov15`, factor 0.01), with md5 `60160bb98a86dd5ddd4a4e2089a2fb02`.

`scales.tsv` is a tab-separated file. Its rows name columns of the step-3 table (`pheno1`…, `cov1`…, by position in `pheno.txt`/`cov.txt`), and the scaled value is (value − shift) × factor. Columns it doesn't list, such as the PCs, stay as they are. Block D applies it with `tractor_prep.py scale`, which also prints the range check. For example:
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

`shared_snps.txt` and `scales.tsv` must be in `$W/prep` first; at AoU, the intersection wrote `shared_snps.txt` there. Copy the rest in by hand: run `chmod u+w $W/prep` if needed, and never write them into the read-only input folder. Then:
```
bash ~/sfgwas/scripts/tractor_sfkit/blockD.sh ~/tractor_real/settings.sh
```
Log: `$W/blockD.log`. Its steps, as commented in the script:
- **Step 7:** per chromosome, the VCF of exactly the shared SNPs (`shared_vcf/`), sorted by position, REF and ALT, then the PGEN from it (`data/geno/`). It checks that the PGENs hold exactly `shared_snps.txt`. It reads that list through `shared_snps.local.txt`, a copy in this party's VCF naming.
- **Step 8:** `data/sample_keep.txt`, then `data/pheno.txt` and `data/cov.txt` in that order, scaled by `scales.tsv`, with the range check. `sample_keep.txt` holds every PGEN sample, or with `TRACTOR_KEEP` set in the settings file only those listed there (one VCF sample name per line, e.g. the ancestry filter's `sample_keep_tractor.txt`); the log prints how many were kept. All later steps follow it, so changing `TRACTOR_KEEP` means rerunning block D.
- **Step 9:** the SNP info files and genotype counts.
- **Step 10:** the Tractor streams, `data/tractor/`.
- **Step 11:** the numbers for the study form, and the fingerprints.
Before registering:
- **Range check:** the check runs on this party's data only, and its numbers stay on this machine. Every line should say OK. If one says CHECK, its hint says which rule failed. A covariate constant in this party is fine if it varies in another party's data. Otherwise, the public constants don't suit this cohort. Agree on new public constants with the other parties, update everyone's `scales.tsv`, and rerun block D. Asking for new constants tells the others that something was out of range here, so settle the constants carefully before anyone runs the check. That is safe in place when only `scales.tsv` changed. If `shared_snps.txt` changed, move `data/` and `shared_vcf/` aside first: `shared-vcf` won't overwrite its outputs, and `computeGenoCounts.py` silently reuses existing `data/chr*.gcount` files.
- **Fingerprints:** compare the four md5 lines of step 11 with every other party's. All four must be identical; they contain only the shared list and constants. `snp_ids.txt` also fixes the SNP order. Split multiallelic records put several SNPs at one position, in each VCF's own ALT order, and `shared-vcf` sorts them by position, REF and ALT so that SNP j is the same SNP at every party.
- **Study form:** `num_snps` and `num_covs` must be the same for every party; `NUM_INDS` is this party's own.
- **Missing variants:** never add `--fill-missing-variants` to the converter. Its missing calls are imputed as 0 in all three streams, which reads as "two non-AFR haplotypes, no alt allele", and QC doesn't see them. `shared-vcf` already stops if a shared SNP is missing from this party's Tractor files.
- **Memory of `shared-vcf`:** each job's `bcftools sort` uses up to 2 GB, so `JOBS` jobs need `JOBS` × 2 GB; its temporary files go into `shared_vcf/`.

`data/` is the folder to register. It holds:
- `geno/ch<N>.{pgen,pvar,psam}`;
- `sample_keep.txt`, `pheno.txt`, `cov.txt`;
- `snp_ids.txt`, `snp_pos.txt`, `chrom_sizes.txt`, `all.gcount.transpose.bin`;
- `tractor/` with 66 stream files.

**Running it on sfkit.** Use the study page's `docker run ... all --data_path /data ...` command with `-v $W/prep/data:/data`, with the image digest from section 0 in place of the image name the page shows, and the Docker notes from section 0. Inside Docker the genotype prefix defaults to `/data/geno/ch%d`.
- **Keeping local outputs:** with `--rm`, local outputs disappear with the container unless `SEND_RESULTS` is Yes or `RESULTS_PATH` is set. To keep them, also mount a host folder at `/sfkit/.sfkit`.
- **Registration checks:** `register_data` checks `NUM_INDS`, `num_snps`, `num_covs`, the labels, every chromosome's PGEN, and every stream file's size (`NUM_INDS` × chromosome size).

**Results**, per data party: `out/party<N>/tractor_results.tsv`, one row per SNP and phenotype:
- `CHROM POS ID PHENO` (PHENO is the 0-based column of `pheno.txt`);
- `LAeff/LAse/LApval_AFR`: the local-ancestry term, per AFR haplotype;
- `beta/se/pval_AFR` and `beta/se/pval_nonAFR`;
- `valid`.

Statistics are NaN where `valid` is false, which happens when a SNP fails the count-20 or det filter. SNPs that QC removed have no row, so each phenotype has fewer rows than `shared_snps.txt` has SNPs; the log line "Total # SNPs after QC filters" gives the count. Divide betas and SEs by the phenotype's factor to get original units; t and p don't change. The raw sfgwas outputs (`tractor_<k>.txt`, `tractor_snp_index.txt`) stay next to it. On AoU, the rule against reporting counts below 20 applies to anything exported.

**Memory of the secure run** (measured on synthetic data, 5 phenotypes, 14 covariates):
- **Data party:** peak RSS was 13–13.6 GB at 99k SNPs and 15.3–16.5 GB at 198k. Making all 198k SNPs one block raised it to 19–22 GB.
- **CP0:** 4 → 7 GB over the same range.
- **Extrapolation:** about 10 GB + ~30 KB per SNP in the study, plus ~30 KB per SNP of the largest chromosome. At ~8M SNPs genome-wide that is hundreds of GB per party, so one genome-wide study won't fit a 62 GB VM.
- **Cause:** the solve after the per-block loop runs on all SNPs at once. A pilot (section 8) is small enough.

## 8. Pilot first (recommended)

The real run is far larger than anything tested. A pilot exercises the same machinery on a slice of every chromosome: sfkit, two independent parties, 22 chromosome blocks, QC and the list exchange. Secure PCA too, if planned.
1. Use a separate settings file, `~/tractor_pilot/settings.sh`: a copy of `~/tractor_real/settings.sh` with the `W` line changed to `export W=~/tractor_pilot; export IN=~/tractor_real/input` and the template's last line uncommented: `export PILOT=1 LIST=$W/prep/pilot_ids.txt`. The pilot reads the same input folder, so the VCFs aren't copied twice, and writes everything else into `~/tractor_pilot`. Run every script below with it in place of `~/tractor_real/settings.sh`.
2. Run Block A. Then make the pilot slice from the candidate list and compare its md5 with the other party's. `pilot.sh` stops if the settings lack the pilot line:
   ```
   bash ~/sfgwas/scripts/tractor_sfkit/pilot.sh ~/tractor_pilot/settings.sh
   ```
   It takes the middle 2,000 SNPs (by position) of each chromosome's list, 44,000 in all. It also writes each chromosome's range, which Block B passes to the extraction as `-b`/`-e`. The candidate list is identical at every party, so the slice is too.
3. Run Block B, then sections 6 and 7 as written. `shared_snps.txt` then holds the pilot SNPs that both parties cover.
4. Make the pilot a separate sfkit study with the pilot's `num_snps`.

The sfkit helper scripts need all 22 chromosomes, so a pilot must take a slice of every chromosome, not one whole chromosome.

---

## Appendix: why each step is there (from the AoU tests)

- **Five-way MSP.** `extract_tracts.py --num-ancs 2` on AoU's five-way MSP silently keeps codes 0/1 (EUR/EAS) and drops every AFR haplotype, with exit code 0. Collapse to AFR/non-AFR first (step 2).
- **mawk.** On the workbench, `awk` is mawk, which rebuilt each 46,000-column MSP line on every field change, taking minutes per row. Step 2 recodes with `cut | tr` and only edits the 6 leading columns with awk.
- **Chromosome names.** AoU's MSP says `22` and the VCF `chr22`. With a mismatch, `extract_tracts.py` gives every SNP the last window's calls without any error. Step 2 copies the VCF's name.
- **Sample order.** `extract_tracts.py` matches the VCF and MSP samples by position. `split` checks the order and cuts both to the same list.
- **Subset first.** Extraction time per variant grows faster than linearly with samples (0.03 s at 10k, 0.22 s at 40k).
- **MSP range.** Sites outside the MSP's windows are dropped, or given the last window's calls past its end; the script clips to the MSP range. Downstream, everything takes its SNP list from the Tractor files.
- **Variant IDs.** The converter matches variants by ID and rejects `.`. Rsids could differ between parties, so `-i` sets `CHROM:POS:REF:ALT` before extraction, and the PGENs are built from the same filtered VCFs (through `shared-vcf`).
- **Multiallelic records.** In a whole-cohort VCF many listed SNPs sit in multiallelic records, so `-k` splits them (`bcftools norm -m-any`) before matching IDs.
- **`-T`, not `-R`.** With `-k`, the extraction streams through the chromosome and keeps the listed positions (`bcftools view -T`). Jumping to each position through the index (`-R`) was far slower on a dense VCF, because a tabix index resolves only 16 kb, which is thousands of records there.
- **SNP order.** The split records come in each VCF's ALT order, so two parties can list the SNPs at one position differently. `shared-vcf` sorts them by position, REF and ALT, and checks the result.
- **Placeholders (not used in this study).** A party that may not send back the intersection can instead keep the other party's whole list: `shared-vcf --placeholders` turns the SNPs it lacks into all-missing records, the converter then needs `--fill-missing-variants`, and QC removes those SNPs as long as `gmiss` is below that party's share of the samples. It needs QC on, as this study now has it, with `gmiss` (0.1) below the lacking party's share of the samples. Scenario m of `scripts/run_tractor_scenarios.sh` tests this. It reveals the same thing as the intersection, through the revealed QC filter and the results.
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
