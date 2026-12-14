# SF-GWAS

This fork of the sfgwas package aims to add more features in addition to compatibility with sfkit.

Software for secure and federated genome-wide association studies, as described in:

**Secure and Federated Genome-Wide Association Studies for Biobank-Scale Datasets**\
Hyunghoon Cho, David Froelicher, Jeffrey Chen, Manaswitha Edupalli, Apostolos Pyrgelis, Juan R. Troncoso-Pastoriza, Jean-Pierre Hubaux, Bonnie Berger\
Under review, 2022

This repository provides the code for PCA-based association analysis. For LMM-based GWAS, see [here](https://github.com/hhcho/sfgwas-lmm). We are working on providing both workflows in one package for convenience.

## Installation

### Dependencies

SF-GWAS requires that `go`, `python3`, and `plink2` are available in the exec path in shell. Here are the links for installation:

- [Go](https://go.dev/doc/install) (>=1.18.3)
- Python (>=3.9.2) with [NumPy](https://numpy.org/install/)
- [PLINK2](https://www.cog-genomics.org/plink/2.0/)

### Go libraries for secure computation

1. SF-GWAS uses the [Lattigo](https://github.com/tuneinsight/lattigo) library for multiparty homomorphic encryption. To install a forked version used by SF-GWAS (branch: `lattigo_pca`), run:

```
git clone https://github.com/hcholab/lattigo.git
cd lattigo
git checkout lattigo_pca
cd ..
```

2. Next, SF-GWAS also uses our own library of secret sharing-based multiparty computation routines. This can be obtained by running:

```
git clone https://github.com/hhcho/mpc-core
```

### Install SF-GWAS

To install SF-GWAS, clone the repository and try building as follows.

```
git clone https://github.com/hcholab/sfgwas
cd sfgwas
go get github.com/hcholab/sfgwas
go build
```

Note that, if `lattigo` and `mpc-core` repos from the previous steps are cloned to a different location,
update `../lattigo` and `../mpc-core` in the following lines of `sfgwas/go.mod`
to point to the correct folders. The paths are relative, starting from the root directory of `sfgwas` repo where the `go.mod` file is located.

```
replace github.com/ldsec/lattigo/v2 => ../lattigo
replace github.com/hhcho/mpc-core => ../mpc-core
```

If `go build` produces an error, run any commands suggested by Go and try again. If the build
finishes without any output, the package has been successfully configured.

## Usage

### Input data

We provide an example synthetic dataset in `example_data/`, generated using the [genotype data simulation routine](https://zzz.bwh.harvard.edu/plink/simulate.shtml) in PLINK1.9
and converted to the PLINK2 PGEN format.
The example data is split between two parties. Each party's local data is stored in
`party1` and `party2` directories. Note that SF-GWAS can be run with more than two parties.

Main input data files include:

- `geno/chr[1-22].[pgen|psam|pvar]`: [PGEN files](https://www.cog-genomics.org/plink/2.0/input#pgen) for each chromosome.
- `pheno.txt`: each line includes the phenotype under study for each sample in the `.psam` file.
- `cov.txt`: each line includes a tab-separated list of covariates for each sample in the `.psam` file.
- `sample_keep.txt`: a list of sample IDs from the `.psam` file to include in the analysis; to be used with the `--keep` flag in PLINK2 (see [here](https://www.cog-genomics.org/plink/2.0/filter#sample) for file specification).

### Preparing additional input files

We provide two preprocessing scripts in `scripts/` for producing additional input files needed for SF-GWAS.

1. `createSnpInfoFiles.py` processes the provided `.pvar` files to create a number of files specifying variant information. It can be run as follows:

`python3 createSnpInfoFiles.py PGEN_PREFIX OUTPUT_DIR`

Note that `PGEN_PREFIX` is expected to be a format string including `%d` in place of the chromosome number (e.g., `geno/chr%d` for the example dataset), which the script sequentially replaces with the chromosome numbers 1-22.

This command generates the following three files in `OUTPUT_DIR`:

- `chrom_sizes.txt`: the number of SNPs for each chromosome
- `snp_ids.txt`: a list of variant IDs
- `snp_pos.txt`: a tab-separated, two-column matrix specifying the genomic position of each variant (chromosome number followed by base position)

2. `computeGenoCounts.py` runs PLINK2's [genotype counting routine](https://www.cog-genomics.org/plink/2.0/basic_stats#geno_counts) (`--geno-counts`) on each chromosome to obtain genotype, allele, and missingness counts for each variant. It is run as follows:

`python3 computeGenoCounts.py PGEN_PREFIX SAMPLE_KEEP OUTPUT_DIR`

`PGEN_PREFIX` is the same as before. `SAMPLE_KEEP` points to the `sample_keep.txt` described above as a main input file, including a list of sample IDs to be included in the analysis in a PLINK2-recognized format.

This script generates `all.gcount.transpose.bin` in `OUTPUT_DIR`, which needs to be provided to SF-GWAS. It is a binary file encoding a 6-by-m matrix of precomputed allele, genotype, and missingness counts for all m variants in the dataset.

We provide both variant information files and the genotype counts for the example dataset in `example_data/`.

### Setting the configuration

Example config files are provided in `config/`. There are both global config parameters shared by all parties and party-specific parameters.

**CKKS keys.** Each data party derives its share of the collective CKKS secret key from a random 32-byte seed stored (mode 0600) at `<cache_dir>/ckks_sk_seed.bin`, or at `ckks_sk_seed_file` if set. The seed is created on first use and reused by later runs, so ciphertext caches (e.g. `use_cached_combined_q`) stay decryptable; keep it private. `ckks_fresh_keys = true` replaces it with a new seed. Every ciphertext cache records the joint key it was written under (a `.keyfp` file next to it) and is refused under any other key.

### Running the program

An example script `run_example.sh` shows how to run SF-GWAS.

The script spawns 3 processes on the same machine---one for each of the two data-contributing parties (`PID=1` and `PID=2`)and the third for the auxiliary party coordinating the computation (`PID=0`). In practice, each party runs their process on their own machine and provides the IP addresses of other parties in the configuration for network communication.

We also provide `stop.sh` for terminating the jobs launched by `run_example.sh`.

### Output

Once SF-GWAS finishes, it generates `assoc.txt` in the output directory specified in the configuration. This file includes the Pearson correlation coefficient for each variant passing the quality control filters. Binary vector indicating the inclusion of each variant in the final output is specified in `gkeep.txt` in the cache directory.

### Tractor (local-ancestry association)

`PROTOCOL=tractor` reads `config/tractor/` and, after QC and PCA, fits `y ~ Z + A + X_AMR + X_EUR` per SNP (Tractor's model; A = AMR haplotype count, X_AMR/X_EUR = ancestry-specific alternate-allele dosages) when `use_tractor_phase_3 = true`. The three dosage streams are given as "blocks"-format files (`tractor_geno_prefix_a/_amr/_eur` + `.<block>.bin`, same block layout and sample order as the genotype data); QC's SNP and sample filters are applied to them, and missing calls (negative entries) are imputed as 0. `tractor_count_threshold` and `tractor_det_tol` have the meaning of `count_threshold` and `det_tol` in `tractor.ipynb` (det in raw units).

Output, per data party: `tractor_<k>.txt` for phenotype k, one tab-separated row per tested SNP (`beta_A se_A p_A beta_AMR se_AMR p_AMR beta_EUR se_EUR p_EUR valid`; statistics are NaN where `valid` is false), and `tractor_snp_index.txt`, the 0-based global index of each row's SNP. The protocol reveals det of the normalized 3x3 design matrix and the aggregate dosage counts for every SNP, and the remaining sufficient statistics only for SNPs that pass the det/count filter (see `gwas/tractor.go`).

With `geno_file_format = "pgen"`, block b is chromosome b+1 (`geno_num_blocks` blocks, one line each in `geno_block_size_file`), and QC requires `use_precomputed_geno_count = true` (`all.gcount.transpose.bin` from `computeGenoCounts.py`); that QC path filters SNPs but not samples. Only two-way admixture is supported: "AMR" and "EUR" are just the code's names for ancestry 0 and ancestry 1.

#### Converting Tractor's output

`scripts/convert_tractor_to_blocks.py` writes the three streams from the files Tractor's [`extract_tracts.py`](https://github.com/Atkinson-Lab/Tractor) produces for each chromosome c (`<prefix>.anc0.hapcount.txt`, `<prefix>.anc0.dosage.txt` and `<prefix>.anc1.dosage.txt`, optionally gzipped; tab-separated with a header `CHROM POS ID REF ALT <sample IDs>` and one row per variant), next to PGEN main genotypes and the files `createSnpInfoFiles.py` writes:

```
python3 scripts/convert_tractor_to_blocks.py --tractor-prefix TRACTOR_PREFIX --geno-prefix PGEN_PREFIX --data-path DATA_DIR
```

`TRACTOR_PREFIX` and `PGEN_PREFIX` contain `%d` in place of the chromosome number (e.g. `tractor_out/cohort.chr%d` and `geno/chr%d`); `DATA_DIR` holds `chrom_sizes.txt`, `sample_keep.txt` and `snp_ids.txt` (`--chrom-sizes`, `--sample-keep`, `--snp-ids` point elsewhere). For each chromosome c = 1..N (N = lines of `chrom_sizes.txt`) it writes, into `DATA_DIR/tractor/` (or `--out-dir`), the files of block b = c-1:

| file | stream | config key |
| --- | --- | --- |
| `anc0.hapcount.<b>.bin` | A: haplotypes of ancestry 0 (0..2) | `tractor_geno_prefix_a = "DATA_DIR/tractor/anc0.hapcount"` |
| `anc0.dosage.<b>.bin` | X_AMR: alternate alleles on ancestry-0 haplotypes | `tractor_geno_prefix_amr = "DATA_DIR/tractor/anc0.dosage"` |
| `anc1.dosage.<b>.bin` | X_EUR: alternate alleles on ancestry-1 haplotypes | `tractor_geno_prefix_eur = "DATA_DIR/tractor/anc1.dosage"` |

Each is an int8 matrix of samples by variants, exactly `num_inds` x (chromosome size) bytes:

- rows are the samples of the chromosome's `.psam` that `sample_keep.txt` keeps, in `.psam` order, as `plink2 --keep --indiv-sort none` gives them to SF-GWAS (and so the order of `pheno.txt` and `cov.txt`). Tractor's sample IDs are matched to the IIDs or to `FID_IID` (`--id-format`); a one-column `sample_keep.txt` is matched on IID and a two-column one on FID and IID, as in `split_cohort_into_parties.py`.
- columns are the chromosome's `.pvar` variants in order (the order of `snp_ids.txt`, which is checked). Each is taken from the Tractor row with the same ID, which must also have the same POS, REF and ALT. A `.pvar` variant missing from the Tractor files is an error unless `--fill-missing-variants` fills it with missing calls; Tractor rows for other variants are skipped.
- values are counts; missing calls (`.`, `NA`, negative numbers) become -1.

The converter also checks that `anc0.dosage <= anc0.hapcount` and `anc1.dosage <= 2 - anc0.hapcount` wherever all are called (and, with `--anc1-hapcount`, that Tractor's `anc1.hapcount` file is `2 - anc0.hapcount`), verifies every output size, and prints a per-chromosome summary. It replaces earlier outputs and renames a block's files into place only after its checks pass, so a failed run never leaves a complete set behind. It streams the inputs and writes through memory maps (memory stays near `--buffer-mb` plus one chromosome's variant IDs) and needs only numpy, so it also runs in the sfkit image, which is how sfkit's SF-Tractor workflow (study type `SF-GWAS-TRACTOR`) expects participants to prepare the `tractor/` folder of their registered data directory:

```
docker run --rm -v /path/to/data:/data -v /path/to/tractor:/tractor --entrypoint python ghcr.io/hcholab/sfkit \
    /sfkit/sfgwas/scripts/convert_tractor_to_blocks.py \
    --tractor-prefix /tractor/cohort.chr%d --geno-prefix /data/geno/ch%d --data-path /data
```

#### Testing

`scripts/run_tractor_scenarios.sh` generates synthetic scenarios (`scripts/gen_tractor_fixture`), runs the three parties, and checks each run against a plaintext oracle (`TestTractorOracle`, which accepts any run directory through `SFGWAS_TRACTOR_RUN_DIR`) and the reference notebook (`scripts/compare_tractor_notebook.py`). Scenarios `k` and `l` (the latter with PCA) take the PGEN path end to end: the generator also writes VCFs and Tractor-format text files (`-pgen-inputs`), which plink2, `createSnpInfoFiles.py`, `computeGenoCounts.py` and the converter turn into the inputs an SF-Tractor party registers; the converted streams must equal the generator's own. They need `plink2` and `python3` with numpy on the `PATH`. `python3 -m unittest discover -s tests/scripts` tests the converter's matching rules and error handling.

## Contact for questions

Hoon Cho, hhcho@broadinstitute.org
Simon Mendelsohn, smendels@broadinstitute.org
