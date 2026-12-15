"""Prepares Tractor test runs from extract_tracts.py output and SF-GWAS-style inputs.

Subcommands (run each with -h for details):

  table    Builds an ID-keyed phenotype/covariate table from SF-GWAS inputs
           (.psam [+ sample_keep.txt] + pheno.txt + cov.txt, whose rows follow the .psam
           order filtered by sample_keep, as plink2 --keep --indiv-sort none emits them).
           Also writes <out>.cols.sh with PHENOS=... and COVS=... (constant covariate
           columns left out) for the later steps. --qpc appends the PCs of a common-variant
           SF-GWAS run (its Qpc.txt) as the last covariates.
  split    Picks samples present in both the genotypes (a VCF sample list or hapdose
           files) and the table (complete rows) and splits them at random into parties:
           party<p>.ids and all.ids (genotype order, for bcftools view -S). With --msp it
           also checks that the MSP's haplotype columns follow the VCF sample order and
           writes the MSP restricted to the chosen samples, in all.ids order, so that
           extract_tracts.py can run on the subset (its run time grows faster than linearly
           with the number of samples).
  sfgwas   Writes a ready-to-run sfgwas Tractor run directory for those parties: per-party
           int8 block files (tractor_a/amr/eur = anc0 hapcount / anc0 dosage / anc1
           dosage, geno = total dosage), pheno.txt, cov.txt, snp_pos.txt, block sizes,
           config/tractor/*.toml, fresh random MPC keys and the scripts symlink.
  compare  Compares the run's output with tractor_plaintext.py's output for the same
           samples (same tolerances as the oracle test).
  scale    Applies public scaling constants (scales.tsv: column, shift, factor) to a
           table's phenotype and covariate columns as (value - shift) * factor. Writes
           pheno.txt/cov.txt for sfgwas (rows in --samples order), a scaled table (for the
           sfgwas subcommand and tractor_plaintext.py), or both. Then checks each column's
           range per sample group, because the protocol's accuracy depends on it.
  shared-vcf  Writes one chromosome's VCF holding exactly the shared SNPs, sorted by
           position, REF and ALT, so that every party's PGEN lists the same SNPs in the
           same order. It stops if this party's Tractor files lack a shared SNP, unless
           --placeholders, which adds all-missing records for those SNPs instead (the
           pooled missingness QC then removes them, provided gmiss < that party's share of
           the samples; for parties that can't share which SNPs they lack).
  pilot    Picks a fixed slice of a public SNP list (the middle SNPs of every chromosome),
           so that every party extracts the same pilot SNPs.

tractor_plaintext.py must sit in the same directory (its file readers are reused).
"""
import argparse
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile

import numpy as np
import pandas as pd

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tractor_plaintext import VARIANT_COLS, find_file, hapdose_files, iter_hapdose, read_header  # noqa: E402

KEY_NAMES = ["shared_key_global.bin", "shared_key_0_1.bin", "shared_key_0_2.bin", "shared_key_1_2.bin"]


def split_line(line):
    line = line.rstrip("\n")
    return line.split("\t") if "\t" in line else line.split()


def read_rows(path):
    return [split_line(l) for l in open(path) if l.strip()]


def read_psam(path):
    header, rows = None, []
    for l in open(path):
        if not l.strip():
            continue
        if l.startswith("#"):
            header = [h.upper() for h in split_line(l.lstrip("#"))]
            continue
        rows.append(split_line(l))
    if header is None or "IID" not in header:
        sys.exit(f"{path}: no '#... IID ...' header line")
    iid = header.index("IID")
    fid = header.index("FID") if "FID" in header else None
    return [(r[fid] if fid is not None else r[iid], r[iid]) for r in rows]


def keep_filter(ids, keep_path):
    rows = read_rows(keep_path)
    if rows and rows[0][0].startswith("#"):
        rows = rows[1:]
    ncols = {len(r) for r in rows}
    if len(ncols) != 1:
        sys.exit(f"{keep_path}: inconsistent column counts {ncols}")
    if ncols.pop() >= 2:
        keep = {(r[0], r[1]) for r in rows}
        return [p for p in ids if p in keep]
    keep = {r[0] for r in rows}
    return [p for p in ids if p[1] in keep]


def read_qpc(path, n_samples, group):
    """Qpc.txt as sfgwas's PCA writes it: one comma-separated row per PC, one column per sample of
    the party (its samples after QC, in data order). Returns one row per sample, one column per PC."""
    rows = [l.strip().rstrip(",") for l in open(path) if l.strip()]
    pcs = [re.split(r"[,\s]+", r) for r in rows]
    if not pcs:
        sys.exit(f"{path} is empty")
    counts = sorted({len(r) for r in pcs})
    if counts != [n_samples]:
        sys.exit(f"{path} has {'/'.join(map(str, counts))} values per row (PC), but group {group} has {n_samples} "
                 "samples. Its columns are the samples the common-variant GWAS kept, in pheno.txt/cov.txt order; "
                 "they can only be matched if that GWAS used these same pheno/cov rows and dropped no samples in QC.")
    try:
        vals = np.array(pcs, dtype=float)
    except ValueError:
        sys.exit(f"{path} has a non-numeric value")
    if not np.isfinite(vals).all():
        sys.exit(f"{path} has a non-finite value")
    return [list(r) for r in zip(*pcs)], len(pcs)


def cmd_table(a):
    n_groups = len(a.pheno)
    if len(a.cov) != n_groups:
        sys.exit("give one --cov per --pheno")
    if len(a.psam) not in (1, n_groups) or (a.keep and len(a.keep) not in (1, n_groups)):
        sys.exit("give one --psam (and --keep) in total, or one per --pheno")
    if a.qpc and len(a.qpc) != n_groups:
        sys.exit("give one --qpc per --pheno")
    ids_all, P, C = [], [], []
    ncov_files, npc = None, None
    for g in range(n_groups):
        psam = a.psam[g if len(a.psam) > 1 else 0]
        ids = read_psam(psam)
        n_psam = len(ids)
        if a.keep:
            ids = keep_filter(ids, a.keep[g if len(a.keep) > 1 else 0])
        p, c = read_rows(a.pheno[g]), read_rows(a.cov[g])
        if not (len(p) == len(c) == len(ids)):
            sys.exit(f"group {g + 1}: {a.pheno[g]} has {len(p)} rows, {a.cov[g]} {len(c)}, but {psam} has {n_psam} "
                     f"samples{f' and {len(ids)} after --keep' if a.keep else ''}. pheno/cov rows must follow the "
                     ".psam order filtered by sample_keep.txt (pass --keep if they were filtered).")
        for name, rows in (("pheno", p), ("cov", c)):
            if len({len(r) for r in rows}) != 1:
                sys.exit(f"{name} file of group {g + 1} has rows with different column counts")
        ncov_files = len(c[0])
        if a.qpc:
            pcs, k = read_qpc(a.qpc[g], len(ids), g + 1)
            if npc is not None and k != npc:
                sys.exit(f"{a.qpc[g]} has {k} PCs, an earlier --qpc {npc}")
            npc = k
            c = [row + pc for row, pc in zip(c, pcs)]
        ids_all += [i for _, i in ids]
        P += p
        C += c
    if len(set(ids_all)) != len(ids_all):
        sys.exit("duplicate sample IDs across the inputs")
    npheno, ncov = len(P[0]), len(C[0])
    if len({len(r) for r in P}) != 1 or len({len(r) for r in C}) != 1:
        sys.exit("the groups' pheno (or cov) files have different column counts")
    pnames = a.pheno_names.split(",") if a.pheno_names else [f"pheno{k + 1}" for k in range(npheno)]
    cnames = a.cov_names.split(",") if a.cov_names else [f"cov{k + 1}" for k in range(ncov)]
    if len(pnames) != npheno or len(cnames) != ncov:
        sys.exit(f"--pheno-names/--cov-names must have {npheno} / {ncov} names")
    df = pd.DataFrame(np.hstack([np.array(P, dtype=object), np.array(C, dtype=object)]), columns=pnames + cnames)
    df.insert(0, "IID", ids_all)
    df.to_csv(a.out, sep="\t", index=False)
    num = df[pnames + cnames].apply(pd.to_numeric, errors="coerce")
    const = [c for c in cnames if num[c].nunique(dropna=True) <= 1]
    covs = [c for c in cnames if c not in const]
    with open(f"{a.out}.cols.sh", "w") as f:
        f.write(f"PHENOS={','.join(pnames)}\nCOVS={','.join(covs)}\n")
    print(f"{a.out}: {len(df)} samples, phenotypes {pnames}, covariates {cnames}")
    if npc:
        print(f"  {cnames[ncov_files]}..{cnames[-1]} are the {npc} PCs from --qpc, after cov.txt's {ncov_files} columns")
    if const:
        print(f"  constant covariate column(s) left out of COVS (an intercept is added): {const}")
    nbad = int(num.isna().any(axis=1).sum())
    if nbad:
        print(f"  {nbad} sample(s) have a missing/non-numeric value; they are skipped later")
    print(f"  wrote {a.out}.cols.sh: PHENOS={','.join(pnames)} COVS={','.join(covs)}")


def load_table(path, idcol, phenos, covs):
    t = pd.read_csv(path, sep=r"\s+", dtype={idcol: str})
    for c in [idcol] + phenos + covs:
        if c not in t.columns:
            sys.exit(f"{path}: no column {c!r}")
    t = t.set_index(idcol)[phenos + covs].apply(pd.to_numeric, errors="coerce")
    return t.dropna()


def subset_msp(msp_in, msp_out, vcf_samples, chosen):
    """Writes msp_in restricted to the chosen samples' haplotype columns, in the order of chosen."""
    col = {s: i for i, s in enumerate(vcf_samples)}
    keep = list(range(6)) + [6 + 2 * col[s] + h for s in chosen for h in (0, 1)]
    with open(msp_in) as fi, open(msp_out, "w") as fo:
        for ln, line in enumerate(fi):
            f = line.rstrip("\n").split("\t")
            if ln == 0 and line.startswith("#Subpopulation"):
                fo.write(line)
                continue
            if line.startswith("#"):
                haps = [h.rsplit(".", 1)[0] for h in f[6::2]]
                if haps != vcf_samples or any(not h.endswith(".1") for h in f[7::2]):
                    sys.exit(f"{msp_in}: haplotype columns do not follow the VCF sample order (ID.0 ID.1 per sample)")
            elif len(f) != 6 + 2 * len(vcf_samples):
                sys.exit(f"{msp_in} line {ln + 1}: {len(f)} columns, expected {6 + 2 * len(vcf_samples)}")
            fo.write("\t".join(f[i] for i in keep) + "\n")


def cmd_split(a):
    phenos, covs = a.phenocol.split(","), [c for c in a.covarcollist.split(",") if c]
    if bool(a.hapdose) == bool(a.vcf_samples):
        sys.exit("give exactly one of --hapdose and --vcf-samples")
    if a.msp and not (a.vcf_samples and a.msp_out):
        sys.exit("--msp needs --vcf-samples and --msp-out")
    if a.hapdose:
        hdr = read_header(find_file(a.hapdose[0], 0, "hapcount"))
    else:
        hdr = [l.strip() for l in open(a.vcf_samples) if l.strip()]
    table = load_table(a.table, a.sampleidcol, phenos, covs)
    in_table = set(table.index)
    cands = [s for s in hdr if s in in_table]
    print(f"genotyped samples: {len(hdr)}; complete table rows: {len(table)}; in both: {len(cands)}")
    if not cands:
        sys.exit("no overlap between the genotyped samples and the table IDs: is the table from the same cohort, "
                 "and are the IDs the same kind (VCF sample names vs .psam IIDs)?")
    n = a.n if a.n > 0 else len(cands)
    if n > len(cands):
        sys.exit(f"--n {n} > {len(cands)} available samples")
    rng = np.random.default_rng(a.seed)
    chosen = rng.permutation(rng.choice(len(cands), n, replace=False))
    os.makedirs(a.out_dir, exist_ok=True)
    for p, part in enumerate(np.array_split(chosen, a.parties), start=1):
        ids = [cands[i] for i in sorted(part)]  # genotype-file order within a party
        with open(os.path.join(a.out_dir, f"party{p}.ids"), "w") as f:
            f.write("\n".join(ids) + "\n")
        print(f"  party{p}.ids: {len(ids)} samples")
    allids = [cands[i] for i in sorted(chosen)]  # genotype-file order, for bcftools view -S
    with open(os.path.join(a.out_dir, "all.ids"), "w") as f:
        f.write("\n".join(allids) + "\n")
    print(f"  all.ids: {len(allids)} samples (seed {a.seed})")
    if a.msp:
        subset_msp(a.msp, a.msp_out, hdr, allids)
        print(f"  {a.msp_out}: MSP restricted to these samples, in the order of all.ids")


def port_of(base, nparty, p, q):
    """Port on which party p listens for party q (q > p); each MPC thread t uses port + t."""
    return base + 20 * (p * (nparty + 1) + q)


def check_ports(base, nparty, threads):
    ports = [port_of(base, nparty, p, q) + t
             for p in range(nparty + 1) for q in range(p + 1, nparty + 1) for t in range(threads)]
    # A listening port inside the OS range for outgoing connections' local ports can be taken
    # by one of the parties' own outgoing connections while they start up (bind: address
    # already in use), so it is refused even when it is free right now.
    try:
        lo, hi = (int(x) for x in open("/proc/sys/net/ipv4/ip_local_port_range").read().split())
    except (OSError, ValueError):
        lo, hi = None, None
    if lo is not None and any(lo <= x <= hi for x in ports):
        sys.exit(f"ports {min(ports)}-{max(ports)} overlap this machine's ephemeral port range {lo}-{hi} "
                 f"(local ports of outgoing connections, which can grab one mid-start-up): use --base-port "
                 f"above {hi}, or at most {lo - (max(ports) - base) - 1}")
    busy = []
    for x in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("0.0.0.0", x))
        except OSError:
            busy.append(x)
        finally:
            s.close()
    if busy:
        sys.exit(f"port(s) {busy} are in use on this machine: pick another --base-port")


def toml_global(nparty, num_inds, m, ncov, nblocks, thr, tol, base, threads):
    servers = []
    for p in range(nparty + 1):
        ports = ", ".join(f'party{q} = "{port_of(base, nparty, p, q)}"' for q in range(p + 1, nparty + 1))
        servers.append(f'[servers.party{p}]\nipaddr = "127.0.0.1"\nports = {{{" " + ports + " " if ports else ""}}}\n')
    return f"""num_main_parties = {nparty}
hub_party_id = 1
debug = false
ckks_params = "PN14QP438"
phase = ""
mpc_num_threads = {threads}
mpc_field_size = 256
mpc_data_bits = 60
mpc_frac_bits = 30
div_sqrt_max_len = 1000000
mpc_boolean_shares = true
num_inds = [0, {", ".join(str(x) for x in num_inds)}]
num_snps = {m}
num_covs = {ncov}
cov_all_ones = false
geno_file_format = "blocks"
use_precomputed_geno_count = false
geno_num_blocks = {nblocks}
use_cached_qc = false
skip_qc = true
imiss_ub = 1.0
het_lb = 0.0
het_ub = 1.0
gmiss = 1.0
maf_lb = 0.0
hwe_ub = 1e9
snp_dist_thres = 1
use_cached_pca = false
skip_pca = true
iter_per_eigenval = 2
num_pcs_to_remove = 0
num_oversampling = 5
num_power_iters = 3
use_cached_combined_q = false
blocks_for_assoc_test = []
pgen_batch_nsnp = 8192
use_plain_mult_phase_3 = true
use_eigen_cov_ortho = false
use_high_prec_cov_ortho = false
use_tractor_phase_3 = true
tractor_count_threshold = {thr:g}
tractor_det_tol = {tol:g}
binding_ipaddr = "0.0.0.0"

""" + "\n".join(servers)


def cmd_sfgwas(a):
    phenos, covs = a.phenocol.split(","), [c for c in a.covarcollist.split(",") if c]
    run = os.path.abspath(a.run_dir)
    if os.path.exists(os.path.join(run, "config")):
        sys.exit(f"{run} already holds a run; remove it or pick another --run-dir")
    repo = os.path.abspath(a.sfgwas_repo)
    check_ports(a.base_port, len(a.party_ids), a.threads)
    table = load_table(a.table, a.sampleidcol, phenos, covs)
    parties = [[l.split()[0] for l in open(f) if l.strip()] for f in a.party_ids]
    allids = [s for ids in parties for s in ids]
    if len(set(allids)) != len(allids):
        sys.exit("a sample appears in more than one party (or twice in one)")
    files, hdr = hapdose_files(a.hapdose)
    pos_of = {s: i for i, s in enumerate(hdr)}
    missing = [s for s in allids if s not in pos_of or s not in table.index]
    if missing:
        sys.exit(f"{len(missing)} sample(s) lack genotypes or a complete table row, e.g. {missing[:3]}")
    Zall = table.loc[allids, covs].to_numpy(float).reshape(len(allids), len(covs))
    Zreg = np.column_stack([np.ones(len(allids)), Zall])
    if np.linalg.matrix_rank(Zreg) < Zreg.shape[1]:
        sys.exit("[1 | covariates] is rank deficient over the pooled samples: drop constant/collinear covariates")

    sample_pos = sorted(pos_of[s] for s in allids)       # union, in hapdose column order
    col_of = {hdr[p]: j for j, p in enumerate(sample_pos)}
    pidx = [np.array([col_of[s] for s in ids]) for ids in parties]
    os.makedirs(run, exist_ok=True)
    pdirs = []
    for p, ids in enumerate(parties, start=1):
        d = os.path.join(run, f"party{p}")
        os.makedirs(d, exist_ok=True)
        pdirs.append(d)
        with open(os.path.join(d, "ids.txt"), "w") as f:
            f.write("\n".join(ids) + "\n")
        np.savetxt(os.path.join(d, "pheno.txt"), table.loc[ids, phenos].to_numpy(float), fmt="%.17g", delimiter="\t")
        np.savetxt(os.path.join(d, "cov.txt"), table.loc[ids, covs].to_numpy(float).reshape(len(ids), len(covs)),
                   fmt="%.17g", delimiter="\t")

    sizes, snp_rows, pos_rows = [], [], []
    bufs, have = None, 0

    def flush(blk, k):
        A, M, E = (b[:k] for b in bufs)  # SNPs x union samples
        for p, d in enumerate(pdirs):
            cols = pidx[p]
            for name, X in (("tractor_a", A), ("tractor_amr", M), ("tractor_eur", E), ("geno", M + E)):
                np.ascontiguousarray(X[:, cols].T).astype(np.int8).tofile(os.path.join(d, f"{name}.{blk}.bin"))
        sizes.append(k)

    for info, A, M, E in iter_hapdose(files, sample_pos, min(a.block_size, 1000)):
        for _, r in info.iterrows():
            chrom = r.CHROM[3:] if r.CHROM.lower().startswith("chr") else r.CHROM
            if not chrom.isdigit():
                sys.exit(f"chromosome {r.CHROM!r}: sfgwas snp_pos.txt needs numeric chromosomes")
            pos_rows.append(f"{chrom}\t{r.POS}")
            snp_rows.append("\t".join(str(x) for x in r))
        start = 0
        while start < len(info):
            if bufs is None:
                bufs = [np.empty((a.block_size, len(sample_pos)), dtype=np.int8) for _ in range(3)]
                have = 0
            take = min(a.block_size - have, len(info) - start)
            for b, X in zip(bufs, (A, M, E)):
                b[have:have + take] = X[start:start + take]
            have += take
            start += take
            if have == a.block_size:
                flush(len(sizes), have)
                bufs = None
        print(f"  {len(snp_rows)} SNPs converted", flush=True)
    if bufs is not None and have:
        flush(len(sizes), have)
    m = sum(sizes)
    if m < 5:
        sys.exit("sfgwas needs at least 5 SNPs")
    for d in pdirs:
        open(os.path.join(d, "geno_block_sizes.txt"), "w").write("\n".join(str(s) for s in sizes) + "\n")
        open(os.path.join(d, "snp_pos.txt"), "w").write("\n".join(pos_rows) + "\n")
    with open(os.path.join(run, "snps.tsv"), "w") as f:
        f.write("\t".join(VARIANT_COLS) + "\n" + "\n".join(snp_rows) + "\n")

    keys = os.path.abspath(a.keys or os.path.join(run, "keys"))
    if not os.path.isdir(keys):
        os.makedirs(keys, mode=0o700)
        for k in KEY_NAMES:
            fd = os.open(os.path.join(keys, k), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, os.urandom(32))
            os.close(fd)
        print(f"  generated fresh MPC keys in {keys}")
    elif not all(os.path.exists(os.path.join(keys, k)) for k in KEY_NAMES):
        sys.exit(f"{keys} lacks some of {KEY_NAMES}")

    cfg = os.path.join(run, "config", "tractor")
    os.makedirs(cfg)
    nparty = len(parties)
    with open(os.path.join(cfg, "configGlobal.toml"), "w") as f:
        f.write(toml_global(nparty, [len(x) for x in parties], m, len(covs), len(sizes), a.count_threshold,
                            a.det_tol, a.base_port, a.threads))
    for p in range(nparty + 1):
        lines = [f'shared_keys_path = "{keys}"']
        if p > 0:
            d = pdirs[p - 1]
            lines += [f'geno_binary_file_prefix = "{d}/geno"', f'geno_block_size_file = "{d}/geno_block_sizes.txt"',
                      f'pheno_file = "{d}/pheno.txt"', f'covar_file = "{d}/cov.txt"',
                      f'snp_position_file = "{d}/snp_pos.txt"', f'tractor_geno_prefix_a = "{d}/tractor_a"',
                      f'tractor_geno_prefix_amr = "{d}/tractor_amr"', f'tractor_geno_prefix_eur = "{d}/tractor_eur"',
                      "assoc_num_blocks_parallel = 1"]
        lines += [f'output_dir = "out/party{p}"', f'cache_dir = "cache/party{p}"', f"local_num_threads = {a.threads}",
                  f"memory_limit = {a.memory_limit}"]
        open(os.path.join(cfg, f"configLocal.Party{p}.toml"), "w").write("\n".join(lines) + "\n")
    link = os.path.join(run, "scripts")
    if not os.path.lexists(link):
        os.symlink(os.path.join(repo, "scripts"), link)
    print(f"{run}: {nparty} parties ({', '.join(str(len(x)) for x in parties)} samples), {m} SNPs in "
          f"{len(sizes)} block(s), {len(phenos)} phenotype(s), {len(covs)} covariate(s) + intercept; "
          f"ports {a.base_port + 20}-{port_of(a.base_port, nparty, nparty - 1, nparty) + a.threads - 1}")


def cmd_compare(a):
    phenos = a.phenocol.split(",")
    run = os.path.abspath(a.run_dir)
    out = os.path.join(run, "out", "party1")
    snps = pd.read_csv(os.path.join(run, "snps.tsv"), sep="\t", dtype=str)
    used = {s.strip() for s in open(f"{a.plain}.samples.txt") if s.strip()}
    parts = set()
    p = 1
    while os.path.isdir(os.path.join(run, f"party{p}")):
        parts |= {s.strip() for s in open(os.path.join(run, f"party{p}", "ids.txt")) if s.strip()}
        p += 1
    if used != parts:
        sys.exit(f"plaintext used {len(used)} samples, the run's parties hold {len(parts)}, "
                 f"{len(used & parts)} in common: run tractor_plaintext.py with --samples all.ids")
    idx = [int(l) for l in open(os.path.join(out, "tractor_snp_index.txt")) if l.strip()]
    ok = True
    for k, ph in enumerate(phenos):
        plain = pd.read_csv(f"{a.plain}.{ph}.tsv", sep="\t", dtype={c: str for c in VARIANT_COLS})
        if not plain[VARIANT_COLS].equals(snps):
            sys.exit(f"{a.plain}.{ph}.tsv and {run}/snps.tsv list different SNPs")
        plain = plain.iloc[idx].reset_index(drop=True)
        rows = [l.rstrip("\n").split("\t") for l in open(os.path.join(out, f"tractor_{k}.txt"))]
        if len(rows) != len(plain):
            print(f"  {ph}: {len(rows)} output rows, expected {len(plain)}")
            ok = False
            continue
        got = np.array([[float(x) for x in r[:9]] for r in rows])
        gvalid = np.array([r[9] == "true" for r in rows])
        pvalid = plain["valid"].astype(str).str.lower().eq("true").to_numpy()
        mism = int((gvalid != pvalid).sum())
        both = gvalid & pvalid
        worst = {"beta": 0.0, "se": 0.0, "log10p": 0.0}
        viol = 0
        for ge, c in (("A", 0), ("anc0", 3), ("anc1", 6)):
            rb, rs, rp = (plain[f"{s}_{ge}"].to_numpy(float)[both] for s in ("beta", "se", "p"))
            gb, gs, gp = got[both, c], got[both, c + 1], got[both, c + 2]
            d = {"beta": np.abs(gb - rb) / rs, "se": np.abs(gs - rs) / rs,
                 "log10p": np.abs(np.log10(np.maximum(gp, 5e-324)) - np.log10(np.maximum(rp, 5e-324)))}
            tol = {"beta": 1e-2, "se": 1e-3, "log10p": 1e-2}
            for key in d:
                if d[key].size:
                    worst[key] = float("nan") if np.isnan(d[key]).any() or np.isnan(worst[key]) else max(worst[key], float(d[key].max()))
                    viol += int((~(d[key] <= tol[key])).sum())
        print(f"  {ph}: compared {int(both.sum())}/{len(plain)} SNPs, validity mismatches {mism}, "
              f"max |dbeta|/SE={worst['beta']:.3g} |dSE|/SE={worst['se']:.3g} |dlog10p|={worst['log10p']:.3g}, "
              f"tolerance violations {viol}")
        ok = ok and mism == 0 and viol == 0
    print("  Secure Tractor vs plaintext:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


def read_scales(path):
    """scales.tsv: a tab-separated header 'column shift factor', then one row per column to scale."""
    s = pd.read_csv(path, sep="\t", dtype=str, keep_default_na=False)
    absent = [c for c in ("column", "shift", "factor") if c not in s.columns]
    if absent:
        sys.exit(f"{path}: needs a tab-separated header with the columns column, shift and factor (no {absent})")
    s = s[["column", "shift", "factor"]].copy()
    if s["column"].duplicated().any():
        sys.exit(f"{path} names columns more than once: {sorted(set(s['column'][s['column'].duplicated()]))}")
    for c in ("shift", "factor"):
        v = pd.to_numeric(s[c], errors="coerce")
        bad = s["column"][~np.isfinite(v)].tolist()
        if bad:
            sys.exit(f"{path}: the {c} of {bad} is not a finite number")
        s[c] = v
    if (s["factor"] == 0).any():
        sys.exit(f"{path}: a factor of 0 would make {s['column'][s['factor'] == 0].tolist()} constant")
    return s.set_index("column")


def range_check(v, is_pheno):
    """The ranges in which the protocol's fixed-point and CKKS errors stay small (runbook, section 1.5)."""
    mu, sd, p99 = v.mean(), v.std(), v.abs().quantile(0.99)
    hints = []
    if is_pheno:
        if not sd >= 10:
            hints.append("SD below 10: multiply by a power of 10 for SD 10-100")
        if not abs(mu) <= 10 * sd:
            hints.append("|mean| above 10 SD: subtract a public reference value closer to the trait's typical value")
        if not p99 <= 1000:
            hints.append("99th percentile of |x| above 1000: use a smaller factor")
    else:
        if not sd > 0:
            hints.append("constant in this party: fine if it varies in another party's data, otherwise drop it "
                         "from every party's cov.txt")
        else:
            if not p99 <= 10:
                hints.append("99th percentile of |x| above 10: divide by a power of 10")
            if not sd >= 0.05 * abs(mu):
                hints.append("SD below 5% of |mean|: subtract a public reference value")
    return mu, sd, p99, hints


def cmd_scale(a):
    if bool(a.pheno_out) != bool(a.cov_out):
        sys.exit("give --pheno-out and --cov-out together")
    if not (a.out or a.pheno_out):
        sys.exit("give --out, or --pheno-out and --cov-out, or all three")
    inputs = {os.path.abspath(p) for p in [a.table, a.scales] + (a.samples or [])}
    for o in (a.out, a.pheno_out, a.cov_out):
        if o and os.path.abspath(o) in inputs:
            sys.exit(f"{o} is also an input")
    with open(a.table) as f:
        first = f.readline()
    t = pd.read_csv(a.table, sep="\t" if "\t" in first else r"\s+", dtype=str, keep_default_na=False)
    if a.sampleidcol not in t.columns:
        sys.exit(f"{a.table}: no column {a.sampleidcol!r}")
    t = t.set_index(a.sampleidcol)
    if t.index.duplicated().any():
        sys.exit(f"{a.table} lists samples more than once, e.g. {t.index[t.index.duplicated()][:3].tolist()}")
    # By default, the columns the table subcommand names after pheno.txt/cov.txt, constant ones included,
    # so that cov.txt keeps the same number of columns in every party.
    phenos = a.phenocol.split(",") if a.phenocol else [c for c in t.columns if re.fullmatch(r"pheno\d+", c)]
    covs = ([c for c in a.covarcollist.split(",") if c] if a.covarcollist is not None
            else [c for c in t.columns if re.fullmatch(r"cov\d+", c)])
    cols = phenos + covs
    if not phenos:
        sys.exit(f"{a.table}: no phenotype columns: give --phenocol")
    if a.pheno_out and not covs:
        sys.exit(f"{a.table}: no covariate columns for --cov-out: give --covarcollist")
    absent = [c for c in cols if c not in t.columns]
    if absent:
        sys.exit(f"{a.table}: no column(s) {absent}")
    if len(set(cols)) != len(cols):
        sys.exit("a column is listed more than once in --phenocol/--covarcollist")
    if a.samples:
        groups = [(p, [l.split()[0] for l in open(p) if l.strip() and not l.startswith("#")]) for p in a.samples]
    else:
        groups = [(a.table, t.index.tolist())]
    ids = [s for _, g in groups for s in g]
    if len(set(ids)) != len(ids):
        sys.exit("a sample appears more than once in --samples")
    absent = [s for s in ids if s not in t.index]
    if absent:
        sys.exit(f"{len(absent)} sample(s) are not in {a.table}, e.g. {absent[:3]}")
    t = t.loc[ids]
    num = t[cols].apply(pd.to_numeric, errors="coerce")
    bad = ~np.isfinite(num)
    if bad.to_numpy().any():
        where = {c: int(n) for c, n in bad.sum().items() if n}
        sys.exit(f"missing or non-numeric values among the selected samples (column: count) {where}: "
                 "pheno.txt and cov.txt need every value")
    s = read_scales(a.scales)
    unknown = [c for c in s.index if c not in cols]
    if unknown:
        sys.exit(f"{a.scales} names columns that are not among the phenotypes and covariates: {unknown}")
    for c in s.index:
        num[c] = (num[c] - s.at[c, "shift"]) * s.at[c, "factor"]

    if a.pheno_out:
        num[phenos].to_csv(a.pheno_out, sep="\t", header=False, index=False, float_format="%.10g")
        num[covs].to_csv(a.cov_out, sep="\t", header=False, index=False, float_format="%.10g")
        print(f"{a.pheno_out}: {len(num)} x {len(phenos)}, {a.cov_out}: {len(num)} x {len(covs)}")
    if a.out:
        out = t.copy()
        for c in s.index:
            out[c] = num[c].map(lambda x: f"{x:.10g}")
        out.reset_index().to_csv(a.out, sep="\t", index=False)
        print(f"{a.out}: {len(out)} samples, every column, with {list(s.index)} scaled")

    # The check's numbers describe this data: they stay on this machine.
    w = max(len(c) for c in cols)
    nbad = 0
    for path, g in groups:
        print(f"range check, {path} ({len(g)} samples):")
        sub_num = num.loc[g]
        for c in cols:
            mu, sd, p99, hints = range_check(sub_num[c], c in phenos)
            nbad += bool(hints)
            print(f"  {c:{w}s} {'scaled' if c in s.index else 'as is':6s}  mean {mu:9.3g}  sd {sd:9.3g}  "
                  f"99th pct |x| {p99:9.3g}  {'CHECK: ' + '; '.join(hints) if hints else 'OK'}")
    if nbad:
        print(f"{nbad} column check(s) say CHECK. New constants must be public and agreed with the other parties, "
              "never taken from this data.")


VARIANT_ID = re.compile(r"[^: \t]+:([0-9]+):([^: \t]+):([^: \t]+)")


def read_id_list(path):
    """One CHROM:POS:REF:ALT per line (as tractor_extract_regions.sh -i sets them); blank lines skipped."""
    ids = [l.strip() for l in open(path) if l.strip()]
    bad = [i for i in ids if not VARIANT_ID.fullmatch(i)]
    if bad:
        sys.exit(f"{path}: {len(bad)} line(s) are not CHROM:POS:REF:ALT, e.g. {bad[:3]}")
    if len(set(ids)) != len(ids):
        sys.exit(f"{path} lists IDs more than once")
    return ids


def id_order(vid):
    """The canonical SNP order: position, then REF, then ALT (bcftools sort's order for one chromosome)."""
    pos, ref, alt = VARIANT_ID.fullmatch(vid).groups()
    return int(pos), ref, alt


def run(cmd, **kw):
    r = subprocess.run(cmd, **kw)
    if r.returncode:
        sys.exit(f"failed (exit {r.returncode}): {' '.join(cmd)}")
    return r


def cmd_shared_vcf(a):
    if os.path.exists(a.out):
        sys.exit(f"{a.out} already exists")
    placeholders_out = a.placeholders_out or re.sub(r"\.vcf(\.gz)?$", "", a.out) + ".placeholders.txt"
    hap = find_file(a.tractor_prefix, 0, "hapcount")
    # The Tractor file decides what this party has: extract_tracts.py leaves out VCF sites that no
    # MSP window covers, so a SNP can be in the VCF but not in the streams.
    cut = subprocess.run(["bash", "-c", f"set -o pipefail; zcat -f {shlex.quote(hap)} | cut -f1,3"],
                         capture_output=True, text=True)
    if cut.returncode:
        sys.exit(f"could not read {hap}: {cut.stderr.strip()}")
    lines = cut.stdout.splitlines()
    if not lines or lines[0].split("\t") != ["CHROM", "ID"]:
        sys.exit(f"{hap}: expected a header line starting CHROM POS ID")
    rows = [l.split("\t") for l in lines[1:]]
    chroms = sorted({r[0] for r in rows})
    if len(chroms) != 1:
        sys.exit(f"{hap}: expected one chromosome, found {chroms[:5]}")
    chrom = chroms[0]
    have = {r[1] for r in rows}
    shared = sorted((i for i in read_id_list(a.shared) if i.split(":", 1)[0] == chrom), key=id_order)
    if not shared:
        sys.exit(f"{a.shared} lists no IDs on {chrom}")
    covered = [i for i in shared if i in have]
    missing = [i for i in shared if i not in have]
    if missing and not a.placeholders:
        sys.exit(f"{chrom}: {len(missing)} of the {len(shared)} shared SNPs are not in {hap}, e.g. {missing[:3]}. "
                 "The shared list must be the intersection of every party's Tractor IDs (or pass --placeholders "
                 "to add all-missing records for the SNPs this party lacks).")

    with tempfile.TemporaryDirectory(dir=a.tmp_dir or os.path.dirname(os.path.abspath(a.out))) as tmp:
        with open(os.path.join(tmp, "covered.ids"), "w") as f:
            f.writelines(i + "\n" for i in covered)
        vcf = os.path.abspath(a.vcf)
        # bcftools reads the ID file named in the expression relative to the working directory
        run(["bcftools", "view", "-i", "ID=@covered.ids", vcf, "-Ob", "-o", "covered.bcf"], cwd=tmp)
        header = run(["bcftools", "view", "-h", vcf], capture_output=True, text=True).stdout
        nsamples = len(header.rstrip("\n").split("\n")[-1].split("\t")) - 9
        if nsamples < 1:
            sys.exit(f"{a.vcf} has no samples")
        parts = ["covered.bcf"]
        if missing:
            tail = "\tGT" + "\t./." * nsamples + "\n"
            p = subprocess.Popen(["bcftools", "view", "-Ob", "-o", "placeholders.bcf"], cwd=tmp,
                                 stdin=subprocess.PIPE, text=True)
            p.stdin.write(header)
            for i in missing:
                _, pos, ref, alt = i.split(":")
                p.stdin.write(f"{chrom}\t{pos}\t{i}\t{ref}\t{alt}\t.\t.\t.{tail}")
            p.stdin.close()
            if p.wait():
                sys.exit("bcftools failed on the placeholder records")
            parts.append("placeholders.bcf")
        with open(os.path.join(tmp, "concat.log"), "w") as log:
            cat = subprocess.Popen(["bcftools", "concat", "--no-version", "-Ou"] + parts, cwd=tmp,
                                   stdout=subprocess.PIPE, stderr=log)
            sort = subprocess.run(["bcftools", "sort", "-m", a.sort_memory, "-T", os.path.join(tmp, "sort.XXXXXX"),
                                   "-Oz", "-o", os.path.abspath(a.out) + ".part"], stdin=cat.stdout,
                                  stderr=subprocess.PIPE, text=True)
            cat.stdout.close()
            cat_rc = cat.wait()
        if cat_rc or sort.returncode:
            sys.exit(f"bcftools concat/sort failed: {open(os.path.join(tmp, 'concat.log')).read().strip()} "
                     f"{sort.stderr.strip()}")
    part = a.out + ".part"
    got = run(["bcftools", "query", "-f", "%ID\n", part], capture_output=True, text=True).stdout.split()
    if got != shared:
        os.remove(part)
        if sorted(got) != sorted(shared):
            sys.exit(f"{chrom}: the VCF gave {len(got) - len(missing)} records for the {len(covered)} shared SNPs "
                     f"in {hap}; every Tractor variant must be in {a.vcf}, once")
        k = next(j for j, (x, y) in enumerate(zip(got, shared)) if x != y)
        sys.exit(f"{chrom}: bcftools sort put {got[k]} where position/REF/ALT order puts {shared[k]}; every party "
                 "needs the same SNP order (a bcftools older than 1.13 may not order by allele)")
    os.replace(part, a.out)
    if a.placeholders:
        with open(placeholders_out, "w") as f:
            f.writelines(i + "\n" for i in missing)
    # These counts describe this party's data: they stay on this machine.
    print(f"{chrom}: {len(shared)} shared SNPs -> {a.out}, {nsamples} samples"
          + (f"; {len(missing)} of them all-missing placeholders (listed in {placeholders_out})" if a.placeholders else ""))


def cmd_pilot(a):
    ids = read_id_list(a.list)
    by_chrom = {}
    for i in ids:
        by_chrom.setdefault(i.split(":", 1)[0], []).append(i)
    numbered = {}
    for name in by_chrom:
        m = re.fullmatch(r"(?:chr)?([0-9]+)", name)
        if m and 1 <= int(m.group(1)) <= 22:
            numbered[int(m.group(1))] = name
    absent = [c for c in range(1, 23) if c not in numbered]
    if absent:
        sys.exit(f"{a.list} has no IDs on chromosome(s) {absent}: sfkit's helper scripts need all of 1-22")
    other = sorted(set(by_chrom) - set(numbered.values()))
    if other:
        print(f"chromosomes other than 1-22 left out: {other}")
    pilot, ranges = [], []
    for c in range(1, 23):
        name = numbered[c]
        snps = sorted((i for i in by_chrom[name]
                       if all(len(x) == 1 and x in "ACGT" for x in VARIANT_ID.fullmatch(i).groups()[1:])), key=id_order)
        start = max(0, len(snps) // 2 - a.per_chrom // 2)
        take = snps[start:start + a.per_chrom]
        if not take:
            sys.exit(f"{a.list} has no SNPs (one-base REF and ALT) on {name}")
        lo, hi = id_order(take[0])[0], id_order(take[-1])[0]
        pilot += take
        ranges.append((c, name, lo, hi, len(take)))
    with open(a.out, "w") as f:
        f.writelines(i + "\n" for i in pilot)
    with open(a.ranges_out, "w") as f:
        f.write("chrom\tname\tstart\tend\tsnps\n")
        f.writelines(f"{c}\t{n}\t{lo}\t{hi}\t{k}\n" for c, n, lo, hi, k in ranges)
    print(f"{a.out}: {len(pilot)} SNPs, the middle {a.per_chrom} SNPs of each chromosome's list "
          f"(by position); {a.ranges_out}: each chromosome's range, for tractor_extract_regions.sh -b/-e")
    for c, n, lo, hi, k in ranges:
        print(f"  {n}: {k} SNPs, {lo}-{hi} ({(hi - lo) / 1e6:.2f} Mb)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("table", help="ID-keyed pheno/cov table from SF-GWAS inputs")
    t.add_argument("--psam", nargs="+", required=True, help=".psam file(s) whose sample order pheno/cov follow")
    t.add_argument("--keep", nargs="*", default=[], help="sample_keep.txt file(s) used to filter the .psam, if any")
    t.add_argument("--pheno", nargs="+", required=True, help="pheno.txt file(s), no header, no ID column")
    t.add_argument("--cov", nargs="+", required=True, help="cov.txt file(s), no header, no ID column")
    t.add_argument("--pheno-names", help="comma-separated names for the pheno.txt columns (default pheno1,...)")
    t.add_argument("--cov-names", help="comma-separated names for the cov.txt columns, PCs included (default "
                                       "cov1,...)")
    t.add_argument("--qpc", nargs="*", default=[],
                   help="Qpc.txt file(s) from a common-variant SF-GWAS run, one per --pheno: its PCs (one row per "
                        "PC, one comma-separated column per sample, in pheno/cov row order) are appended as the "
                        "last covariate columns")
    t.add_argument("--out", required=True)

    def common(p):
        p.add_argument("--table", required=True)
        p.add_argument("--sampleidcol", default="IID")
        p.add_argument("--phenocol", required=True)
        p.add_argument("--covarcollist", default="")

    s = sub.add_parser("split", help="random party split of the usable samples")
    s.add_argument("--hapdose", nargs="+", help="take the genotyped samples from these hapdose files ...")
    s.add_argument("--vcf-samples", help="... or from this list (bcftools query -l), in VCF order")
    s.add_argument("--msp", help="also restrict this (two-way) MSP to the chosen samples (needs --vcf-samples)")
    s.add_argument("--msp-out")
    common(s)
    s.add_argument("--n", type=int, default=10000, help="total samples to use (0 = all usable)")
    s.add_argument("--parties", type=int, default=2)
    s.add_argument("--seed", type=int, default=1)
    s.add_argument("--out-dir", required=True)

    f = sub.add_parser("sfgwas", help="write an sfgwas Tractor run directory")
    f.add_argument("--hapdose", required=True, nargs="+",
                   help="prefix(es) of the extract_tracts.py output files, read in order as one SNP list")
    common(f)
    f.add_argument("--party-ids", nargs="+", required=True)
    f.add_argument("--run-dir", required=True)
    f.add_argument("--block-size", type=int, default=8192, help="SNPs per block (default 8192, one ciphertext)")
    f.add_argument("--count-threshold", type=float, default=20)
    f.add_argument("--det-tol", type=float, default=1e-6)
    f.add_argument("--base-port", type=int, default=62000,
                   help="ports used: base+20 ... base+20*(parties+1)^2, plus one per MPC thread; keep them outside "
                        "the OS ephemeral range (/proc/sys/net/ipv4/ip_local_port_range, usually 32768-60999)")
    f.add_argument("--threads", type=int, default=4)
    f.add_argument("--memory-limit", type=int, default=8000000000)
    f.add_argument("--keys", help="directory with the four shared_key_*.bin files (default: <run-dir>/keys, "
                                  "created with fresh random keys)")
    f.add_argument("--sfgwas-repo", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

    c = sub.add_parser("compare", help="compare a finished run with tractor_plaintext.py output")
    c.add_argument("--run-dir", required=True)
    c.add_argument("--plain", required=True, help="the --output prefix given to tractor_plaintext.py")
    c.add_argument("--phenocol", required=True)

    sc = sub.add_parser("scale", help="apply public scaling constants and check the ranges")
    sc.add_argument("--table", required=True, help="ID-keyed table with a header (e.g. from the table subcommand)")
    sc.add_argument("--sampleidcol", default="IID")
    sc.add_argument("--scales", required=True,
                    help="tab-separated, header column/shift/factor: scaled = (value - shift) * factor; "
                         "columns it doesn't list stay as they are")
    sc.add_argument("--phenocol", help="phenotype columns (default: pheno1, pheno2, ..., as the table subcommand "
                                       "names them)")
    sc.add_argument("--covarcollist", help="covariate columns (default: every cov1, cov2, ..., constant ones "
                                           "included, so that cov.txt keeps its column count)")
    sc.add_argument("--samples", nargs="+",
                    help="ID file(s), one ID per line (first column): the rows to use, in this order; each file is "
                         "range-checked on its own (default: every row of the table, as one group)")
    sc.add_argument("--pheno-out", help="write the phenotypes here as sfgwas reads them: no header, no ID column")
    sc.add_argument("--cov-out", help="... and the covariates here (give both)")
    sc.add_argument("--out", help="write the selected samples' rows of the table here, every column, with the "
                                  "scales.tsv columns scaled")

    v = sub.add_parser("shared-vcf", help="one chromosome's VCF of exactly the shared SNPs, in canonical order")
    v.add_argument("--vcf", required=True, help="the chromosome's filtered VCF (tractor_out/chr<N>/vcf/r001.vcf.gz)")
    v.add_argument("--tractor-prefix", required=True,
                   help="its Tractor output prefix (tractor_out/chr<N>/r001): the anc0.hapcount file's IDs are the "
                        "SNPs this party has")
    v.add_argument("--shared", required=True, help="shared_snps.txt: CHROM:POS:REF:ALT per line, all chromosomes")
    v.add_argument("--out", required=True, help="output .vcf.gz (must not exist)")
    v.add_argument("--placeholders", action="store_true",
                   help="add an all-missing record for every shared SNP this party lacks (without it, any such "
                        "SNP is an error)")
    v.add_argument("--placeholders-out", help="with --placeholders: where to list the placeholder IDs (default "
                                               "<out>.placeholders.txt)")
    v.add_argument("--tmp-dir", help="for bcftools sort's temporary files (default: the output's directory)")
    v.add_argument("--sort-memory", default="2G", help="bcftools sort -m (default 2G)")

    pl = sub.add_parser("pilot", help="a fixed slice of a public SNP list, for a pilot run")
    pl.add_argument("--list", required=True, help="the list both parties hold (CHROM:POS:REF:ALT per line)")
    pl.add_argument("--per-chrom", type=int, default=2000, help="SNPs per chromosome (default 2000)")
    pl.add_argument("--out", required=True, help="the pilot's IDs, for tractor_extract_regions.sh -k")
    pl.add_argument("--ranges-out", required=True, help="per chromosome: number, name, first and last position")

    a = ap.parse_args()
    {"table": cmd_table, "split": cmd_split, "sfgwas": cmd_sfgwas, "compare": cmd_compare,
     "scale": cmd_scale, "shared-vcf": cmd_shared_vcf, "pilot": cmd_pilot}[a.cmd](a)


if __name__ == "__main__":
    main()
