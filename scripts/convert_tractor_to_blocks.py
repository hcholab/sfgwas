#!/usr/bin/env python3
"""
Convert Tractor's per-chromosome ancestry files into the three Tractor streams sfgwas
reads for each genotype block (config keys tractor_geno_prefix_a / _amr / _eur), in the
layout sfkit's SF-Tractor workflow registers.

Input, for each chromosome c = 1..N (N = lines in chrom_sizes.txt; with PGEN genotypes
sfgwas's block b is chromosome b + 1), the files Tractor's extract_tracts.py writes:

    <tractor-prefix % c>.anc0.hapcount.txt[.gz]   haplotypes of ancestry 0 (0..2)
    <tractor-prefix % c>.anc0.dosage.txt[.gz]     alt alleles on ancestry-0 haplotypes
    <tractor-prefix % c>.anc1.dosage.txt[.gz]     alt alleles on ancestry-1 haplotypes
    <tractor-prefix % c>.anc1.hapcount.txt[.gz]   only with --anc1-hapcount, which checks
                                                  that it is 2 - anc0.hapcount

each tab-separated with a header CHROM POS ID REF ALT <sample IDs...> and one row per
variant, plus the chromosome's <geno-prefix % c>.pvar and .psam.

Output, for each block b = c - 1, in --out-dir (default <data-path>/tractor):

    anc0.hapcount.<b>.bin   (sfgwas's tractor_geno_prefix_a, "A")
    anc0.dosage.<b>.bin     (tractor_geno_prefix_amr; "AMR" is sfgwas's name for ancestry 0)
    anc1.dosage.<b>.bin     (tractor_geno_prefix_eur; "EUR" is its name for ancestry 1)

row-major int8 matrices of samples x variants, exactly NUM_INDS x chrom_sizes[b] bytes:

  rows     the samples of the chromosome's .psam that sample_keep.txt keeps, in .psam
           order -- what plink2 --keep --indiv-sort none gives sfgwas for the genotypes,
           and the order of pheno.txt and cov.txt. Tractor's sample IDs are matched to
           the IIDs, or to FID_IID (see --id-format). Like split_cohort_into_parties.py,
           a one-column sample_keep.txt is matched on IID and a two-column one on FID and
           IID (FID = IID for a .psam without FIDs); a #FID/#IID header line is allowed.
  columns  the chromosome's .pvar variants, in order (the order of snp_ids.txt, which is
           checked if it exists), each taken from the Tractor row with the same ID, which
           must also have the same POS, REF and ALT. Every .pvar variant must be in the
           Tractor files unless --fill-missing-variants, which fills absent ones with
           missing calls. Tractor rows for variants not in the .pvar are skipped.
  values   counts 0..2; missing calls ('.', 'NA', negative numbers) become -1.

Checks: every value is a count of at most 2, anc0.dosage <= anc0.hapcount and
anc1.dosage <= 2 - anc0.hapcount wherever all three are called, and every output has the
expected size. Existing outputs in --out-dir are deleted first, and a block's files are
written under temporary names and only renamed once all of its checks pass, so a failed
run never leaves a complete-looking set of files (old or new) behind.

The conversion streams through the inputs and writes the outputs through memory maps,
so memory stays bounded (about --buffer-mb plus one chromosome's variant IDs) however
large the data. --jobs N converts N chromosomes at once, in separate processes, each
with that much memory; the outputs are the same as with one. It needs only numpy, so it
also runs inside the sfkit image:

    docker run --rm -v /path/to/data:/data -v /path/to/tractor:/tractor \\
        --entrypoint python ghcr.io/hcholab/sfkit \\
        /sfkit/sfgwas/scripts/convert_tractor_to_blocks.py \\
        --tractor-prefix /tractor/cohort.chr%d --geno-prefix /data/geno/ch%d --data-path /data
"""

import argparse
import gzip
import math
import multiprocessing
import os
import sys
import time
from collections import Counter

import numpy as np

STREAMS = ["anc0.hapcount", "anc0.dosage", "anc1.dosage"]
CHECK_STREAM = "anc1.hapcount"
META_COLUMNS = ["CHROM", "POS", "ID", "REF", "ALT"]
MISSING_TOKENS = {b"", b".", b"na", b"nan", b"null", b"none"}
MAX_COUNT = 2
SHOW = 5  # how many offending IDs an error message lists


class ConversionError(Exception):
    pass


def first_few(items):
    items = list(items)
    more = f" and {len(items) - SHOW} more" if len(items) > SHOW else ""
    return ", ".join(str(item) for item in items[:SHOW]) + more


# ---------------------------------------------------------------- sfkit data files


def read_chrom_sizes(path):
    """one block per line, as strictly as sfgwas reads it (a blank line is an error)"""
    sizes = []
    with open(path) as f:
        for number, line in enumerate(f, start=1):
            value = line.rstrip("\r\n")
            if not value.isdigit():
                raise ConversionError(f"line {number} of {path} is not a number of SNPs: {value!r}")
            sizes.append(int(value))
    if not sizes:
        raise ConversionError(f"{path} is empty")
    return sizes


def split_fields(line):
    return line.split("\t") if "\t" in line else line.split()


def read_keep(path):
    """
    plink2 --keep entries: a list of IIDs for a one-column file, of (FID, IID) pairs for
    a file with two or more (further columns are ignored). A first line starting with #
    is a header naming the columns (#FID IID, #IID).
    """
    two_columns, entries, header = None, [], None
    with open(path) as f:
        for number, line in enumerate(f, start=1):
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            fields = split_fields(line)
            if number == 1 and line.startswith("#"):
                header = [name.upper() for name in split_fields(line.lstrip("#"))]
                if "IID" not in header:
                    raise ConversionError(f"the header of {path} has no IID column: {line!r}")
                two_columns = "FID" in header
                continue
            if header is not None:
                if len(fields) != len(header):
                    raise ConversionError(f"line {number} of {path} has {len(fields)} columns, its header {len(header)}")
                row = dict(zip(header, fields))
                entries.append((row["FID"], row["IID"]) if two_columns else row["IID"])
            else:
                if two_columns is None:
                    two_columns = len(fields) >= 2
                elif two_columns != (len(fields) >= 2):
                    raise ConversionError(f"{path} mixes lines with one and with more columns (line {number})")
                entries.append((fields[0], fields[1]) if two_columns else fields[0])
    if not entries:
        raise ConversionError(f"{path} lists no samples")
    return bool(two_columns), entries


def read_psam(path):
    """(FID, IID) of each sample in .psam order, with FID = IID if there is no FID column"""
    ids, header, has_fid = [], None, False
    with open(path) as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            if header is None:
                if line.startswith("#"):
                    header = [name.upper() for name in split_fields(line.lstrip("#"))]
                    if "IID" not in header:
                        raise ConversionError(f"the header of {path} has no IID column: {line!r}")
                    has_fid = "FID" in header
                    continue
                header, has_fid = ["FID", "IID"], True  # no header: .fam-like columns
            fields = split_fields(line)
            iid = fields[header.index("IID")]
            ids.append((fields[header.index("FID")] if has_fid else iid, iid))
    if not ids:
        raise ConversionError(f"{path} lists no samples")
    return ids, has_fid


def kept_samples(psam_ids, keep, psam_path, keep_path):
    """indices into the .psam of the samples sample_keep.txt keeps, in .psam order"""
    two_columns, entries = keep
    duplicates = [entry for entry, count in Counter(entries).items() if count > 1]
    if duplicates:
        raise ConversionError(f"{keep_path} lists samples more than once: {first_few(sorted(duplicates))}")
    wanted = set(entries)
    key = (lambda ids: ids) if two_columns else (lambda ids: ids[1])
    indices = [i for i, ids in enumerate(psam_ids) if key(ids) in wanted]
    found = {key(psam_ids[i]) for i in indices}
    if len(indices) != len(found):
        raise ConversionError(f"{psam_path} has several samples with the same ID among those {keep_path} keeps")
    if found != wanted:
        raise ConversionError(
            f"{len(wanted - found)} samples in {keep_path} are not in {psam_path}: {first_few(sorted(wanted - found))}"
        )
    return indices


def read_pvar(path):
    """the .pvar's variants as {ID: (column, POS, REF, ALT)} and the IDs in order"""
    variants, order, header = {}, [], None
    with open(path, "rb") as f:
        for line in f:
            if line.startswith(b"##"):
                continue
            line = line.rstrip(b"\r\n")
            if header is None:
                if line.startswith(b"#"):
                    header = line.lstrip(b"#").split(b"\t")
                    continue
                header = [b"CHROM", b"ID", b"CM", b"POS", b"ALT", b"REF"]  # no header: .bim-like columns
            fields = line.split(b"\t") if b"\t" in line else line.split()
            row = dict(zip(header, fields))
            try:
                vid, pos, ref, alt = row[b"ID"], row[b"POS"], row[b"REF"], row[b"ALT"]
            except KeyError as e:
                raise ConversionError(f"{path} has no {e.args[0].decode()} column") from None
            if vid == b"." or vid in variants:
                raise ConversionError(
                    f"{path} has a {'missing' if vid == b'.' else 'duplicate'} variant ID {vid.decode()!r}; "
                    "sfgwas needs unique IDs"
                )
            variants[vid] = (len(order), pos, ref, alt)
            order.append(vid)
    return variants, order


# ---------------------------------------------------------------- Tractor files


def open_binary(path):
    return gzip.open(path, "rb") if path.endswith(".gz") else open(path, "rb")


def find_tractor_file(prefix, stream):
    candidates = [f"{prefix}.{stream}.txt", f"{prefix}.{stream}.txt.gz"]
    present = [path for path in candidates if os.path.isfile(path)]
    if not present:
        raise ConversionError(f"could not find {candidates[0]}[.gz]")
    if len(present) > 1:
        raise ConversionError(f"both {present[0]} and {present[1]} exist; remove the one not to use")
    return present[0]


def sample_columns(tractor_ids, psam_ids, kept, has_fid, id_format, path):
    """column of each kept sample among the Tractor file's samples, in kept order"""
    position = {}
    for i, sample in enumerate(tractor_ids):
        position.setdefault(sample, []).append(i)
    formats = ["iid", "fid_iid"] if id_format == "auto" else [id_format]
    if id_format == "auto" and not has_fid:
        formats = ["iid"]
    for fmt in formats:
        names = [psam_ids[i][1] if fmt == "iid" else f"{psam_ids[i][0]}_{psam_ids[i][1]}" for i in kept]
        missing = [name for name in names if name not in position]
        if missing:
            last_missing = (fmt, missing)
            continue
        repeated = [name for name in names if len(position[name]) > 1]
        if repeated:
            raise ConversionError(f"{path} has several columns for samples {first_few(repeated)}")
        if len(set(names)) < len(names):
            raise ConversionError(
                f"the samples to keep have the same {fmt.upper()}s; match on FID_IID with --id-format fid_iid"
            )
        return np.array([position[name][0] for name in names], dtype=np.int64)
    fmt, missing = last_missing
    raise ConversionError(
        f"{len(missing)} of the {len(kept)} samples to keep are not among the samples of {path} "
        f"(matching on {' or '.join(f.upper() for f in formats)}): {first_few(missing)}"
    )


def parse_token(token, where):
    if token.strip().lower() in MISSING_TOKENS:
        return -1
    try:
        value = float(token)
    except ValueError:
        raise ConversionError(f"{where}: {token.decode(errors='replace')!r} is not a count") from None
    if math.isnan(value) or value < 0:
        return -1
    if not value.is_integer() or value > MAX_COUNT:
        raise ConversionError(f"{where}: {token.decode(errors='replace')!r} is not a count from 0 to {MAX_COUNT}")
    return int(value)


def parse_values(values, num_samples, where):
    """a variant's values for every sample of the file, as int8 with -1 for missing calls"""
    # fast path: every value is a single character: a digit 0..2, or . for missing
    if len(values) == 2 * num_samples - 1:
        chars = np.frombuffer(values, dtype=np.uint8)
        calls = chars[0::2]
        if (chars[1::2] == 9).all() and (((calls >= 48) & (calls <= 48 + MAX_COUNT)) | (calls == 46)).all():
            out = calls.astype(np.int8) - 48
            out[calls == 46] = -1
            return out
    tokens = values.split(b"\t")
    if len(tokens) != num_samples:
        raise ConversionError(f"{where}: {len(tokens)} values for {num_samples} samples")
    unique, inverse = np.unique(np.array(tokens), return_inverse=True)
    lookup = np.array([parse_token(token, where) for token in unique], dtype=np.int8)
    return lookup[inverse.ravel()]


class ColumnWriter:
    """writes variants' columns into a samples x variants int8 memory map, in batches"""

    def __init__(self, path, num_rows, num_cols, buffer_bytes):
        self.path, self.num_rows, self.num_cols = path, num_rows, num_cols
        self.out = np.memmap(path, dtype=np.int8, mode="w+", shape=(num_rows, num_cols))
        self.batch = max(1, min(num_cols, buffer_bytes // max(1, num_rows)))
        self.cols = np.empty(self.batch, dtype=np.int64)
        self.vals = np.empty((self.batch, num_rows), dtype=np.int8)
        self.size = 0

    def add(self, col, values):
        self.cols[self.size] = col
        self.vals[self.size] = values
        self.size += 1
        if self.size == self.batch:
            self.flush()

    def flush(self):
        if self.size == 0:
            return
        order = np.argsort(self.cols[: self.size], kind="stable")
        cols = self.cols[: self.size][order]
        block = self.vals[: self.size][order].T
        if cols[-1] - cols[0] == self.size - 1:  # contiguous (columns are never repeated)
            self.out[:, cols[0] : cols[-1] + 1] = block
        else:
            self.out[:, cols] = block
        self.size = 0

    def fill_missing(self, cols):
        for start in range(0, len(cols), self.batch):
            self.out[:, cols[start : start + self.batch]] = -1

    def close(self):
        self.flush()
        self.out.flush()
        del self.out


def convert_stream(path, variants, num_variants, psam_ids, kept, has_fid, out_path, args):
    """write one Tractor file's kept samples and the .pvar's variants to out_path"""
    stats = {"matched": 0, "extra": 0, "filled": 0, "missing_calls": 0, "samples": 0}
    seen = np.zeros(num_variants, dtype=bool)
    with open_binary(path) as f:
        header = f.readline().rstrip(b"\r\n").decode()
        names = header.split("\t")
        if names[: len(META_COLUMNS)] != META_COLUMNS:
            raise ConversionError(
                f"{path} must be tab-separated with a header starting {' '.join(META_COLUMNS)}; it starts {names[:5]}"
            )
        tractor_ids = names[len(META_COLUMNS) :]
        stats["samples"] = len(tractor_ids)
        columns = sample_columns(tractor_ids, psam_ids, kept, has_fid, args.id_format, path)
        writer = ColumnWriter(out_path, len(kept), num_variants, args.buffer_mb << 20)
        try:
            for number, line in enumerate(f, start=2):
                fields = line.rstrip(b"\r\n").split(b"\t", len(META_COLUMNS))
                if len(fields) <= len(META_COLUMNS):
                    if not line.strip():
                        continue
                    raise ConversionError(f"{path}, line {number}: too few columns")
                vid = fields[2]
                variant = variants.get(vid)
                if variant is None:
                    stats["extra"] += 1
                    continue
                col, pos, ref, alt = variant
                where = f"{path}, line {number} (variant {vid.decode()})"
                if (fields[1], fields[3], fields[4]) != (pos, ref, alt):
                    found = b" ".join([fields[1], fields[3], fields[4]]).decode()
                    raise ConversionError(
                        f"{where}: POS REF ALT are {found}, but {b' '.join([pos, ref, alt]).decode()} in the .pvar"
                    )
                if seen[col]:
                    raise ConversionError(f"{where}: the variant appears more than once")
                seen[col] = True
                values = parse_values(fields[len(META_COLUMNS)], len(tractor_ids), where)[columns]
                stats["missing_calls"] += int((values < 0).sum())
                writer.add(col, values)
                stats["matched"] += 1
            absent = np.flatnonzero(~seen)
            if len(absent):
                if not args.fill_missing_variants:
                    order = sorted(variants, key=lambda v: variants[v][0])
                    raise ConversionError(
                        f"{len(absent)} of the {num_variants} .pvar variants are not in {path}: "
                        f"{first_few(order[i].decode() for i in absent)} (--fill-missing-variants fills them "
                        "with missing calls)"
                    )
                writer.flush()
                writer.fill_missing(absent)
                stats["filled"] = len(absent)
                stats["missing_calls"] += len(absent) * len(kept)
        finally:
            writer.close()
    return stats


def check_block(paths, num_rows, num_cols, anc1_hapcount_path, buffer_bytes):
    """value consistency of a block's three streams (and anc1.hapcount): number of violations"""
    if num_rows == 0 or num_cols == 0:
        return {}
    maps = [np.memmap(path, dtype=np.int8, mode="r", shape=(num_rows, num_cols)) for path in paths]
    check = np.memmap(anc1_hapcount_path, dtype=np.int8, mode="r", shape=(num_rows, num_cols)) if anc1_hapcount_path else None
    rows = max(1, buffer_bytes // (4 * num_cols))
    bad = {"anc0.dosage > anc0.hapcount": 0, "anc1.dosage > 2 - anc0.hapcount": 0, "anc1.hapcount != 2 - anc0.hapcount": 0}
    for start in range(0, num_rows, rows):
        hap0, dos0, dos1 = (m[start : start + rows].astype(np.int16) for m in maps)
        called = (hap0 >= 0) & (dos0 >= 0)
        bad["anc0.dosage > anc0.hapcount"] += int((called & (dos0 > hap0)).sum())
        called = (hap0 >= 0) & (dos1 >= 0)
        bad["anc1.dosage > 2 - anc0.hapcount"] += int((called & (dos1 > MAX_COUNT - hap0)).sum())
        if check is not None:
            hap1 = check[start : start + rows].astype(np.int16)
            called = (hap0 >= 0) & (hap1 >= 0)
            bad["anc1.hapcount != 2 - anc0.hapcount"] += int((called & (hap1 != MAX_COUNT - hap0)).sum())
    del maps, check
    return {name: count for name, count in bad.items() if count}


def snp_ids_offsets(path, sizes):
    """byte offset in snp_ids.txt of each block's first ID (the end of the file for blocks past it)"""
    offsets = []
    with open(path, "rb") as f:
        for size in sizes:
            offsets.append(f.tell())
            for _ in range(size):
                if not f.readline():
                    break
    return offsets


def read_snp_ids(path, offset, count):
    """count IDs of snp_ids.txt from a byte offset; '' for lines past its end"""
    with open(path, "rb") as f:
        f.seek(offset)
        return [f.readline().rstrip(b"\r\n").decode() for _ in range(count)]


def convert_chromosome(block, size, args, keep, snp_ids_offset):
    chromosome = block + 1
    geno = args.geno_prefix % chromosome
    psam_ids, has_fid = read_psam(f"{geno}.psam")
    kept = kept_samples(psam_ids, keep, f"{geno}.psam", args.sample_keep)
    variants, order = read_pvar(f"{geno}.pvar")
    if len(order) != size:
        raise ConversionError(f"{geno}.pvar has {len(order)} variants, but chrom_sizes.txt says {size} for chromosome {chromosome}")
    if snp_ids_offset is not None:
        expected = read_snp_ids(args.snp_ids, snp_ids_offset, size)
        for i, (vid, listed) in enumerate(zip(order, expected)):
            if vid.decode() != listed:
                raise ConversionError(
                    f"variant {i + 1} of {geno}.pvar is {vid.decode()}, but snp_ids.txt lists {listed!r} there; "
                    "regenerate snp_ids.txt (scripts/createSnpInfoFiles.py) from the same .pvar files"
                )

    outputs = [os.path.join(args.out_dir, f"{stream}.{block}.bin") for stream in STREAMS]
    partials = [f"{path}.partial" for path in outputs]
    check_partial = os.path.join(args.out_dir, f"{CHECK_STREAM}.{block}.bin.partial") if args.anc1_hapcount else None
    streams = STREAMS + ([CHECK_STREAM] if args.anc1_hapcount else [])
    results = {}
    try:
        for stream, partial in zip(streams, partials + [check_partial]):
            start = time.time()
            if size == 0:  # nothing to convert; sfgwas expects empty files
                open(partial, "wb").close()
                results[stream] = None
                continue
            path = find_tractor_file(args.tractor_prefix % chromosome, stream)
            results[stream] = convert_stream(path, variants, size, psam_ids, kept, has_fid, partial, args)
            results[stream]["seconds"] = time.time() - start
        violations = check_block(partials, len(kept), size, check_partial, args.buffer_mb << 20)
        if violations:
            raise ConversionError(
                f"chromosome {chromosome}: the streams are inconsistent ("
                + ", ".join(f"{name}: {count} calls" for name, count in violations.items())
                + "); check that the anc0/anc1 and hapcount/dosage files are not swapped"
            )
        for partial, path in zip(partials, outputs):
            if os.path.getsize(partial) != len(kept) * size:
                raise ConversionError(f"{partial} has {os.path.getsize(partial)} bytes, expected {len(kept) * size}")
            os.replace(partial, path)
    finally:
        for partial in partials + [check_partial]:
            if partial and os.path.exists(partial):
                os.remove(partial)
    return len(kept), results


def convert_task(task):
    """one chromosome in a worker process; errors come back as messages, not exceptions"""
    block, size, args, keep, snp_ids_offset = task
    try:
        kept, results = convert_chromosome(block, size, args, keep, snp_ids_offset)
    except (ConversionError, OSError) as e:
        return block, size, None, None, str(e)
    return block, size, kept, results, None


def remove_partials(out_dir, num_blocks):
    for block in range(num_blocks):
        for stream in STREAMS + [CHECK_STREAM]:
            path = os.path.join(out_dir, f"{stream}.{block}.bin.partial")
            if os.path.exists(path):
                os.remove(path)


def summarize(block, size, num_kept, results):
    line = f"chromosome {block + 1} (block {block}): {size} variants x {num_kept} samples"
    if size == 0:
        return line + "; empty files"
    first = results[STREAMS[0]]
    details = [f"{first['samples']} samples in the Tractor files"]
    if first["extra"]:
        details.append(f"{first['extra']} Tractor variants not in the .pvar skipped")
    if first["filled"]:
        details.append(f"{first['filled']} .pvar variants absent from the Tractor files filled as missing")
    details.append(
        "missing calls "
        + ", ".join(f"{stream} {result['missing_calls']}" for stream, result in results.items() if stream in STREAMS)
    )
    seconds = sum(result["seconds"] for result in results.values())
    return f"{line}; " + "; ".join(details) + f" ({seconds:.1f}s)"


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tractor-prefix", required=True, help="Tractor output prefix with %%d for the chromosome")
    parser.add_argument("--geno-prefix", required=True, help="PGEN prefix with %%d for the chromosome (the .pvar and .psam are read)")
    parser.add_argument("--data-path", help="sfkit data directory with chrom_sizes.txt, sample_keep.txt and snp_ids.txt")
    parser.add_argument("--out-dir", help="output directory (default: <data-path>/tractor)")
    parser.add_argument("--chrom-sizes", help="default: <data-path>/chrom_sizes.txt")
    parser.add_argument("--sample-keep", help="default: <data-path>/sample_keep.txt")
    parser.add_argument("--snp-ids", help="checked against the .pvar files if it exists (default: <data-path>/snp_ids.txt)")
    parser.add_argument(
        "--id-format",
        choices=["auto", "iid", "fid_iid"],
        default="auto",
        help="how Tractor's sample IDs name the .psam samples: IID, FID_IID, or auto (IID if all match, else FID_IID)",
    )
    parser.add_argument("--fill-missing-variants", action="store_true", help="fill .pvar variants absent from the Tractor files with missing calls instead of failing")
    parser.add_argument("--anc1-hapcount", action="store_true", help="also read anc1.hapcount and check that it is 2 - anc0.hapcount")
    parser.add_argument("--buffer-mb", type=int, default=256, help="memory for batching writes and checks (default 256)")
    parser.add_argument(
        "--jobs", type=int, default=1, help="chromosomes to convert at once, in separate processes (default 1)"
    )
    args = parser.parse_args(argv)

    for name in ("tractor_prefix", "geno_prefix"):
        if getattr(args, name).count("%d") != 1:
            parser.error(f"--{name.replace('_', '-')} must contain one %d for the chromosome")
    defaults = {"chrom_sizes": "chrom_sizes.txt", "sample_keep": "sample_keep.txt", "snp_ids": "snp_ids.txt", "out_dir": "tractor"}
    for name, filename in defaults.items():
        if getattr(args, name) is None:
            if args.data_path is None:
                if name != "snp_ids":
                    parser.error(f"give --data-path or --{name.replace('_', '-')}")
                continue
            setattr(args, name, os.path.join(args.data_path, filename))
    if args.buffer_mb < 1:
        parser.error("--buffer-mb must be at least 1")
    if args.jobs < 1:
        parser.error("--jobs must be at least 1")
    return args


def main(argv=None):
    args = parse_args(argv)
    try:
        chrom_sizes = read_chrom_sizes(args.chrom_sizes)
        keep = read_keep(args.sample_keep)
        os.makedirs(args.out_dir, exist_ok=True)
        # so that no block of an earlier conversion survives a run that fails before it
        stale = [
            path
            for path in (os.path.join(args.out_dir, f"{stream}.{block}.bin") for block in range(len(chrom_sizes)) for stream in STREAMS)
            if os.path.exists(path)
        ]
        if stale:
            print(f"Replacing {len(stale)} existing files in {args.out_dir}")
            for path in stale:
                os.remove(path)
        if args.snp_ids and os.path.isfile(args.snp_ids):
            offsets = snp_ids_offsets(args.snp_ids, chrom_sizes)
        else:
            offsets = [None] * len(chrom_sizes)
            print("No snp_ids.txt to check the .pvar files against")
        num_kept = set()
        start = time.time()
        jobs = min(args.jobs, len(chrom_sizes))
        if jobs == 1:
            for block, size in enumerate(chrom_sizes):
                kept, results = convert_chromosome(block, size, args, keep, offsets[block])
                num_kept.add(kept)
                print(summarize(block, size, kept, results), flush=True)
        else:
            # largest chromosomes first, so that the last ones to start are short; each line is
            # printed when its chromosome is done
            tasks = sorted(
                ((block, size, args, keep, offsets[block]) for block, size in enumerate(chrom_sizes)),
                key=lambda task: -task[1],
            )
            pool = multiprocessing.Pool(jobs)
            try:
                for block, size, kept, results, error in pool.imap_unordered(convert_task, tasks):
                    if error is not None:
                        raise ConversionError(error)
                    num_kept.add(kept)
                    print(summarize(block, size, kept, results), flush=True)
                pool.close()
            finally:
                pool.terminate()  # after an error: stop the chromosomes still running
                pool.join()
                remove_partials(args.out_dir, len(chrom_sizes))
        if len(num_kept) > 1:
            raise ConversionError(f"sample_keep.txt keeps different numbers of samples on different chromosomes: {sorted(num_kept)}")
        # sfgwas reads exactly NUM_INDS x chromosome size bytes per file
        (num_inds,) = num_kept
        for block, size in enumerate(chrom_sizes):
            for stream in STREAMS:
                path = os.path.join(args.out_dir, f"{stream}.{block}.bin")
                if os.path.getsize(path) != num_inds * size:
                    raise ConversionError(f"{path} has {os.path.getsize(path)} bytes, expected {num_inds * size}")
    except (ConversionError, OSError) as e:
        sys.exit(f"ERROR: {e}")
    print(
        f"Wrote {len(STREAMS)} x {len(chrom_sizes)} files to {args.out_dir} in {time.time() - start:.1f}s: "
        f"{num_inds} samples (NUM_INDS) x {sum(chrom_sizes)} variants (num_snps); sizes verified"
    )


if __name__ == "__main__":
    main()
