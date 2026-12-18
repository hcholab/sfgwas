"""
Tests of scripts/tractor_extract_regions.sh's variant filters, -k (ID list) in particular.
Needs bcftools on PATH; skipped without it.

    python3 -m unittest discover -s tests/scripts -v

extract_tracts.py comes from $TRACTOR_DIR, else from the repo's Tractor/ checkout, else a stub
that copies each variant's CHROM..ALT and genotype columns (enough to see which variants were
kept, and with which calls).
"""

import gzip
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
SCRIPT = os.path.join(REPO, "scripts", "tractor_extract_regions.sh")

SAMPLES = ["S1", "S2", "S3", "S4"]  # S4 is dropped by -s
# POS REF ALT, genotypes of S1..S4
RECORDS = [
    (100, "A", "G", "0|1 0|0 1|1 0|0"),
    (150, "C", "T", "0|1 0|0 0|0 0|0"),
    (150, "C", "A", "0|0 1|0 0|0 0|0"),  # same site as the C>T record, not listed
    (200, "G", "A", "0|1 0|1 0|0 0|0"),  # listed as A:G (swapped)
    (300, "T", "C", "1|1 0|0 0|0 0|0"),  # not listed
    (400, "A", "AT", "0|1 0|0 0|0 0|0"),  # indel
    (500, "G", "T", "0|0 0|0 0|0 1|1"),  # monomorphic in the kept samples
    (600, "C", "G", "0|0 0|1 0|0 0|0"),
    (650, "G", "A,T", "0|2 2|1 0|0 0|0"),  # multiallelic, the second ALT listed
    (700, "A", "C,T", "0|1 0|2 0|0 0|0"),  # multiallelic, the first ALT listed
    (800, "T", "G", "1|0 0|0 0|1 0|0"),
]
IDS = (
    "chr22:100:A:G\nchr22:100:A:G\nchr22:150:C:T\nchr22:200:A:G\nchr22:400:A:AT\n"
    "chr22:500:G:T\nchr22:600:C:G\r\nchr22:650:G:T\nchr22:700:A:C\nchr22:800:T:G \n"
    "chr21:100:A:G\n\nchr22:900:C:T\n"
)
LISTED_ON_CHR22 = 10  # unique chr22 lines
KEPT_WITH_K = ["chr22:100:A:G", "chr22:150:C:T", "chr22:600:C:G", "chr22:650:G:T",
               "chr22:700:A:C", "chr22:800:T:G"]
KEPT_WITHOUT_K = ["chr22:100:A:G", "chr22:150:C:T", "chr22:150:C:A", "chr22:200:G:A",
                  "chr22:300:T:C", "chr22:600:C:G", "chr22:800:T:G"]  # multiallelic records dropped

STUB = textwrap.dedent("""\
    import argparse, gzip, os
    p = argparse.ArgumentParser()
    p.add_argument("--vcf"); p.add_argument("--msp"); p.add_argument("--num-ancs", type=int)
    p.add_argument("--output-dir"); p.add_argument("--compress-output", action="store_true")
    a = p.parse_args()
    prefix = os.path.basename(a.vcf)[:-len(".vcf.gz")]
    with gzip.open(a.vcf, "rt") as f:
        rows = ["\\t".join(line.lstrip("#").rstrip("\\n").split("\\t")[:5] + line.rstrip("\\n").split("\\t")[9:]) + "\\n"
                for line in f if not line.startswith("##")]
    for stream in ("anc0.hapcount", "anc0.dosage", "anc1.dosage", "anc1.hapcount"):  # Tractor's four files
        with gzip.open(os.path.join(a.output_dir, f"{prefix}.{stream}.txt.gz"), "wt") as o:
            o.writelines(rows)
""")


def tractor_dir(root):
    for d in (os.environ.get("TRACTOR_DIR"), os.path.join(REPO, "Tractor")):
        if d and os.path.isfile(os.path.join(d, "scripts", "extract_tracts.py")):
            return d
    d = os.path.join(root, "stub")
    os.makedirs(os.path.join(d, "scripts"))
    with open(os.path.join(d, "scripts", "extract_tracts.py"), "w") as f:
        f.write(STUB)
    return d


def split_records(records):
    """Biallelic records, one per ALT allele: the other ALT alleles' calls become reference."""
    out = []
    for pos, ref, alt, gts in records:
        for j, allele in enumerate(alt.split(","), 1):
            calls = ["|".join("1" if c == str(j) else "0" for c in gt.split("|")) for gt in gts.split()]
            out.append((pos, ref, allele, " ".join(calls)))
    return out


def write_vcf(path, records):
    with open(path, "w") as f:
        f.write("##fileformat=VCFv4.2\n##contig=<ID=chr22,length=1000>\n")
        f.write('##FORMAT=<ID=GT,Number=1,Type=String,Description="Genotype">\n')
        f.write("\t".join(["#CHROM", "POS", "ID", "REF", "ALT", "QUAL", "FILTER", "INFO", "FORMAT"] + SAMPLES) + "\n")
        for pos, ref, alt, gts in records:
            f.write("\t".join(["chr22", str(pos), ".", ref, alt, ".", "PASS", ".", "GT"] + gts.split()) + "\n")
    subprocess.run(["bcftools", "view", path, "-Oz", "-o", path + ".gz"], check=True)
    subprocess.run(["bcftools", "index", "-t", path + ".gz"], check=True)
    return path + ".gz"


@unittest.skipUnless(shutil.which("bcftools"), "bcftools not on PATH")
class ExtractRegionsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = cls.root = cls.tmp.name
        cls.tractor = tractor_dir(root)
        cls.vcf = write_vcf(os.path.join(root, "in.vcf"), RECORDS)
        cls.msp = os.path.join(root, "chr22.msp.tsv")
        with open(cls.msp, "w") as f:
            f.write("#Subpopulation order/codes: AFR=0\tnonAFR=1\n")
            f.write("\t".join(["#chm", "spos", "epos", "sgpos", "egpos", "n snps",
                               "S1.0", "S1.1", "S2.0", "S2.1", "S3.0", "S3.1"]) + "\n")
            for start, end, calls in [(50, 350, "0 1 1 1 0 0"), (350, 650, "0 0 1 0 1 1"), (650, 1000, "1 1 0 1 0 0")]:
                f.write("\t".join(["chr22", str(start), str(end), "0", "1", "3"] + calls.split()) + "\n")
        cls.samples = cls.write("all.ids", "S1\nS2\nS3\n")
        cls.ids = cls.write("keep.txt", IDS)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def write(cls, name, text):
        path = os.path.join(cls.root, name)
        with open(path, "w", newline="") as f:
            f.write(text)
        return path

    def run_script(self, out, *opts, vcf=None):
        args = ["bash", SCRIPT, "-v", vcf or self.vcf, "-m", self.msp, "-s", self.samples, "-t", self.tractor,
                "-o", out, "-w", "300", "-j", "2", *opts]
        return subprocess.run(args, capture_output=True, text=True, env={**os.environ, "PYTHON": "python3"})

    def kept(self, out):
        """
        Variant ID -> its rows in the Tractor files (sample columns included), over all
        windows. The dosage files (real Tractor) depend on the genotypes, the hapcount file
        only on the ancestry calls; the stub's hapcount file holds the genotypes.
        """
        rows = {}
        with open(os.path.join(out, "prefixes.txt")) as f:
            for prefix in f.read().splitlines():
                for stream in ("anc0.hapcount", "anc0.dosage", "anc1.dosage"):
                    if stream != "anc0.hapcount" and not os.path.exists(f"{prefix}.{stream}.txt.gz"):
                        continue
                    with gzip.open(f"{prefix}.{stream}.txt.gz", "rt") as g:
                        next(g)
                        for line in g:
                            fields = line.rstrip("\n").split("\t")
                            self.assertNotIn((fields[2], stream), rows)
                            rows[fields[2], stream] = fields
        return {i: [rows[i, s] for s in sorted(s for j, s in rows if j == i)] for i, _ in rows}

    def test_id_list(self):
        out = os.path.join(self.root, "out dir", "with k")  # a space: bcftools' ID=@ cannot take one
        os.makedirs(os.path.dirname(out))
        r = self.run_script(out, "-i", "-k", self.ids)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(self.kept(out)), sorted(KEPT_WITH_K))
        with open(os.path.join(out, "windows.txt")) as f:
            self.assertEqual([line.split()[2] for line in f], ["2", "1", "3", "0"])
        # 950-999 lists nothing: its VCF has the header (and the kept samples) only
        listed = subprocess.run(["bcftools", "query", "-l", os.path.join(out, "vcf", "r004.vcf.gz")],
                                capture_output=True, text=True, check=True)
        self.assertEqual(listed.stdout.split(), ["S1", "S2", "S3"])
        self.assertIn(f"6 of the {LISTED_ON_CHR22} listed IDs on chr22 kept", r.stdout)
        with open(os.path.join(out, "keep.ids")) as f:
            self.assertEqual(len(f.read().split()), LISTED_ON_CHR22)

        # the same rows, sample columns included, as a run without -k on a VCF split beforehand
        split = os.path.join(self.root, "split")
        r = self.run_script(split, "-i", vcf=write_vcf(os.path.join(self.root, "split.vcf"), split_records(RECORDS)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        everything = self.kept(split)
        self.assertEqual(self.kept(out), {i: everything[i] for i in KEPT_WITH_K})

    def test_without_id_list(self):
        out = os.path.join(self.root, "without k")
        r = self.run_script(out, "-i")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(self.kept(out)), sorted(KEPT_WITHOUT_K))
        self.assertNotIn("listed IDs", r.stdout)

    def test_maf_still_applies(self):
        out = os.path.join(self.root, "maf0")
        r = self.run_script(out, "-i", "-k", self.ids, "-q", "0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(self.kept(out)), sorted(KEPT_WITH_K + ["chr22:500:G:T"]))

    def test_duplicate_ids(self):
        # A>G both as its own record and inside a multiallelic one: two chr22:100:A:G after splitting
        vcf = write_vcf(os.path.join(self.root, "dup.vcf"),
                        [(100, "A", "G", "0|1 0|0 1|1 0|0"), (100, "A", "G,T", "0|1 0|2 0|0 0|0")])
        out = os.path.join(self.root, "dup")
        r = self.run_script(out, "-i", "-k", self.write("dup.txt", "chr22:100:A:G\n"), vcf=vcf)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("1 IDs occur more than once", r.stderr)
        self.assertIn("some windows FAILED", r.stdout)

    def test_errors(self):
        cases = [
            (["-k", self.ids], "-k needs -i"),
            (["-i", "-k", self.write("noprefix.txt", "22:100:A:G\n")], "has no IDs on chr22"),
            (["-i", "-k", self.write("rsid.txt", "chr22:100:A:G\nrs123\n")], "line 2: rs123 is not CHROM:POS:REF:ALT"),
            (["-i", "-k", self.write("header.txt", "ID\nchr22:100:A:G\n")], "line 1: ID is not"),
            (["-i", "-k", self.write("pvar.txt", "chr22\t100\tchr22:100:A:G\tA\tG\n")], "line 1:"),
            (["-i", "-k", os.path.join(self.root, "absent.txt")], "missing"),
        ]
        for n, (opts, message) in enumerate(cases):
            with self.subTest(message=message):
                out = os.path.join(self.root, f"err{n}")
                r = self.run_script(out, *opts)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(message, r.stdout)
                self.assertFalse(os.path.exists(out))

    def test_help(self):
        r = subprocess.run(["bash", SCRIPT, "-h"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("-k  keep only variants", r.stdout)
        self.assertTrue(r.stdout.rstrip().endswith("(default python3)."), r.stdout[-200:])


if __name__ == "__main__":
    unittest.main()
