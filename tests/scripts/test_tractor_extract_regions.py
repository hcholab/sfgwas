"""
Tests of scripts/tractor_extract_regions.sh's variant filters, -k (ID list) in particular.
Needs bcftools on PATH; skipped without it.

    python3 -m unittest discover -s tests/scripts -v

extract_tracts.py comes from $TRACTOR_DIR, else from the repo's Tractor/ checkout, else a stub
that copies each variant's CHROM..ALT columns (enough to see which variants were kept).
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
    (700, "A", "C,T", "0|1 0|2 0|0 0|0"),  # multiallelic
    (800, "T", "G", "1|0 0|0 0|1 0|0"),
]
IDS = (
    "chr22:100:A:G\nchr22:100:A:G\nchr22:150:C:T\nchr22:200:A:G\nchr22:400:A:AT\n"
    "chr22:500:G:T\nchr22:600:C:G\r\nchr22:700:A:C\nchr22:800:T:G \nchr21:100:A:G\n\n"
    "chr22:900:C:T\n"
)
LISTED_ON_CHR22 = 9  # unique chr22 lines
KEPT_WITH_K = ["chr22:100:A:G", "chr22:150:C:T", "chr22:600:C:G", "chr22:800:T:G"]
KEPT_WITHOUT_K = ["chr22:100:A:G", "chr22:150:C:T", "chr22:150:C:A", "chr22:200:G:A",
                  "chr22:300:T:C", "chr22:600:C:G", "chr22:800:T:G"]

STUB = textwrap.dedent("""\
    import argparse, gzip, os
    p = argparse.ArgumentParser()
    p.add_argument("--vcf"); p.add_argument("--msp"); p.add_argument("--num-ancs", type=int)
    p.add_argument("--output-dir"); p.add_argument("--compress-output", action="store_true")
    a = p.parse_args()
    prefix = os.path.basename(a.vcf)[:-len(".vcf.gz")]
    with gzip.open(a.vcf, "rt") as f, gzip.open(os.path.join(a.output_dir, prefix + ".anc0.hapcount.txt.gz"), "wt") as o:
        for line in f:
            if not line.startswith("##"):
                o.write("\\t".join(line.lstrip("#").rstrip("\\n").split("\\t")[:5]) + "\\n")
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


@unittest.skipUnless(shutil.which("bcftools"), "bcftools not on PATH")
class ExtractRegionsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = cls.root = cls.tmp.name
        cls.tractor = tractor_dir(root)
        vcf = os.path.join(root, "in.vcf")
        with open(vcf, "w") as f:
            f.write("##fileformat=VCFv4.2\n##contig=<ID=chr22,length=1000>\n")
            f.write('##FORMAT=<ID=GT,Number=1,Type=String,Description="Genotype">\n')
            f.write("\t".join(["#CHROM", "POS", "ID", "REF", "ALT", "QUAL", "FILTER", "INFO", "FORMAT"] + SAMPLES) + "\n")
            for pos, ref, alt, gts in RECORDS:
                f.write("\t".join(["chr22", str(pos), ".", ref, alt, ".", "PASS", ".", "GT"] + gts.split()) + "\n")
        cls.vcf = vcf + ".gz"
        subprocess.run(["bcftools", "view", vcf, "-Oz", "-o", cls.vcf], check=True)
        subprocess.run(["bcftools", "index", "-t", cls.vcf], check=True)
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

    def run_script(self, out, *opts):
        args = ["bash", SCRIPT, "-v", self.vcf, "-m", self.msp, "-s", self.samples, "-t", self.tractor,
                "-o", out, "-w", "300", "-j", "2", *opts]
        return subprocess.run(args, capture_output=True, text=True, env={**os.environ, "PYTHON": "python3"})

    def kept(self, out):
        """Variant ID -> its hapcount row (sample columns included), over all windows."""
        rows = {}
        with open(os.path.join(out, "prefixes.txt")) as f:
            for prefix in f.read().splitlines():
                with gzip.open(prefix + ".anc0.hapcount.txt.gz", "rt") as g:
                    next(g)
                    for line in g:
                        fields = line.rstrip("\n").split("\t")
                        rows[fields[2]] = fields
        return rows

    def test_id_list(self):
        out = os.path.join(self.root, "out dir", "with k")  # a space: bcftools' ID=@ cannot take one
        os.makedirs(os.path.dirname(out))
        r = self.run_script(out, "-i", "-k", self.ids)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(self.kept(out)), sorted(KEPT_WITH_K))
        with open(os.path.join(out, "windows.txt")) as f:
            self.assertEqual([line.split()[2] for line in f], ["2", "1", "1", "0"])  # 950-999 is empty
        self.assertIn(f"4 of the {LISTED_ON_CHR22} listed IDs on chr22 kept", r.stdout)
        with open(os.path.join(out, "keep.ids")) as f:
            self.assertEqual(len(f.read().split()), LISTED_ON_CHR22)

        # the same rows, sample columns included, as a run without -k
        plain = os.path.join(self.root, "without k")
        r = self.run_script(plain, "-i")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        everything = self.kept(plain)
        self.assertEqual(sorted(everything), sorted(KEPT_WITHOUT_K))
        self.assertEqual(self.kept(out), {i: everything[i] for i in KEPT_WITH_K})
        self.assertNotIn("listed IDs", r.stdout)

    def test_maf_still_applies(self):
        out = os.path.join(self.root, "maf0")
        r = self.run_script(out, "-i", "-k", self.ids, "-q", "0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(self.kept(out)), sorted(KEPT_WITH_K + ["chr22:500:G:T"]))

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
