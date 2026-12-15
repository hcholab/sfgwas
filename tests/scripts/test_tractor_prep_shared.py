"""
Tests of `scripts/tractor_prep.py` table --qpc, shared-vcf and pilot (need numpy, pandas and
bcftools; the PGEN check also needs plink2 and is skipped without it):

    python3 -m unittest discover -s tests/scripts -v

These are the pieces of the runbook's one-way SNP list flow: the PCs of the common-variant run
appended to the covariates, every party's VCF of exactly the shared SNPs in one canonical order
(with all-missing placeholders where a party lacks a SNP), and the public pilot slice.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts", "tractor_prep.py")

HEADER = (
    "##fileformat=VCFv4.2\n##contig=<ID=chr22>\n"
    '##FORMAT=<ID=GT,Number=1,Type=String,Description="Genotype">\n'
    "#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tS1\tS2\tS3\n"
)
# A filtered VCF as tractor_extract_regions.sh -i -k writes it. Position 200 was a C -> T,A record,
# split by bcftools norm in ALT order, so C:T comes before C:A.
RECORDS = [
    ("100", "A", "G", "0|1", "1|1", "0|0"),
    ("200", "C", "T", "0|0", "0|1", "0|0"),
    ("200", "C", "A", "1|0", "0|0", "0|0"),
    ("300", "G", "A", "0|1", "0|0", "1|0"),  # no MSP window covers it: not in the Tractor files
    ("400", "T", "C", "0|0", "1|0", "0|0"),  # not shared
]
TRACTOR_IDS = ["chr22:100:A:G", "chr22:200:C:T", "chr22:200:C:A", "chr22:400:T:C"]
SHARED = ["chr1:100:A:G", "chr22:500:A:T", "chr22:300:G:A", "chr22:200:C:T", "chr22:100:A:G", "chr22:200:C:A"]


def vcf_text(records):
    return HEADER + "".join(
        f"chr22\t{pos}\tchr22:{pos}:{ref}:{alt}\t{ref}\t{alt}\t.\t.\t.\tGT\t{a}\t{b}\t{c}\n"
        for pos, ref, alt, a, b, c in records)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def write(self, name, text):
        with open(self.path(name), "w") as f:
            f.write(text)

    def read(self, name):
        with open(self.path(name)) as f:
            return f.read()

    def run_prep(self, *args):
        args = [self.path(x) if x.endswith((".txt", ".tsv", ".psam", ".gz")) or x.startswith("r001") else x
                for x in args]
        return subprocess.run([sys.executable, "-I", SCRIPT] + args, capture_output=True, text=True)


class TableQpcTest(Base):
    def test_pcs_appended(self):
        self.write("a.psam", "#IID\tSEX\na1\t1\na2\t2\na3\t1\na4\t2\n")
        self.write("keep.txt", "a1\na2\na4\n")
        self.write("pheno.txt", "1.5\n2.5\n3.5\n")
        self.write("cov.txt", "40\t1\n50\t0\n60\t1\n")
        # sfgwas's SaveMatrixToFile: one row per PC, one column per sample
        self.write("qpc.txt", "1.000000e-02,-2.000000e-02,3.000000e-02\n4.000000e-03,5.000000e-03,-6.000000e-03\n")
        r = self.run_prep("table", "--psam", "a.psam", "--keep", "keep.txt", "--pheno", "pheno.txt",
                          "--cov", "cov.txt", "--qpc", "qpc.txt", "--out", "t.tsv")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read("t.tsv"),
                         "IID\tpheno1\tcov1\tcov2\tcov3\tcov4\n"
                         "a1\t1.5\t40\t1\t1.000000e-02\t4.000000e-03\n"
                         "a2\t2.5\t50\t0\t-2.000000e-02\t5.000000e-03\n"
                         "a4\t3.5\t60\t1\t3.000000e-02\t-6.000000e-03\n")
        self.assertIn("cov3..cov4 are the 2 PCs from --qpc, after cov.txt's 2 columns", r.stdout)
        self.assertEqual(self.read("t.tsv.cols.sh"), "PHENOS=pheno1\nCOVS=cov1,cov2,cov3,cov4\n")

    def test_two_groups_and_errors(self):
        self.write("a.psam", "#IID\na1\na2\n")
        self.write("b.psam", "#IID\nb1\n")
        self.write("pa.txt", "1\n2\n")
        self.write("pb.txt", "3\n")
        self.write("ca.txt", "5\n6\n")
        self.write("cb.txt", "7\n")
        self.write("qa.txt", "0.1,0.2\n")
        self.write("qb.txt", "0.3\n")
        base = ["table", "--psam", "a.psam", "b.psam", "--pheno", "pa.txt", "pb.txt", "--cov", "ca.txt", "cb.txt",
                "--out", "t.tsv"]
        r = self.run_prep(*base, "--qpc", "qa.txt", "qb.txt")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read("t.tsv"), "IID\tpheno1\tcov1\tcov2\na1\t1\t5\t0.1\na2\t2\t6\t0.2\nb1\t3\t7\t0.3\n")
        # The common-variant run dropped a sample: its columns can't be matched.
        self.write("short.txt", "0.1\n")
        self.write("twopc.txt", "0.3\n0.4\n")
        self.write("nan.txt", "0.1,nan\n")
        cases = [
            (["--qpc", "short.txt", "qb.txt"], r"short.txt has 1 values per row \(PC\), but group 1 has 2 samples"),
            (["--qpc", "qa.txt", "twopc.txt"], r"twopc.txt has 2 PCs, an earlier --qpc 1"),
            (["--qpc", "qa.txt"], r"give one --qpc per --pheno"),
            (["--qpc", "nan.txt", "qb.txt"], r"nan.txt has a non-finite value"),
        ]
        for extra, message in cases:
            with self.subTest(message=message):
                r = self.run_prep(*base, *extra)
                self.assertEqual(r.returncode, 1)
                self.assertRegex(r.stderr, message)


@unittest.skipUnless(shutil.which("bcftools"), "needs bcftools")
class SharedVcfTest(Base):
    def setUp(self):
        super().setUp()
        self.write("r001.vcf", vcf_text(RECORDS))
        rows = [r for r in RECORDS if f"chr22:{r[0]}:{r[1]}:{r[2]}" in TRACTOR_IDS]
        self.write("r001.anc0.hapcount.txt", "CHROM\tPOS\tID\tREF\tALT\tS1\tS2\tS3\n" + "".join(
            f"chr22\t{p}\tchr22:{p}:{ref}:{alt}\t{ref}\t{alt}\t2\t1\t0\n" for p, ref, alt, *_ in rows))
        self.write("shared.txt", "\n".join(SHARED) + "\n")

    def records(self, path):
        out = subprocess.run(["bcftools", "query", "-f", "%ID[\t%GT]\n", path], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def shared_vcf(self, *extra):
        return self.run_prep("shared-vcf", "--vcf", "r001.vcf", "--tractor-prefix", "r001", "--shared",
                             "shared.txt", "--out", "out.vcf.gz", *extra)

    def test_placeholders(self):
        r = self.shared_vcf("--placeholders")
        self.assertEqual(r.returncode, 0, r.stderr)
        # Exactly the shared chr22 SNPs, by position, REF and ALT; genotypes kept; the two SNPs without a
        # Tractor row (one of them in the VCF) all-missing.
        self.assertEqual(self.records(self.path("out.vcf.gz")),
                         "chr22:100:A:G\t0|1\t1|1\t0|0\n"
                         "chr22:200:C:A\t1|0\t0|0\t0|0\n"
                         "chr22:200:C:T\t0|0\t0|1\t0|0\n"
                         "chr22:300:G:A\t./.\t./.\t./.\n"
                         "chr22:500:A:T\t./.\t./.\t./.\n")
        self.assertEqual(self.read("out.placeholders.txt"), "chr22:300:G:A\nchr22:500:A:T\n")
        self.assertIn("chr22: 5 shared SNPs", r.stdout)
        self.assertIn("2 of them all-missing placeholders", r.stdout)

    def test_no_placeholders(self):
        self.write("shared.txt", "chr22:200:C:T\nchr22:100:A:G\nchr22:200:C:A\nchr22:400:T:C\n")
        r = self.shared_vcf()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([l.split("\t")[0] for l in self.records(self.path("out.vcf.gz")).splitlines()],
                         ["chr22:100:A:G", "chr22:200:C:A", "chr22:200:C:T", "chr22:400:T:C"])
        self.assertFalse(os.path.exists(self.path("out.placeholders.txt")))
        self.assertIn("chr22: 4 shared SNPs", r.stdout)
        self.assertNotIn("placeholder", r.stdout)

    def test_errors(self):
        r = self.shared_vcf()
        self.assertEqual(r.returncode, 1)
        self.assertRegex(r.stderr, r"chr22: 2 of the 5 shared SNPs are not in .*intersection of every party's Tractor IDs")
        self.assertFalse(os.path.exists(self.path("out.vcf.gz")))
        # A Tractor variant missing from the VCF.
        self.write("r001.vcf", vcf_text([x for x in RECORDS if x[0] != "100"]))
        r = self.shared_vcf("--placeholders")
        self.assertEqual(r.returncode, 1)
        self.assertRegex(r.stderr, r"the VCF gave 2 records for the 3 shared SNPs")
        self.assertFalse(os.path.exists(self.path("out.vcf.gz")))
        self.assertFalse(os.path.exists(self.path("out.vcf.gz.part")))
        self.write("shared.txt", "chr22:100:A:G\nchr22-100-A-G\n")
        r = self.shared_vcf()
        self.assertEqual(r.returncode, 1)
        self.assertRegex(r.stderr, r"1 line\(s\) are not CHROM:POS:REF:ALT")
        self.write("shared.txt", "chr1:100:A:G\n")
        r = self.shared_vcf()
        self.assertRegex(r.stderr, r"lists no IDs on chr22")
        self.write("out.vcf.gz", "")
        self.assertRegex(self.shared_vcf().stderr, r"already exists")

    @unittest.skipUnless(shutil.which("plink2"), "needs plink2")
    def test_pgen_marks_placeholders_missing(self):
        # What the runbook's placeholder check reads: plink2's MISSING_CT is the sample count exactly
        # for the placeholders, so the pooled missingness filter can remove them.
        r = self.shared_vcf("--placeholders")
        self.assertEqual(r.returncode, 0, r.stderr)
        p = subprocess.run(["plink2", "--vcf", self.path("out.vcf.gz"), "--make-pgen", "--out", self.path("g")],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)
        p = subprocess.run(["plink2", "--pfile", self.path("g"), "--geno-counts", "--out", self.path("g")],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)
        lines = [l.split("\t") for l in self.read("g.gcount").splitlines()]
        col = {name: i for i, name in enumerate(lines[0])}
        missing = {l[col["ID"]]: int(l[col["MISSING_CT"]]) for l in lines[1:]}
        self.assertEqual(missing, {"chr22:100:A:G": 0, "chr22:200:C:A": 0, "chr22:200:C:T": 0,
                                   "chr22:300:G:A": 3, "chr22:500:A:T": 3})
        pvar = [l.split("\t")[2] for l in self.read("g.pvar").splitlines() if not l.startswith("#")]
        self.assertEqual(pvar, list(missing))


class PilotTest(Base):
    def list_text(self, chroms):
        lines = []
        for c in chroms:
            # 7 SNPs (listed out of order), an indel and a multiallelic split at one position
            for pos in (700, 100, 300, 500, 200, 600, 400):
                lines.append(f"chr{c}:{pos * c}:A:G")
            lines.append(f"chr{c}:{350 * c}:AT:A")
            lines.append(f"chr{c}:{400 * c}:A:C")
        return "\n".join(lines + ["chrX:100:A:G"]) + "\n"

    def test_middle_slice(self):
        self.write("cv.txt", self.list_text(range(1, 23)))
        r = self.run_prep("pilot", "--list", "cv.txt", "--per-chrom", "3", "--out", "pilot.txt",
                          "--ranges-out", "ranges.tsv")
        self.assertEqual(r.returncode, 0, r.stderr)
        ids = self.read("pilot.txt").split()
        # 8 SNPs per chromosome, in position/REF/ALT order: the middle 3 are indexes 3-5.
        self.assertEqual(ids[:6], ["chr1:400:A:C", "chr1:400:A:G", "chr1:500:A:G",
                                   "chr2:800:A:C", "chr2:800:A:G", "chr2:1000:A:G"])
        self.assertEqual(len(ids), 66)
        ranges = self.read("ranges.tsv").splitlines()
        self.assertEqual(ranges[0], "chrom\tname\tstart\tend\tsnps")
        self.assertEqual(ranges[1], "1\tchr1\t400\t500\t3")
        self.assertEqual(ranges[22], "22\tchr22\t8800\t11000\t3")
        self.assertIn("left out: ['chrX']", r.stdout)

    def test_needs_every_chromosome(self):
        self.write("cv.txt", self.list_text([c for c in range(1, 23) if c != 13]))
        r = self.run_prep("pilot", "--list", "cv.txt", "--out", "pilot.txt", "--ranges-out", "ranges.tsv")
        self.assertEqual(r.returncode, 1)
        self.assertRegex(r.stderr, r"no IDs on chromosome\(s\) \[13\]")


if __name__ == "__main__":
    unittest.main()
