"""
Tests of `scripts/tractor_prep.py scale` (needs numpy and pandas):

    python3 -m unittest discover -s tests/scripts -v

The subcommand writes the scaled pheno.txt/cov.txt for the runbook's Block D, and the scaled
tables for test runs. These tests cover the column defaults, the row order, the output format,
the range check and the failure modes.
"""

import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts", "tractor_prep.py")

# A table as the table subcommand writes it. cov3 is constant in this party.
TABLE = """IID\tpheno1\tpheno2\tcov1\tcov2\tcov3
s1\t122.0\t4.636198448394496\t36\t1296\t1
s2\t43.0\t4.700480365792417\t53\t2809\t1
s3\t200.4\t4.532599493153256\t71\t5041\t1
s4\t130.0\t5.560681631015528\t29\t841\t1
"""
SCALES = "column\tshift\tfactor\npheno1\t110\t2\npheno2\t4.7\t100\ncov1\t50\t0.05\n"


class ScaleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.write("table.tsv", TABLE)
        self.write("scales.tsv", SCALES)

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def write(self, name, text):
        with open(self.path(name), "w") as f:
            f.write(text)

    def read(self, name):
        with open(self.path(name)) as f:
            return f.read()

    def run_scale(self, *extra, table="table.tsv", scales="scales.tsv"):
        args = [sys.executable, "-I", SCRIPT, "scale", "--table", self.path(table), "--scales", self.path(scales)]
        args += [self.path(x) if x.endswith((".txt", ".tsv", ".ids")) else x for x in extra]
        return subprocess.run(args, capture_output=True, text=True)

    def test_pheno_cov_files(self):
        self.write("keep.txt", "s3\ns1\ns2\n")
        r = self.run_scale("--samples", "keep.txt", "--pheno-out", "pheno.txt", "--cov-out", "cov.txt")
        self.assertEqual(r.returncode, 0, r.stderr)
        # Rows follow --samples; every pheno*/cov* column is written, the constant cov3 included.
        self.assertEqual(self.read("pheno.txt"), "180.8\t-16.74005068\n24\t-6.380155161\n-134\t0.04803657924\n")
        self.assertEqual(self.read("cov.txt"), "1.05\t5041\t1\n-0.7\t1296\t1\n0.15\t2809\t1\n")
        self.assertIn("pheno1 scaled", r.stdout)
        self.assertIn("cov2   as is", r.stdout)
        self.assertRegex(r.stdout, r"cov3 .*CHECK: constant in this party")
        self.assertRegex(r.stdout, r"cov2 .*CHECK: 99th percentile of \|x\| above 10")
        self.assertRegex(r.stdout, r"pheno1 .*OK")
        self.assertRegex(r.stdout, r"pheno2 .*CHECK: SD below 10")

    def test_table_and_groups(self):
        self.write("a.ids", "s2\ns1\n")
        self.write("b.ids", "s4\n")
        self.write("one.tsv", "column\tshift\tfactor\npheno2\t4.7\t100\n")
        r = self.run_scale("--phenocol", "pheno2", "--covarcollist", "cov1", "--samples", "a.ids", "b.ids",
                           "--out", "scaled.tsv", scales="one.tsv")
        self.assertEqual(r.returncode, 0, r.stderr)
        # Only the selected samples, in --samples order; unlisted columns keep their text.
        self.assertEqual(self.read("scaled.tsv"),
                         "IID\tpheno1\tpheno2\tcov1\tcov2\tcov3\n"
                         "s2\t43.0\t0.04803657924\t53\t2809\t1\n"
                         "s1\t122.0\t-6.380155161\t36\t1296\t1\n"
                         "s4\t130.0\t86.0681631\t29\t841\t1\n")
        self.assertIn("range check, " + self.path("a.ids") + " (2 samples):", r.stdout)
        self.assertIn("range check, " + self.path("b.ids") + " (1 samples):", r.stdout)

    def test_failures(self):
        self.write("na.tsv", TABLE.replace("43.0", "NA"))
        self.write("unknown.tsv", SCALES + "cov9\t0\t1\n")
        self.write("zero.tsv", "column\tshift\tfactor\npheno1\t0\t0\n")
        self.write("spaces.tsv", "column shift factor\npheno1 0 1\n")
        self.write("missing.ids", "s1\nx9\n")
        self.write("twice.ids", "s1\ns1\n")
        cases = [
            (dict(table="na.tsv"), ["--pheno-out", "p.txt", "--cov-out", "c.txt"], r"missing or non-numeric .*'pheno1': 1"),
            (dict(scales="unknown.tsv"), ["--out", "o.tsv"], r"not among the phenotypes and covariates: \['cov9'\]"),
            (dict(scales="zero.tsv"), ["--out", "o.tsv"], r"a factor of 0"),
            (dict(scales="spaces.tsv"), ["--out", "o.tsv"], r"needs a tab-separated header"),
            ({}, ["--samples", "missing.ids", "--out", "o.tsv"], r"1 sample\(s\) are not in"),
            ({}, ["--samples", "twice.ids", "--out", "o.tsv"], r"more than once in --samples"),
            ({}, ["--pheno-out", "p.txt"], r"--pheno-out and --cov-out together"),
            ({}, ["--out", "table.tsv"], r"is also an input"),
        ]
        for kw, extra, message in cases:
            with self.subTest(message=message):
                r = self.run_scale(*extra, **kw)
                self.assertEqual(r.returncode, 1)
                self.assertRegex(r.stderr, message)
        # A missing value in a sample left out is fine.
        self.write("ok.ids", "s1\ns3\n")
        r = self.run_scale("--samples", "ok.ids", "--pheno-out", "p.txt", "--cov-out", "c.txt", table="na.tsv")
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
