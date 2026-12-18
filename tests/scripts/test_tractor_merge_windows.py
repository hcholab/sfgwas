"""
Tests of scripts/tractor_merge_windows.sh: tract extraction in windows, joined, must give the same
Tractor rows and VCF records as one window over the whole range. Needs bcftools on PATH.

    python3 -m unittest discover -s tests/scripts -v
"""

import glob
import gzip
import os
import shutil
import subprocess
import tempfile
import unittest

from test_tractor_extract_regions import REPO, SCRIPT, tractor_dir, write_vcf

MERGE = os.path.join(REPO, "scripts", "tractor_merge_windows.sh")
STREAMS = ("anc0.hapcount", "anc0.dosage", "anc1.dosage", "anc1.hapcount")
SAMPLES = ["S1", "S2", "S3", "S4"]
# POS REF ALT, genotypes of S1..S4. With -w 100 from 50: windows 50-149, 150-249, ...
RECORDS = [
    (60, "A", "G", "0|1 0|0 1|1 0|0"),
    (149, "C", "T", "0|1 1|0 0|0 0|0"),   # a window's last base
    (150, "G", "A", "1|1 0|1 0|0 0|0"),   # the next window's first base
    (248, "ACGT", "A,GCGT", "0|1 2|0 0|2 0|0"),  # starts in 150-249, its REF reaches into 250-349
    (248, "A", "C", "0|0 0|1 1|0 0|0"),
    (252, "C", "T", "0|1 0|0 1|0 0|0"),
    (420, "T", "C,G", "0|1 0|2 1|2 0|0"),  # multiallelic, both ALTs listed
    (610, "G", "A", "0|1 0|0 0|0 0|0"),   # in a window with nothing else
    (820, "C", "A", "1|0 0|0 0|1 0|0"),
]
IDS = ["chr22:60:A:G", "chr22:149:C:T", "chr22:150:G:A", "chr22:248:A:G", "chr22:248:A:C",
       "chr22:252:C:T", "chr22:420:T:C", "chr22:420:T:G", "chr22:610:G:A", "chr22:820:C:A"]


def gunzip(path):
    with gzip.open(path, "rt") as f:
        return f.read()


def vcf_records(path):
    return subprocess.run(["bcftools", "view", "-H", path], capture_output=True, text=True, check=True).stdout


@unittest.skipUnless(shutil.which("bcftools"), "bcftools not on PATH")
class MergeWindowsTest(unittest.TestCase):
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
            for start, end, calls in [(50, 300, "0 1 1 1 0 0"), (300, 700, "0 0 1 0 1 1"), (700, 1000, "1 1 0 1 0 0")]:
                f.write("\t".join(["chr22", str(start), str(end), "0", "1", "3"] + calls.split()) + "\n")
        cls.samples = os.path.join(root, "all.ids")
        with open(cls.samples, "w") as f:
            f.write("S1\nS2\nS3\n")
        cls.ids = os.path.join(root, "ids.txt")
        with open(cls.ids, "w") as f:
            f.write("\n".join(IDS) + "\n")
        # the reference: one window over the whole range
        cls.one = cls.extract("one", 1000000000)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def extract(cls, name, window, jobs=3):
        """Block B's layout: windows into <name>/win, joined into <name>/r001 and <name>/vcf/r001.vcf.gz."""
        d = os.path.join(cls.root, name)
        os.makedirs(d)
        r = subprocess.run(["bash", SCRIPT, "-v", cls.vcf, "-m", cls.msp, "-s", cls.samples, "-t", cls.tractor,
                            "-o", os.path.join(d, "win"), "-q", "0", "-w", str(window), "-j", str(jobs),
                            "-i", "-k", cls.ids], capture_output=True, text=True, env={**os.environ, "PYTHON": "python3"})
        assert r.returncode == 0, r.stdout + r.stderr
        r = subprocess.run(["bash", MERGE, os.path.join(d, "win"), d], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        cls.last_merge_output = r.stdout
        return d

    def tractor_ids(self, d):
        return [line.split("\t")[2] for line in gunzip(os.path.join(d, "r001.anc0.hapcount.txt.gz")).splitlines()[1:]]

    def test_windows_give_the_one_window_result(self):
        many = self.extract("many", 100)
        self.assertIn("windows with SNPs merged", self.last_merge_output)
        with open(os.path.join(many, "win", "windows.txt")) as f:
            self.assertGreater(len(f.read().splitlines()), 5)
        for s in STREAMS:
            with self.subTest(stream=s):
                self.assertEqual(gunzip(os.path.join(many, f"r001.{s}.txt.gz")),
                                 gunzip(os.path.join(self.one, f"r001.{s}.txt.gz")))
        self.assertEqual(vcf_records(os.path.join(many, "vcf", "r001.vcf.gz")),
                         vcf_records(os.path.join(self.one, "vcf", "r001.vcf.gz")))
        ids = self.tractor_ids(many)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("chr22:149:C:T", ids)
        self.assertIn("chr22:150:G:A", ids)
        # the windows' data files are gone, their logs and lists stay
        self.assertEqual(glob.glob(os.path.join(many, "win", "r*.txt.gz")), [])
        self.assertEqual(glob.glob(os.path.join(many, "win", "vcf", "*.vcf.gz")), [])
        self.assertTrue(os.listdir(os.path.join(many, "win", "logs")))
        self.assertTrue(os.path.isfile(os.path.join(many, "win", "windows.txt")))

    def test_one_window_is_moved(self):
        d = os.path.join(self.root, "moved")
        r = subprocess.run(["bash", SCRIPT, "-v", self.vcf, "-m", self.msp, "-s", self.samples, "-t", self.tractor,
                            "-o", os.path.join(d, "win"), "-q", "0", "-w", "1000000000", "-j", "1", "-i", "-k", self.ids],
                           capture_output=True, text=True, env={**os.environ, "PYTHON": "python3"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(os.path.join(d, "win", "r001.anc0.dosage.txt.gz"), "rb") as f:
            before = f.read()
        r = subprocess.run(["bash", MERGE, os.path.join(d, "win"), d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("1 window: moved", r.stdout)
        with open(os.path.join(d, "r001.anc0.dosage.txt.gz"), "rb") as f:
            self.assertEqual(f.read(), before)

    def windows_copy(self, name):
        """A fresh unmerged windowed run, to be tampered with."""
        d = os.path.join(self.root, name)
        r = subprocess.run(["bash", SCRIPT, "-v", self.vcf, "-m", self.msp, "-s", self.samples, "-t", self.tractor,
                            "-o", os.path.join(d, "win"), "-q", "0", "-w", "100", "-j", "3", "-i", "-k", self.ids],
                           capture_output=True, text=True, env={**os.environ, "PYTHON": "python3"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(os.path.join(d, "win", "prefixes.txt")) as f:
            return d, f.read().split()

    def merge_fails(self, d, message):
        r = subprocess.run(["bash", MERGE, os.path.join(d, "win"), d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(message, r.stdout)
        self.assertEqual(glob.glob(os.path.join(d, "r001.*")), [])
        self.assertFalse(os.path.exists(os.path.join(d, "vcf", "r001.vcf.gz")))

    def rewrite(self, path, edit):
        text = gunzip(path)
        with gzip.open(path, "wt") as f:
            f.write(edit(text))

    def test_duplicate_across_windows_fails(self):
        d, prefixes = self.windows_copy("dup")
        # the first window's last row again at the start of the second window, in all four files
        for s in STREAMS:
            last = gunzip(f"{prefixes[0]}.{s}.txt.gz").splitlines()[-1]
            self.rewrite(f"{prefixes[1]}.{s}.txt.gz", lambda t: t.replace("\n", "\n" + last + "\n", 1))
        self.merge_fails(d, "IDs in more than one window")

    def test_header_mismatch_fails(self):
        d, prefixes = self.windows_copy("hdr")
        self.rewrite(f"{prefixes[1]}.anc1.dosage.txt.gz", lambda t: t.replace("S3", "S9", 1))
        self.merge_fails(d, "header differs")

    def test_stream_mismatch_fails(self):
        d, prefixes = self.windows_copy("rows")
        self.rewrite(f"{prefixes[1]}.anc1.dosage.txt.gz", lambda t: "\n".join(t.splitlines()[:-1]) + "\n")
        self.merge_fails(d, "r001.anc1.dosage.txt.gz: its IDs differ from the windows'")

    def test_existing_output_refused(self):
        d, _ = self.windows_copy("exists")
        os.makedirs(os.path.join(d, "vcf"), exist_ok=True)
        open(os.path.join(d, "vcf", "r001.vcf.gz"), "w").close()
        r = subprocess.run(["bash", MERGE, os.path.join(d, "win"), d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("already exists", r.stdout)


if __name__ == "__main__":
    unittest.main()
