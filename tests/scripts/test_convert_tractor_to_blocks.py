"""
Tests of scripts/convert_tractor_to_blocks.py (numpy only):

    python3 -m unittest discover -s tests/scripts -v

scripts/run_tractor_scenarios.sh runs the converter end to end on plink2-made inputs
(scenarios k and l); these tests cover the matching rules and failure modes.
"""

import gzip
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

import numpy as np

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts", "convert_tractor_to_blocks.py")
spec = importlib.util.spec_from_file_location("convert_tractor_to_blocks", SCRIPT)
converter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(converter)

STREAMS = ["anc0.hapcount", "anc0.dosage", "anc1.dosage"]


class Dataset:
    """
    A party's data: chromosomes with given variant counts, samples in .psam order (some of
    them not kept), and Tractor files holding the kept samples in shuffled columns, the
    variants in shuffled rows plus one extra variant, and missing calls in several spellings.
    """

    def __init__(self, root, sizes=(3, 2), num_samples=6, drop=(1, 4), fid=True, keep_header=False, seed=1):
        self.root, self.sizes, self.fid = root, list(sizes), fid
        rng = np.random.default_rng(seed)
        self.samples = [(f"F{i}", f"I{i}") if fid else (f"I{i}", f"I{i}") for i in range(num_samples)]
        self.kept = [i for i in range(num_samples) if i not in drop]
        self.data = os.path.join(root, "data")
        os.makedirs(os.path.join(self.data, "geno"))
        os.makedirs(os.path.join(root, "tractor_text"))
        self.expected = {}  # (stream, block) -> kept samples x variants
        snp_ids = []
        for block, size in enumerate(self.sizes):
            c = block + 1
            ids = [f"rs{c}_{j}" for j in range(size)]
            snp_ids += ids
            alleles = [("A", "G"), ("C", "T"), ("G", "C")]
            self.variants = [(str(100 + 10 * j), ids[j], *alleles[j % 3]) for j in range(size)]
            with open(os.path.join(self.data, "geno", f"ch{c}.pvar"), "w") as f:
                f.write("##fileformat=PVARv1.0\n#CHROM\tPOS\tID\tREF\tALT\n")
                f.writelines(f"{c}\t{pos}\t{vid}\t{ref}\t{alt}\n" for pos, vid, ref, alt in self.variants)
            with open(os.path.join(self.data, "geno", f"ch{c}.psam"), "w") as f:
                f.write("#FID\tIID\tSEX\n" if fid else "#IID\tSEX\n")
                f.writelines(f"{fam}\t{iid}\tNA\n" if fid else f"{iid}\tNA\n" for fam, iid in self.samples)
            hap0 = rng.integers(0, 3, size=(num_samples, size))
            dos0 = rng.binomial(hap0, 0.5)
            dos1 = rng.binomial(2 - hap0, 0.5)
            missing = rng.random((num_samples, size)) < 0.15
            for stream, values in zip(STREAMS + ["anc1.hapcount"], [hap0, dos0, dos1, 2 - hap0]):
                values = np.where(missing, -1, values)
                self.expected[stream, block] = values[self.kept].astype(np.int8)
                self.write_tractor(c, stream, values, rng)
        with open(os.path.join(self.data, "chrom_sizes.txt"), "w") as f:
            f.writelines(f"{size}\n" for size in self.sizes)
        with open(os.path.join(self.data, "snp_ids.txt"), "w") as f:
            f.writelines(f"{vid}\n" for vid in snp_ids)
        with open(os.path.join(self.data, "sample_keep.txt"), "w") as f:
            if keep_header:
                f.write("#FID\tIID\n" if fid else "#IID\n")
            f.writelines(f"{self.samples[i][0]}\t{self.samples[i][1]}\n" if fid else f"{self.samples[i][1]}\n" for i in self.kept)

    def tractor_name(self, i):
        fam, iid = self.samples[i]
        return f"{fam}_{iid}" if self.fid else iid

    def write_tractor(self, c, stream, values, rng):
        columns = rng.permutation(len(self.samples))
        rows = list(rng.permutation(len(self.variants))) + ["extra"]
        missing = {"anc0.hapcount": ".", "anc0.dosage": "NA", "anc1.dosage": "-1", "anc1.hapcount": "-9"}[stream]
        lines = ["\t".join(["CHROM", "POS", "ID", "REF", "ALT"] + [self.tractor_name(i) for i in columns])]
        for row in rows:
            if row == "extra":
                lines.append("\t".join([str(c), "5", "not_in_pvar", "A", "T"] + ["1"] * len(columns)))
                continue
            pos, vid, ref, alt = self.variants[row]
            calls = [missing if values[i, row] < 0 else str(values[i, row]) for i in columns]
            if stream == "anc0.dosage":
                calls = [call if call == missing else f"{call}.0" for call in calls]  # floats are fine if whole
            lines.append("\t".join([str(c), pos, vid, ref, alt] + calls))
        path = os.path.join(self.root, "tractor_text", f"chr{c}.{stream}.txt")
        text = "\n".join(lines) + "\n"
        if stream == "anc0.dosage":
            with gzip.open(path + ".gz", "wt") as f:
                f.write(text)
        else:
            with open(path, "w") as f:
                f.write(text)

    def tractor_file(self, c, stream):
        path = os.path.join(self.root, "tractor_text", f"chr{c}.{stream}.txt")
        return path + ".gz" if stream == "anc0.dosage" else path

    def edit_tractor(self, c, stream, edit):
        path = self.tractor_file(c, stream)
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt") as f:
            lines = f.read().splitlines()
        with opener(path, "wt") as f:
            f.write("\n".join(edit(lines)) + "\n")

    def run(self, *extra):
        args = [
            sys.executable, "-I", SCRIPT,
            "--tractor-prefix", os.path.join(self.root, "tractor_text", "chr%d"),
            "--geno-prefix", os.path.join(self.data, "geno", "ch%d"),
            "--data-path", self.data,
            *extra,
        ]
        return subprocess.run(args, capture_output=True, text=True)

    def output(self, stream, block):
        path = os.path.join(self.data, "tractor", f"{stream}.{block}.bin")
        return np.fromfile(path, dtype=np.int8).reshape(len(self.kept), self.sizes[block])

    def outputs(self):
        directory = os.path.join(self.data, "tractor")
        return sorted(os.listdir(directory)) if os.path.isdir(directory) else []


class ConverterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def dataset(self, **kwargs):
        return Dataset(self.tmp.name, **kwargs)

    def assert_converted(self, dataset, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        for block in range(len(dataset.sizes)):
            for stream in STREAMS:
                np.testing.assert_array_equal(dataset.output(stream, block), dataset.expected[stream, block])
        self.assertEqual(len(dataset.outputs()), 3 * len(dataset.sizes))  # nothing else left behind

    def assert_fails(self, dataset, message, *extra):
        result = dataset.run(*extra)
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stderr, message)
        # never a complete set (blocks before the failing one may be done), nor temporary files
        outputs = dataset.outputs()
        self.assertLess(len(outputs), 3 * len(dataset.sizes))
        self.assertFalse([name for name in outputs if not name.endswith(".bin")])

    def test_fid_iid(self):
        # .psam with FIDs, a two-column keep file with a header, Tractor naming samples FID_IID
        dataset = self.dataset(keep_header=True)
        result = dataset.run("--anc1-hapcount")
        self.assert_converted(dataset, result)
        self.assertIn("4 samples (NUM_INDS) x 5 variants (num_snps)", result.stdout)
        self.assertIn("1 Tractor variants not in the .pvar skipped", result.stdout)

    def test_iid(self):
        dataset = self.dataset(fid=False, drop=(0, 5))
        self.assert_converted(dataset, dataset.run("--id-format", "iid", "--out-dir", os.path.join(dataset.data, "tractor")))

    def test_iid_without_fid_iid_names(self):
        # samples whose FID differs from the IID, but Tractor names them by IID alone
        dataset = self.dataset()

        def iid_names(lines):
            names = lines[0].split("\t")
            return ["\t".join(names[:5] + [name.split("_", 1)[1] for name in names[5:]])] + lines[1:]

        for c in (1, 2):
            for stream in STREAMS + ["anc1.hapcount"]:
                dataset.edit_tractor(c, stream, iid_names)
        self.assert_converted(dataset, dataset.run())
        self.assert_fails(dataset, "matching on FID_IID", "--id-format", "fid_iid")

    def test_missing_variant(self):
        dataset = self.dataset()
        for stream in STREAMS:
            dataset.edit_tractor(2, stream, lambda lines: [line for line in lines if "\trs2_1\t" not in line])
        self.assert_fails(dataset, r"1 of the 2 \.pvar variants are not in .*chr2\.anc0\.hapcount\.txt: rs2_1")
        result = dataset.run("--fill-missing-variants")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 .pvar variants absent from the Tractor files filled as missing", result.stdout)
        filled = dataset.output("anc0.dosage", 1)
        self.assertTrue((filled[:, 1] == -1).all())
        np.testing.assert_array_equal(filled[:, 0], dataset.expected["anc0.dosage", 1][:, 0])

    def test_allele_and_position_mismatch(self):
        dataset = self.dataset()
        dataset.edit_tractor(1, "anc0.dosage", lambda lines: [line.replace("\trs1_0\tA\tG", "\trs1_0\tG\tA") for line in lines])
        self.assert_fails(dataset, r"variant rs1_0\): POS REF ALT are 100 G A, but 100 A G in the \.pvar")
        dataset.edit_tractor(1, "anc0.dosage", lambda lines: [line.replace("\trs1_0\tG\tA", "\trs1_0\tA\tG") for line in lines])
        dataset.edit_tractor(1, "anc1.dosage", lambda lines: [line.replace("1\t110\trs1_1", "1\t111\trs1_1") for line in lines])
        self.assert_fails(dataset, r"variant rs1_1\): POS REF ALT are 111 C T")

    def test_duplicate_variant(self):
        dataset = self.dataset()
        dataset.edit_tractor(1, "anc0.hapcount", lambda lines: lines + [next(line for line in lines if "\trs1_2\t" in line)])
        self.assert_fails(dataset, "variant rs1_2.*appears more than once")

    def test_samples(self):
        dataset = self.dataset()
        dataset.edit_tractor(1, "anc0.hapcount", lambda lines: [lines[0].replace("F2_I2", "F2_I22")] + lines[1:])
        self.assert_fails(dataset, r"1 of the 4 samples to keep are not among the samples of .*chr1\.anc0\.hapcount\.txt.*F2_I2")

        dataset = Dataset(os.path.join(self.tmp.name, "b"))
        with open(os.path.join(dataset.data, "sample_keep.txt"), "a") as f:
            f.write("F9\tI9\n")
        self.assert_fails(dataset, r"1 samples in .*sample_keep\.txt are not in .*ch1\.psam: \('F9', 'I9'\)")
        with open(os.path.join(dataset.data, "sample_keep.txt"), "a") as f:
            f.write("F0\tI0\n")
        self.assert_fails(dataset, r"sample_keep\.txt lists samples more than once: \('F0', 'I0'\)")

    def test_inconsistent_streams(self):
        # anc0.dosage and anc0.hapcount swapped: the dosage exceeds the haplotype count somewhere
        dataset = self.dataset(sizes=(30,), num_samples=20, drop=())
        hapcount, dosage = dataset.tractor_file(1, "anc0.hapcount"), dataset.tractor_file(1, "anc0.dosage")
        with gzip.open(dosage, "rt") as f:
            dosage_text = f.read().replace(".0\t", "\t").replace(".0\n", "\n").replace("NA", ".")
        with open(hapcount) as f:
            hapcount_text = f.read()
        with open(hapcount, "w") as f:
            f.write(dosage_text)
        with gzip.open(dosage, "wt") as f:
            f.write(hapcount_text)
        self.assert_fails(dataset, r"anc0\.dosage > anc0\.hapcount: \d+ calls.*not swapped")

    def test_anc1_hapcount(self):
        dataset = self.dataset()
        dataset.edit_tractor(2, "anc1.hapcount", lambda lines: [lines[0]] + [line.replace("\t-9", "\t2") for line in lines[1:]])
        self.assert_converted(dataset, dataset.run())  # only checked when asked
        dataset.edit_tractor(2, "anc1.hapcount", lambda lines: [lines[0]] + [
            "\t".join(fields[:5] + ["1" if v == "2" else "2" if v == "1" else v for v in fields[5:]])
            for fields in (line.split("\t") for line in lines[1:])
        ])
        self.assert_fails(dataset, r"anc1\.hapcount != 2 - anc0\.hapcount", "--anc1-hapcount")

    def test_bad_values(self):
        dataset = self.dataset()
        dataset.edit_tractor(1, "anc1.dosage", lambda lines: lines[:1] + [line.rsplit("\t", 1)[0] + "\t3" for line in lines[1:]])
        self.assert_fails(dataset, "'3' is not a count from 0 to 2")
        dataset.edit_tractor(1, "anc1.dosage", lambda lines: lines[:1] + [line.rsplit("\t", 1)[0] + "\t0.5" for line in lines[1:]])
        self.assert_fails(dataset, "'0.5' is not a count")
        dataset.edit_tractor(1, "anc1.dosage", lambda lines: lines[:1] + [line + "\t1" for line in lines[1:]])
        self.assert_fails(dataset, "7 values for 6 samples")

    def test_layout_checks(self):
        dataset = self.dataset()
        with open(os.path.join(dataset.data, "snp_ids.txt"), "w") as f:
            f.write("rs1_0\nrs1_2\nrs1_1\nrs2_0\nrs2_1\n")
        self.assert_fails(dataset, r"variant 2 of .*ch1\.pvar is rs1_1, but snp_ids\.txt lists 'rs1_2' there")
        os.remove(os.path.join(dataset.data, "snp_ids.txt"))
        self.assert_converted(dataset, dataset.run())  # snp_ids.txt is optional

        dataset = Dataset(os.path.join(self.tmp.name, "b"))
        with open(os.path.join(dataset.data, "chrom_sizes.txt"), "w") as f:
            f.write("3\n3\n")
        self.assert_fails(dataset, r"ch2\.pvar has 2 variants, but chrom_sizes\.txt says 3 for chromosome 2")

        dataset = Dataset(os.path.join(self.tmp.name, "c"))
        with open(dataset.tractor_file(1, "anc0.hapcount") + ".gz", "wb") as f:
            f.write(b"")
        self.assert_fails(dataset, "both .*chr1.anc0.hapcount.txt and .*chr1.anc0.hapcount.txt.gz exist")
        os.remove(dataset.tractor_file(1, "anc0.hapcount") + ".gz")
        os.remove(dataset.tractor_file(2, "anc1.dosage"))
        self.assert_fails(dataset, r"could not find .*chr2\.anc1\.dosage\.txt\[\.gz\]")

    def test_failed_rerun_leaves_no_stale_block(self):
        dataset = self.dataset()
        self.assert_converted(dataset, dataset.run())
        dataset.edit_tractor(2, "anc1.dosage", lambda lines: lines[:1] + [line + "\t1" for line in lines[1:]])
        self.assert_fails(dataset, "7 values for 6 samples")
        self.assertEqual(dataset.outputs(), ["anc0.dosage.0.bin", "anc0.hapcount.0.bin", "anc1.dosage.0.bin"])

    def test_empty_chromosome(self):
        dataset = self.dataset(sizes=(2, 0, 3))
        result = dataset.run()
        self.assert_converted(dataset, result)
        self.assertEqual(os.path.getsize(os.path.join(dataset.data, "tractor", "anc1.dosage.1.bin")), 0)

    def test_arguments(self):
        dataset = self.dataset()
        result = subprocess.run(
            [sys.executable, "-I", SCRIPT, "--tractor-prefix", "x", "--geno-prefix", "y%d", "--data-path", dataset.data],
            capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--tractor-prefix must contain one %d", result.stderr)

    def test_column_writer_batches(self):
        # columns arriving out of order, in batches smaller than the matrix
        rng = np.random.default_rng(3)
        expected = rng.integers(-1, 3, size=(7, 50)).astype(np.int8)
        path = os.path.join(self.tmp.name, "out.bin")
        writer = converter.ColumnWriter(path, 7, 50, buffer_bytes=7 * 6)
        self.assertEqual(writer.batch, 6)
        order = list(range(20)) + list(rng.permutation(np.arange(20, 50)))
        for col in order[:-5]:
            writer.add(col, expected[:, col])
        writer.flush()
        writer.fill_missing(np.array(order[-5:]))
        writer.close()
        expected[:, order[-5:]] = -1
        np.testing.assert_array_equal(np.fromfile(path, dtype=np.int8).reshape(7, 50), expected)

    def test_parse_values(self):
        np.testing.assert_array_equal(converter.parse_values(b"0\t2\t.\t1", 4, "here"), [0, 2, -1, 1])
        np.testing.assert_array_equal(converter.parse_values(b"0\tNA\t-1\t2.0\tnan\t", 6, "here"), [0, -1, -1, 2, -1, -1])
        with self.assertRaisesRegex(converter.ConversionError, "here: 'x' is not a count"):
            converter.parse_values(b"0\tx", 2, "here")


if __name__ == "__main__":
    unittest.main()
