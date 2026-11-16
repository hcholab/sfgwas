// Command gen_tractor_fixture generates a tiny synthetic, ancestry-partitioned GWAS
// dataset split across two parties, in the exact file formats sfgwas's "blocks" genotype
// format and cov/pheno loaders expect (see gwas/filestream.go, gwas/utilities.go). It's
// the Tractor analog of scripts/plinkBedToBinary.py's role for the standard pipeline:
// producing real input files for a live 3-process run, not just a plaintext oracle.
//
// Run from the repo root: go run ./scripts/gen_tractor_fixture -out tractor_fixture
//
// With default flags the output is the historical n=40, m=30, one-block fixture. The
// optional flags only add features on top of the same random draws: -nblocks splits the
// SNPs into contiguous blocks, -ymean/-yscale make the phenotypes uncentered, and
// -missing/-bad-inds/-bad-snps/-rare (which use a separate RNG stream, so the base data
// never changes) add missing calls (-1, jointly in all streams) and low-frequency SNPs
// for exercising QC and the count filter. geno.<b>.bin holds the total alt-allele dosage
// X = X_AMR + X_EUR, which is what QC/PCA read.
//
// -pgen-inputs also writes, per party, what a participant starts from on the "pgen"
// path (see writePgenInputs): one VCF of the genotypes X per block (block b is
// chromosome b+1), Tractor's extract_tracts.py output for the same samples and variants,
// and sample_keep.txt. Converting those with plink2 and scripts/convert_tractor_to_blocks.py
// must reproduce tractor_{a,amr,eur}.<b>.bin exactly.
package main

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	outDir := flag.String("out", "tractor_fixture", "output directory")
	n1 := flag.Int("n1", 20, "individuals in party 1")
	n2 := flag.Int("n2", 20, "individuals in party 2")
	m := flag.Int("m", 30, "number of SNPs")
	ncov := flag.Int("ncov", 2, "number of covariates (intercept added separately by the protocol)")
	npheno := flag.Int("npheno", 2, "number of phenotypes")
	seed := flag.Int64("seed", 20260902, "RNG seed")
	nblocks := flag.Int("nblocks", 1, "number of contiguous SNP blocks (geno/tractor files per block)")
	ymean := flag.Float64("ymean", 0, "phenotype offset: y = ymean + yscale*y0")
	yscale := flag.Float64("yscale", 1, "phenotype scale: y = ymean + yscale*y0")
	missing := flag.Float64("missing", 0, "fraction of genotype entries set to missing (-1 in every stream)")
	badInds := flag.Float64("bad-inds", 0, "fraction of individuals with an extra 30% missing calls (for sample QC)")
	badSnps := flag.Float64("bad-snps", 0, "fraction of SNPs with an extra 20% missing calls (for SNP missingness QC)")
	rare := flag.Float64("rare", 0, "fraction of SNPs whose allele frequencies are divided by 10 (for MAF QC / count filter)")
	pgenInputs := flag.Bool("pgen-inputs", false, "also write per-block VCFs, Tractor text files and sample_keep.txt (see writePgenInputs)")
	flag.Parse()

	if *nblocks < 1 || *nblocks > *m {
		panic("need 1 <= nblocks <= m")
	}

	rng := rand.New(rand.NewSource(*seed))
	// Extra features draw from their own stream so the base data stays identical.
	rngX := rand.New(rand.NewSource(*seed + 1))
	n := *n1 + *n2

	// Per-SNP ancestry/allele-frequency parameters.
	pAnc := make([]float64, *m)
	qAmr := make([]float64, *m)
	qEur := make([]float64, *m)
	for j := 0; j < *m; j++ {
		pAnc[j] = 0.3 + 0.4*rng.Float64()
		qAmr[j] = 0.2 + 0.6*rng.Float64()
		qEur[j] = 0.2 + 0.6*rng.Float64()
	}

	rareSnp := make([]bool, *m)
	badSnp := make([]bool, *m)
	for j := 0; j < *m; j++ {
		rareSnp[j] = rngX.Float64() < *rare
		badSnp[j] = rngX.Float64() < *badSnps
		if rareSnp[j] {
			qAmr[j] /= 10
			qEur[j] /= 10
		}
	}
	badInd := make([]bool, n)
	for i := range badInd {
		badInd[i] = rngX.Float64() < *badInds
	}

	A := make([][]int8, n)
	Xamr := make([][]int8, n)
	Xeur := make([][]int8, n)
	X := make([][]int8, n)
	for i := 0; i < n; i++ {
		A[i] = make([]int8, *m)
		Xamr[i] = make([]int8, *m)
		Xeur[i] = make([]int8, *m)
		X[i] = make([]int8, *m)
		for j := 0; j < *m; j++ {
			a := binomial(rng, 2, pAnc[j])
			xa := binomial(rng, a, qAmr[j])
			xe := binomial(rng, 2-a, qEur[j])
			A[i][j] = int8(a)
			Xamr[i][j] = int8(xa)
			Xeur[i][j] = int8(xe)
			X[i][j] = int8(xa + xe)
		}
	}

	// Missing calls, jointly in every stream (a missing genotype carries no ancestry or
	// dosage information). The phenotype below uses the zero-imputed dosages, the same
	// imputation the protocol and the oracles apply.
	nmiss := 0
	if *missing > 0 || *badInds > 0 || *badSnps > 0 {
		for i := 0; i < n; i++ {
			for j := 0; j < *m; j++ {
				rate := *missing
				if badInd[i] {
					rate += 0.3
				}
				if badSnp[j] {
					rate += 0.2
				}
				if rngX.Float64() < rate {
					A[i][j], Xamr[i][j], Xeur[i][j], X[i][j] = -1, -1, -1, -1
					nmiss++
				}
			}
		}
	}

	// Covariates: continuous, standard normal.
	Z := make([][]float64, n)
	for i := 0; i < n; i++ {
		Z[i] = make([]float64, *ncov)
		for c := 0; c < *ncov; c++ {
			Z[i][c] = rng.NormFloat64()
		}
	}

	// Phenotypes: covariate effects + a real genetic effect from SNP 0 (A, X_AMR, X_EUR)
	// so the comparison downstream is non-degenerate, matching
	// tests/unit_tests/tractor_projection_test.go's construction + noise.
	Y := make([][]float64, n)
	for i := range Y {
		Y[i] = make([]float64, *npheno)
	}
	for k := 0; k < *npheno; k++ {
		gamma := make([]float64, *ncov)
		for c := range gamma {
			gamma[c] = rng.NormFloat64() * 0.5
		}
		wA := rng.NormFloat64()*0.8 + 0.8
		wM := rng.NormFloat64()*0.8 + 0.8
		wE := rng.NormFloat64()*0.8 + 0.8
		for i := 0; i < n; i++ {
			v := 0.0
			for c := 0; c < *ncov; c++ {
				v += Z[i][c] * gamma[c]
			}
			v += wA*float64(max(A[i][0], 0)) + wM*float64(max(Xamr[i][0], 0)) + wE*float64(max(Xeur[i][0], 0))
			v += rng.NormFloat64() * 1.5
			Y[i][k] = v
		}
	}

	for i := range Y {
		for k := range Y[i] {
			Y[i][k] = *ymean + *yscale*Y[i][k]
		}
	}

	// Contiguous blocks, sizes as even as possible (the first m mod nblocks get one more).
	sizes := make([]int, *nblocks)
	for b := range sizes {
		sizes[b] = *m / *nblocks
		if b < *m%*nblocks {
			sizes[b]++
		}
	}

	writeParty(*outDir, "party1", 0, *n1, *m, sizes, A, Xamr, Xeur, X, Z, Y)
	writeParty(*outDir, "party2", *n1, *n2, *m, sizes, A, Xamr, Xeur, X, Z, Y)
	if *pgenInputs {
		// its own RNG stream, so the base data stays identical
		rngP := rand.New(rand.NewSource(*seed + 2))
		writePgenInputs(filepath.Join(*outDir, "party1"), false, 0, *n1, sizes, A, Xamr, Xeur, X, rngP)
		writePgenInputs(filepath.Join(*outDir, "party2"), true, *n1, *n2, sizes, A, Xamr, Xeur, X, rngP)
	}

	fmt.Printf("Wrote fixture to %s: n1=%d n2=%d m=%d ncov=%d npheno=%d blocks=%v missing=%d entries\n",
		*outDir, *n1, *n2, *m, *ncov, *npheno, sizes, nmiss)
}

func binomial(rng *rand.Rand, ntrials int, p float64) int {
	c := 0
	for i := 0; i < ntrials; i++ {
		if rng.Float64() < p {
			c++
		}
	}
	return c
}

func writeParty(outDir, party string, startRow, nrow, m int, sizes []int, A, Xamr, Xeur, X [][]int8, Z, Y [][]float64) {
	dir := filepath.Join(outDir, party)
	if err := os.MkdirAll(dir, 0755); err != nil {
		panic(err)
	}

	col := 0
	for b, size := range sizes {
		cols := func(M [][]int8) [][]int8 {
			out := make([][]int8, nrow)
			for i := range out {
				out[i] = M[startRow+i][col : col+size]
			}
			return out
		}
		writeGenoBin(filepath.Join(dir, fmt.Sprintf("geno.%d.bin", b)), cols(X))
		writeGenoBin(filepath.Join(dir, fmt.Sprintf("tractor_a.%d.bin", b)), cols(A))
		writeGenoBin(filepath.Join(dir, fmt.Sprintf("tractor_amr.%d.bin", b)), cols(Xamr))
		writeGenoBin(filepath.Join(dir, fmt.Sprintf("tractor_eur.%d.bin", b)), cols(Xeur))
		col += size
	}

	writeGenoCounts(filepath.Join(dir, "all.gcount.transpose.bin"), X[startRow:startRow+nrow], m)

	writeFloatMatrix(filepath.Join(dir, "cov.txt"), Z[startRow:startRow+nrow])
	writeFloatMatrix(filepath.Join(dir, "pheno.txt"), Y[startRow:startRow+nrow])

	f, err := os.Create(filepath.Join(dir, "snp_pos.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	for j := 0; j < m; j++ {
		fmt.Fprintf(w, "1\t%d\n", snpPosition(j))
	}
	w.Flush()
	f.Close()

	f, err = os.Create(filepath.Join(dir, "geno_block_sizes.txt"))
	if err != nil {
		panic(err)
	}
	for _, size := range sizes {
		fmt.Fprintf(f, "%d\n", size)
	}
	f.Close()
}

// writeGenoCounts writes this party's per-SNP genotype counts of X in the layout
// gwas.ReadGenoStatsFromFile reads (what scripts/computeGenoCounts.py builds from plink2
// --geno-counts): six little-endian uint32 vectors of length m -- hom-ref, het, hom-alt,
// two haploid counts (always 0 here), missing -- for QC with use_precomputed_geno_count.
func writeGenoCounts(path string, rows [][]int8, m int) {
	counts := make([][]uint32, 6)
	for s := range counts {
		counts[s] = make([]uint32, m)
	}
	for _, row := range rows {
		for j, v := range row {
			switch {
			case v < 0:
				counts[5][j]++
			default:
				counts[v][j]++ // 0, 1, 2
			}
		}
	}
	buf := make([]byte, 0, 6*4*m)
	for _, c := range counts {
		for _, v := range c {
			buf = binary.LittleEndian.AppendUint32(buf, v)
		}
	}
	if err := os.WriteFile(path, buf, 0644); err != nil {
		panic(err)
	}
}

func writeGenoBin(path string, rows [][]int8) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	buf := make([]byte, len(rows[0]))
	for _, row := range rows {
		for j, v := range row {
			buf[j] = byte(v)
		}
		if _, err := w.Write(buf); err != nil {
			panic(err)
		}
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
}

func writeFloatMatrix(path string, rows [][]float64) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, row := range rows {
		for j, v := range row {
			if j > 0 {
				w.WriteString("\t")
			}
			if math.IsNaN(v) {
				panic("unexpected NaN")
			}
			fmt.Fprintf(w, "%.10g", v)
		}
		w.WriteString("\n")
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
}

// writePgenInputs writes the inputs a participant has on the "pgen" path, for this party's
// rows [startRow, startRow+nrow) of the base data, into dir:
//
//   - vcf/chr<c>.vcf for each block b (chromosome c = b+1): the genotypes X as phased GT
//     (missing calls as .|.), with variant j at position 1,000,000 + 100*j, ID snp<j>
//     and alleles from snpAlleles; plink2 --vcf ... --make-pgen turns it into the main
//     genotypes.
//   - tractor_text/chr<c>.anc{0,1}.{hapcount,dosage}.txt: what Tractor's extract_tracts.py
//     writes (header CHROM POS ID REF ALT <samples>, one row per variant), with
//     anc0.hapcount = A, anc0.dosage = X_AMR, anc1.dosage = X_EUR, anc1.hapcount = 2 - A.
//     anc0.dosage is gzipped, and each stream writes missing calls its own way (".",
//     "NA", "-1"), as converters must cope with all of them.
//   - sample_keep.txt: this party's samples, for plink2 --keep.
//
// To exercise the converter's matching, the files also hold about 10% decoy samples that
// sample_keep.txt leaves out, interleaved in the VCF (so the kept samples keep their order
// in the .psam) and in a shuffled column order in the Tractor files, plus one variant per
// chromosome that is not in the VCF. With fidIID, the samples are named <FID>_<IID>
// (import with plink2 --id-delim _, keep by FID and IID; Tractor names them FID_IID);
// otherwise just by IID.
func writePgenInputs(dir string, fidIID bool, startRow, nrow int, sizes []int, A, Xamr, Xeur, X [][]int8, rng *rand.Rand) {
	for _, sub := range []string{"vcf", "tractor_text"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0755); err != nil {
			panic(err)
		}
	}

	type sample struct {
		name       string
		a, xa, xe  []int8 // per SNP of the whole dataset; decoys get their own draws
		keepFields string
	}
	m := len(A[0])
	name := func(kind string, i int) (string, string) {
		if fidIID {
			return fmt.Sprintf("f%s%d_%s%d", kind, i, kind, i), fmt.Sprintf("f%s%d\t%s%d", kind, i, kind, i)
		}
		return fmt.Sprintf("%s%d", kind, i), fmt.Sprintf("%s%d", kind, i)
	}

	numDecoys := max(1, nrow/10)
	decoy := func(d int) sample {
		s := sample{a: make([]int8, m), xa: make([]int8, m), xe: make([]int8, m)}
		s.name, _ = name("d", d)
		for j := 0; j < m; j++ {
			a := binomial(rng, 2, 0.5)
			s.a[j], s.xa[j], s.xe[j] = int8(a), int8(binomial(rng, a, 0.5)), int8(binomial(rng, 2-a, 0.5))
		}
		return s
	}

	// VCF order: the real samples in order, with the decoys inserted at random places
	var vcfSamples []sample
	decoys := 0
	for i := 0; i < nrow; {
		if decoys < numDecoys && rng.Intn(nrow+numDecoys) < numDecoys {
			vcfSamples = append(vcfSamples, decoy(decoys))
			decoys++
			continue
		}
		r := startRow + i
		s := sample{a: A[r], xa: Xamr[r], xe: Xeur[r]}
		s.name, s.keepFields = name("s", i)
		vcfSamples = append(vcfSamples, s)
		i++
	}
	for ; decoys < numDecoys; decoys++ { // any left go at the end
		vcfSamples = append(vcfSamples, decoy(decoys))
	}

	keep := make([]string, 0, nrow)
	for _, s := range vcfSamples {
		if s.keepFields != "" {
			keep = append(keep, s.keepFields+"\n")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "sample_keep.txt"), []byte(strings.Join(keep, "")), 0644); err != nil {
		panic(err)
	}

	tractorOrder := rng.Perm(len(vcfSamples))
	streams := []struct {
		name    string
		missing string
		gz      bool
		value   func(s sample, j int) int8
	}{
		{"anc0.hapcount", ".", false, func(s sample, j int) int8 { return s.a[j] }},
		{"anc0.dosage", "NA", true, func(s sample, j int) int8 { return s.xa[j] }},
		{"anc1.dosage", "-1", false, func(s sample, j int) int8 { return s.xe[j] }},
		{"anc1.hapcount", ".", false, func(s sample, j int) int8 {
			if s.a[j] < 0 {
				return -1
			}
			return 2 - s.a[j]
		}},
	}

	col := 0
	for b, size := range sizes {
		chrom := b + 1
		extraAt := rng.Intn(size + 1) // the Tractor row of a variant missing from the VCF

		var vcf strings.Builder
		vcf.WriteString("##fileformat=VCFv4.2\n")
		fmt.Fprintf(&vcf, "##contig=<ID=%d>\n", chrom)
		vcf.WriteString("##FORMAT=<ID=GT,Number=1,Type=String,Description=\"Genotype\">\n")
		vcf.WriteString("#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT")
		for _, s := range vcfSamples {
			vcf.WriteString("\t" + s.name)
		}
		vcf.WriteString("\n")
		for j := col; j < col+size; j++ {
			ref, alt := snpAlleles(j)
			fmt.Fprintf(&vcf, "%d\t%d\tsnp%d\t%s\t%s\t.\tPASS\t.\tGT", chrom, snpPosition(j), j, ref, alt)
			for _, s := range vcfSamples {
				x := s.xa[j] + s.xe[j]
				switch {
				case s.a[j] < 0:
					vcf.WriteString("\t.|.")
				case x == 0:
					vcf.WriteString("\t0|0")
				case x == 1:
					vcf.WriteString("\t0|1")
				default:
					vcf.WriteString("\t1|1")
				}
			}
			vcf.WriteString("\n")
		}
		if err := os.WriteFile(filepath.Join(dir, "vcf", fmt.Sprintf("chr%d.vcf", chrom)), []byte(vcf.String()), 0644); err != nil {
			panic(err)
		}

		for _, st := range streams {
			path := filepath.Join(dir, "tractor_text", fmt.Sprintf("chr%d.%s.txt", chrom, st.name))
			if st.gz {
				path += ".gz"
			}
			f, err := os.Create(path)
			if err != nil {
				panic(err)
			}
			var w io.Writer = f
			var gz *gzip.Writer
			if st.gz {
				gz = gzip.NewWriter(f)
				w = gz
			}
			bw := bufio.NewWriter(w)
			bw.WriteString("CHROM\tPOS\tID\tREF\tALT")
			for _, k := range tractorOrder {
				bw.WriteString("\t" + vcfSamples[k].name)
			}
			bw.WriteString("\n")
			for i := 0; i <= size; i++ {
				if i == extraAt {
					fmt.Fprintf(bw, "%d\t%d\textra%d\tA\tT", chrom, snpPosition(col)+50, chrom)
					for range tractorOrder {
						bw.WriteString("\t1")
					}
					bw.WriteString("\n")
				}
				if i == size {
					break
				}
				j := col + i
				ref, alt := snpAlleles(j)
				fmt.Fprintf(bw, "%d\t%d\tsnp%d\t%s\t%s", chrom, snpPosition(j), j, ref, alt)
				for _, k := range tractorOrder {
					if v := st.value(vcfSamples[k], j); v < 0 {
						bw.WriteString("\t" + st.missing)
					} else {
						fmt.Fprintf(bw, "\t%d", v)
					}
				}
				bw.WriteString("\n")
			}
			if err := bw.Flush(); err != nil {
				panic(err)
			}
			if gz != nil {
				if err := gz.Close(); err != nil {
					panic(err)
				}
			}
			if err := f.Close(); err != nil {
				panic(err)
			}
		}
		col += size
	}
}

// snpPosition is the position of SNP j (0-based over all blocks), as in snp_pos.txt.
func snpPosition(j int) int { return 1_000_000 + 100*j }

// snpAlleles gives SNP j a REF/ALT pair from a fixed cycle, so allele checks have teeth.
func snpAlleles(j int) (string, string) {
	pairs := [][2]string{{"A", "G"}, {"C", "T"}, {"G", "A"}, {"T", "C"}, {"A", "C"}}
	p := pairs[j%len(pairs)]
	return p[0], p[1]
}
