package gwas

import (
	"fmt"
	"math"
	"runtime"
	"time"

	mpc_core "github.com/hhcho/mpc-core"
	"github.com/ldsec/lattigo/v2/ckks"
	"go.dedis.ch/onet/v3/log"

	"github.com/hcholab/sfgwas/crypto"
	"github.com/hcholab/sfgwas/mpc"

	"gonum.org/v1/gonum/mat"
)

// Stream order used throughout: 0 = A (local ancestry), 1 = X_AMR, 2 = X_EUR.
const tractorNumStreams = 3

// tractorCtBoostBits: S and YtQ enter CKKS at scale Δ·2^16 (mpc.SSToCMatBoosted).
// The projection terms multiply two ciphertexts, and in the intercept direction both
// are large for an uncentered phenotype (YtQ_0 ≈ √n·mean(y)); at the default scale the
// ~1e-5 absolute CKKS noise on B then dominated the error of b (measured: |Δbeta|/SE
// up to 4e-3 at n = 10^4, mean(y) = 170).
const tractorCtBoostBits = 16

// tractorPairs lists the six entries of the 3x3 Gram matrix S in the order
// s11, s22, s33, s12, s13, s23, as (stream, stream) pairs.
var tractorPairs = [6][2]int{{0, 0}, {1, 1}, {2, 2}, {0, 1}, {0, 2}, {1, 2}}

// tractorLocalBlock is one party's local (unaggregated) sums over one genotype block's
// kept SNPs, from a single pass over the three ancestry streams.
type tractorLocalBlock struct {
	nsnp  int
	ZtX   [tractorNumStreams][][]float64 // ncov-by-nsnp: Zᵀ·X (unscaled)
	YtX   [tractorNumStreams][][]float64 // npheno-by-nsnp: Yᵀ·X
	sum   [tractorNumStreams][]float64   // Σ x (dosage sums, for the count filter)
	gram  [6][]float64                   // Σ x·y for the pairs in tractorPairs
	nrows int
}

// tractorFusedPass streams the three ancestry files of one block in lockstep, once, and
// returns every local sum the protocol needs: Zᵀ·X and Yᵀ·X for each stream (matIn is
// [Zt; Yt], ncov+npheno rows by local samples) and the per-SNP dosage sums and raw Gram
// entries. Missing calls (negative entries) are imputed as 0 in all of them.
//
// Rows are read in chunks; each chunk is multiplied tile by tile (columns) in parallel
// with gonum, and the elementwise sums are accumulated in the same tiles.
func tractorFusedPass(matIn *mat.Dense, ncov int, streams [tractorNumStreams]*GenoFileStream, nproc int) *tractorLocalBlock {
	nrow, ncol := int(streams[0].NumRowsToKeep()), int(streams[0].NumColsToKeep())
	for x := 1; x < tractorNumStreams; x++ {
		if int(streams[x].NumRowsToKeep()) != nrow || int(streams[x].NumColsToKeep()) != ncol {
			log.Fatalf("Tractor: ancestry streams disagree on dimensions: %dx%d vs %dx%d",
				nrow, ncol, streams[x].NumRowsToKeep(), streams[x].NumColsToKeep())
		}
	}
	s, samples := matIn.Dims()
	if samples != nrow {
		log.Fatalf("Tractor: %d samples in phenotype/covariate matrix, %d in the ancestry streams", samples, nrow)
	}
	if nproc <= 0 {
		nproc = runtime.GOMAXPROCS(0)
	}

	out := &tractorLocalBlock{nsnp: ncol, nrows: nrow}
	proj := [tractorNumStreams][][]float64{}
	for x := 0; x < tractorNumStreams; x++ {
		proj[x] = make([][]float64, s)
		for i := range proj[x] {
			proj[x][i] = make([]float64, ncol)
		}
		out.sum[x] = make([]float64, ncol)
	}
	for p := range out.gram {
		out.gram[p] = make([]float64, ncol)
	}

	for x := range streams {
		streams[x].Reset()
	}

	// Chunk height: keep the three int8 row buffers around 32 MB.
	chunk := 32 << 20 / (tractorNumStreams * Max(ncol, 1))
	chunk = Max(16, Min(2048, chunk))
	const tile = 256
	numTiles := (ncol + tile - 1) / tile

	rows := [tractorNumStreams][][]int8{}
	for r0 := 0; r0 < nrow; r0 += chunk {
		r1 := Min(r0+chunk, nrow)
		for x := range streams {
			rows[x] = rows[x][:0]
			for i := r0; i < r1; i++ {
				row := streams[x].NextRow()
				if row == nil {
					log.Fatalf("Tractor: ancestry stream %d ended after %d of %d rows", x, i, nrow)
				}
				for j, v := range row {
					if v < 0 {
						row[j] = 0
					}
				}
				rows[x] = append(rows[x], row)
			}
		}
		nr := r1 - r0
		inChunk := matIn.Slice(0, s, r0, r1)

		parallelBlocks(numTiles, nproc, func(t0, t1 int) {
			for t := t0; t < t1; t++ {
				c0, c1 := t*tile, Min((t+1)*tile, ncol)
				w := c1 - c0
				var X [tractorNumStreams]*mat.Dense
				for x := 0; x < tractorNumStreams; x++ {
					X[x] = mat.NewDense(nr, w, nil)
					for i := 0; i < nr; i++ {
						dst := X[x].RawRowView(i)
						for j, v := range rows[x][i][c0:c1] {
							dst[j] = float64(v)
						}
					}
					var prod mat.Dense
					prod.Mul(inChunk, X[x])
					for i := 0; i < s; i++ {
						src, dst := prod.RawRowView(i), proj[x][i][c0:c1]
						for j := range dst {
							dst[j] += src[j]
						}
					}
				}
				for i := 0; i < nr; i++ {
					a, m, e := X[0].RawRowView(i), X[1].RawRowView(i), X[2].RawRowView(i)
					for j := 0; j < w; j++ {
						col := c0 + j
						out.sum[0][col] += a[j]
						out.sum[1][col] += m[j]
						out.sum[2][col] += e[j]
						out.gram[0][col] += a[j] * a[j]
						out.gram[1][col] += m[j] * m[j]
						out.gram[2][col] += e[j] * e[j]
						out.gram[3][col] += a[j] * m[j]
						out.gram[4][col] += a[j] * e[j]
						out.gram[5][col] += m[j] * e[j]
					}
				}
			}
		})
	}

	for x := 0; x < tractorNumStreams; x++ {
		out.ZtX[x] = proj[x][:ncov]
		out.YtX[x] = proj[x][ncov:]
	}
	return out
}

// tractorProjectionTerms computes, in CKKS, the covariate-projection terms that are
// subtracted from the raw sums, for one block. B holds the three streams' projections
// B_x = QᵀX side by side (row c = covariate c; ciphertexts [x·numCtx, (x+1)·numCtx) are
// stream x). Output rows: 0..5 are Σ_c B_x[c]⊙B_y[c] for the pairs in tractorPairs;
// row 6 + x·npheno + k is YtQ_k·B_x.
//
// Each output is a sum of same-scale products rescaled once, so nothing here mixes
// scales; the subtraction from the raw sums happens later, in the secret-shared domain.
func tractorProjectionTerms(cryptoParams *crypto.CryptoParams, B, YtQ crypto.CipherMatrix, numCtx, numThreads int) crypto.CipherMatrix {
	ncov := len(B)
	npheno := len(YtQ)

	for c := range B {
		for t := range B[c] {
			crypto.MustSameScale("Tractor: B = QᵀX ciphertexts", B[0][0], B[c][t])
		}
	}

	out := make(crypto.CipherMatrix, len(tractorPairs)+tractorNumStreams*npheno)
	for i := range tractorPairs {
		out[i] = make(crypto.CipherVector, numCtx)
	}

	var failure firstError
	parallelBlocks(len(tractorPairs)*numCtx, Max(1, numThreads), func(start, end int) {
		failure.record(cryptoParams.WithEvaluator(func(eval ckks.Evaluator) error {
			for job := start; job < end; job++ {
				pi, t := job/numCtx, job%numCtx
				x, y := tractorPairs[pi][0], tractorPairs[pi][1]
				var acc *ckks.Ciphertext
				for c := 0; c < ncov; c++ {
					prod := eval.MulRelinNew(B[c][x*numCtx+t], B[c][y*numCtx+t])
					if acc == nil {
						acc = prod
					} else {
						eval.Add(acc, prod, acc)
					}
				}
				if err := eval.Rescale(acc, cryptoParams.Params.Scale(), acc); err != nil {
					return err
				}
				out[pi][t] = acc
			}
			return nil
		}))
	})
	if err := failure.get(); err != nil {
		log.Fatalf("Tractor: projection Gram terms: %v", err)
	}

	R := CMultMatRowTimesRow(cryptoParams, YtQ, B, numThreads) // npheno-by-(3·numCtx)
	for x := 0; x < tractorNumStreams; x++ {
		for k := 0; k < npheno; k++ {
			out[len(tractorPairs)+x*npheno+k] = R[k][x*numCtx : (x+1)*numCtx]
		}
	}
	return out
}

// tractorShares turns this party's raw local values into its additive share of their
// sum over parties: the values themselves on data parties, zeros on party 0. Such shares
// must never be revealed directly (that would disclose each party's local value); they
// only feed masked operations (Beaver products, truncation).
func tractorShares(rtype mpc_core.RElem, pid int, vals []float64, n, fracBits int) mpc_core.RVec {
	out := mpc_core.InitRVec(rtype.Zero(), n)
	if pid > 0 {
		if len(vals) != n {
			log.Fatalf("Tractor: %d local values, expected %d", len(vals), n)
		}
		for i, v := range vals {
			out[i] = rtype.FromFloat64(v, fracBits)
		}
	}
	return out
}

// concatRVec concatenates vectors; splitRVec undoes it for equal-length pieces.
func concatRVec(vs ...mpc_core.RVec) mpc_core.RVec {
	n := 0
	for _, v := range vs {
		n += len(v)
	}
	out := make(mpc_core.RVec, 0, n)
	for _, v := range vs {
		out = append(out, v...)
	}
	return out
}

func splitRVec(v mpc_core.RVec, pieces, length int) []mpc_core.RVec {
	if len(v) != pieces*length {
		log.Fatalf("Tractor: cannot split %d entries into %d pieces of %d", len(v), pieces, length)
	}
	out := make([]mpc_core.RVec, pieces)
	for i := range out {
		out[i] = v[i*length : (i+1)*length]
	}
	return out
}

// beaverVec is a vector split for Beaver multiplication (see mpc.BeaverPartitionVec):
// partitioned once, it can enter any number of products, whose sums are formed locally
// and reconstructed in one round. This is what lets the whole 3x3 solve run in three
// multiplication rounds.
type beaverVec struct{ r, m mpc_core.RVec }

// beaverPartition partitions several vectors with a single reveal.
func beaverPartition(mpcObj *mpc.MPC, vs ...mpc_core.RVec) []beaverVec {
	all := concatRVec(vs...)
	r, m := mpcObj.BeaverPartitionVec(all)
	out := make([]beaverVec, len(vs))
	off := 0
	for i, v := range vs {
		out[i] = beaverVec{r[off : off+len(v)], m[off : off+len(v)]}
		off += len(v)
	}
	return out
}

// mul is this party's (unreconstructed) share of x⊙y.
func (x beaverVec) mul(mpcObj *mpc.MPC, y beaverVec) mpc_core.RVec {
	return mpcObj.BeaverMultElemVec(x.r, x.m, y.r, y.m)
}

// broadcast repeats element i of a partitioned vector n times (a scalar factor in an
// elementwise product); partitioning the scalar once and expanding locally is valid
// because the expanded pieces are identical on every party.
func (x beaverVec) broadcast(i, n int) beaverVec {
	r, m := make(mpc_core.RVec, n), make(mpc_core.RVec, n)
	for j := range r {
		r[j], m[j] = x.r[i], x.m[i]
	}
	return beaverVec{r, m}
}

func rvAdd(a mpc_core.RVec, bs ...mpc_core.RVec) mpc_core.RVec {
	out := a.Copy()
	for _, b := range bs {
		out.Add(b)
	}
	return out
}

func rvSub(a, b mpc_core.RVec) mpc_core.RVec {
	out := a.Copy()
	out.Sub(b)
	return out
}

// TractorDefaultChunkSNPs is the default of tractor_chunk_snps: 8 ciphertexts at the
// 8192 slots of PN14QP438.
const TractorDefaultChunkSNPs = 1 << 16

// TractorChunkSNPs is the number of SNPs per chunk in GetTractorStatsPlainMult: the
// configured tractor_chunk_snps (TractorDefaultChunkSNPs if it is <= 0), rounded up to
// whole ciphertexts, so that only the last chunk has padding slots. It depends only on
// public settings; the hub checks that every party has the same value.
func TractorChunkSNPs(configured, slots int) int {
	if configured <= 0 {
		configured = TractorDefaultChunkSNPs
	}
	return ((configured-1)/slots + 1) * slots
}

// newTractorLocalBlock allocates the local sums of n SNPs.
func newTractorLocalBlock(n, ncov, npheno, nrows int) *tractorLocalBlock {
	b := &tractorLocalBlock{nsnp: n, nrows: nrows}
	for x := 0; x < tractorNumStreams; x++ {
		b.ZtX[x] = make([][]float64, ncov)
		for c := range b.ZtX[x] {
			b.ZtX[x][c] = make([]float64, n)
		}
		b.YtX[x] = make([][]float64, npheno)
		for k := range b.YtX[x] {
			b.YtX[x][k] = make([]float64, n)
		}
		b.sum[x] = make([]float64, n)
	}
	for p := range b.gram {
		b.gram[p] = make([]float64, n)
	}
	return b
}

// copyCols copies SNPs [from, from+w) of src to SNPs [to, to+w) of b.
func (b *tractorLocalBlock) copyCols(to int, src *tractorLocalBlock, from, w int) {
	for x := 0; x < tractorNumStreams; x++ {
		for c := range b.ZtX[x] {
			copy(b.ZtX[x][c][to:to+w], src.ZtX[x][c][from:from+w])
		}
		for k := range b.YtX[x] {
			copy(b.YtX[x][k][to:to+w], src.YtX[x][k][from:from+w])
		}
		copy(b.sum[x][to:to+w], src.sum[x][from:from+w])
	}
	for p := range b.gram {
		copy(b.gram[p][to:to+w], src.gram[p][from:from+w])
	}
}

// tractorSNPQueue buffers the local sums of consecutive blocks, so that chunks run over
// the concatenated SNP order whatever the block boundaries.
type tractorSNPQueue struct {
	blocks []*tractorLocalBlock
	off    int // SNPs of blocks[0] already taken
	n      int // SNPs buffered
}

func (q *tractorSNPQueue) push(b *tractorLocalBlock) {
	if b.nsnp > 0 {
		q.blocks = append(q.blocks, b)
		q.n += b.nsnp
	}
}

// pop removes the first n buffered SNPs and returns a copy of their sums. A block is
// released once all its SNPs are taken.
func (q *tractorSNPQueue) pop(n int) *tractorLocalBlock {
	if n <= 0 || n > q.n {
		log.Fatalf("Tractor: cannot take %d SNPs from %d buffered", n, q.n)
	}
	first := q.blocks[0]
	out := newTractorLocalBlock(n, len(first.ZtX[0]), len(first.YtX[0]), first.nrows)
	for filled := 0; filled < n; {
		b := q.blocks[0]
		w := Min(n-filled, b.nsnp-q.off)
		out.copyCols(filled, b, q.off, w)
		filled += w
		q.off += w
		if q.off == b.nsnp {
			q.blocks[0] = nil
			q.blocks = q.blocks[1:]
			q.off = 0
		}
	}
	q.n -= n
	return out
}

// tractorPlanBlocks lists, in order, the blocks the protocol reads (under test, with at
// least one SNP after QC) and the global index of every output SNP. sizes are the block
// sizes before QC; kept(b) gives block b's SNP count after QC and its column filter (nil:
// every SNP kept).
func tractorPlanBlocks(sizes []int, inTest func(int) bool, kept func(int) (int, []bool)) (blocks, snpIndex []int) {
	shift := 0
	for b, size := range sizes {
		blockShift := shift
		shift += size
		if !inTest(b) {
			log.LLvl1(time.Now().Format(time.RFC3339), "Tractor: block", b+1, "/", len(sizes), "skipped")
			continue
		}
		n, cols := kept(b)
		if n == 0 {
			log.LLvl1(time.Now().Format(time.RFC3339), "Tractor: block", b+1, "/", len(sizes), "has no SNPs after QC")
			continue
		}
		before := len(snpIndex)
		for j := 0; j < size; j++ {
			if cols == nil || cols[j] {
				snpIndex = append(snpIndex, blockShift+j)
			}
		}
		if len(snpIndex)-before != n {
			log.Fatalf("Tractor: block %d has %d SNPs after QC but its filter keeps %d", b+1, n, len(snpIndex)-before)
		}
		blocks = append(blocks, b)
	}
	return blocks, snpIndex
}

// tractorNaNs returns n NaNs (the value of a quantity that is not revealed).
func tractorNaNs(n int) []float64 {
	out := make([]float64, n)
	for i := range out {
		out[i] = math.NaN()
	}
	return out
}

// GetTractorStatsPlainMult computes the Tractor association statistics over the
// encrypted/secret-shared protocol and returns what it reveals (see TractorRevealed in
// tractor.go for the quantities and why they are equivalent to {det, inv_ii, beta,
// sigma2}).
//
// Data flow, for per-SNP sufficient statistics S (3x3), b (per phenotype) and sy:
//
//  1. Covariate orthogonalization factor S_Z (SᵀS = n·(ZᵀZ)⁻¹) in the secret-shared
//     domain, shared with the single-variant test (computeCovOrthoFactor); YtQ = S_Z·ZᵀY/√n
//     stays secret-shared and is also converted to CKKS. Z is assumed to have full column
//     rank (degrees of freedom n - ncov - 3); CholeskyInvSqrt does not detect a rank-
//     deficient Z. sy = yᵀy - ‖YtQ‖² does not depend on the SNP and is computed once
//     (one Beaver round).
//  2. Each block's local sums come from one fused pass over its three ancestry streams
//     (tractorFusedPass), all before the chunks start (the comment at that loop says why)
//     and buffered in order (tractorSNPQueue, ~0.55 KB per SNP, released as chunks
//     consume them). The SNPs are then processed in chunks of K = TractorChunkSNPs
//     (tractor_chunk_snps, whole ciphertexts) over their concatenated order across
//     blocks, so only the last chunk is partial, and the CKKS and secret-shared state no
//     longer grows with the number of SNPs: beyond the local sums, only the revealed
//     plaintext results are kept for every SNP. Steps 3-6 run once per chunk
//     (tractorChunker.solve); all three parties run the same number of chunks and meet at
//     an AssertSync after each.
//  3. Only the covariate projections need CKKS: B_x = QᵀX via applyCTAdditive (one call
//     for all three streams), then Σ_c B_x⊙B_y and YtQ·B_x (tractorProjectionTerms).
//     These are converted to secret shares in one CMatToSS per chunk, which drops the
//     padding slots of the chunk's last ciphertext.
//  4. The raw local sums (Σ x·y, Yᵀx, yᵀy) are already additive shares of the global sums
//     and enter the secret-shared domain directly, so "raw - projection" is a
//     secret-shared subtraction: no CKKS addition ever mixes a fresh ciphertext with a
//     rescaled one (Lattigo misreads such scale mismatches; see crypto.SameScaleTol).
//  5. S and b are divided by 2^k, k = ceil(log2 n), with one truncation, then the solve
//     runs in three Beaver rounds (cofactors; det' and adj(S')·b'; T'), each a single
//     partition/reconstruct/truncate over concatenated vectors. No secret-shared
//     division: Divide's input must stay below 2^(dataBits-fracBits), which det ~ n³ does
//     not, and its output 1/det falls below the fixed-point resolution.
//  6. det' is revealed, the dosage sums are aggregated and decrypted in CKKS, the
//     det/count prefilter is evaluated in plaintext, and the remaining quantities are
//     revealed only for the SNPs that pass it. Only the data parties take part. That
//     reveal has the chunk's full length, with zero shares for the failing SNPs, so its
//     size and duration do not tell party 0 how many SNPs of a chunk pass.
//
// Party 0 takes part in every secret-shared step with zero shares and learns only what
// the hub sends it: the number of SNPs and the chunk size (a public setting), from which
// it derives the chunk lengths. It learns no per-block SNP counts.
func (ast *AssocTestPlainMult) GetTractorStatsPlainMult() (*TractorRevealed, []int) {
	numThreads := ast.general.config.LocalNumThreads
	config := ast.general.config

	cryptoParams := ast.general.cps
	slots := cryptoParams.GetSlots()

	mpcObj := ast.general.mpcObj[0]
	fracBits, dataBits := mpcObj.GetFracBits(), mpcObj.GetDataBits()
	rtype := mpcObj.GetRType()
	pid, hub := mpcObj.GetPid(), mpcObj.GetHubPid()

	gwasParams := ast.general.gwasParams
	numBlocks := config.GenoNumBlocks

	nrowsAll := gwasParams.FiltNumInds()
	nrowsTotal := 0
	for i := 1; i < len(nrowsAll); i++ {
		nrowsTotal += nrowsAll[i]
	}
	nInvSqrt := math.Sqrt(1.0 / float64(nrowsTotal))

	ncov := gwasParams.NumCov() + gwasParams.NumPC()
	npheno := gwasParams.NumPheno()

	Zt := ast.covPc
	Yt := ast.pheno

	// Guarantee Z carries an intercept row, exactly as GetAssociationStatsPlainMult does.
	// The intercept is stored as 1/sqrt(n), matching the ZtZ/sqrt(n) scaling below.
	if !config.CovAllOnes {
		_, cols := Zt.Dims()
		ones := mat.NewDense(1, cols, nil)
		if pid > 0 {
			for i := 0; i < cols; i++ {
				ones.Set(0, i, nInvSqrt)
			}
		}
		covWithIntercept := mat.NewDense(ncov+1, cols, nil)
		covWithIntercept.Stack(ones, Zt)
		Zt = covWithIntercept
		ncov++
	} else {
		log.LLvl1("Warning: assumes the first covariate is all ones (if not, reorder input)")
	}

	if config.UseEigenCovOrtho {
		// Measured (n = 1000, 2 covariates + intercept): |Δbeta|/SE up to ~0.1 against the
		// plaintext reference, from EigenDecomp's fixed-point precision on ZᵀZ (see its doc
		// comment); the default Cholesky construction is accurate to ~1e-5.
		log.Warn("Tractor: use_eigen_cov_ortho = true is markedly less accurate than the default Cholesky " +
			"covariate orthogonalization; use it only for diagnostics")
	}

	normExp := TractorNormExp(nrowsTotal)
	df := nrowsTotal - ncov - 3 // full-rank Z assumed (see step 1 above)

	log.LLvl1(time.Now().Format(time.RFC3339), "Tractor: covariates (incl. intercept)", ncov, "phenotypes", npheno,
		"individuals", nrowsTotal, "normalization 2^-", normExp)

	/* 1. Covariate orthogonalization factor and YtQ */

	var tmp mat.SymDense
	tmp.SymOuterK(nInvSqrt, Zt)
	ZtZss := mpc.DenseToRMat(rtype, &tmp, fracBits)
	tmp.Reset()

	scaling := rtype.FromFloat64(math.Sqrt(math.Sqrt(float64(nrowsTotal))), fracBits)
	covOrtho := ast.computeCovOrthoFactor(cryptoParams, ZtZss, scaling, nil, numThreads, tractorCtBoostBits)
	ZtZss = nil

	var ZtYss mpc_core.RMat
	if pid > 0 {
		var ZtY mat.Dense
		ZtY.Mul(Zt, Yt.T())
		ZtY.Scale(nInvSqrt, &ZtY)
		ZtYss = mpc.DenseToRMat(rtype, &ZtY, fracBits)
	} else {
		ZtYss = mpc_core.InitRMat(rtype.Zero(), ncov, npheno)
	}
	QtYss := covOrtho.applySS(ZtYss) // ncov-by-npheno, QᵀY

	YtQss := mpc_core.InitRMat(rtype.Zero(), npheno, ncov)
	for c := 0; c < ncov; c++ {
		for k := 0; k < npheno; k++ {
			YtQss[k][c] = QtYss[c][k].Copy()
		}
	}
	YtQ := mpcObj.SSToCMatBoosted(cryptoParams, YtQss, tractorCtBoostBits) // dummy on party 0

	YtY := make([]float64, npheno)
	if pid > 0 {
		for k := 0; k < npheno; k++ {
			for _, v := range Yt.RawRowView(k) {
				YtY[k] += v * v
			}
		}
	}

	/* 2. SNPs to test and chunk layout */

	chunkSNPs := TractorChunkSNPs(config.TractorChunkSNPs, slots)
	var snpIndex []int
	var queue tractorSNPQueue
	nsnps := 0
	if pid > 0 {
		var blocks []int
		blocks, snpIndex = tractorPlanBlocks(ast.general.genoBlockSizes[:numBlocks], ast.general.IsBlockForAssocTest,
			func(b int) (int, []bool) {
				return int(ast.general.genoBlocksA[b].NumColsToKeep()), ast.general.genoBlocksA[b].ColFilt()
			})
		nsnps = len(snpIndex)

		// Every block's local pass runs here, before the hub sends party 0 the SNP count,
		// as before chunking: party 0 waits through all of them and sees only their total
		// time. Run lazily inside the chunk loop, they would hold less in memory (~0.55 KB
		// per SNP here, released chunk by chunk), but each would stall the chunk that needs
		// it, and party 0, which meets the data parties at every chunk, could time those
		// stalls and locate the block boundaries, i.e. learn per-block SNP counts.
		matIn := mat.NewDense(ncov+npheno, nrowsAll[pid], nil)
		matIn.Stack(Zt, Yt)
		for _, b := range blocks {
			streams := [tractorNumStreams]*GenoFileStream{
				ast.general.genoBlocksA[b], ast.general.genoBlocksAMR[b], ast.general.genoBlocksEUR[b]}
			queue.push(tractorFusedPass(matIn, ncov, streams, 0))
			log.LLvl1(time.Now().Format(time.RFC3339), "Tractor: block", b+1, "/", numBlocks, "local sums computed,",
				streams[0].NumColsToKeep(), "SNPs")
		}
		if queue.n != nsnps {
			log.Fatalf("Tractor: local sums for %d SNPs, expected %d", queue.n, nsnps)
		}
	}
	// The hub's totals are the only layout information party 0 gets; the other data party
	// checks them against its own.
	if pid == hub {
		for p := 0; p < mpcObj.GetNParty(); p++ {
			if p != hub {
				mpcObj.Network.SendInt(nsnps, p)
				mpcObj.Network.SendInt(chunkSNPs, p)
			}
		}
	} else {
		hubSNPs := mpcObj.Network.ReceiveInt(hub)
		hubChunk := mpcObj.Network.ReceiveInt(hub)
		if hubChunk != chunkSNPs {
			log.Fatalf("Tractor: chunk size %d here but %d at the hub (party %d): tractor_chunk_snps and ckks_params "+
				"must be the same at every party", chunkSNPs, hubChunk, hub)
		}
		if pid > 0 && hubSNPs != nsnps {
			log.Fatalf("Tractor: %d SNPs to test here but %d at the hub (party %d): the parties' SNP lists, "+
				"QC filters or blocks_for_assoc_test differ", nsnps, hubSNPs, hub)
		}
		nsnps = hubSNPs
	}
	nchunks := (nsnps + chunkSNPs - 1) / chunkSNPs

	log.LLvl1(time.Now().Format(time.RFC3339), "Tractor:", nsnps, "SNPs in", nchunks, "chunks of up to", chunkSNPs)
	mpcObj.AssertSync()

	if nsnps == 0 {
		log.Warn("Tractor: no SNPs to test")
		return &TractorRevealed{NTot: nrowsTotal, DF: df, NormExp: normExp, T: make([][]float64, npheno),
			NumA: make([][]float64, npheno), NumAMR: make([][]float64, npheno), NumEUR: make([][]float64, npheno)}, nil
	}

	// sy = yᵀy - ‖YtQ‖², in raw units (it enters T' through the final 2^-k truncation)
	yq := beaverPartition(mpcObj, concatRVec(YtQss...))[0]
	yqSq := yq.mul(mpcObj, yq)
	yqNorm := mpc_core.InitRVec(rtype.Zero(), npheno)
	for k := 0; k < npheno; k++ {
		for c := 0; c < ncov; c++ {
			yqNorm[k] = yqNorm[k].Add(yqSq[k*ncov+c])
		}
	}
	sy := rvSub(tractorShares(rtype, pid, YtY, npheno, fracBits),
		mpcObj.TruncVec(mpcObj.BeaverReconstructVec(yqNorm), dataBits, fracBits))

	/* 3-6. Chunks */

	nproj := len(tractorPairs) + tractorNumStreams*npheno
	res := &TractorRevealed{NTot: nrowsTotal, DF: df, NormExp: normExp}
	var dbg [][]float64 // Debug: the revealed projection terms, rows as in tractorProjectionTerms
	if pid > 0 {
		res.Det = make([]float64, nsnps)
		res.SumA, res.SumAMR, res.SumEUR = make([]float64, nsnps), make([]float64, nsnps), make([]float64, nsnps)
		res.Revealed = make([]bool, nsnps)
		res.C11, res.C22, res.C33 = tractorNaNs(nsnps), tractorNaNs(nsnps), tractorNaNs(nsnps)
		res.NumA, res.NumAMR, res.NumEUR = make([][]float64, npheno), make([][]float64, npheno), make([][]float64, npheno)
		res.T = make([][]float64, npheno)
		for k := 0; k < npheno; k++ {
			res.NumA[k], res.NumAMR[k], res.NumEUR[k], res.T[k] = tractorNaNs(nsnps), tractorNaNs(nsnps), tractorNaNs(nsnps), tractorNaNs(nsnps)
		}
		if config.Debug {
			dbg = make([][]float64, nproj)
			for r := range dbg {
				dbg[r] = make([]float64, nsnps)
			}
		}
	}

	chunker := &tractorChunker{ast: ast, cryptoParams: cryptoParams, mpcObj: mpcObj, covOrtho: covOrtho, YtQ: YtQ, sy: sy,
		ncov: ncov, npheno: npheno, nInvSqrt: nInvSqrt, nrowsTotal: nrowsTotal, normExp: normExp, numThreads: numThreads}
	npass := 0
	for c := 0; c < nchunks; c++ {
		lo := c * chunkSNPs
		n := Min(chunkSNPs, nsnps-lo)
		var loc *tractorLocalBlock
		if pid > 0 {
			loc = queue.pop(n)
		}
		npass += chunker.solve(c, lo, n, loc, res, dbg)
		log.LLvl1(time.Now().Format(time.RFC3339), "Tractor: chunk", c+1, "/", nchunks, "done (SNPs", lo+1, "-", lo+n, ")")
		mpcObj.AssertSync()
	}
	if queue.n != 0 {
		log.Fatalf("Tractor: %d SNPs left over after the last chunk", queue.n)
	}

	log.LLvl1(time.Now().Format(time.RFC3339), "Tractor: secret-shared solve done")

	if pid == 0 {
		return res, nil
	}
	if config.Debug {
		SaveFloatMatrixToFileRowMajor(ast.general.CachePath("tractor_projection_debug.txt"), dbg)
		log.LLvl1(fmt.Sprintf("Tractor debug: det'[:3]=%v", res.Det[:Min(3, nsnps)]))
	}
	log.LLvl1(time.Now().Format(time.RFC3339), "Tractor:", npass, "/", nsnps, "SNPs pass the det/count filter")

	return res, snpIndex
}

// tractorChunker holds what every chunk of GetTractorStatsPlainMult shares.
type tractorChunker struct {
	ast          *AssocTestPlainMult
	cryptoParams *crypto.CryptoParams
	mpcObj       *mpc.MPC
	covOrtho     covOrthoFactor
	YtQ          crypto.CipherMatrix // dummy on party 0
	sy           mpc_core.RVec       // shares of sy = yᵀy - ‖YtQ‖², per phenotype
	ncov, npheno int
	nInvSqrt     float64
	nrowsTotal   int
	normExp      int
	numThreads   int
}

// solve runs steps 3-6 of GetTractorStatsPlainMult on chunk c, the output SNPs
// [lo, lo+n), whose local sums are in loc (nil on party 0). It writes what it reveals into
// res and, with Debug, the revealed projection terms into dbg, at positions lo.. (data
// parties). Every party calls it once per chunk, in order. It returns the number of the
// chunk's SNPs that pass the det/count prefilter (0 on party 0).
func (t *tractorChunker) solve(c, lo, n int, loc *tractorLocalBlock, res *TractorRevealed, dbg [][]float64) int {
	mpcObj, cryptoParams := t.mpcObj, t.cryptoParams
	config := t.ast.general.config
	pid := mpcObj.GetPid()
	rtype := mpcObj.GetRType()
	fracBits, dataBits := mpcObj.GetFracBits(), mpcObj.GetDataBits()
	slots := cryptoParams.GetSlots()
	ncov, npheno := t.ncov, t.npheno
	nproj := len(tractorPairs) + tractorNumStreams*npheno
	numCtx := (n + slots - 1) / slots

	/* 3. CKKS projection terms (data parties), then secret shares */

	var projCt crypto.CipherMatrix
	if pid > 0 {
		// B_x = QᵀX_x for the three streams in one applyCTAdditive call: each stream's
		// ZᵀX/√n rows are padded to whole ciphertexts and laid side by side.
		padded := make([][]float64, ncov)
		for cv := 0; cv < ncov; cv++ {
			padded[cv] = make([]float64, tractorNumStreams*numCtx*slots)
			for x := 0; x < tractorNumStreams; x++ {
				dst := padded[cv][x*numCtx*slots:]
				for j, v := range loc.ZtX[x][cv] {
					dst[j] = v * t.nInvSqrt
				}
			}
		}
		B := t.covOrtho.applyCTAdditive(padded)
		projCt = tractorProjectionTerms(cryptoParams, B, t.YtQ, numCtx, t.numThreads)
		if c == 0 {
			log.LLvl1(time.Now().Format(time.RFC3339), "Tractor: projection terms at level", projCt[0][0].Level(),
				"(Gram) /", projCt[nproj-1][0].Level(), "(YtQ·B)")
		}
	}
	proj := mpcObj.CMatToSS(cryptoParams, rtype, projCt, -1, nproj, numCtx, n) // zeros on party 0

	// Debug only: reveal the aggregate projection terms (rows as in tractorProjectionTerms),
	// saved to cache/tractor_projection_debug.txt for comparison against a plaintext oracle.
	if config.Debug {
		for r := range proj {
			v := mpcObj.RevealSymVec(proj[r]).ToFloat(fracBits)
			if pid > 0 {
				copy(dbg[r][lo:lo+n], v)
			}
		}
	}

	/* 4-5. Residualize (raw - projection), normalize by 2^-k */

	// rawRow(i) is this party's local raw sum matching projection row i.
	rawRow := func(i int) []float64 {
		switch {
		case loc == nil:
			return nil
		case i < len(tractorPairs):
			return loc.gram[i]
		default:
			i -= len(tractorPairs)
			return loc.YtX[i/npheno][i%npheno]
		}
	}
	resid := make([]mpc_core.RVec, nproj)
	for i := range resid {
		resid[i] = rvSub(tractorShares(rtype, pid, rawRow(i), n, fracBits), proj[i])
	}
	norm := splitRVec(mpcObj.TruncVec(concatRVec(resid...), dataBits, t.normExp), nproj, n)
	sN := norm[:len(tractorPairs)] // s'11, s'22, s'33, s'12, s'13, s'23
	bN := norm[len(tractorPairs):] // b'_x,k at x·npheno + k

	/* Round 1: cofactors of S' */

	l1 := beaverPartition(mpcObj, append(append([]mpc_core.RVec{}, sN...), bN...)...)
	s11, s22, s33, s12, s13, s23 := l1[0], l1[1], l1[2], l1[3], l1[4], l1[5]
	bP := l1[len(tractorPairs):]

	cof := []mpc_core.RVec{
		rvSub(s22.mul(mpcObj, s33), s23.mul(mpcObj, s23)), // c11
		rvSub(s11.mul(mpcObj, s33), s13.mul(mpcObj, s13)), // c22
		rvSub(s11.mul(mpcObj, s22), s12.mul(mpcObj, s12)), // c33
		rvSub(s13.mul(mpcObj, s23), s12.mul(mpcObj, s33)), // c12
		rvSub(s12.mul(mpcObj, s23), s13.mul(mpcObj, s22)), // c13
		rvSub(s12.mul(mpcObj, s13), s11.mul(mpcObj, s23)), // c23
	}
	cofT := splitRVec(mpcObj.TruncVec(mpcObj.BeaverReconstructVec(concatRVec(cof...)), dataBits, fracBits), 6, n)

	/* Round 2: det' = s'·c' (first row) and num' = adj(S')·b' */

	l2 := beaverPartition(mpcObj, cofT...)
	c11, c22, c33, c12, c13, c23 := l2[0], l2[1], l2[2], l2[3], l2[4], l2[5]
	out2 := []mpc_core.RVec{rvAdd(s11.mul(mpcObj, c11), s12.mul(mpcObj, c12), s13.mul(mpcObj, c13))}
	for _, row := range [3][3]beaverVec{{c11, c12, c13}, {c12, c22, c23}, {c13, c23, c33}} { // rows of adj(S')
		for k := 0; k < npheno; k++ {
			out2 = append(out2, rvAdd(row[0].mul(mpcObj, bP[0*npheno+k]),
				row[1].mul(mpcObj, bP[1*npheno+k]), row[2].mul(mpcObj, bP[2*npheno+k])))
		}
	}
	r2 := splitRVec(mpcObj.TruncVec(mpcObj.BeaverReconstructVec(concatRVec(out2...)), dataBits, fracBits), 1+3*npheno, n)
	detN := r2[0]
	numN := r2[1:] // num'_x,k at x·npheno + k

	/* Round 3: T'_k = (sy_k·det' - 2^k·num'_kᵀb'_k) / 2^k */

	l3 := beaverPartition(mpcObj, append([]mpc_core.RVec{detN, t.sy}, numN...)...)
	detP, syP, numP := l3[0], l3[1], l3[2:]
	twoK := rtype.FromInt(1 << t.normExp)
	out3 := make([]mpc_core.RVec, npheno)
	for k := 0; k < npheno; k++ {
		quad := rvAdd(numP[0*npheno+k].mul(mpcObj, bP[0*npheno+k]),
			numP[1*npheno+k].mul(mpcObj, bP[1*npheno+k]), numP[2*npheno+k].mul(mpcObj, bP[2*npheno+k]))
		quad.MulScalar(twoK)
		out3[k] = rvSub(syP.broadcast(k, n).mul(mpcObj, detP), quad)
	}
	TN := splitRVec(mpcObj.TruncVec(mpcObj.BeaverReconstructVec(concatRVec(out3...)), dataBits, fracBits+t.normExp), npheno, n)

	/* 6. Reveal det', decrypt the dosage sums, prefilter, reveal the rest where it passes */

	detR := mpcObj.RevealSymVec(detN) // no-op on party 0
	if pid == 0 {
		return 0
	}
	det := detR.ToFloat(fracBits)

	// Dosage sums: aggregated in CKKS and collectively decrypted, which reveals only the
	// totals (never a party's local sum); rounded in TractorPrefilter/Finish.
	sumsEnc, _, _, err := crypto.EncryptFloatMatrixRow(cryptoParams, loc.sum[:])
	if err != nil {
		log.Fatal(err)
	}
	sumsEnc = mpcObj.Network.AggregateCMat(cryptoParams, sumsEnc)
	sumsDec := mpcObj.Network.CollectiveDecryptMat(cryptoParams, sumsEnc, -1)
	var sums [tractorNumStreams][]float64
	for x := range sums {
		sums[x] = crypto.DecodeFloatVector(cryptoParams, sumsDec[x])[:n]
	}

	pass := TractorPrefilter(det, sums[0], sums[1], sums[2], t.nrowsTotal, t.normExp,
		config.TractorCountThreshold, config.TractorDetTol)
	copy(res.Det[lo:lo+n], det)
	copy(res.SumA[lo:lo+n], sums[0])
	copy(res.SumAMR[lo:lo+n], sums[1])
	copy(res.SumEUR[lo:lo+n], sums[2])
	copy(res.Revealed[lo:lo+n], pass)

	// The reveal always covers all n SNPs of the chunk, with zero shares in place of the
	// SNPs that fail the prefilter (both data parties know which those are; zeros reveal
	// nothing). Revealing only the passing SNPs would make the message's size, and so the
	// time party 0 waits at the chunk's AssertSync, depend on the chunk's pass count; with
	// fixed-width shares (LElem256) every full chunk now sends the same number of bytes.
	npass := 0
	for _, ok := range pass {
		if ok {
			npass++
		}
	}
	pieces := append(append([]mpc_core.RVec{cofT[0], cofT[1], cofT[2]}, numN...), TN...)
	toReveal := mpc_core.InitRVec(rtype.Zero(), len(pieces)*n)
	for p, v := range pieces {
		for j, ok := range pass {
			if ok {
				toReveal[p*n+j] = v[j]
			}
		}
	}
	revealed := mpcObj.RevealSymVec(toReveal).ToFloat(fracBits)

	scatter := func(dst []float64, piece int) {
		for j, ok := range pass {
			if ok {
				dst[lo+j] = revealed[piece*n+j]
			}
		}
	}
	scatter(res.C11, 0)
	scatter(res.C22, 1)
	scatter(res.C33, 2)
	for k := 0; k < npheno; k++ {
		scatter(res.NumA[k], 3+0*npheno+k)
		scatter(res.NumAMR[k], 3+1*npheno+k)
		scatter(res.NumEUR[k], 3+2*npheno+k)
		scatter(res.T[k], 3+3*npheno+k)
	}
	return npass
}
