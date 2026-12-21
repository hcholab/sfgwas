package gwas

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"go.dedis.ch/onet/v3/log"

	"fmt"

	mpc_core "github.com/hhcho/mpc-core"

	"github.com/ldsec/lattigo/v2/ckks"

	"github.com/hcholab/sfgwas/crypto"
	"github.com/hcholab/sfgwas/mpc"
	"gonum.org/v1/gonum/mat"
)

type ProtocolInfo struct {
	mpcObj mpc.ParallelMPC
	cps    *crypto.CryptoParams
	// cpsPar []*crypto.CryptoParams // One per thread

	// Input files
	genoBlocks     []*GenoFileStream
	genoBlockSizes []int
	pheno          *mat.Dense
	cov            *mat.Dense
	pos            []uint64

	// Tractor: ancestry-partitioned genotype dosage, loaded only when UseTractorPhase3
	genoBlocksA   []*GenoFileStream
	genoBlocksAMR []*GenoFileStream
	genoBlocksEUR []*GenoFileStream

	// Filters chosen by QC (Phase1), recorded so they can be applied to streams QC does
	// not touch (the Tractor ancestry streams). qcSnpKeep is over the full, pre-QC SNP
	// list (all blocks); qcSampleKeep is over this party's local samples. nil = keep all.
	qcSnpKeep        []bool
	qcSampleKeep     []bool
	tractorQCApplied bool

	gwasParams *GWASParams

	config *Config
}

type Config struct {
	NumMainParties int `toml:"num_main_parties"`
	HubPartyId     int `toml:"hub_party_id"`

	CkksParams string `toml:"ckks_params"`

	DivSqrtMaxLen int `toml:"div_sqrt_max_len"`

	NumInds    []int `toml:"num_inds"`
	NumSnps    int   `toml:"num_snps"`
	NumCovs    int   `toml:"num_covs"`
	NumPheno   int   `toml:"num_pheno"`
	CovAllOnes bool  `toml:"cov_all_ones"`

	ItersPerEval  int `toml:"iter_per_eigenval"`
	NumPCs        int `toml:"num_pcs_to_remove"`
	NumOversample int `toml:"num_oversampling"`
	NumPowerIters int `toml:"num_power_iters"`

	SkipQC                 bool `toml:"skip_qc"`
	SkipIndFilt            bool `toml:"skip_ind_filt"`
	SkipPCA                bool `toml:"skip_pca"`
	UseCachedQC            bool `toml:"use_cached_qc"`
	UseCachedPCA           bool `toml:"use_cached_pca"`
	UseCachedCombinedQ     bool `toml:"use_cached_combined_q"`
	UsePlainMultPhase3     bool `toml:"use_plain_mult_phase_3"`
	UseEigenCovOrtho       bool `toml:"use_eigen_cov_ortho"`
	UseHighPrecCovOrtho    bool `toml:"use_high_prec_cov_ortho"`
	SkipPowerIter          bool `toml:"skip_power_iter"`
	UseCachedPowerIter     bool `toml:"use_cached_power_iter"`
	PowerIterCacheInterval int  `toml:"power_iter_cache_interval"`
	PCARestartIter         int  `toml:"restart_pca_from_iter"`

	IndMissUB    float64 `toml:"imiss_ub"`
	HetLB        float64 `toml:"het_lb"`
	HetUB        float64 `toml:"het_ub"`
	SnpMissUB    float64 `toml:"gmiss"`
	MafLB        float64 `toml:"maf_lb"`
	HweUB        float64 `toml:"hwe_ub"`
	SnpDistThres int     `toml:"snp_dist_thres"`

	// disable_hwe: QC skips the Hardy-Weinberg equilibrium filter (hwe_ub is then unused)
	// and keeps the missingness and MAF filters. For admixed cohorts (Tractor), where
	// deviations from HWE are expected.
	DisableHWE bool `toml:"disable_hwe"`

	BindingIP string `toml:"binding_ipaddr"`
	Servers   map[string]mpc.Server

	SharedKeysPath string `toml:"shared_keys_path"`

	// CKKS secret-key shard persistence (data parties only; see mpc.KeyOptions).
	// ckks_sk_seed_file defaults to <cache_dir>/ckks_sk_seed.bin; the file holds this
	// party's secret seed (mode 0600) and is reused across runs so ciphertext caches
	// stay decryptable. ckks_fresh_keys = true replaces it with a new random seed.
	CkksSkSeedFile string `toml:"ckks_sk_seed_file"`
	CkksFreshKeys  bool   `toml:"ckks_fresh_keys"`

	GenoFileFormat string `toml:"geno_file_format"`        // 'blocks' or 'pgen'
	GenoFilePrefix string `toml:"geno_binary_file_prefix"` // If 'pgen' expects a '%d' placeholder for chrom, e.g. "ukb_imp_chr%d_v3" (.pgen/.psam/.pvar)

	GenoNumBlocks     int    `toml:"geno_num_blocks"`
	GenoBlockSizeFile string `toml:"geno_block_size_file"`

	// Tractor: ancestry-partitioned genotype dosage, one "blocks"-format file set per
	// stream (same "<prefix>.<block>.bin" convention as GenoFilePrefix, same blocks and
	// sample order as the genotype data; QC's SNP and sample filters are applied to them).
	// A = local ancestry dosage (AMR haplotype count), AMR/EUR = ancestry-specific allele
	// dosage; negative entries are missing calls, imputed as 0.
	//
	// tractor_count_threshold: minimum for each of the six ancestry-specific counts
	// (AMR/EUR haplotypes, alt/ref alleles on each); <= 0 disables the filter.
	// tractor_det_tol: minimum det(S) of the 3x3 covariate-adjusted Gram matrix of
	// (A, X_AMR, X_EUR), in raw units (det grows like n^3). Both have the meaning of
	// count_threshold and det_tol in the reference notebook (tractor.ipynb: 20, 1e-6).
	//
	// tractor_chunk_snps (optional, global): the protocol runs on chunks of this many SNPs
	// (in the order of all blocks together), so its memory does not grow with the number
	// of SNPs. Rounded up to whole ciphertexts (8192 SNPs at PN14QP438); <= 0 or unset
	// means 65,536 (gwas.TractorDefaultChunkSNPs). Must be the same at every party (the
	// hub checks). Larger chunks use more memory per chunk; smaller ones repeat a fixed
	// per-chunk CKKS cost more often.
	UseTractorPhase3      bool    `toml:"use_tractor_phase_3"`
	TractorGenoPrefixA    string  `toml:"tractor_geno_prefix_a"`
	TractorGenoPrefixAMR  string  `toml:"tractor_geno_prefix_amr"`
	TractorGenoPrefixEUR  string  `toml:"tractor_geno_prefix_eur"`
	TractorCountThreshold int     `toml:"tractor_count_threshold"`
	TractorDetTol         float64 `toml:"tractor_det_tol"`
	TractorChunkSNPs      int     `toml:"tractor_chunk_snps"`

	PhenoFile  string `toml:"pheno_file"`
	CovFile    string `toml:"covar_file"`
	SnpPosFile string `toml:"snp_position_file"`

	UsePrecomputedGenoCount bool   `toml:"use_precomputed_geno_count"`
	GenoCountFile           string `toml:"geno_count_file"`
	SampleKeepFile          string `toml:"sample_keep_file"`
	SnpIdsFile              string `toml:"snp_ids_file"`

	OutDir   string `toml:"output_dir"`
	CacheDir string `toml:"cache_dir"`
	// Where the PCs (Qpc) are cached/loaded; defaults to <cache_dir>/Qpc.txt
	PCACacheFile string `toml:"pca_cache_file"`

	Phase string `toml:"phase"`

	MpcFieldSize                int    `toml:"mpc_field_size"`
	MpcDataBits                 int    `toml:"mpc_data_bits"`
	MpcFracBits                 int    `toml:"mpc_frac_bits"`
	MpcNumThreads               int    `toml:"mpc_num_threads"`
	MpcBooleanShares            bool   `toml:"mpc_boolean_shares"`
	LocalNumThreads             int    `toml:"local_num_threads"`
	LocalAssocNumBlocksParallel int    `toml:"assoc_num_blocks_parallel"`
	MemoryLimit                 uint64 `toml:"memory_limit"`

	Debug          bool  `toml:"debug"`
	BlocksForAssoc []int `toml:"blocks_for_assoc_test"`
	PgenBatchSize  int   `toml:"pgen_batch_nsnp"`
}

func (prot *ProtocolInfo) IsBlockForAssocTest(blockId int) bool {
	if len(prot.config.BlocksForAssoc) == 0 { // if empty test all blocks
		return true
	}
	for _, v := range prot.config.BlocksForAssoc {
		if v == blockId {
			return true
		}
	}
	return false
}

func (prot *ProtocolInfo) IsPgen() bool {
	if prot.config.GenoFileFormat == "pgen" {
		return true
	} else if prot.config.GenoFileFormat == "blocks" {
		return false
	} else {
		panic(fmt.Sprint("Unsupported geno_file_format:", prot.config.GenoFileFormat))
	}
}

func (prot *ProtocolInfo) GetCryptoParams() *crypto.CryptoParams {
	return prot.cps
}

func (prot *ProtocolInfo) GetMpc() mpc.ParallelMPC {
	return prot.mpcObj
}

func (prot *ProtocolInfo) GetConfig() *Config {
	return prot.config
}

func (prot *ProtocolInfo) GetGwasParams() *GWASParams {
	return prot.gwasParams
}

func (prot *ProtocolInfo) GetGenoBlocks() []*GenoFileStream {
	return prot.genoBlocks
}

func InitializeGWASProtocol(config *Config, pid int, mpcOnly bool) (gwasProt *ProtocolInfo) {
	var chosen int
	if !mpcOnly {
		switch config.CkksParams {
		case "PN12QP109":
			chosen = ckks.PN12QP109
		case "PN13QP218":
			chosen = ckks.PN13QP218
		case "PN14QP438":
			chosen = ckks.PN14QP438
		case "PN15QP880":
			chosen = ckks.PN15QP880
		case "PN16QP1761":
			chosen = ckks.PN16QP1761
		default:
			panic("Undefined value of CKKS params in config")
		}
	}

	prec := uint(config.MpcFieldSize)
	networks := mpc.ParallelNetworks(mpc.InitCommunication(config.BindingIP, config.Servers, pid, config.NumMainParties+1, config.MpcNumThreads, config.SharedKeysPath))

	var params *ckks.Parameters
	if !mpcOnly {
		params = ckks.DefaultParams[chosen]
		for thread := range networks {
			networks[thread].SetMHEParams(params)
		}
	}

	var rtype mpc_core.RElem
	switch config.MpcFieldSize {
	case 256:
		rtype = mpc_core.LElem256Zero
	case 128:
		rtype = mpc_core.LElem128Zero
	default:
		panic("Unsupported value of MPC field size")
	}

	log.LLvl1(fmt.Sprintf("MPC parameters: bit length %d, data bits %d, frac bits %d",
		config.MpcFieldSize, config.MpcDataBits, config.MpcFracBits))
	mpcEnv := mpc.InitParallelMPCEnv(networks, rtype, config.MpcDataBits, config.MpcFracBits)
	for thread := range mpcEnv {
		mpcEnv[thread].SetHubPid(config.HubPartyId)
		mpcEnv[thread].SetBooleanShareFlag(config.MpcBooleanShares)
		mpcEnv[thread].SetDivSqrtMaxLen(config.DivSqrtMaxLen)
	}

	var cps *crypto.CryptoParams
	if !mpcOnly {
		cps = networks.CollectiveInit(params, prec, mpc.NewKeyOptions(config.CkksSkSeedFile, config.CacheDir, config.CkksFreshKeys))
	}

	var pheno, cov *mat.Dense
	var pos []uint64
	var genofs []*GenoFileStream
	var genoBlockSizes []int
	var genofsA, genofsAMR, genofsEUR []*GenoFileStream

	isPgen := config.GenoFileFormat == "pgen"

	genofs = make([]*GenoFileStream, config.GenoNumBlocks)
	genoBlockSizes = make([]int, config.GenoNumBlocks)

	if pid > 0 {
		// Read geno block size file
		file, err := os.Open(config.GenoBlockSizeFile)

		if err != nil {
			log.Fatalf("failed to open: %s", config.GenoBlockSizeFile)
		}
		scanner := bufio.NewScanner(file)
		scanner.Split(bufio.ScanLines)

		for i := 0; i < config.GenoNumBlocks; i++ {
			if !scanner.Scan() {
				log.Fatalf("not enough lines in %s", config.GenoBlockSizeFile)
			}

			genoBlockSizes[i], err = strconv.Atoi(scanner.Text())
			if err != nil {
				log.Fatalf("parse error: %s", config.GenoBlockSizeFile)
			}
		}

		if scanner.Scan() {
			log.Fatalf("too many lines in %s", config.GenoBlockSizeFile)
		}

		file.Close()

		totalSize := 0
		for _, v := range genoBlockSizes {
			totalSize += v
		}
		if totalSize != config.NumSnps {
			log.Fatalf("Sum of block sizes does not match number of snps")
		}

		if !isPgen {
			// Create file streams for geno block files
			for i := range genofs {
				filename := fmt.Sprintf("%s.%d.bin", config.GenoFilePrefix, i)
				log.LLvl1(time.Now().Format(time.RFC3339), "Opening geno file:", filename)
				genofs[i] = NewGenoFileStream(filename, uint64(config.NumInds[pid]), uint64(genoBlockSizes[i]), false)
			}
		}

		if config.UseTractorPhase3 {
			openTractorStream := func(prefix string) []*GenoFileStream {
				streams := make([]*GenoFileStream, config.GenoNumBlocks)
				for i := range streams {
					filename := fmt.Sprintf("%s.%d.bin", prefix, i)
					log.LLvl1(time.Now().Format(time.RFC3339), "Opening Tractor geno file:", filename)
					want := int64(config.NumInds[pid]) * int64(genoBlockSizes[i])
					if info, err := os.Stat(filename); err != nil {
						log.Fatalf("Tractor geno file %s: %v", filename, err)
					} else if info.Size() != want {
						log.Fatalf("Tractor geno file %s has %d bytes, expected num_inds[%d] x block size = %d x %d = %d",
							filename, info.Size(), pid, config.NumInds[pid], genoBlockSizes[i], want)
					}
					streams[i] = NewGenoFileStream(filename, uint64(config.NumInds[pid]), uint64(genoBlockSizes[i]), false)
				}
				return streams
			}
			genofsA = openTractorStream(config.TractorGenoPrefixA)
			// (each stream must hold num_inds[pid] rows by the block's SNP count; checked in openTractorStream)
			genofsAMR = openTractorStream(config.TractorGenoPrefixAMR)
			genofsEUR = openTractorStream(config.TractorGenoPrefixEUR)
		}

		tab := '\t'
		pheno = LoadMatrixFromFile(config.PhenoFile, tab)
		cov = LoadMatrixFromFile(config.CovFile, tab)
		pos = LoadSNPPositionFile(config.SnpPosFile, tab)
		log.LLvl1(time.Now().Format(time.RFC3339), "First few SNP positions:", pos[:5])
	}

	if config.UseTractorPhase3 && isPgen && !config.UsePrecomputedGenoCount && (!config.SkipQC || config.UseCachedQC) {
		log.Fatal("Tractor with geno_file_format = \"pgen\" supports QC only with use_precomputed_geno_count = true " +
			"(the other QC path reads per-block genotype files); set it, or skip_qc = true")
	}

	gwasParams := InitGWASParams(config.NumInds, config.NumSnps, config.NumCovs, config.NumPCs, config.NumPheno, config.SnpDistThres)

	return &ProtocolInfo{
		mpcObj: mpcEnv, // One MPC object for each thread
		cps:    cps,

		genoBlocks:     genofs,
		genoBlockSizes: genoBlockSizes,
		pheno:          pheno,
		cov:            cov,
		pos:            pos,

		genoBlocksA:   genofsA,
		genoBlocksAMR: genofsAMR,
		genoBlocksEUR: genofsEUR,

		gwasParams: gwasParams,
		config:     config,
	}
}

func (g *ProtocolInfo) Phase1() {
	net := g.mpcObj.GetNetworks()

	net.ResetNetworkLog()

	log.LLvl1(time.Now().Format(time.RFC3339), "sfkit: Starting Quality Control")

	filterParams := InitFilteringSettings(g.config.MafLB, g.config.HweUB, g.config.SnpMissUB, g.config.IndMissUB, g.config.HetLB, g.config.HetUB)
	qc := g.InitQC(filterParams)
	if g.config.SkipQC && !g.config.UseCachedQC {

		qc.filtNumSnps = g.gwasParams.NumSNP()
		qc.filtNumInds = g.gwasParams.NumInds()
		g.gwasParams.SetFiltCounts(qc.filtNumInds, qc.filtNumSnps)
		log.LLvl1(time.Now().Format(time.RFC3339), "Individual and SNP filters skipped")

	} else {

		if g.config.UsePrecomputedGenoCount { // Use precomputed geno count file
			qc.QualityControlProtocolWithPrecomputedGenoStats(g.config.UseCachedQC)
		} else {
			qc.QualityControlProtocol(g.config.UseCachedQC)
		}

	}

	log.LLvl1(time.Now().Format(time.RFC3339), "Finished QC")

	net.PrintNetworkLog()
}

func (g *ProtocolInfo) Phase2() (crypto.CipherMatrix, *mat.Dense) {
	net := g.mpcObj.GetNetworks()
	pid := g.mpcObj[0].GetPid()

	net.ResetNetworkLog()

	log.LLvl1(time.Now().Format(time.RFC3339), "sfkit: Starting Principal Component Analysis")

	var Qpca crypto.CipherMatrix
	// Set directly from cache below when available, so the return path doesn't need to
	// round-trip QpcaPlain through disk (encrypt it into Qpca, write pca.txt, immediately
	// read pca.txt back) just to reconstruct data already sitting in memory a few lines
	// earlier. That round-trip is also a real correctness hazard on a network filesystem:
	// the immediate re-read can race the write's visibility and see a truncated file,
	// surfacing later as a confusing "QpcPlain has N rows; expected npc=M" in Phase3.
	var QpcaPlainDense *mat.Dense
	pcaCacheFile := g.config.PCACacheFile
	if pcaCacheFile == "" {
		pcaCacheFile = g.CachePath("Qpc.txt")
	}
	if g.config.UseCachedPCA {

		if pid > 0 {
			// TODO cache ciphertexts instead
			QpcaPlain := LoadMatrixFromFileFloat(pcaCacheFile, ',')
			Qpca, _, _, _ = crypto.EncryptFloatMatrixRow(g.cps, QpcaPlain)

			var err error
			QpcaPlainDense, err = DenseFrom2D(QpcaPlain)
			if err != nil {
				log.Fatalf("Phase2: malformed %s: %v", pcaCacheFile, err)
			}
		} else {
			Qpca = make(crypto.CipherMatrix, g.config.NumPCs)
		}

	} else if g.config.SkipPCA { // Qpca = nil, QpcaPlain = nil

		g.config.NumPCs = 0
		g.gwasParams.SetNumPC(0)
		log.LLvl1(time.Now().Format(time.RFC3339), "PCA skipped")

	} else {

		g.gwasParams.SetPopStratMethod(true)
		Qpca = g.PopulationStratification()
		log.LLvl1(time.Now().Format(time.RFC3339), fmt.Sprintf("PCA complete: calculated %d PCs", len(Qpca)))

		// TODO cache ciphertexts instead of decrypting
		for p := 1; p <= g.config.NumMainParties; p++ {
			SaveMatrixToFile(g.cps, g.mpcObj[0], Qpca, g.gwasParams.numFiltInds[p], p, pcaCacheFile)
		}

	}

	log.LLvl1(time.Now().Format(time.RFC3339), "sfkit: sub-task: Finished PCA")

	net.PrintNetworkLog()

	// NumPC() == 0 (the SkipPCA branch above, "Qpca = nil, QpcaPlain = nil") has no rows to
	// write or read: SaveMatrixToFile/LoadMatrixFromFile would round-trip an empty matrix,
	// and gonum's mat.NewDense panics ("zero length in matrix dimension") on any zero
	// dimension, so a placeholder Dense can't be constructed either. Every consumer of a nil
	// QpcaPlain must check NumPC() == 0 before touching it (see
	// InitAssociationTestsPlainMult).
	if g.gwasParams.NumPC() == 0 {
		return Qpca, nil
	}

	// With zero PCs (the SkipPCA branch above, or a cached/computed run that legitimately
	// found none), Qpca has no columns at all -- gonum's mat.NewDense refuses a
	// zero-length dimension, so neither the save below nor a dummy (0, 1) placeholder can
	// be constructed. Skip the save/reload round trip entirely in that case; QpcaPlain
	// stays nil, which InitAssociationTestsPlainMult treats as "no PCs" rather than an
	// error only when NumPCs is actually 0.
	outFile := g.OutPath("pca.txt")
	if g.config.NumPCs > 0 {
		for p := 1; p <= g.config.NumMainParties; p++ {
			SaveMatrixToFile(g.cps, g.mpcObj[0], Qpca, g.gwasParams.numFiltInds[p], p, outFile)
		}
	}

	var QpcaPlain *mat.Dense
	if QpcaPlainDense != nil {
		// Cached-PCA path: already have it in memory (see above), no disk round-trip.
		QpcaPlain = QpcaPlainDense
	} else if g.config.NumPCs == 0 {
		QpcaPlain = nil
	} else if pid > 0 {
		// Freshly-computed-PCA path: never had a plaintext copy in memory (Qpca came
		// straight out of PopulationStratification encrypted), so this read is the
		// first time this party actually sees the plaintext values, not a redundant
		// round-trip -- still needed here.
		QpcaPlain = LoadMatrixFromFile(g.OutPath("pca.txt"), ',')
	} else {
		QpcaPlain = mat.NewDense(g.config.NumPCs, 1, nil)
	}

	return Qpca, QpcaPlain
}

// TractorPhase3 is Phase3's Tractor counterpart: same PCA input, but the output shape
// (multiple revealed plaintext quantities per phenotype rather than one CipherMatrix)
// doesn't fit ComputeAssocStatistics's interface, so it's a parallel entry point rather
// than another branch inside it. Applies QC's SNP and sample filters to the ancestry
// streams, then writes out/party*/tractor_<pheno>.txt (one row per kept SNP; see
// SaveTractorResultToFile) and tractor_snp_index.txt (each row's global SNP index).
func (g *ProtocolInfo) TractorPhase3(QpcaPlain *mat.Dense) {
	net := g.mpcObj.GetNetworks()
	net.ResetNetworkLog()

	log.LLvl1(time.Now().Format(time.RFC3339), "sfkit: Starting Tractor Association Tests")

	g.applyQCToTractorStreams()

	assocTest := g.InitAssociationTestsPlainMult(QpcaPlain)
	revealed, snpIndex := assocTest.GetTractorStatsPlainMult()

	log.LLvl1(time.Now().Format(time.RFC3339), "Finished Tractor association tests")

	net.PrintNetworkLog()

	if g.mpcObj[0].GetPid() > 0 {
		result := TractorFinishFromRevealed(revealed, g.config.TractorCountThreshold, g.config.TractorDetTol)

		for k := range revealed.T {
			outFile := g.OutPath(fmt.Sprintf("tractor_%d.txt", k))
			SaveTractorResultToFile(outFile, result, k)
		}
		SaveTractorSNPIndexFile(g.OutPath("tractor_snp_index.txt"), snpIndex)
		log.LLvl1(time.Now().Format(time.RFC3339), "Tractor output written:", len(snpIndex), "SNPs,",
			SumBool(result.Valid), "valid (det_tol", g.config.TractorDetTol, "count_threshold", g.config.TractorCountThreshold, ")")
	}
}

// applyQCToTractorStreams applies the SNP and sample filters QC chose for the main
// genotype data to the three Tractor ancestry streams, which QC never reads. The streams
// must list the same SNPs (same block layout) and samples (same order) as the genotype
// data.
func (g *ProtocolInfo) applyQCToTractorStreams() {
	if g.mpcObj[0].GetPid() == 0 || g.tractorQCApplied {
		return
	}
	g.tractorQCApplied = true

	if g.qcSnpKeep != nil && len(g.qcSnpKeep) != g.config.NumSnps {
		log.Fatalf("Tractor: QC SNP filter has %d entries, expected num_snps = %d", len(g.qcSnpKeep), g.config.NumSnps)
	}
	pid := g.mpcObj[0].GetPid()
	if g.qcSampleKeep != nil && len(g.qcSampleKeep) != g.config.NumInds[pid] {
		log.Fatalf("Tractor: QC sample filter has %d entries, expected num_inds[%d] = %d", len(g.qcSampleKeep), pid, g.config.NumInds[pid])
	}

	shift := 0
	for b := range g.genoBlocksA {
		size := g.genoBlockSizes[b]
		for _, gfs := range []*GenoFileStream{g.genoBlocksA[b], g.genoBlocksAMR[b], g.genoBlocksEUR[b]} {
			if g.qcSampleKeep != nil {
				gfs.UpdateRowFilt(g.qcSampleKeep)
			}
			if g.qcSnpKeep != nil {
				gfs.UpdateColFilt(g.qcSnpKeep[shift : shift+size])
			}
		}
		shift += size
	}
	if g.qcSnpKeep != nil || g.qcSampleKeep != nil {
		nsnp, nind := g.config.NumSnps, g.config.NumInds[pid]
		if g.qcSnpKeep != nil {
			nsnp = SumBool(g.qcSnpKeep)
		}
		if g.qcSampleKeep != nil {
			nind = SumBool(g.qcSampleKeep)
		}
		log.LLvl1(time.Now().Format(time.RFC3339), "Tractor: QC filters applied to ancestry streams:", nsnp, "SNPs,", nind, "local samples")
	}
}

func (g *ProtocolInfo) Phase3(Qpca crypto.CipherMatrix, QpcaPlain *mat.Dense) {
	net := g.mpcObj.GetNetworks()

	net.ResetNetworkLog()

	log.LLvl1(time.Now().Format(time.RFC3339), "sfkit: Starting Association Tests")

	assoc, beta, outFilter := g.ComputeAssocStatistics(Qpca, QpcaPlain)

	log.LLvl1(time.Now().Format(time.RFC3339), "Finished association tests")

	net.PrintNetworkLog()

	// Collective decrypt and save to file (one output file per phenotype)
	if g.mpcObj[0].GetPid() > 0 {
		filterDecrypt := func(ct crypto.CipherVector) []float64 {
			dec := g.mpcObj[0].Network.CollectiveDecryptVec(g.cps, ct, -1)
			out := crypto.DecodeFloatVector(g.cps, dec)

			outFinal := make([]float64, SumBool(outFilter))
			index := 0
			for i := range outFilter {
				if outFilter[i] {
					outFinal[index] = out[i]
					index++
				}
			}
			return outFinal
		}

		for pheno := range assoc {
			// Original output, unchanged: the per-SNP correlation coefficient.
			outFile := g.OutPath(fmt.Sprintf("assoc_%d.txt", pheno))
			SaveFloatVectorToFile(outFile, filterDecrypt(assoc[pheno]))

			// Additional output: effect size (BETA), one value per SNP.
			betaFile := g.OutPath(fmt.Sprintf("assoc_beta_%d.txt", pheno))
			SaveFloatVectorToFile(betaFile, filterDecrypt(beta[pheno]))
		}
		log.LLvl1(time.Now().Format(time.RFC3339), "Output collectively decrypted and saved to assoc files")
	}
}

func (g *ProtocolInfo) GWAS() {

	log.LLvl1(time.Now().Format(time.RFC3339), "Starting GWAS protocol")

	phase := g.GetConfig().Phase
	if phase == "1" {
		g.Phase1()
	} else if phase == "2" {
		g.Phase1()
		g.Phase2()
	} else {
		g.Phase1()
		Qpc, QpcPlain := g.Phase2()
		if g.config.UseTractorPhase3 {
			g.TractorPhase3(QpcPlain)
		} else {
			g.Phase3(Qpc, QpcPlain)
		}
	}
}

func (g *ProtocolInfo) CZeroTest() {
	//pid := g.mpcObj[0].GetPid()
	//mpc := g.mpcObj[0]
	//params := g.cps

	//cm := crypto.CZeroMat(params, 2, 2)
	//M := mpc.Network.CollectiveDecryptMat(params, cm, -1)
	//log.LLvl1(crypto.PlaintextToDense(params, M, 3))

	//pid := g.mpcObj[0].GetPid()
	mpc := g.mpcObj[0]
	rtype := mpc.GetRType()

	a := rtype.Zero()
	for i := 0; i < 100; i++ {
		t := time.Now()
		_, _ = mpc.SqrtAndSqrtInverse(mpc_core.RVec{a}, false)
		log.LLvl1(time.Since(t))
	}

}

func (g *ProtocolInfo) ConversionTest() {

	pid := g.mpcObj[0].GetPid()
	params := g.cps
	//slots := params.GetSlots()

	x := make([]float64, 10)
	for i := range x {
		x[i] = float64(i + 1)
	}

	cv, _ := crypto.EncryptFloatVector(params, x)

	if pid > 0 {
		pv := g.mpcObj[0].Network.CollectiveDecryptVec(params, cv, 2)
		f := crypto.DecodeFloatVector(params, pv)[:5]
		log.LLvl1(f)
	}

	ss := g.mpcObj[0].CiphertextToSS(params, g.mpcObj[0].GetRType(), cv[0], 1, 10)
	log.LLvl1("rtype", g.mpcObj[0].GetRType().TypeID())

	ssRev := g.mpcObj[0].RevealSymVec(ss)
	for i := range ssRev {
		log.LLvl1("Conv reveal", ssRev[i].Float64(g.mpcObj[0].GetFracBits()))
	}

	_, ssInv := g.mpcObj[0].SqrtAndSqrtInverse(ss, false)

	ssRev = g.mpcObj[0].RevealSymVec(ssInv)
	for i := range ssRev {
		log.LLvl1("SqrtInv reveal", ssRev[i].Float64(g.mpcObj[0].GetFracBits()))
	}

	out := g.mpcObj[0].SStoCiphertext(params, ssInv)
	if pid > 0 {
		pv := g.mpcObj[0].Network.CollectiveDecryptVec(params, crypto.CipherVector{out}, -1)
		log.LLvl1(crypto.DecodeFloatVector(params, pv)[:5])
	}

}

func (g *ProtocolInfo) Test() {
	if g.mpcObj[0].GetPid() == 0 {
		return
	}

	params := g.cps
	slots := params.GetSlots()

	x := make([]float64, slots)
	for i := range x {
		x[i] = 1.0
	}
	cv, _ := crypto.EncryptFloatVector(params, x)
	d := cv[0].Value()[0].Coeffs
	log.LLvl1(time.Now().Format(time.RFC3339), "Enc check2:", d[0][0], d[1][1], d[2][2])

	start := time.Now()
	//filename := "data/gwas-toy-block/geno_party1.0.bin"
	//gfs := NewGenoFileStream(filename, uint64(500), uint64(500), true)
	filename := "data/tmp.bin"
	gfs := NewGenoFileStream(filename, uint64(10), uint64(76600), true)

	out := make(crypto.CipherMatrix, 1)
	if g.mpcObj[0].GetPid() == 2 {
		out, _, _ = MatMult4Stream(params, crypto.CipherMatrix{cv}, gfs, 5, true, 0)

		d = out[0][0].Value()[0].Coeffs
		log.LLvl1(time.Now().Format(time.RFC3339), "Out check:", d[0][0], d[1][1], d[2][2])
	}
	//out, _ := MatMult4Stream(params, crypto.CipherMatrix{cv}, g.genoBlocks[0], 5, true)

	log.LLvl1(time.Now().Format(time.RFC3339), "MatMult: elapsed time", time.Since(start))

	pv := g.mpcObj[0].Network.CollectiveDecryptVec(params, out[0], 2)
	f := crypto.DecodeFloatVector(params, pv)[:100]
	log.LLvl1(f)
}

func (g *ProtocolInfo) SyncAndTerminate(closeChannelFlag bool) {
	mainMPCObj := g.mpcObj[0]
	pid := mainMPCObj.GetPid()

	var dummy mpc_core.RElem = mainMPCObj.GetRType().Zero()
	if pid == 0 {
		for p := 1; p < mainMPCObj.GetNParty(); p++ {
			dummy = mainMPCObj.Network.ReceiveRElem(dummy, p)
			mainMPCObj.Network.SendRData(dummy, p)
		}
	} else {
		mainMPCObj.Network.SendRData(dummy, 0)
		_ = mainMPCObj.Network.ReceiveRElem(dummy, 0)
	}

	if closeChannelFlag {
		// Close all threads
		for t := range g.mpcObj {
			g.mpcObj[t].Network.CloseAll()
		}
	}

}

func (g *ProtocolInfo) OutPath(filename string) string {
	return filepath.Join(g.config.OutDir, filename)
}

func (g *ProtocolInfo) CachePath(filename string) string {
	return filepath.Join(g.config.CacheDir, filename)
}

func (g *ProtocolInfo) GeneratePCAInput(numSnpsPCA int, snpFiltPCA []bool, isPgen bool) (*GenoFileStream, *GenoFileStream) {
	mergedFile := g.CachePath("geno_pca.bin")
	outTransFile := g.CachePath("geno_pca_transpose.bin")

	pid := g.mpcObj[0].GetPid()
	// numIndsPCA := int(g.genoBlocks[0].NumRowsToKeep())
	numIndsPCA := g.gwasParams.numFiltInds[pid]
	if pid > 0 {
		log.LLvl1(fmt.Sprintf("GeneratePCAInput: filtered local data has %d snps, %d samples (pid %d)", numSnpsPCA, numIndsPCA, pid))
	}

	if _, err := os.Stat(mergedFile); os.IsNotExist(err) {
		numSnpsPCAPerBlock := make([]int, g.config.GenoNumBlocks)
		if isPgen { // pgen format
			shift := 0
			for chr := 0; chr < g.config.GenoNumBlocks; chr++ { // Iterate over chromosomes
				pgenPrefix := fmt.Sprintf(g.config.GenoFilePrefix, chr+1)   // 1-based
				outFile := g.CachePath(fmt.Sprintf("geno_pca.%d.bin", chr)) // 0-based

				m := g.genoBlockSizes[chr]
				numSnpsPCAPerBlock[chr] = SumBool(snpFiltPCA[shift : shift+m])

				FilterMatrixFilePgen(pgenPrefix, numIndsPCA, numSnpsPCAPerBlock[chr], g.config.SampleKeepFile, g.config.SnpIdsFile, shift, snpFiltPCA[shift:shift+m], outFile, g.config.LocalNumThreads)

				shift += m
			}
		} else { // blocks format
			indFilt := g.genoBlocks[0].RowFilt()
			if indFilt == nil {
				indFilt = OnesBool(int(g.genoBlocks[0].NumRows()))
			}

			shift := 0
			for i := range g.genoBlocks { // TODO parallelize
				genoFile := fmt.Sprintf("%s.%d.bin", g.config.GenoFilePrefix, i)
				outFile := g.CachePath(fmt.Sprintf("geno_pca.%d.bin", i))

				n, m := int(g.genoBlocks[i].NumRows()), int(g.genoBlocks[i].NumCols())

				FilterMatrixFile(genoFile, n, m, indFilt, snpFiltPCA[shift:shift+m], outFile)

				numSnpsPCAPerBlock[i] = SumBool(snpFiltPCA[shift : shift+m])

				shift += m
			}
		}

		MergeBlockFiles(g.CachePath("geno_pca"), numIndsPCA, numSnpsPCAPerBlock, mergedFile)
	} else {
		log.LLvl1("Cache file found:", mergedFile)
	}

	if _, err := os.Stat(outTransFile); os.IsNotExist(err) {
		TransposeMatrixFile(mergedFile, numIndsPCA, numSnpsPCA, outTransFile)
	} else {
		log.LLvl1("Cache file found:", outTransFile)
	}

	genoFs1 := NewGenoFileStream(mergedFile, uint64(numIndsPCA), uint64(numSnpsPCA), true)
	genoFs2 := NewGenoFileStream(outTransFile, uint64(numSnpsPCA), uint64(numIndsPCA), true)

	return genoFs1, genoFs2
}

func snpDistanceFiltering(snpPositions []uint64, snpFilt []bool, snpDistThreshold uint64) (int, []bool) {

	numSnpsPCA := 0
	prevPos := uint64(0)
	snpFiltPCA := make([]bool, len(snpFilt))

	for i := range snpFilt {
		if snpFilt[i] {
			if numSnpsPCA == 0 || snpPositions[i] >= prevPos+snpDistThreshold {
				snpFiltPCA[i] = true
				prevPos = snpPositions[i]
				numSnpsPCA++
			}
		}
	}

	return numSnpsPCA, snpFiltPCA
}

func (g *ProtocolInfo) PopulationStratification() crypto.CipherMatrix {
	params := g.gwasParams
	mpc := g.mpcObj[0]
	pid := mpc.GetPid()
	isPgen := g.IsPgen()

	if params.GetPopStratMethod() {

		log.LLvl1(time.Now().Format(time.RFC3339), "Starting distributed PCA routine")

		var genoReduced, genoReducedT *GenoFileStream
		var numSnpsPCA int
		var snpFiltPCA []bool
		if pid > 0 {
			snpFiltQC := OnesBool(params.numSnps)
			if !g.config.SkipQC || g.config.UseCachedQC {
				if isPgen {
					snpFiltQC = readFilterFromFile(g.CachePath("gkeep.txt"), params.numSnps, false)
				} else {
					// Concatenate snp filters
					shift := 0
					for i := range g.genoBlocks {
						m := int(g.genoBlocks[i].NumCols())
						copy(snpFiltQC[shift:shift+m], g.genoBlocks[i].ColFilt())
						shift += m
					}
				}
			}

			log.LLvl1(time.Now().Format(time.RFC3339), "SNP pruning for PCA")

			numSnpsPCA, snpFiltPCA = snpDistanceFiltering(g.pos, snpFiltQC, params.MinSnpDistThreshold())

			if pid == mpc.GetHubPid() {
				mpc.Network.SendInt(numSnpsPCA, 0)
			}

			log.LLvl1(time.Now().Format(time.RFC3339), fmt.Sprintf("Number of SNPs selected for PCA: %d", numSnpsPCA))

			log.LLvl1(time.Now().Format(time.RFC3339), "Generating reduced input file for PCA")

			genoReduced, genoReducedT = g.GeneratePCAInput(numSnpsPCA, snpFiltPCA, isPgen)

		} else { // Party 0
			numSnpsPCA = mpc.Network.ReceiveInt(mpc.GetHubPid())

			log.LLvl1(time.Now().Format(time.RFC3339), fmt.Sprintf("Number of SNPs selected for PCA: %d", numSnpsPCA))
		}

		g.gwasParams.SetNumSnpsPCA(numSnpsPCA)

		pca := g.InitPCA(genoReduced, genoReducedT)

		start := time.Now()

		log.LLvl1(time.Now().Format(time.RFC3339), "AssertSync")
		g.mpcObj[0].AssertSync()

		pca.Q = pca.DistributedPCA()

		log.LLvl1(time.Now().Format(time.RFC3339), fmt.Sprintf("Finished distributed PCA, %s", time.Since(start)))

		return pca.Q
	}

	//TODO: add LMM option here
	return make(crypto.CipherMatrix, g.gwasParams.NumPC())

}

// Returns (stats, beta, filter): the original per-SNP correlation-coefficient stats, plus
// additional per-SNP, per-phenotype effect size estimates.
func (g *ProtocolInfo) ComputeAssocStatistics(Qpca crypto.CipherMatrix, QpcaPlain *mat.Dense) (crypto.CipherMatrix, crypto.CipherMatrix, []bool) {
	if g.config.UsePlainMultPhase3 {
		assocTest := g.InitAssociationTestsPlainMult(QpcaPlain)
		return assocTest.GetAssociationStatsPlainMult()
	} else {
		assocTest := g.InitAssociationTests(Qpca)
		return assocTest.GetAssociationStats()
	}
}
