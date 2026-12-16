package gwas

import (
	"fmt"
	"testing"
)

func TestTractorChunkSNPs(t *testing.T) {
	for _, c := range []struct{ configured, slots, want int }{
		{0, 8192, 65536},
		{-3, 8192, 65536},
		{0, 4096, 65536},
		{1, 8192, 8192},
		{8192, 8192, 8192},
		{8193, 8192, 16384},
		{100000, 8192, 106496},
		{65536, 8192, 65536},
	} {
		if got := TractorChunkSNPs(c.configured, c.slots); got != c.want {
			t.Errorf("TractorChunkSNPs(%d, %d) = %d, want %d", c.configured, c.slots, got, c.want)
		}
	}
}

// testLocalBlock fills a block whose every entry encodes the SNP's global index g and
// the entry's position, so that copies can be checked exactly.
func testLocalBlock(start, n, ncov, npheno int) *tractorLocalBlock {
	b := newTractorLocalBlock(n, ncov, npheno, 7)
	for j := 0; j < n; j++ {
		g := float64(start + j)
		for x := 0; x < tractorNumStreams; x++ {
			for c := 0; c < ncov; c++ {
				b.ZtX[x][c][j] = g*1000 + float64(100*x+c)
			}
			for k := 0; k < npheno; k++ {
				b.YtX[x][k][j] = g*1000 + float64(100*x+50+k)
			}
			b.sum[x][j] = g*1000 + float64(900+x)
		}
		for p := range b.gram {
			b.gram[p][j] = g*1000 + float64(950+p)
		}
	}
	return b
}

func checkLocalBlock(t *testing.T, what string, b *tractorLocalBlock, start, n, ncov, npheno int) {
	t.Helper()
	want := testLocalBlock(start, n, ncov, npheno)
	if b.nsnp != n || b.nrows != 7 {
		t.Fatalf("%s: nsnp %d nrows %d, want %d and 7", what, b.nsnp, b.nrows, n)
	}
	if got, exp := fmt.Sprint(b.ZtX, b.YtX, b.sum, b.gram), fmt.Sprint(want.ZtX, want.YtX, want.sum, want.gram); got != exp {
		t.Fatalf("%s: SNPs %d..%d differ:\n got %s\nwant %s", what, start, start+n-1, got, exp)
	}
}

// TestTractorSNPQueue pushes blocks of uneven sizes (one empty) the way
// GetTractorStatsPlainMult does, only when the buffer holds less than a chunk, and checks
// that the chunks come out in the concatenated SNP order, the last one partial.
func TestTractorSNPQueue(t *testing.T) {
	const ncov, npheno = 3, 2
	sizes := []int{5, 0, 3, 9, 1, 4}
	total := 0
	for _, s := range sizes {
		total += s
	}
	for _, chunk := range []int{1, 2, 4, 7, 22, 30} {
		var q tractorSNPQueue
		next, start := 0, 0
		for lo := 0; lo < total; lo += chunk {
			n := Min(chunk, total-lo)
			for q.n < n {
				q.push(testLocalBlock(start, sizes[next], ncov, npheno))
				start += sizes[next]
				next++
			}
			checkLocalBlock(t, fmt.Sprintf("chunk size %d, chunk at %d", chunk, lo), q.pop(n), lo, n, ncov, npheno)
		}
		if q.n != 0 || len(q.blocks) != 0 || q.off != 0 {
			t.Errorf("chunk size %d: %d SNPs, %d blocks, offset %d left in the queue", chunk, q.n, len(q.blocks), q.off)
		}
		if next != len(sizes) {
			t.Errorf("chunk size %d: only %d of %d blocks pushed", chunk, next, len(sizes))
		}
	}
}

func TestTractorPlanBlocks(t *testing.T) {
	sizes := []int{3, 4, 2, 5, 2}
	inTest := func(b int) bool { return b != 2 }
	filt := map[int][]bool{
		1: {true, false, true, false},
		3: {false, false, false, false, false}, // every SNP removed by QC
		4: {false, true},
	}
	kept := func(b int) (int, []bool) {
		f, ok := filt[b]
		if !ok {
			return sizes[b], nil
		}
		n := 0
		for _, v := range f {
			if v {
				n++
			}
		}
		return n, f
	}
	blocks, snpIndex := tractorPlanBlocks(sizes, inTest, kept)
	if got, want := fmt.Sprint(blocks), "[0 1 4]"; got != want {
		t.Errorf("blocks %s, want %s", got, want)
	}
	// block 0: 0 1 2; block 1 (shift 3): 3 5; block 2 skipped; block 3 empty; block 4 (shift 14): 15
	if got, want := fmt.Sprint(snpIndex), "[0 1 2 3 5 15]"; got != want {
		t.Errorf("snpIndex %s, want %s", got, want)
	}

	blocks, snpIndex = tractorPlanBlocks(sizes, func(int) bool { return false }, kept)
	if len(blocks) != 0 || len(snpIndex) != 0 {
		t.Errorf("no block under test: got blocks %v, SNPs %v", blocks, snpIndex)
	}
}
