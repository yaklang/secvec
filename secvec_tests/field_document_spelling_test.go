package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	sv "github.com/yaklang/secvec"
	"math"
	"strings"
	"testing"
)

func spellingInputs() []string {
	long := strings.Repeat("Tea %31 !! cafe, melon;\nflower pear ", 10000)
	return []string{
		strings.Repeat("n", 2048),
		strings.Repeat("n", 2049),
		strings.Repeat("c", 175) + " / " + strings.Repeat("v", 2050) + "?mint",
		strings.Repeat("k", 1030) + "\n\n" + strings.Repeat("p", 1016),
		"say \"" + strings.Repeat("x", 4090) + "\\a\" end",
		"say \"" + strings.Repeat("xy", 2045) + "\\a\" end",
		"hello /*" + strings.Repeat("mq", 407) + "*/ tea " + strings.Repeat("xyz", 1452),
		long[:65537], long[:131073], long[:280003],
		strings.Repeat("x", 160000) + "tango",
	}
}
func spellingDigest(row sv.PVec4x) string {
	var b [1024]byte
	for j, v := range row {
		binary.LittleEndian.PutUint32(b[j*4:], math.Float32bits(v))
	}
	return fmt.Sprintf("%x", sha256.Sum256(b[:]))
}

// Digest of every little-endian float32 coordinate, generated offline by
// 94ab1ff + 1436989. No reference engine is imported during replay.
func TestFieldDocumentSpellings(t *testing.T) {
	want := []string{
		"a2712db4bbe988fa7424ce5bcb4fa62ceea1eb67714d7558d3abac1a8b438e79",
		"bdfa160d409e19b194fbcfa1c48bbeb04bf7e908e360c2d537368150d9471028",
		"380c3cae65b416f832580a080821b81812d07304773ff70a0838e03f2817da24",
		"b63aa0fc5306a8d8c82562b791beb8daaac88e493b283e0fc372c9bc5269b3d1",
		"72dcd9d0ea017115ffe6a42ce64e9980e80d8ed8bcee9e0fd9efc34a33eafb17",
		"a244241706bef6e0a5a291a31fafae94df3c7cd799b5d2eb9ccab8ba05b81be2",
		"c123e4248b3feb7b627ba1b3139d7bfa35c5da09309fde127660d2326e8b9cb2",
		"74703063db35c50d0b3bc22f8f0287fedd710f84e1f68222b2ff3c3229c7175f",
		"729391be8b856e0d8ed9cdf9d36dc12f0063619b701270df02349d32739f28d4",
		"e90344e6af222803571ca58207a9fd3130584001c4fbe543e9dd6c4310220563",
		"0ba5e7e67e2885ee92deda4f961a38f9e15844d4898589a37cb87bed446db98c",
	}
	var r byteVectorReader
	for i, s := range spellingInputs() {
		for _, cut := range []int{0, len(s) / 2, len(s) - 1} {
			b := []byte(s)
			if !r.read(b, cut) {
				t.Fatalf("row %d: envelope", i)
			}
			clear(b)
			x := &r.result
			v, ok := x.Vector4x()
			lo, low := x.Vector64()
			mid, ready := x.Vector()
			if !ok || !low || !ready || spellingDigest(v) != want[i] {
				t.Errorf("row %d cut %d state %d need %d spelling %+v ready=%v", i, cut, x.State, x.Projection.Missing, x.Spelling, ok)
				break
			}
			for j := range mid {
				if math.Float32bits(mid[j]) != math.Float32bits(v[j]) || j < len(lo) && math.Float32bits(lo[j]) != math.Float32bits(v[j]) {
					t.Fatalf("row %d dimension %d", i, j)
				}
			}
			if x.Spelling.SourceWidth != len(s) || x.Projection.RawStart != 17 || x.Projection.RawEnd != 17+len(s) {
				t.Fatal("lost field coordinates")
			}
			if len(s) > 128<<10 {
				if status, active := x.WideStatus(); !active || status == 0 || r.session.Coverage().Status == 0 {
					t.Fatal("source budget was hidden")
				}
				if _, all := x.WideSketch(); all {
					t.Fatal("partial observation was promoted")
				}
			}
		}
	}
}
