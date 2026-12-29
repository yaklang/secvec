package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

// Public reports use the source histogram and corrected half-open source
// spans (81b42f5 / f88917e). Selected columns must separately match the
// original 94ab1ff / 1436989 model. The two differ on long repeated runs.
// Synthetic boundaries include reduced runs, independent bands, inserted
// joins, long UTF-8 text, empty scalars and exact segment cutoffs.
func TestCommittedDocumentReport(t *testing.T) {
	band := strings.Repeat("A green leaf · 茶;\n", 3400)
	fence := "\n\x60\x60\x60text\n"
	long := band[:26001] + fence + band + fence + band
	cut := strings.Repeat("day 001; enter address, title and time\n", 160)
	cases := []string{"", "0068", "queueDelivery", cut[:1536], cut[:2047], cut[:2048], cut[:2049], cut, strings.Repeat("a", 2048), strings.Repeat("s", 2049), fence + strings.Repeat("w", 31000) + cut, long[:65535], long[:65536], long[:65537], long, strings.Repeat("u", 128000) + long}
	reference := [...]string{
		"5c78334d9d187c9d3351a5e4fc6315492f797290907b5d2ddacfab04de7612d6",
		"5c78334d9d187c9d3351a5e4fc6315492f797290907b5d2ddacfab04de7612d6",
		"675c9c9f502d9b6d5730960b9041cb635aa4cf49fd2b1f6a4873621e2f92157e",
	}
	model := [...]string{
		"3ef1612a55a6637c428cccbc8644a8607cbb57f3e2604f7a94fb054354ba0f15",
		"3ef1612a55a6637c428cccbc8644a8607cbb57f3e2604f7a94fb054354ba0f15",
		"1bdb99cd01557adb1ca512ad01a5acaef78b96cb61b7e3fc8a59bef7504bd05e",
	}
	for idx, profile := range []sv.SensitivityProfile{sv.SensitivityBalanced, sv.SensitivityStrict, sv.SensitivityCodeAndDocSafe} {
		digest := sha256.New()
		columns := sha256.New()
		add := func(v sv.PVec2x) {
			var b [sv.DimPVec2x * 4]byte
			for i, x := range v {
				binary.LittleEndian.PutUint32(b[4*i:], math.Float32bits(x))
			}
			digest.Write(b[:])
		}
		for i, text := range cases {
			for _, limit := range []int{-1, 1, 11} {
				raw := []byte(text)
				r, selected, err := sv.AnalyzeDocumentWithProjection(raw, profile, limit)
				if checked, err2 := sv.AnalyzeDocumentChecked(raw, profile, limit); err2 != nil || !reflect.DeepEqual(checked, r) {
					t.Fatalf("case %d checked report mismatch", i)
				}
				var frozen [512]byte
				for j, x := range selected {
					binary.LittleEndian.PutUint32(frozen[4*j:], math.Float32bits(x))
					if j != sv.DimPayloadLenLog && j != sv.DimShannonEntropy && math.Float32bits(x) != math.Float32bits(r.AggregatedVec[j]) {
						t.Fatalf("case %d changed unselected coordinate %d", i, j)
					}
				}
				columns.Write(frozen[:])
				if err != nil {
					t.Fatalf("case %d: %v", i, err)
				}
				if limit == 1 && !reflect.DeepEqual(r, sv.AnalyzeDocumentTopN(raw, profile, limit)) {
					t.Fatalf("case %d differs from public top-N", i)
				}
				if limit < 0 && !reflect.DeepEqual(r, sv.AnalyzeDocument(raw, profile)) {
					t.Fatalf("case %d differs from default", i)
				}
				if r.ScannedBytes < 0 || r.ScannedBytes > len(raw) {
					t.Fatalf("case %d scanned extent %d", i, r.ScannedBytes)
				}
				fmt.Fprintf(digest, "%d/%d/%s/%d/%d/%x/%t/%t/%x/%x/%x/%x/%d;", i, limit, r.DominantGenre, r.SegmentCount, r.ScannedBytes, r.OperatorDensity, r.TopNTruncated, r.HighDensityBomb, r.MinifiedJSCoherence, r.SourceCodeCoherence, r.FencedAttackRatio, r.OutlierContrast, len(r.Findings))
				add(r.AggregatedVec)
				for _, f := range r.Findings {
					if f.ByteStart < 0 || f.ByteStart >= f.ByteEnd || f.ByteEnd > len(raw) {
						t.Fatalf("case %d invalid source interval", i)
					}
					fmt.Fprintf(digest, "%d/%d/%d/%t/%x/%x/%s;", f.Index, f.ByteStart, f.ByteEnd, f.InCodeFence, f.AttackScore, f.MaxChainDepth, f.DominantChain)
					add(f.Vec)
				}
			}
		}
		if got := fmt.Sprintf("%x", columns.Sum(nil)); got != model[idx] {
			t.Errorf("selected %d %s", idx, got)
		}
		if got := fmt.Sprintf("%x", digest.Sum(nil)); got != reference[idx] {
			t.Errorf("report %d %s", idx, got)
		}
	}
}
