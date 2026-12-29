//go:build secvec_vector_expanded

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"testing"

	sv "github.com/yaklang/secvec"
)

// Two reference processes, neither linked into the candidate. Digests cover
// the manifest in order. The public snapshot includes every finding vector,
// anchor, rank, chain, score and telemetry field. The selected snapshot is
// the original model input, before source entropy and length were restored.
func TestDocumentProjectionExpanded(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "payload-all.jsonl", "7c5576ea158eaf864841238aa8796175c26a0c70419717c715cca542decf6fb8")
	reports, columns := sha256.New(), sha256.New()
	var total, valid, findings, exceptions int
	var exceptKey [32]byte
	var buf [sv.DimPVec2x * 4]byte
	put := func(v sv.PVec2x) {
		for j, x := range v {
			binary.LittleEndian.PutUint32(buf[j*4:], math.Float32bits(x))
		}
	}
	for _, p := range panels {
		t.Run(p.Name, func(t *testing.T) {
			expandedRows(t, root, p, func(i int, key [32]byte, raw, ref []byte) {
				total++
				r, selected, err := sv.AnalyzeDocumentWithProjection(raw, sv.SensitivityBalanced, sv.DefaultTopNFindings)
				if err != nil || r.DominantGenre == "unknown" || r.ScannedBytes < 0 || r.ScannedBytes > len(raw) {
					t.Fatalf("record %d uncommitted report or invalid boundary: %v", i, err)
				}
				for _, f := range r.Findings {
					if f.ByteStart < 0 || f.ByteStart >= f.ByteEnd || f.ByteEnd > len(raw) || f.Index < 0 || f.Index >= r.SegmentCount {
						t.Fatalf("record %d extent", i)
					}
				}
				// Both frozen report engines panicked on these occurrences of the
				// same document. The separate field-vector gate covers both rows.
				if p.Name == "frames__wild" && i == 1193 || p.Name == "wave1__fixed-v1.frames" && i == 5247 {
					if exceptions > 0 && exceptKey != key || len(r.Findings) == 0 || !sv.PayloadVectorAvailable(selected[:]) {
						t.Fatalf("record %d lost recovered evidence", i)
					}
					exceptions++
					exceptKey = key
					return
				}
				valid++
				findings += len(r.Findings)
				put(selected)
				model := sha256.Sum256(buf[:])
				columns.Write(model[:])
				put(r.AggregatedVec)
				vector := sha256.Sum256(buf[:])
				h, d := sha256.New(), sha256.New()
				for _, f := range r.Findings {
					fmt.Fprintf(h, "%d:%d:%d:%v:%x:%x:%s;", f.Index, f.ByteStart, f.ByteEnd, f.InCodeFence, math.Float32bits(f.AttackScore), math.Float32bits(f.MaxChainDepth), f.DominantChain)
					put(f.Vec)
					d.Write(buf[:])
				}
				fmt.Fprintf(reports, "%s\t%d\t%d\t%x\t%s\t%d\t%d\t%x\t%v\t%v\t%x\t%x\t%x\t%x\t%d\t%x\t%x\n", p.Name, i, len(raw), vector, r.DominantGenre, r.SegmentCount, r.ScannedBytes, math.Float32bits(r.OperatorDensity), r.TopNTruncated, r.HighDensityBomb, math.Float32bits(r.MinifiedJSCoherence), math.Float32bits(r.SourceCodeCoherence), math.Float32bits(r.FencedAttackRatio), math.Float32bits(r.OutlierContrast), len(r.Findings), h.Sum(nil), d.Sum(nil))
			})
		})
	}
	t.Logf("documents=%d compared=%d findings=%d historical_panics=%d", total, valid, findings, exceptions)
	if total != 948157 || valid != 948155 || findings != 154694 || exceptions != 2 {
		t.Fatal("unexpected coverage")
	}
	if got := fmt.Sprintf("%x", columns.Sum(nil)); got != "a8f7b6e88d9be1d7a0c84818b26bb2fa545bb324a14f73e64a6bd3dfab25b460" {
		t.Errorf("selected columns differ from 94ab1ff / 1436989: %s", got)
	}
	if got := fmt.Sprintf("%x", reports.Sum(nil)); got != "091b2e77849e94f4044fcf8cc51899c4a7c9b63de1b288eb29392a6bcce75c17" {
		t.Errorf("public report differs from 81b42f5 / f88917e: %s", got)
	}
}
