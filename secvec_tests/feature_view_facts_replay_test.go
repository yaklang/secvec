//go:build minirehs_regions && secvec_vector_expanded && secvec_facts_contract

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
)

// The fixed 94ab1ff / 1436989 observer recorded the three selection masks
// and every input immediately before PayloadViewRankModel.margins. A digest
// includes both grid settings, identity, absence and ordering. No model
// scores, labels or input bytes enter the reference table.
func TestExpandedPayloadViewFacts(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "payload-all.jsonl", "7c5576ea158eaf864841238aa8796175c26a0c70419717c715cca542decf6fb8")
	index, err := os.ReadFile("testdata/payload_views_v1.sha256")
	if err != nil {
		t.Fatal(err)
	}
	refs := strings.Fields(string(index))
	if len(refs) != len(panels) || fmt.Sprintf("%x", sha256.Sum256(index)) != "270310ee604711e993e757e544cc4fd3e2059351c2fd76fee77952b7b5a87df0" {
		t.Fatal("wrong payload view reference")
	}
	m, err := sv.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	ws := new(sv.PayloadViewWorkspace)
	saved := [2]*sv.StructureObservation{new(sv.StructureObservation), new(sv.StructureObservation)}
	type totals struct{ segments, delivered, limited, ranked, inputs int }
	var sums [2]totals
	var record structureRecord
	n := 0
	for j, p := range panels {
		t.Run(p.Name, func(t *testing.T) {
			h := sha256.New()
			expandedRows(t, root, p, func(i int, id [32]byte, raw, _ []byte) {
				var row [144]byte
				copy(row[:], id[:])
				var counts [2][6]uint32
				for a := range saved {
					c := &counts[a]
					det, err := m.DetectPayloadViewFacts(raw, a == 1, func(f sv.StructureFacts) {
						c[1]++
						if c[1] != 1 || !saved[a].Capture(f) {
							t.Fatalf("row %d invalid view delivery", i)
						}
					})
					if err != nil {
						t.Fatalf("row %d: %v", i, err)
					}
					c[0] = uint32(det.Segments)
				}
				clear(raw)
				for a := range saved {
					c := &counts[a]
					record = record[:0]
					if c[1] != 0 {
						f := saved[a].Facts()
						q, ok := f.VisitViewVectors(ws, func(mode ragel.FieldEncoding, x sv.PayloadViewVector) {
							c[5]++
							record.word(uint32(mode))
							record.vector(x[:])
						})
						if !ok || q.Grid != (a == 1) {
							t.Fatalf("row %d failed to project setting %d", i, a)
						}
						c[2], c[3], c[4] = uint32(q.Candidates), uint32(q.Terminal), uint32(q.Limited)
					}
					off := 32 + a*56
					for k, v := range c {
						binary.LittleEndian.PutUint32(row[off+k*4:], v)
					}
					digest := sha256.Sum256(record)
					copy(row[off+24:], digest[:])
					sum := &sums[a]
					sum.segments += int(c[0])
					sum.delivered += int(c[1])
					if c[4] != 0 {
						sum.limited++
					}
					if c[5] != 0 {
						sum.ranked++
					}
					sum.inputs += int(c[5])
				}
				h.Write(row[:])
				n++
			})
			if fmt.Sprintf("%x", h.Sum(nil)) != refs[j] {
				t.Errorf("panel %d view inputs, selection or coverage changed", j)
			}
		})
	}
	t.Logf("rows=%d per-grid=%+v", n, sums)
	want := totals{1023389, 938210, 1257, 31868, 38123}
	if n != 948157 || sums[0] != want || sums[1] != want {
		t.Error("incomplete view input replay")
	}
}
