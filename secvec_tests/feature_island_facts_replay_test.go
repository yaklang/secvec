//go:build minirehs_regions && secvec_vector_expanded && secvec_facts_contract

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	sv "github.com/yaklang/secvec"
)

// 94ab1ff and 1436989 with DefaultConfig. Each entry authenticates
// the ordered row identity, status, coverage, four Semantic128 layouts
// and both 138-coordinate relation heads. Include incomplete rows.
func TestExpandedIslandFacts(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "payload-all.jsonl", "7c5576ea158eaf864841238aa8796175c26a0c70419717c715cca542decf6fb8")
	index, err := os.ReadFile("testdata/semantic_relations_v1.sha256")
	if err != nil {
		t.Fatal(err)
	}
	refs := strings.Fields(string(index))
	if len(refs) != len(panels) || fmt.Sprintf("%x", sha256.Sum256(index)) != "61c5994d59472036ebf8072d3e4407355844f2ba2ac2cdb41e5449ed03a60518" {
		t.Fatal("unexpected semantic reference")
	}
	cfg := morpheme.DefaultConfig()
	w := morpheme.NewWorkspace()
	var f sv.IslandObservation
	var rows, changed, bytes, islands, partial, over int
	for j, p := range panels {
		t.Run(p.Name, func(t *testing.T) {
			h := sha256.New()
			expandedRows(t, root, p, func(i int, id [32]byte, raw, _ []byte) {
				w.Scan(raw, cfg)
				if !f.Capture(w) {
					t.Fatalf("row %d missing facts", i)
				}
				clear(raw)
				w.Reset(cfg)
				s := f.Semantic()
				a, ok1 := s.Vector()
				b, ok2 := s.ContentVector()
				c, ok3 := s.CoreVector()
				d, ok4 := s.ContentCoreVector()
				e, ok5 := f.Features()
				g, ok6 := f.ContentFeatures()
				if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || e.Len() != 138 || g.Len() != 138 {
					t.Fatalf("row %d missing coordinates", i)
				}
				var flag uint32
				if s.DerivedChanged() {
					flag = 1
					changed++
				}
				if s.Status().IsIncomplete() {
					partial++
				}
				if s.Status().HasOverflow() {
					over++
				}
				bytes += int(s.BytesScanned())
				islands += s.IslandCount()
				var row [240]byte
				copy(row[:], id[:])
				for k, n := range [...]uint32{uint32(s.Status()), s.BytesScanned(), flag, uint32(s.IslandCount())} {
					binary.LittleEndian.PutUint32(row[32+4*k:], n)
				}
				var pair [2][138]float32
				for k := range pair[0] {
					pair[0][k], pair[1][k] = e.At(k), g.At(k)
				}
				var buf [138 * 4]byte
				for k, x := range [][]float32{a[:], b[:], c[:], d[:], pair[0][:], pair[1][:]} {
					for n, value := range x {
						binary.LittleEndian.PutUint32(buf[n*4:], math.Float32bits(value))
					}
					digest := sha256.Sum256(buf[:4*len(x)])
					copy(row[48+k*32:], digest[:])
				}
				h.Write(row[:])
				rows++
			})
			if fmt.Sprintf("%x", h.Sum(nil)) != refs[j] {
				t.Errorf("panel %d structural, semantic or relation inputs changed", j)
			}
		})
	}
	t.Logf("rows=%d changed=%d bytes=%d islands=%d incomplete=%d overflow=%d", rows, changed, bytes, islands, partial, over)
	if rows != 948157 || changed != 172475 || bytes != 265595100 || islands != 2148231 {
		t.Fatal("incomplete relation replay")
	}
}
