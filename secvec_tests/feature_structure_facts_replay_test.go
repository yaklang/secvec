//go:build minirehs_regions && secvec_vector_expanded && secvec_facts_contract

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

// The reference is the pair 94ab1ff / 1436989. Each panel digest covers
// row identity, segment coordinates and counts, every little-endian
// float32 word, and an independent digest of all exported evidence.
// The reference ran DetectPayloadWithStructure and
// DetectPayloadWithInterpretations separately with detachedStructureOptions.
type structureRecord []byte

func (r *structureRecord) word(x uint32) { *r = binary.LittleEndian.AppendUint32(*r, x) }
func (r *structureRecord) vector(v []float32) {
	for _, x := range v {
		r.word(math.Float32bits(x))
	}
}
func (r *structureRecord) evidence(t *testing.T, x any) {
	b, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(b)
	*r = append(*r, digest[:]...)
}
func (r *structureRecord) structure(t *testing.T, f *sv.StructureFacts) {
	lex, ok := f.Lexical()
	var p sv.StructureProjection
	if !ok || !f.ProjectInto(&p) {
		t.Fatal("missing committed structural or segment coordinates")
	}
	r.vector(lex[:])
	r.vector(p.Vector[:])
	r.vector(p.Field[:])
	r.vector(p.Sequence[:])
	r.vector(p.Footprint[:])
	r.vector(p.SQLRoles[:])
	flow, comparisons := p.SQLFlow(), p.SQLComparisons()
	r.vector(flow[:])
	r.vector(comparisons[:])
	r.vector(p.Markup[:])
	r.vector(p.Script[:])
	r.vector(p.Resources[:])
	r.vector(p.Inner.Vector[:])
	r.evidence(t, &p)
}

type observedSegment struct {
	offset, length int
	snapshot       sv.StructureObservation
}

func TestExpandedDetachedStructures(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "payload-all.jsonl", "7c5576ea158eaf864841238aa8796175c26a0c70419717c715cca542decf6fb8")
	index, err := os.ReadFile("testdata/structure_v1.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(index)) != "9de40d61ac3069e6f46b6d3e8a9453a80b4630bdc8c2a764251ab65a7350a5f7" {
		t.Fatal("structure reference changed")
	}
	refs := strings.Fields(string(index))
	if len(refs) != len(panels) {
		t.Fatal("invalid panel count")
	}
	m, err := sv.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	opts := detachedStructureOptions()
	var saved []*observedSegment
	var record structureRecord
	var rows, segments, views int
	for pi, p := range panels {
		hash := sha256.New()
		expandedRows(t, root, p, func(i int, id [32]byte, data, _ []byte) {
			n := 0
			_, err := m.DetectPayloadWithFacts(data, opts, func(off, width int, src sv.StructureFacts) {
				if n == len(saved) {
					saved = append(saved, new(observedSegment))
				}
				it := saved[n]
				it.offset, it.length = off, width
				if !it.snapshot.Capture(src) {
					t.Fatalf("panel %d row %d missing segment %d", pi, i, n)
				}
				n++
			})
			clear(data)
			if err != nil || n == 0 {
				t.Fatalf("panel %d row %d segments=%d err=%v", pi, i, n, err)
			}
			record = append(record[:0], id[:]...)
			record.word(0)
			record.word(uint32(n))
			record.word(0)
			record.word(0)
			for _, s := range saved[:n] {
				record.word(uint32(s.offset))
				record.word(uint32(s.length))
				f := s.snapshot.Facts()
				record.structure(t, &f)
			}
			count := 0
			for _, s := range saved[:n] {
				f := s.snapshot.Facts()
				count += f.VisitInterpretations(func(v sv.Interpretation) {
					record.word(uint32(s.offset))
					record.word(uint32(s.length))
					record.word(uint32(v.Encoding))
					record.vector(v.Vector[:])
					record.evidence(t, &v)
				})
			}
			if count != 7*n {
				t.Fatalf("panel %d row %d missing interpretations", pi, i)
			}
			binary.LittleEndian.PutUint32(record[40:], uint32(count))
			binary.LittleEndian.PutUint32(record[44:], uint32(len(record)-48))
			hash.Write(record)
			rows++
			segments += n
			views += count
		})
		if fmt.Sprintf("%x", hash.Sum(nil)) != refs[pi] {
			t.Errorf("panel %d structural coordinates or evidence differ", pi)
		}
	}
	t.Logf("rows=%d segments=%d views=%d", rows, segments, views)
	if rows != 948157 || segments != 1023389 || views != 7163723 {
		t.Fatal("incomplete structural replay")
	}
}
