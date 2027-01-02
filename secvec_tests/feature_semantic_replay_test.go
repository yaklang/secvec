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

	sv "github.com/yaklang/secvec"
)

// The reference is the 94ab1ff / 1436989 ObserveSemanticInto export with
// the fixed synthetic semanticFixture teacher. No weights are estimated
// here. Source, local features and global/peer features are separate hashes
// in each row. The fixture does not measure accuracy of a deployed model.
func TestExpandedHTTPSemanticFacts(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "http-all.jsonl", "569c41b48496f4e5bb3d0ecbb2581c04322507087f810a7226f19b74c961249f")
	index, err := os.ReadFile("testdata/http_semantic_v1.sha256")
	if err != nil {
		t.Fatal(err)
	}
	refs := strings.Fields(string(index))
	if len(refs) != len(panels) || fmt.Sprintf("%x", sha256.Sum256(index)) != "7867a68f0c547a23984316cc5711824a23af70eb101932cb003c2989dffbe3ff" {
		t.Fatal("wrong semantic reference")
	}
	d, cfg, teacher := semanticFactsFixture(t)
	w := new(sv.HTTPSemanticWorkspace)
	defer w.Close()
	var block [3]httpColumnBytes
	var n, scored, scalars, ident, unavailable int
	for j, p := range panels {
		t.Run(p.Name, func(t *testing.T) {
			if p.Kind != "http" {
				t.Fatal("unexpected record kind")
			}
			h := sha256.New()
			expandedRows(t, root, p, func(i int, key [32]byte, raw, ref []byte) {
				_, q, f, e := d.SemanticFactsInto(raw, cfg, nil, w, sv.HTTPInputComplete, teacher)
				if e != nil || q.Scored != f.Len() || q.Scored+q.Scalars+q.Unavailable != q.Values {
					t.Fatalf("row %d semantic counts or processing failure %v", i, e)
				}
				clear(raw)
				for k := 0; k < f.Len(); k++ {
					a, ok := f.Source(k)
					var x sv.HTTPSemanticVector
					if !ok || !f.ProjectInto(k, &x) {
						t.Fatalf("row %d input %d missing", i, k)
					}
					block[0].u(a.Index)
					block[0].u(a.Rank)
					block[0].str(string(a.Location))
					block[0].str(a.Framing)
					block[0].u(a.Wire.Start)
					block[0].u(a.Wire.End)
					block[1].floats(x[:191])
					block[2].floats(x[191:393])
					for _, v := range x[393:] {
						if math.Float32bits(v) != 0 {
							t.Fatalf("row %d reserved state leaked", i)
						}
					}
				}
				var row [148]byte
				copy(row[:], key[:])
				for k, v := range [...]int{q.Values, q.Identifiers, q.Scalars, q.Unavailable, q.Scored} {
					binary.LittleEndian.PutUint32(row[32+k*4:], uint32(v))
				}
				for k, b := range block {
					digest := sha256.Sum256(b)
					copy(row[52+k*32:], digest[:])
					block[k] = b[:0]
				}
				h.Write(row[:])
				n++
				scored += q.Scored
				ident += q.Identifiers
				scalars += q.Scalars
				unavailable += q.Unavailable
			})
			if fmt.Sprintf("%x", h.Sum(nil)) != refs[j] {
				t.Errorf("panel %d semantic features or field identity changed", j)
			}
		})
	}
	t.Logf("requests=%d scored=%d unavailable=%d scalars=%d identifiers=%d", n, scored, unavailable, scalars, ident)
	if n != 2601347 || scored != 4032734 || unavailable != 152248 || scalars != 800323 || ident != 450615 {
		t.Fatal("incomplete HTTP semantic replay")
	}
}
