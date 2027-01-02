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

func reviewByte(x bool) byte {
	if x {
		return 1
	}
	return 0
}

// 94ab1ff with 1436989 supplied ReviewCandidatesInto. Each ordered panel
// binds the request, count, Review, Incomplete and the digest of all
// (rank, physical index, permissions, 192 little-endian float32 words).
// The alert bit is checked separately because the duplicate-cookie policy
// changed before the facts migration. No requests are excluded.
func TestExpandedHTTPReviewFacts(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "http-all.jsonl", "569c41b48496f4e5bb3d0ecbb2581c04322507087f810a7226f19b74c961249f")
	index, err := os.ReadFile("testdata/http_review_v1.sha256")
	if err != nil {
		t.Fatal(err)
	}
	refs := strings.Fields(string(index))
	if len(refs) != len(panels) || fmt.Sprintf("%x", sha256.Sum256(index)) != "0322c6a4b72b24057546364d778bcb2ee4a2cc2111b69dfcc4c46372ae86e26b" {
		t.Fatal("wrong review reference")
	}
	filter, err := sv.DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	w := new(sv.HTTPRegionWorkspace)
	overwrite := []byte("GET /catalog?page=2 HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
	var obs []sv.HTTPReviewFacts
	var want []sv.HTTPReviewCandidate
	var slots []int
	var block []byte
	var n, retained, candidates, reviews, incomplete, alerts int
	decisions := sha256.New()
	for j, p := range panels {
		t.Run(p.Name, func(t *testing.T) {
			if p.Kind != "http" {
				t.Fatal("unexpected record kind")
			}
			h := sha256.New()
			expandedRows(t, root, p, func(i int, key [32]byte, raw, ref []byte) {
				r, c, o, e := filter.ReviewFactsInto(raw, cfg, nil, w)
				if e != nil || len(o) != len(c) {
					t.Fatalf("row %d missing review facts", i)
				}
				clear(raw)
				n++
				reviews += int(reviewByte(r.Review))
				incomplete += int(reviewByte(r.Incomplete))
				alerts += int(reviewByte(r.Alert))
				decisions.Write([]byte{reviewByte(r.Alert)})
				block = block[:0]
				if len(c) > 0 {
					retained++
					candidates += len(c)
					want = append(want[:0], c...)
					obs = append(obs[:0], o...)
					slots = slots[:0]
					for _, v := range c {
						if uint(v.Field) >= uint(len(r.Regions.Fields)) {
							t.Fatalf("row %d invalid field", i)
						}
						slots = append(slots, r.Regions.Fields[v.Field].Index)
					}
					if _, _, _, err := filter.ReviewFactsInto(overwrite, cfg, nil, w); err != nil {
						t.Fatal(err)
					}
					for k := range obs {
						var got sv.HTTPReviewCandidate
						id, ok := obs[k].Index()
						v := &want[k]
						if !ok || id != slots[k] || !obs[k].ProjectInto(&got) || got.Field != v.Field || got.MayAlert != v.MayAlert || got.MayPass != v.MayPass || len(got.Vector) != 192 {
							t.Fatalf("row %d candidate %d lost its field or permissions", i, k)
						}
						block = binary.LittleEndian.AppendUint32(block, uint32(got.Field))
						block = binary.LittleEndian.AppendUint32(block, uint32(id))
						block = append(block, reviewByte(got.MayPass), reviewByte(got.MayAlert))
						for dim, x := range got.Vector {
							word := math.Float32bits(x)
							if word != math.Float32bits(v.Vector[dim]) {
								t.Fatalf("row %d candidate %d D%d changed after reuse", i, k, dim)
							}
							block = binary.LittleEndian.AppendUint32(block, word)
						}
					}
				}
				var row [71]byte
				copy(row[:], key[:])
				binary.LittleEndian.PutUint32(row[32:], uint32(len(c)))
				row[36], row[37] = reviewByte(r.Review), reviewByte(r.Incomplete)
				digest := sha256.Sum256(block)
				copy(row[39:], digest[:])
				h.Write(row[:])
			})
			if fmt.Sprintf("%x", h.Sum(nil)) != refs[j] {
				t.Errorf("panel %d review inputs or state changed", j)
			}
		})
	}
	t.Logf("requests=%d review=%d incomplete=%d retained=%d candidates=%d alerts=%d", n, reviews, incomplete, retained, candidates, alerts)
	if n != 2601347 || reviews != 27214 || incomplete != 26943 || retained != 6793 || candidates != 7655 {
		t.Fatal("incomplete review replay")
	}
	// b2b8754 uses the policy introduced in 430d4f0. The older reference
	// alerted on any second HTTP/1 Cookie header, including disjoint names.
	if alerts != 463776 || fmt.Sprintf("%x", decisions.Sum(nil)) != "f1a65d0c9ef17f1d7fef29ccb6045220297627381def2380f8abd03e12eca62e" {
		t.Fatal("request decisions changed")
	}
}
