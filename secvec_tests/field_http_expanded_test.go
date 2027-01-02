//go:build secvec_vector_expanded

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"os"
	"slices"
	"sync"
	"testing"

	sv "github.com/yaklang/secvec"
)

// The HTTP oracle is the complete request with a nil response and zero
// FlowMeta, as exported by 94ab1ff / 1436989. A field embedding cannot
// substitute for this check. Only frame ordinals and differences leave it.
func TestHTTPProjectionExpanded(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "http-all.jsonl", "569c41b48496f4e5bb3d0ecbb2581c04322507087f810a7226f19b74c961249f")
	seen := make(map[[32]byte]bool, 2402933)
	var total, fail, low, intact int
	var dims [128]int
	var mu sync.Mutex
	slices.SortStableFunc(panels, func(a, b expandedPanel) int { return b.Rows - a.Rows })
	t.Run("panels", func(t *testing.T) {
		for _, p := range panels {
			t.Run(p.Name, func(t *testing.T) {
				t.Parallel()
				if p.Kind != "http" {
					t.Fatal("unexpected input kind")
				}
				var rows, different, prefix int
				var local [128]int
				h := sha256.New()
				type result struct {
					key      [32]byte
					mismatch bool
				}
				batch := make([]result, 0, 512)
				publish := func() {
					mu.Lock()
					for _, x := range batch {
						seen[x.key] = seen[x.key] || x.mismatch
					}
					mu.Unlock()
					batch = batch[:0]
				}
				expandedRows(t, root, p, func(i int, key [32]byte, raw, ref []byte) {
					if len(raw) == 0 || len(ref) != 128*4 {
						t.Fatal(i, "invalid HTTP pair")
					}
					actual := sv.EmbedHTTP2x(raw, nil, sv.FlowMeta{})
					var buf [512]byte
					first := -1
					for j, x := range actual {
						bits := math.Float32bits(x)
						binary.LittleEndian.PutUint32(buf[j*4:], bits)
						if bits != binary.LittleEndian.Uint32(ref[j*4:]) {
							local[j]++
							if first < 0 {
								first = j
							}
						}
					}
					h.Write(buf[:])
					rows++
					batch = append(batch, result{key, first >= 0})
					if len(batch) == cap(batch) {
						publish()
					}
					if first >= 0 {
						if different < 3 {
							t.Logf("row=%d first_dim=%d", i, first)
						}
						if first < 64 {
							prefix++
						}
						different++
					}
				})
				publish()
				if rows != p.Rows || different != 0 {
					t.Errorf("rows=%d different64=%d different128=%d", rows, prefix, different)
				}
				t.Logf("rows=%d output=%x", rows, h.Sum(nil))
				mu.Lock()
				total += rows
				low += prefix
				fail += different
				if rows > 0 && rows == p.Rows && different == 0 {
					intact++
				}
				for i, n := range local {
					dims[i] += n
				}
				mu.Unlock()
			})
		}
	})
	var distinctFailures int
	for _, bad := range seen {
		if bad {
			distinctFailures++
		}
	}
	t.Logf("HTTP total=%d distinct=%d complete_panels=%d different64=%d different128=%d distinct_failed=%d", total, len(seen), intact, low, fail, distinctFailures)
	if total != 2601347 || len(seen) != 2402933 || fail != 0 || intact != 151 {
		t.Errorf("HTTP reference discrepancy per coordinate %v", dims)
	}
}
