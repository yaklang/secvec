//go:build secvec_vector_expanded

package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

// The offline oracle's records bind input sha256, six view metadata words,
// 96 raw and 40 normalized float32 words. Compare status even for absent
// normalized tracks. Cycle acquisition storage before the first projection.
func TestDetachedFactsExpandedContent(t *testing.T) {
	root := os.Getenv("SECVEC_CORPUS")
	panels := expandedManifest(t, root, "payload-all.jsonl", "7c5576ea158eaf864841238aa8796175c26a0c70419717c715cca542decf6fb8")
	const dir = expandedDir + "/detached-v1/"
	hashes, err := os.ReadFile(filepath.Join(root, dir, "hashes"))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(hashes)) != "f438c2bd711c771c946c59f73ba2e81846125c35b657eeeb32390ce34139a2e8" {
		t.Fatal("content oracle index mismatch")
	}
	entries := strings.Fields(string(hashes))
	if len(entries) != 2*len(panels) {
		t.Fatal("panel count mismatch")
	}
	gold := expandedOpen(t, root, dir+"content.zst")
	type item struct {
		obs sv.ContentObservation
		ref [600]byte
		row int
	}
	var queue [16]item
	var reader sv.ContentObservation
	var total, meta, rawDiff, normDiff, changed, normalized int
	for pi, p := range panels {
		if p.Name != entries[pi*2] {
			t.Fatal("wrong panel order")
		}
		h := sha256.New()
		count, bad := 0, 0
		flush := func(t *testing.T) {
			if err := reader.Read([]byte("unrelated"), sv.ContentDetailed, false); err != nil {
				t.Fatal(err)
			}
			for i := count - 1; i >= 0; i-- {
				v := &queue[i]
				got := detachedContentWords(&v.obs)
				want := v.ref[32:]
				if v.obs.Views().NormalizedBytes > 0 {
					normalized++
				}
				if !bytes.Equal(got[:24], want[:24]) {
					meta++
				}
				if !bytes.Equal(got[24:408], want[24:408]) {
					rawDiff++
				}
				if !bytes.Equal(got[408:], want[408:]) {
					normDiff++
				}
				if !bytes.Equal(got[:], want) {
					if bad < 3 {
						j := 0
						for got[j] == want[j] {
							j++
						}
						t.Errorf("panel %s row %d first different word %d (metadata 0..5, raw 6..101, normalized 102..141)", p.Name, v.row, j/4)
					}
					changed++
					bad++
				}
			}
			count = 0
		}
		t.Run(p.Name, func(st *testing.T) {
			expandedRows(st, root, p, func(i int, key [32]byte, b, unused []byte) {
				v := &queue[count]
				if _, err := io.ReadFull(gold, v.ref[:]); err != nil {
					st.Fatal(err)
				}
				h.Write(v.ref[:])
				if !bytes.Equal(key[:], v.ref[:32]) {
					st.Fatal(i, "oracle row identity")
				}
				if err := reader.Read(b, sv.ContentDetailed, false); err != nil {
					st.Fatal(i, err)
				}
				v.row, v.obs = i, reader
				clear(b)
				count++
				total++
				if count == len(queue) {
					flush(st)
				}
			})
			if count > 0 {
				flush(st)
			}
		})
		if fmt.Sprintf("%x", h.Sum(nil)) != entries[pi*2+1] {
			t.Fatal(p.Name, "oracle digest mismatch")
		}
	}
	var tail [1]byte
	if _, err := io.ReadFull(gold, tail[:]); err != io.EOF {
		t.Fatal("trailing oracle data")
	}
	t.Logf("rows=%d normalized=%d metadata_diff=%d raw96_diff=%d normalized40_diff=%d changed=%d", total, normalized, meta, rawDiff, normDiff, changed)
	if total != 948157 || changed != 0 {
		t.Fail()
	}
}
