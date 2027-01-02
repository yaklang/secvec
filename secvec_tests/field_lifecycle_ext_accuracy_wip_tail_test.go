//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"slices"
	"testing"
)

func TestFieldLifecycleExtSelectionReuse(t *testing.T) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatalf("detector setup failed: %T", err)
	}
	cfg, err := sv.DefaultHTTPMultiConfig()
	if err != nil {
		t.Fatalf("configuration failed: %T", err)
	}
	cfg.Selection = ragel.RegionSelection{} // retain every candidate
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	var sources sv.HTTPSourceMap
	scan := func(raw []byte, c sv.HTTPMultiConfig) sv.HTTPDetection {
		t.Helper()
		r, _, err := d.DetectSourceTraceInto(raw, c, nil, &w, nil, &sources)
		if err != nil {
			t.Fatalf("scan failed: %T", err)
		}
		return r
	}

	const left = "GET /?left="
	const value = "orchard"
	const right = left + value + "&right="
	raw := []byte(right + value + " HTTP/1.1\r\n\r\n")
	r := scan(raw, cfg)
	buf := make([]sv.HTTPSelectedField, 16)
	full, old := r.SelectionInto(buf[:0], &sources)
	if len(old) < 2 || &old[0] != &buf[0] || full.Incomplete || full.SelectionCapped || full.Deselected != 0 {
		t.Fatalf("uncapped selection returned %d fields, issues %d", len(old), full.Issues)
	}
	saved := slices.Clone(old)
	clear(raw)

	// A nil mapping must clear every source slot, including in reused storage.
	dst := slices.Clone(old)
	_, plain := r.SelectionInto(dst, nil)
	if len(plain) != len(old) || &plain[0] != &dst[0] {
		t.Fatal("unmapped selection did not reuse its destination")
	}
	for i := range plain {
		if plain[i].Source != (sv.HTTPFieldOffsets{}) {
			t.Fatalf("unmapped rank %d retained metadata", i+1)
		}
	}

	const next = "GET /cart?size=2048&colour=blue&caption=green&format=book HTTP/1.1\r\n\r\n"
	const limits = sv.HTTPFieldLimit | sv.HTTPSelectionLimit
	capped := cfg
	capped.Selection = ragel.RegionSelection{MaxK: 1}
	r = scan([]byte(next), capped)
	top, dst := r.SelectionInto(dst, &sources)
	if !top.Incomplete || !top.SelectionCapped || top.Deselected == 0 || top.Issues&limits != sv.HTTPSelectionLimit || len(dst) != 1 {
		t.Errorf("top-K limit: selected %d, deselected %d, issues %d", len(dst), top.Deselected, top.Issues)
	}
	limited := cfg
	limited.Limits.MaxRegions = 1
	r = scan([]byte(next), limited)
	bounded, dst := r.SelectionInto(dst, &sources)
	if !bounded.Incomplete || bounded.SelectionCapped || bounded.Issues&limits != sv.HTTPFieldLimit {
		t.Errorf("field limit conflated with selection limit: issues %d", bounded.Issues)
	}
	r = scan([]byte("GET / HTTP/1.1\r\n\r\n"), cfg)
	empty, dst := r.SelectionInto(dst, &sources)
	if empty.Incomplete || empty.SelectionCapped || empty.Issues != 0 || empty.Deselected != 0 || len(dst) != 0 {
		t.Errorf("empty message retained budget or rank state: issues %d, selected %d", empty.Issues, len(dst))
	}

	// Check the caller's original rows after both shared objects were reused.
	// Index is a physical occurrence. Position is a rank, not a wire offset.
	if !slices.Equal(old, saved) {
		t.Fatal("previous selection changed on workspace or source-map reuse")
	}
	indices := [2]int{-1, -1}
	for i, f := range old {
		if f.Position != i+1 {
			t.Fatalf("non-contiguous rank at slot %d", i)
		}
		if f.Location != sv.LocQuery || f.Identifier {
			continue
		}
		for slot, at := range []int{len(left), len(right)} {
			if f.Source.Wire == (sv.HTTPFieldSpan{Start: at, End: at + len(value)}) {
				if indices[slot] != -1 || f.Source.Entity != (sv.HTTPFieldSpan{}) {
					t.Fatalf("query occurrence %d duplicated or mapped into the body", slot)
				}
				indices[slot] = f.Index
			}
		}
	}
	if indices[0] < 0 || indices[1] <= indices[0] {
		t.Fatalf("equal query values lost distinct source identities: %v", indices)
	}
}
