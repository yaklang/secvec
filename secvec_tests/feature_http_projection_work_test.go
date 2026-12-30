//go:build minirehs_regions && minirehs_observe

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"testing"
)

// A projection delivered directly at the protocol boundary may feed
// either destination. Dense and sparse must count the same physical slot.
func TestHTTPProjectionDestinations(t *testing.T) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	const phrase = "blue%20green"
	for _, dense := range []bool{false, true, false} {
		var report sv.HTTPWork
		if !w.ObserveWork(&report) {
			t.Fatal("enable diagnostics")
		}
		cfg.DisableSparseActive = dense
		request := []byte("GET /?note=" + phrase + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
		result, err := d.DetectInto(request, cfg, nil, &w)
		if err != nil || result.Alert || result.Incomplete {
			t.Fatalf("dense=%t result=%v %v", dense, result.Alert, err)
		}
		got := report.Locations[sv.LocQuery]
		one := ragel.WorkCount{Calls: 1, Bytes: uint64(len(phrase))}
		var zero ragel.WorkCount
		sparse, ranked := one, zero
		if dense {
			sparse, ranked = ranked, sparse
		}
		if got["value-span"] != one || got["committed-ticket"] != one || got["ticket-sparse"] != sparse || got["ticket-ranked"] != ranked || got["value-sparse"] != sparse || got["value-ranked"] != ranked || got["value-unresolved"] != zero || got["repeat-commit"] != zero {
			t.Fatalf("dense=%t assignments=%v", dense, got)
		}
	}
}
