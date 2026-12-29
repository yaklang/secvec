//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"slices"
	"testing"
)

func TestHTTPReviewGatesAndOrdering(t *testing.T) {
	// A tiny deterministic tree gives low, undecided and high margins.
	tree := []httpParamNode{{feature: 0, value: .25, left: 1, right: 2}, {feature: httpParamLeaf, value: -2},
		{feature: 0, value: .75, left: 3, right: 4}, {feature: httpParamLeaf}, {feature: httpParamLeaf, value: 2}}
	model := &httpForest{trees: [][]httpParamNode{tree}}
	d := HTTPDetector{low: makeHTTPTreeCut(model, -1), high: makeHTTPTreeCut(model, 1)}
	low := HTTPReviewCandidate{MayPass: true}
	mid := HTTPReviewCandidate{MayPass: true, Vector: HTTPReviewVector{.5}}
	high := HTTPReviewCandidate{MayAlert: true, Vector: HTTPReviewVector{1}}
	for _, tc := range []struct {
		c    []HTTPReviewCandidate
		want HTTPReviewOutcome
	}{
		{nil, HTTPReviewProtected},
		{[]HTTPReviewCandidate{low, low}, HTTPReviewPassed},
		{[]HTTPReviewCandidate{low, {}}, HTTPReviewProtected},
		{[]HTTPReviewCandidate{low, mid}, HTTPReviewPending},
		{[]HTTPReviewCandidate{{MayPass: true, Vector: high.Vector}}, HTTPReviewPending},
		{[]HTTPReviewCandidate{low, mid, high}, HTTPReviewAlerted},
		{[]HTTPReviewCandidate{{}, high}, HTTPReviewAlerted},
	} {
		for n := 0; n < 2; n++ {
			r := HTTPDetection{HTTPFilterResult: HTTPFilterResult{Review: true}}
			d.resolve(&r, tc.c, nil, false)
			if r.Outcome != tc.want || r.Review != (tc.want == HTTPReviewProtected || tc.want == HTTPReviewPending) || r.Alert != (tc.want == HTTPReviewAlerted) {
				t.Fatal(n, tc.want, r.Outcome)
			}
			slices.Reverse(tc.c)
		}
	}
	var s httpValueSlot
	for _, i := range []int{DimValueDecoded, DimPrimCmdShellMeta, DimPrimCmdBinOS, Dim2xSubCMDiUnix, DimValueNewOperators, DimValueNewSeparators} {
		s.vector[i] = 1
	}
	if s.reviewMayAlert() {
		t.Fatal("pooled features alone promoted")
	}
	s.tracks.command = true
	if s.reviewMayAlert() {
		t.Fatal("one overlapping command signal promoted outside path")
	}
	s.tracks.binary = true
	if !s.reviewMayAlert() {
		t.Fatal("lost corroborated decoded signal")
	}
	s.vector[DimValueDecoded] = 0
	if s.reviewMayAlert() {
		t.Fatal("missing decoded track")
	}
}

func TestHTTPReviewModelValidationAndBounds(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, e := DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	bad := bytes.Clone(embeddedHTTPReview)
	bad[len(bad)-1] ^= 1
	tied := bytes.Clone(embeddedHTTPReview)
	for _, i := range []int{20, 28, 36} {
		binary.LittleEndian.PutUint64(tied[i:], math.Float64bits(1))
	}
	h := sha256.Sum256(tied[:len(tied)-sha256.Size])
	copy(tied[len(tied)-sha256.Size:], h[:])
	for _, model := range [][]byte{nil, bad, tied, embeddedHTTPValue, embeddedHTTPMulti} {
		if _, e := NewHTTPDetector(f, model); e == nil {
			t.Fatal("accepted invalid review forest")
		}
	}
	if _, e := NewHTTPDetector(nil, embeddedHTTPReview); e == nil {
		t.Fatal("nil filter")
	}
	if _, e := (*HTTPDetector)(nil).DetectInto(nil, cfg, nil, w); e == nil {
		t.Fatal("nil detector")
	}
	if _, e := d.DetectInto([]byte("x"), cfg, nil, nil); e == nil {
		t.Fatal("nil workspace")
	}
	if _, e := d.DetectInto(nil, cfg, nil, w); e == nil {
		t.Fatal("empty request")
	}
	for i := 0; i < 256; i++ {
		var x HTTPReviewVector
		for j := range x {
			x[j] = float32((i*487+j*29)%257) / 256
		}
		v := d.low.forest.margin(x[:])
		lo, hi, n := d.low.test(x[:], &d.high)
		if lo != (v >= d.low.cut) || hi != (v >= d.high.cut) || n > len(d.low.forest.trees) {
			t.Fatal("inexact early exit", i)
		}
	}
}

func BenchmarkHTTPReview(b *testing.B) {
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		b.Fatal(err)
	}
	d, err := DefaultHTTPDetector()
	if err != nil {
		b.Fatal(err)
	}
	for _, item := range []struct{ name, values string }{{"fast", "theme=light"}, {"review", "theme=onload=done; metric=onerror=failed"}} {
		raw := []byte("GET /shop HTTP/1.1\r\nHost: shop.example\r\nCookie: " + item.values + "\r\n\r\n")
		for _, tier := range []string{"screen", "detect"} {
			b.Run(item.name+"/"+tier, func(b *testing.B) {
				var w HTTPRegionWorkspace
				defer w.Close()
				if _, e := d.DetectInto(raw, cfg, nil, &w); e != nil {
					b.Fatal(e)
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					var e error
					if tier == "screen" {
						_, e = d.filter.ScreenInto(raw, cfg, nil, &w)
					} else {
						_, e = d.DetectInto(raw, cfg, nil, &w)
					}
					if e != nil {
						b.Fatal(e)
					}
				}
			})
		}
	}
}

// A captured review vector alone cannot authorize a pass. Verification
// must apply to the very same complete field and must respect both vetoes.
func TestHTTPVerifiedReviewGuards(t *testing.T) {
	f, cfg, w := screenWorker(t)
	r, c, err := f.ReviewCandidatesInto(verifiedReviewRequest(), cfg, nil, w)
	if err != nil || len(c) != 3 || !c[0].MayPass || c[0].MayAlert {
		t.Fatal("expected three review candidates", len(c), err)
	}
	// A constant positive margin would challenge the verified candidate.
	model := &httpForest{trees: [][]httpParamNode{{{feature: httpParamLeaf, value: 2}}}}
	d := HTTPDetector{low: makeHTTPTreeCut(model, -1), high: makeHTTPTreeCut(model, 1)}
	resolve := func(a HTTPReviewCandidate, want HTTPReviewOutcome) {
		t.Helper()
		out := HTTPDetection{HTTPFilterResult: r}
		d.resolve(&out, []HTTPReviewCandidate{a}, w, false)
		if out.Outcome != want {
			t.Fatalf("outcome %v, want %v", out.Outcome, want)
		}
	}
	resolve(c[0], HTTPReviewPassed)
	blocked := c[0]
	blocked.MayPass = false
	resolve(blocked, HTTPReviewProtected)
	independent := c[0]
	independent.MayAlert = true
	resolve(independent, HTTPReviewAlerted)
	for _, i := range []int{DimHTTPParamRepeated, DimHTTPParamIncomplete, DimHTTPParamContainerConflict} {
		x := &r.Regions.Fields[c[0].Field].Vector[i]
		*x = 1
		resolve(c[0], HTTPReviewPending)
		*x = 0
	}
}
