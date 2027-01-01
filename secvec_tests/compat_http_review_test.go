//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"slices"

	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPReviewGatesAndOrdering(t *testing.T) {
	// A tiny deterministic tree gives low, undecided and high margins.
	tree := []secvec.RankNode{{Feature: 0, Value: .25, Left: 1, Right: 2}, {Feature: secvec.RankLeaf, Value: -2},
		{Feature: 0, Value: .75, Left: 3, Right: 4}, {Feature: secvec.RankLeaf}, {Feature: secvec.RankLeaf, Value: 2}}
	model := secvec.RankForestSpec{Width: len(secvec.HTTPReviewVector{}), Trees: [][]secvec.RankNode{tree}}
	p := compileForest(t, model).Thresholds(-1, 1, false)
	low := secvec.HTTPReviewCandidate{MayPass: true}
	mid := secvec.HTTPReviewCandidate{MayPass: true, Vector: secvec.HTTPReviewVector{.5}}
	high := secvec.HTTPReviewCandidate{MayAlert: true, Vector: secvec.HTTPReviewVector{1}}
	for _, tc := range []struct {
		c    []secvec.HTTPReviewCandidate
		want secvec.HTTPReviewOutcome
	}{
		{nil, secvec.HTTPReviewProtected},
		{[]secvec.HTTPReviewCandidate{low, low}, secvec.HTTPReviewPassed},
		{[]secvec.HTTPReviewCandidate{low, {}}, secvec.HTTPReviewProtected},
		{[]secvec.HTTPReviewCandidate{low, mid}, secvec.HTTPReviewPending},
		{[]secvec.HTTPReviewCandidate{{MayPass: true, Vector: high.Vector}}, secvec.HTTPReviewPending},
		{[]secvec.HTTPReviewCandidate{low, mid, high}, secvec.HTTPReviewAlerted},
		{[]secvec.HTTPReviewCandidate{{}, high}, secvec.HTTPReviewAlerted},
	} {
		for n := 0; n < 2; n++ {
			r, ok := p.ReplayReview(secvec.HTTPFilterResult{Review: true}, tc.c, nil)
			if !ok {
				t.Fatal("review rejected")
			}
			if r.Outcome != tc.want || r.Review != (tc.want == secvec.HTTPReviewProtected || tc.want == secvec.HTTPReviewPending) || r.Alert != (tc.want == secvec.HTTPReviewAlerted) {
				t.Fatal(n, tc.want, r.Outcome)
			}
			slices.Reverse(tc.c)
		}
	}
	var s secvec.HTTPReviewSignals
	for _, i := range []int{secvec.DimValueDecoded, secvec.DimPrimCmdShellMeta, secvec.DimPrimCmdBinOS, secvec.Dim2xSubCMDiUnix, secvec.DimValueNewOperators, secvec.DimValueNewSeparators} {
		s.Vector[i] = 1
	}
	if s.MayAlert() {
		t.Fatal("pooled features alone promoted")
	}
	s.Command = true
	if s.MayAlert() {
		t.Fatal("one overlapping command signal promoted outside path")
	}
	s.Binary = true
	if !s.MayAlert() {
		t.Fatal("lost corroborated decoded signal")
	}
	s.Vector[secvec.DimValueDecoded] = 0
	if s.MayAlert() {
		t.Fatal("missing decoded track")
	}
}

func TestHTTPReviewModelValidationAndBounds(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, e := secvec.DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	embeddedHTTPReview := reviewAsset(t, "review")
	embeddedHTTPValue := reviewAsset(t, "value")
	embeddedHTTPMulti := reviewAsset(t, "multi")
	bad := bytes.Clone(embeddedHTTPReview)
	bad[len(bad)-1] ^= 1
	tied := bytes.Clone(embeddedHTTPReview)
	for _, i := range []int{20, 28, 36} {
		binary.LittleEndian.PutUint64(tied[i:], math.Float64bits(1))
	}
	h := sha256.Sum256(tied[:len(tied)-sha256.Size])
	copy(tied[len(tied)-sha256.Size:], h[:])
	for _, model := range [][]byte{nil, bad, tied, embeddedHTTPValue, embeddedHTTPMulti} {
		if _, e := secvec.NewHTTPDetector(f, model); e == nil {
			t.Fatal("accepted invalid review forest")
		}
	}
	if _, e := secvec.NewHTTPDetector(nil, embeddedHTTPReview); e == nil {
		t.Fatal("nil filter")
	}
	if _, e := (*secvec.HTTPDetector)(nil).DetectInto(nil, cfg, nil, w); e == nil {
		t.Fatal("nil detector")
	}
	if _, e := d.DetectInto([]byte("x"), cfg, nil, nil); e == nil {
		t.Fatal("nil workspace")
	}
	if _, e := d.DetectInto(nil, cfg, nil, w); e == nil {
		t.Fatal("empty request")
	}
	p := d.Thresholds().Review
	layout := p.Layout()
	for i := 0; i < 256; i++ {
		var x secvec.HTTPReviewVector
		for j := range x {
			x[j] = float32((i*487+j*29)%257) / 256
		}
		v := p.Margin(x[:])
		result := p.Prefix(x[:], false)
		if !result.Available {
			t.Fatal("empty review head")
		}
		lo, hi, n := result.Hit, result.High, result.Trees
		if lo != (v >= layout.Low) || hi != (v >= layout.High) || n > len(layout.Forest.Trees) {
			t.Fatal("inexact early exit", i)
		}
	}
}

func TestOperationalReviewAndIssueBucketing(t *testing.T) {
	for _, tc := range []struct {
		issue          secvec.HTTPScanIssue
		wantProtocol   bool
		wantBudgetCode bool
	}{
		{secvec.HTTPContentCoding, true, false},
		{secvec.HTTPContentCoding | secvec.HTTPUnsupportedCoding, false, true},
		{secvec.HTTPMultipartFraming, true, false},
		{secvec.HTTPRPCFraming, true, false},
		{secvec.HTTPJSONFraming, true, false},
		{secvec.HTTPJSONFraming | secvec.HTTPJSONDepthLimit, false, true},
		{secvec.HTTPJSONFraming | secvec.HTTPPayloadLimit, true, true},
		{secvec.HTTPPayloadLimit | secvec.HTTPBulkBusy, false, true},
	} {
		if got := tc.issue.ProtocolOrContainerGap(); got != tc.wantProtocol {
			t.Fatalf("issue %#x ProtocolOrContainerGap=%v, want %v", tc.issue, got, tc.wantProtocol)
		}
		if got := tc.issue.BudgetOrCodingLimit(); got != tc.wantBudgetCode {
			t.Fatalf("issue %#x BudgetOrCodingLimit=%v, want %v", tc.issue, got, tc.wantBudgetCode)
		}
	}

	var complete secvec.HTTPDetection
	complete.Review = true
	if !complete.CompleteReview() {
		t.Fatal("expected complete review when no incomplete flag or scan issue exists")
	}
	var incomplete secvec.HTTPDetection
	incomplete.Review, incomplete.Incomplete = true, true
	incomplete.Regions.Stats.Issues = secvec.HTTPPayloadLimit | secvec.HTTPBulkBusy
	if incomplete.CompleteReview() || incomplete.ReviewReasons()&secvec.ReviewBudgetExceeded == 0 {
		t.Fatalf("expected incomplete budget review, reasons=%#x", incomplete.ReviewReasons())
	}
}

func BenchmarkHTTPReview(b *testing.B) {
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		b.Fatal(err)
	}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		b.Fatal(err)
	}
	f, err := secvec.DefaultHTTPFilter()
	if err != nil {
		b.Fatal(err)
	}
	for _, item := range []struct{ name, values string }{{"fast", "theme=light"}, {"review", "theme=onload=done; metric=onerror=failed"}} {
		raw := []byte("GET /shop HTTP/1.1\r\nHost: shop.example\r\nCookie: " + item.values + "\r\n\r\n")
		for _, tier := range []string{"screen", "detect"} {
			b.Run(item.name+"/"+tier, func(b *testing.B) {
				var w secvec.HTTPRegionWorkspace
				defer w.Close()
				if _, e := d.DetectInto(raw, cfg, nil, &w); e != nil {
					b.Fatal(e)
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					var e error
					if tier == "screen" {
						_, e = f.ScreenInto(raw, cfg, nil, &w)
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
