//go:build minirehs_regions

package secvec

import "testing"

func TestReviewReasons(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, tt := range []struct {
		coding string
		reason HTTPReviewReason
	}{
		{"unknown-codec", ReviewUnsupportedEncoding}, {"gzip", ReviewEncodingAnomaly},
	} {
		raw := []byte("POST /ingest HTTP/1.1\r\nHost: example.invalid\r\nContent-Encoding: " + tt.coding + "\r\nContent-Length: 4\r\n\r\ndata")
		r, err := d.DetectInto(raw, cfg, nil, &w)
		if err != nil || !r.Incomplete || !r.Review || r.Alert || r.ReviewReasons() != ReviewCoverageIncomplete|tt.reason {
			t.Fatalf("%s: got %x, %v", tt.coding, r.ReviewReasons(), err)
		}
	}
	cfg.Limits.MaxBytes = 4
	r, err := d.DetectInto([]byte("GET /?q=example&count=1 HTTP/1.1\r\nHost: example.invalid\r\n\r\n"), cfg, nil, &w)
	if err != nil || r.ReviewReasons()&(ReviewCoverageIncomplete|ReviewBudgetExceeded) != ReviewCoverageIncomplete|ReviewBudgetExceeded {
		t.Fatal("missing budget reason")
	}
	r.Alert, r.Review = true, false
	if r.ReviewReasons() != 0 {
		t.Fatal("alert incorrectly counted as a review")
	}
	r = HTTPDetection{Outcome: HTTPReviewPending}
	r.Review = true
	if r.ReviewReasons() != ReviewModelUncertain {
		t.Fatal("unexplained model abstention")
	}
	r.Outcome = HTTPReviewProtected
	r.Signals = HTTPUnknownField
	r.Regions.SelectionCapped = true
	r.Incomplete = true
	if r.ReviewReasons() != ReviewCoverageIncomplete|ReviewBusinessMismatch|ReviewFieldSelectionLoss {
		t.Fatal("lost simultaneous reasons")
	}
}
