//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestReviewReasons(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	for _, tt := range []struct {
		coding string
		reason secvec.HTTPReviewReason
	}{
		{"unknown-codec", secvec.ReviewUnsupportedEncoding}, {"gzip", secvec.ReviewEncodingAnomaly},
	} {
		raw := []byte("POST /ingest HTTP/1.1\r\nHost: example.invalid\r\nContent-Encoding: " + tt.coding + "\r\nContent-Length: 4\r\n\r\ndata")
		r, err := d.DetectInto(raw, cfg, nil, &w)
		if err != nil || !r.Incomplete || !r.Review || r.Alert || r.ReviewReasons() != secvec.ReviewCoverageIncomplete|tt.reason {
			t.Fatalf("%s: got %x, %v", tt.coding, r.ReviewReasons(), err)
		}
	}
	cfg.Limits.MaxBytes = 4
	r, err := d.DetectInto([]byte("GET /?q=example&count=1 HTTP/1.1\r\nHost: example.invalid\r\n\r\n"), cfg, nil, &w)
	if err != nil || r.ReviewReasons()&(secvec.ReviewCoverageIncomplete|secvec.ReviewBudgetExceeded) != secvec.ReviewCoverageIncomplete|secvec.ReviewBudgetExceeded {
		t.Fatal("missing budget reason")
	}
	r.Alert, r.Review = true, false
	if r.ReviewReasons() != 0 {
		t.Fatal("alert incorrectly counted as a review")
	}
	r = secvec.HTTPDetection{Outcome: secvec.HTTPReviewPending}
	r.Review = true
	if r.ReviewReasons() != secvec.ReviewModelUncertain {
		t.Fatal("unexplained model abstention")
	}
	r.Outcome = secvec.HTTPReviewProtected
	r.Signals = secvec.HTTPUnknownField
	r.Regions.SelectionCapped = true
	r.Incomplete = true
	if r.ReviewReasons() != secvec.ReviewCoverageIncomplete|secvec.ReviewBusinessMismatch|secvec.ReviewFieldSelectionLoss {
		t.Fatal("lost simultaneous reasons")
	}
}
