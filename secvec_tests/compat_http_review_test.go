//go:build minirehs_regions

package secvec_tests

import (
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPReviewInline(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var ref secvec.HTTPRegionWorkspace
	defer ref.Close()
	cookie := func(v string) []byte {
		return []byte("GET /shop HTTP/1.1\r\nHost: shop.example\r\nCookie: " + v + "\r\n\r\n")
	}
	check := func(raw []byte, c secvec.HTTPMultiConfig) secvec.HTTPDetection {
		t.Helper()
		before, err := f.ScreenInto(raw, c, nil, &ref)
		if err != nil {
			t.Fatal(err)
		}
		a, err := d.DetectInto(raw, c, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		if before.Regions.Stats != a.Regions.Stats || !slices.Equal(before.Regions.Fields, a.Regions.Fields) || a.Regions.Refocused != 0 ||
			before.Signals != a.Signals || before.BaseAlert != a.BaseAlert || before.RequestTrees != a.RequestTrees || before.ValueTrees != a.ValueTrees {
			t.Fatal("changed the base scan")
		}
		if !before.Review && (a.Alert != before.Alert || a.Review || a.Outcome != secvec.HTTPReviewNotNeeded || a.ReviewFields != 0 || a.ReviewTrees != 0) {
			t.Fatal("touched a final decision")
		}
		if a.Alert && a.Review || before.Review != (a.Outcome != secvec.HTTPReviewNotNeeded) || (a.Incomplete || a.Signals != 0) && a.Review != before.Review {
			t.Fatal("lost first-stage coverage")
		}
		return a
	}
	for i := 0; i < 3; i++ {
		benign := cookie("theme=onload=done; metric=onerror=failed")
		a := check(benign, cfg)
		if a.Outcome != secvec.HTTPReviewPassed || a.Alert || a.Review || a.ReviewFields != 2 || a.ReviewTrees == 0 || !a.BaseAlert {
			t.Fatalf("unexpected review result: outcome %d fields %d", a.Outcome, a.ReviewFields)
		}
		// Both an earlier field and a later field outside the retained
		// cues have veto power. Never re-use the previous request's veto.
		for _, fields := range []string{
			"theme=onload=done; x=one%00two",
			"x=one%00two; theme=onload=done",
			"x=one%00two; " + strings.Repeat("n=123; ", 24) + "theme=onload=done",
			"theme=onload=done; " + strings.Repeat("n=123; ", 24) + "x=one%00two",
		} {
			a = check(cookie(fields), cfg)
			if !a.Review || a.Outcome != secvec.HTTPReviewProtected || a.ReviewFields != 0 {
				t.Fatalf("ignored low-ranked sibling: outcome %d", a.Outcome)
			}
		}
		if a = check(cookie("theme=light"), cfg); a.Outcome != secvec.HTTPReviewNotNeeded || a.Alert {
			t.Fatal("clean fast path")
		}
		a = check([]byte("GET /shop?q=one%00two HTTP/1.1\r\nCookie: theme=onload=done\r\n\r\n"), cfg)
		if !a.Alert || a.Signals&secvec.HTTPEncodedNUL == 0 || a.ReviewFields != 0 {
			t.Fatal("strong evidence changed")
		}
		limited := cfg
		limited.Selection.MinK, limited.Selection.MaxK = 1, 1
		if a = check(benign, limited); !a.Incomplete || !a.Alert && !a.Review || a.ReviewFields != 0 {
			t.Fatal("released a capped request")
		}
		limited = cfg
		limited.Limits.MaxRegions = 1
		if a = check(benign, limited); !a.Incomplete || !a.Alert && !a.Review || a.ReviewFields != 0 {
			t.Fatal("released an omitted field")
		}
		limited = cfg
		limited.DisableWindows = true
		if a = check(benign, limited); !a.Review || a.ReviewFields != 0 {
			t.Fatal("resolved without trained window features")
		}
		if a = check(benign, cfg); a.Outcome != secvec.HTTPReviewPassed {
			t.Fatal("stale coverage")
		}
		old, err := f.ScreenInto(benign, cfg, nil, w)
		if err != nil || !old.Review || old.Alert {
			t.Fatal("legacy screening changed", err)
		}
	}
}

func TestHTTPReviewProfilesAndWorkers(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	b, err := secvec.NewHTTPProfileBuilder(2, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	packet := func(p string) []byte { return []byte("GET " + p + " HTTP/1.1\r\nHost: shop.example\r\n\r\n") }
	for j := 0; j < 3; j++ {
		if err := b.ObserveTrusted(packet("/shop?id=123"), cfg, w); err != nil {
			t.Fatal(err)
		}
	}
	p, err := b.Freeze()
	if err != nil {
		t.Fatal(err)
	}
	closed, err := p.ClosedService()
	if err != nil {
		t.Fatal(err)
	}
	other := packet("/other?id=123")
	for i := 0; i < 4; i++ {
		t.Run(string(rune('A'+i)), func(t *testing.T) {
			t.Parallel()
			var worker secvec.HTTPRegionWorkspace
			defer worker.Close()
			for j := 0; j < 12; j++ {
				a, err := d.DetectInto(other, cfg, p, &worker)
				if err != nil || !a.Review || a.ReviewFields != 0 || a.Outcome != secvec.HTTPReviewProtected || a.Signals&secvec.HTTPUnknownRoute == 0 {
					t.Fatal("advisory profile", err)
				}
				a, err = d.DetectInto(other, cfg, closed, &worker)
				if err != nil || !a.Alert || a.PolicyViolation == 0 || a.Outcome != secvec.HTTPReviewNotNeeded {
					t.Fatal("closed service", err)
				}
				a, err = d.DetectInto([]byte("GET /shop HTTP/1.1\r\nCookie: theme=onload=done\r\n\r\n"), cfg, nil, &worker)
				if err != nil || a.Outcome != secvec.HTTPReviewPassed || a.PolicyViolation != 0 {
					t.Fatal("state leaked", err)
				}
			}
		})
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
