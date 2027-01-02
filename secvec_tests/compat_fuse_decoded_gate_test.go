//go:build cgo && minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

// TestFuseDecodedGate verifies that the compiled production HTTP RegionPlan
// runs in native C99 mode with zero live per-byte Go sub-machines and reports
// exact DFA fusion masks (StandaloneAutoMask / RawStartMask / DecodedStartMask / CPureDFAMask).
func TestFuseDecodedGate(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()

	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("POST /search?q=hello%20world&tag=go HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: sid=abc123; pref=dark\r\nContent-Length: 19\r\n\r\nname=alice&role=dev")
	if _, err := d.DetectInto(raw, cfg, nil, w); err != nil {
		t.Fatal(err)
	}

	found := 0
	for i, plan := range w.FieldPlanProfiles() {
		if !plan.Installed {
			continue
		}
		found++
		diag := plan.Summary
		impureRaw := (diag.StandaloneAutoMask | diag.RawStartMask) &^ diag.CPureDFAMask
		impureDec := (diag.StandaloneAutoMask | diag.DecodedStartMask) &^ diag.CPureDFAMask
		t.Logf("fieldPlans[%d]: Native=%v FuseDecoded=%v EagerMorph=%v AutoSubs=%#x LiveSubs=%#x Standalone=%#x RawStart=%#x DecStart=%#x CPureDFA=%#x ImpureRaw=%#x ImpureDec=%#x",
			i, diag.Native, diag.FuseDecoded, diag.EagerMorpheme,
			diag.AutoSubs, diag.LiveSubs, diag.StandaloneAutoMask,
			diag.RawStartMask, diag.DecodedStartMask, diag.CPureDFAMask,
			impureRaw, impureDec)
		if !diag.Native {
			t.Errorf("fieldPlans[%d]: expected Native=true under CGO_ENABLED=1", i)
		}
		if diag.LiveSubs != 0 {
			t.Errorf("fieldPlans[%d]: expected LiveSubs==0 (all auto sub-machines EOF-only), got %#x", i, diag.LiveSubs)
		}
		if diag.CPureDFAMask == 0 {
			t.Errorf("fieldPlans[%d]: expected non-zero CPureDFAMask", i)
		}
		if !diag.FuseDecoded {
			t.Errorf("fieldPlans[%d]: FuseDecoded=false (ImpureDec=%#x); decoded-track C99 fusion is blocked", i, impureDec)
		}
	}
	if found == 0 {
		t.Fatal("no compiled production fieldPlans were exercised")
	}
}
