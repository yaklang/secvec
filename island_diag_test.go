//go:build minirehs_regions

package secvec

import (
	"testing"
)

func TestL2MicroScannersJSONAndGraphQL(t *testing.T) {
	if !checkJSONDuplicateKeysL2([]byte(`{"id":1,"name":"alice","nested":{"ok":true,"tags":["a","b"]}}`)) {
		t.Fatal("clean JSON rejected by L2 duplicate-key scanner")
	}
	if checkJSONDuplicateKeysL2([]byte(`{"role":"user","role":"admin"}`)) {
		t.Fatal("duplicate top-level JSON key was not delegated to L3")
	}
	if checkJSONDuplicateKeysL2([]byte(`{"__proto__":{"admin":true}}`)) {
		t.Fatal("__proto__ key was not delegated to L3")
	}
	if !checkStaticGraphQLL2([]byte(`query GetViewerFeed { viewer { id login repositories { totalCount } } }`)) {
		t.Fatal("clean static GraphQL selection rejected by L2")
	}
	if checkStaticGraphQLL2([]byte(`query Introspect { __schema { types { name } } }`)) {
		t.Fatal("GraphQL __schema introspection was not rejected by L2")
	}
}

func TestIslandDiagReportsHTTPDetectorVerdict(t *testing.T) {
	d, err := diagHTTPDetOnce()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"%3Cstrong%3EAnnual+report%3C%2Fstrong%3E", "%2Fassets%2F2026%2Fannual%2Freport.pdf", "print", "missing-length"} {
		raw := []byte("GET /preview?q=" + query + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
		framing := HTTPFramingOptions{}
		if query == "missing-length" {
			raw = append(raw, 'x')
			framing.WireMessage = true
		}
		rep, err := DiagnoseHTTPIslandsWithFraming(raw, "benign", framing)
		if err != nil {
			t.Fatal(err)
		}
		for _, force := range []bool{false, true} {
			var w HTTPRegionWorkspace
			w.SetFramingOptions(framing)
			w.forceAllLamps = force
			want, err := d.DetectResultInto(raw, cfg, nil, &w, HTTPInputComplete)
			w.Close()
			if err != nil {
				t.Fatal(err)
			}
			if !rep.ForcedVerdictAvailable {
				t.Fatal("missing forced verdict")
			}
			alert, review, family, risk := rep.ReactiveAlert, rep.ReactiveReview, rep.ReactiveFamily, rep.ReactiveRisk
			if force {
				alert, review, family, risk = rep.ForcedAlert, rep.ForcedReview, rep.ForcedFamily, rep.ForcedRisk
			} else if rep.ReactiveSource != want.Attribution {
				t.Errorf("source mismatch: %q != %q", rep.ReactiveSource, want.Attribution)
			}
			if alert != want.Alert || review != want.Review || family != want.Family || risk != float32(want.RiskScore) {
				t.Errorf("forced=%t: diag %v %v %q %v, detector %v %v %q %v", force, alert, review, family, risk, want.Alert, want.Review, want.Family, want.RiskScore)
			}
		}
	}
}
