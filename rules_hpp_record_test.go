//go:build minirehs_regions

package secvec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/secvec/plans"
)

func TestHPPRecordFacts(t *testing.T) {
	for raw, want := range map[string]uint64{
		"item=green%20tea":                1 << hppEq,
		"item=green%2Ctea":                1<<hppEq | 1<<hppComma,
		"a=1;b=2&c=3":                     1<<hppEq | 1<<hppSemi | 1<<hppAmp,
		"a=%26b%2526c":                    1<<hppEq | 1<<hppEscAmp | 1<<hppDoubleAmp,
		"a=1\nb=2":                        1<<hppEq | 1<<hppBreak,
		"%u002F":                          1 << hppOverlong,
		"lowercasing has no side effects": 0,
	} {
		if got := hppRecordTokens.matches([]byte(raw)); got != want {
			t.Errorf("facts for %q got %x want %x", raw, got, want)
		}
	}
}

func TestHPPDistinctBaseValues(t *testing.T) {
	const nul = "hpp_duplicate_nul"
	for _, tc := range []struct {
		record string
		outer  bool
		want   string
	}{
		{"item=red%00&other=green", false, ""},
		{"item=red%00&other=green&item=red%00", false, ""},
		{"item=red%00&other=green&item=red%00&item=a=b", true, nul},
		{"item=red%2500&%69tem=green", true, ""},
		{"item=red%2500&%69tem=green", false, nul},
		{"item=red%2500&item%5B%5D=green", false, nul},
		{"item=red%00&Item=green", false, ""},
		{"item=red%00&item=green&", false, ""},
		{"item=red%00&other&item=green", false, ""},
	} {
		if got := hppAssignmentListProofMode([]byte(tc.record), tc.outer, true); got.chain != tc.want {
			t.Errorf("%q outer=%t got %q want %q", tc.record, tc.outer, got.chain, tc.want)
		}
	}
}

func TestEncodingEvidencePriority(t *testing.T) {
	for _, loc := range []ParamLocation{LocQuery, LocBody} {
		var state httpWireIntegrityState
		state.reset()
		kind := plans.FlowQuery
		if loc == LocBody {
			kind = plans.FlowForm
		}
		var session FieldSession
		observe := func(start int) {
			t.Helper()
			input := []byte("label=%u002F")
			argumentContractFeed(t, &session, kind, input)
			facts := captureArgumentAssignments(kind, input)
			alert, fallback, ok := facts.assignmentWireEvidence()
			if !ok {
				t.Fatalf("missing wire evidence in %s", loc)
			}
			if alert != wireAlertNone {
				state.recordAlert(alert, start, loc)
			}
			if fallback != wireAlertNone {
				state.recordFallback(fallback, start)
			}
		}
		observe(2)
		if state.alertKind != wireAlertNone || state.fallbackKind != wireAlertSmuggling || state.fallbackSlot != 2 {
			t.Fatalf("encoding alone must remain a fallback in %s", loc)
		}
		state.recordAlert(wireAlertTrustHeader, 3, LocHeader)
		observe(4)
		if state.alertKind != wireAlertTrustHeader || state.alertSlot != 3 || state.fallbackSlot != 2 {
			t.Fatalf("encoding displaced independent evidence in %s", loc)
		}
	}
}

func TestOrdinaryWireFramingAndPaths(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	p, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"GET /products HTTP/1.0",
		"GET /catalog/items HTTP/2",
		"GET /assets/%2Fposts/annual-report.pdf HTTP/1.1",
		"GET /%2Fdocs/guide/v2 HTTP/1.1",
		"GET /files/%252Fcalendar HTTP/1.1",
		"GET /store/categories/%2Fshoes HTTP/1.1",
	} {
		req := []byte(line + "\r\nHost: shop.test\r\n\r\n")
		if r, e := d.DetectInto(req, cfg, nil, w); e != nil || r.Alert {
			t.Errorf("%s HTTP: alert=%v behavior=%d err=%v", line, r.Alert, r.Evidence.Kind, e)
		}
		if r, e := p.DetectPayload(req); e != nil || r.Alert {
			t.Errorf("%s record: alert=%v family=%v err=%v", line, r.Alert, r.Family, e)
		}
	}
	for _, n := range []int{68, 70, 71, 128, 256, 512} {
		boundary := strings.Repeat("b", n)
		body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\nAnnual report\r\n--" + boundary + "--\r\n"
		ct := "multipart/form-data; boundary=" + boundary
		declaration := []byte(ct)
		boundaryFact := plans.MIMEParameters().RecordParameter(declaration)
		if boundaryFact.Role != plans.MIMEBoundary || boundaryFact.Status != 0 || boundaryFact.ValueEnd-boundaryFact.ValueStart != n {
			t.Fatalf("missing declared boundary of width %d", n)
		}
		if recordBoundaryAnomaly(declaration, boundaryFact, []byte(body)) {
			t.Errorf("matched boundary width %d", n)
		}
		declaration = append(declaration, 'Z')
		if !recordBoundaryAnomaly(declaration, plans.MIMEParameters().RecordParameter(declaration), []byte(body)) {
			t.Errorf("mismatched boundary width %d", n)
		}
		req := []byte(fmt.Sprintf("POST /reports HTTP/1.1\r\nHost: shop.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", ct, len(body), body))
		if r, e := d.DetectInto(req, cfg, nil, w); e != nil || r.Alert {
			t.Errorf("matched boundary width %d alert=%v behavior=%d err=%v", n, r.Alert, r.Evidence.Kind, e)
		}
	}
}
