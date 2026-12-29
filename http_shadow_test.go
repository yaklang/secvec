//go:build minirehs_regions

package secvec

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Reuse the single-field command grammar fixture from TestScreenFieldBehavior.
// The two forests and a single-track behavior independently support this field.
const shadowExample = "GET / HTTP/1.1\r\nCookie: k=x|echo 'a'|echo \"b\"\r\n\r\n"

func TestHTTPShadowEvidence(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	opts := HTTPShadowOptions{Input: HTTPInputComplete}
	var ref HTTPRegionWorkspace
	defer ref.Close()
	for pass := 0; pass < 3; pass++ {
		for _, tc := range []struct {
			raw    string
			action HTTPAction
			status HTTPStatus
		}{
			{shadowExample, HTTPWouldBlock, 0},
			{"GET /?color=blue HTTP/1.1\r\nHost: shop.invalid\r\n\r\n", HTTPAllow, 0},
			{"GET /?itemUrl=javascript%3Aconfirm%282%29 HTTP/1.1\r\n\r\n", HTTPObserve, 0},
			{"GET /?page=1 HTTP/1.1\r\nHost: shop.invalid\r\n", HTTPReview, HTTPStatusIncomplete | HTTPStatusProtocolError},
			{strings.Replace(shadowExample, "Cookie:", "Content-Length: 7\r\nCookie:", 1), HTTPReview, HTTPStatusIncomplete | HTTPStatusProtocolError},
			{"POST / HTTP/1.1\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc", HTTPReview, HTTPStatusIncomplete | HTTPStatusDecodeError},
		} {
			raw := []byte(tc.raw)
			want, err := d.DetectInto(raw, cfg, nil, &ref)
			if err != nil {
				t.Fatal(err)
			}
			got, s, err := d.ShadowInto(raw, cfg, nil, w, opts)
			if err != nil || !reflect.DeepEqual(want, got) || s.Action != tc.action || s.Status&tc.status != tc.status || s.WouldBlock() != (tc.action == HTTPWouldBlock) || s.Scored {
				t.Fatalf("action %s, status %x: %+v (%v)", tc.action, tc.status, s, err)
			}
			if s.WouldBlock() && (!got.Alert || !s.RequestHigh || !s.ValueTested || !s.ValueHigh || s.Rank == 0 ||
				s.Behavior != HTTPBehaviorCommand || s.Family != ClassCMDi || s.Location != LocCookie || s.Index != got.Evidence.Index) {
				t.Fatalf("missing evidence %+v", s)
			}
			audit := opts
			audit.Scores = true
			got, full, err := d.ShadowInto(raw, cfg, nil, w, audit)
			if err != nil || !reflect.DeepEqual(want, got) || !full.Scored || full.RequestScore < 0 || full.RequestScore > 1 ||
				full.RequestHit != (full.RequestScore >= sigmoid64(d.filter.request.cut)) ||
				full.RequestHigh != (full.RequestScore >= sigmoid64(d.filter.highRequest.cut)) ||
				full.ValueTested && full.ValueHigh != (full.ValueScore >= sigmoid64(d.filter.high.cut)) {
				t.Fatalf("audit mismatch: %+v (%v)", full, err)
			}
			if !sameShadowPolicy(s, full) {
				t.Fatalf("audit changed policy: %+v vs %+v", full, s)
			}
		}
	}
}

func sameShadowPolicy(fast, full HTTPShadowDecision) bool {
	if !full.Scored || fast.Scored {
		return false
	}
	full.RequestScore, full.ValueScore, full.Scored = 0, 0, false
	if !fast.ValueTested && fast.Reasons != 0 && fast.Action != HTTPWouldBlock {
		full.ValueTested, full.ValueHigh = false, false
	}
	return fast == full
}

func TestHTTPShadowAttribution(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(shadowExample)
	r, s, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete})
	if err != nil || !s.WouldBlock() {
		t.Fatal(s, err)
	}
	// An independent policy decision or a recovered protocol discrepancy
	// cannot be hidden by a positive detector.
	r.PolicyViolation = HTTPUnknownField
	r.Regions.Stats.UnfoldedHeaders = 1
	s.coverage(&r, HTTPInputComplete)
	want := HTTPStatusPolicyViolation | HTTPStatusProtocolError
	if s.Status&want != want || s.WouldBlock() {
		t.Fatal("policy", s)
	}
	for _, probe := range []string{"missing", "stale", "cross-field", "duplicate", "ambiguous", "document"} {
		r, s, err = d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete})
		if err != nil || !s.WouldBlock() {
			t.Fatal(s, err)
		}
		s.ValueTested, s.ValueHigh = false, false
		a := &r.Regions.Fields[s.Rank-1]
		switch probe {
		case "missing":
			s.Location = ""
		case "stale":
			a.Vector[DimHTTPParamRisk] = 0
		case "cross-field":
			r.Evidence.Index++
		case "duplicate":
			a.Vector[DimHTTPParamRepeated] = 1
		case "ambiguous":
			w.views.fields[s.Index].conflict = true
		case "document":
			a.Vector[DimHTTPParamRole], a.Vector[DimHTTPParamRoleConfidence] = float32(HTTPRoleDocument)/float32(HTTPRoleMetadata), 1
		}
		s.corroborate(&r, w, d.filter, false)
		if s.Reasons == 0 || s.WouldBlock() || probe == "stale" && s.ValueTested {
			t.Fatal(probe, s)
		}
	}
}

func verifiedReviewRequest() []byte {
	const body = `{"media":{"image":"//images.example.com/photos/bbbbbbbbbbbbbbbbbbbbbbbb/preview",` +
		`"items":[{"url":"//static.example.com/0/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/preview"},` +
		`{"url":"//static.example.com/1/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/preview"}]}}`
	return []byte("POST /media HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\n\r\n" + body)
}
