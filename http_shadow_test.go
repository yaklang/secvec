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

func TestHTTPShadowUncertainty(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{[]byte(shadowExample), []byte("GET / HTTP/1.1\r\n\r\n")} {
		for _, input := range []HTTPInputState{HTTPInputUnknown, HTTPInputPartial, 255} {
			_, s, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: input})
			if err != nil || s.Status&HTTPStatusUnknownContext == 0 || s.Reasons&HTTPUnverifiedInput == 0 ||
				s.Action != HTTPObserve && s.Action != HTTPReview || input == HTTPInputPartial && (s.Status&HTTPStatusIncomplete == 0 || s.Action != HTTPReview) {
				t.Fatalf("unverified input: %+v %v", s, err)
			}
		}
	}
	opts := HTTPShadowOptions{Input: HTTPInputComplete}
	raw := []byte(shadowExample)
	_, missing, err := d.ShadowInto(nil, cfg, nil, w, opts)
	if err == nil || missing.Action != HTTPReview || missing.Issues != HTTPInputMissing || missing.Status&HTTPStatusIncomplete == 0 {
		t.Fatal("missing", missing, err)
	}
	for _, bad := range []*HTTPDetector{nil, {}} {
		_, s, err := bad.ShadowInto(raw, cfg, nil, w, opts)
		if err == nil || s.Action != HTTPReview || s.Status&HTTPStatusModelError == 0 || s.WouldBlock() {
			t.Fatal("model", s, err)
		}
	}
	cfg.Limits.MaxBytes = 1
	r, s, err := d.ShadowInto(raw, cfg, nil, w, opts)
	if err != nil || !r.Incomplete || s.Action != HTTPReview || s.Status&HTTPStatusBudgetExceeded == 0 {
		t.Fatal("budget", s, err)
	}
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

func TestHTTPShadowWorkers(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	records := []struct {
		raw  []byte
		opts HTTPShadowOptions
		want HTTPShadowDecision
	}{
		{raw: []byte(shadowExample), opts: HTTPShadowOptions{Input: HTTPInputComplete}},
		{raw: []byte("GET /items?color=blue HTTP/1.1\r\nHost: shop.invalid\r\n\r\n")},
		{raw: []byte(shadowExample), opts: HTTPShadowOptions{Input: HTTPInputPartial, Scores: true}},
		{raw: []byte("GET /shop HTTP/1.1\r\n\r\n"), opts: HTTPShadowOptions{Input: HTTPInputComplete}},
	}
	for i := range records {
		tc := &records[i]
		_, tc.want, err = d.ShadowInto(tc.raw, cfg, nil, w, tc.opts)
		if err != nil {
			t.Fatal(err)
		}
		if !tc.opts.Scores {
			n := testing.AllocsPerRun(50, func() {
				if _, got, err := d.ShadowInto(tc.raw, cfg, nil, w, tc.opts); err != nil || got != tc.want {
					t.Fatalf("worker mismatch: %+v %v", got, err)
				}
			})
			if n != 0 {
				t.Fatalf("warm shadow allocations: %v", n)
			}
		}
	}
	for i := 0; i < 4; i++ {
		start := i
		t.Run("shared detector", func(t *testing.T) {
			t.Parallel()
			var local HTTPRegionWorkspace
			defer local.Close()
			for j := 0; j < 64; j++ {
				tc := records[(j+start)%len(records)]
				if j%3 == 0 {
					if _, err := d.DetectInto(tc.raw, cfg, nil, &local); err != nil {
						t.Fatal(err)
					}
				}
				if _, got, err := d.ShadowInto(tc.raw, cfg, nil, &local, tc.opts); err != nil || got != tc.want {
					t.Fatalf("shared detector mismatch: %+v %v", got, err)
				}
			}
		})
	}
}

func FuzzHTTPShadow(f *testing.F) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		f.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		f.Fatal(err)
	}
	cfg.Limits.MaxRegions = 128
	f.Add([]byte(shadowExample), uint8(1))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"), uint8(2))
	f.Add([]byte("POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n"), uint8(1))
	var w HTTPRegionWorkspace
	f.Cleanup(func() { w.Close() })
	f.Fuzz(func(t *testing.T, b []byte, i uint8) {
		if len(b) > 256<<10 {
			return
		}
		o := HTTPShadowOptions{Input: HTTPInputState(i)}
		r, s, err := d.ShadowInto(b, cfg, nil, &w, o)
		if s.Action == HTTPBlock || s.Action == "" {
			t.Fatalf("invalid action %+v", s)
		}
		if s.Action == HTTPWouldBlock || s.Action == HTTPAllow {
			if err != nil || o.Input != HTTPInputComplete || r.Alert != s.WouldBlock() || r.Review || r.Incomplete || s.Status != 0 || s.Issues != 0 || r.PolicyViolation != 0 || r.Regions.Stats.ProtocolAnomaly() {
				t.Fatalf("unsafe disposition %+v", s)
			}
		}
		if s.WouldBlock() && (s.Rank < 1 || s.Rank > len(r.Regions.Fields) || r.Regions.Fields[s.Rank-1].Index != r.Evidence.Index || !s.RequestHigh || !s.ValueHigh || s.Family == "") {
			t.Fatal(s)
		}
		if err != nil {
			return
		}
		o.Scores = true
		_, full, err := d.ShadowInto(b, cfg, nil, &w, o)
		if err != nil || !sameShadowPolicy(s, full) {
			t.Fatalf("policy drift %+v %+v %v", s, full, err)
		}
	})
}

func verifiedReviewRequest() []byte {
	const body = `{"media":{"image":"//images.example.com/photos/bbbbbbbbbbbbbbbbbbbbbbbb/preview",` +
		`"items":[{"url":"//static.example.com/0/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/preview"},` +
		`{"url":"//static.example.com/1/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/preview"}]}}`
	return []byte("POST /media HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\n\r\n" + body)
}

// The image is verified metadata. Its two siblings are URL targets and
// still need model review even when the first field is already resolved.
func TestHTTPShadowVerifiedReview(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var ref HTTPRegionWorkspace
	defer ref.Close()
	raw := verifiedReviewRequest()
	want, err := d.DetectInto(raw, cfg, nil, &ref)
	if err != nil || !want.BaseAlert || want.Outcome != HTTPReviewPassed || want.Alert || want.Review || want.Incomplete ||
		want.ReviewFields != 2 || want.ReviewTrees == 0 {
		t.Fatalf("ordinary review outcome=%d fields=%d, err=%v", want.Outcome, want.ReviewFields, err)
	}
	for _, input := range []HTTPInputState{HTTPInputComplete, HTTPInputPartial, HTTPInputComplete} {
		got, shadow, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: input, Scores: true})
		if err != nil || !reflect.DeepEqual(want, got) {
			t.Fatalf("shadow review outcome=%d fields=%d, want %d/%d, err=%v", got.Outcome, got.ReviewFields, want.Outcome, want.ReviewFields, err)
		}
		if input == HTTPInputPartial && shadow.Action != HTTPReview || input == HTTPInputComplete && shadow.Action != HTTPAllow {
			t.Fatalf("input=%d action=%v", input, shadow.Action)
		}
	}
}
