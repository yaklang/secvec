//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"strconv"
	"testing"

	"github.com/yaklang/secvec"
)

// Reuse the single-field command grammar fixture from TestScreenFieldBehavior.
// The two forests and a single-track behavior independently support this field.
const shadowExample = "GET / HTTP/1.1\r\nCookie: k=x|echo 'a'|echo \"b\"\r\n\r\n"

func sameShadowPolicy(fast, full secvec.HTTPShadowDecision) bool {
	if !full.Scored || fast.Scored {
		return false
	}
	full.RequestScore, full.ValueScore, full.Scored = 0, 0, false
	if !fast.ValueTested && fast.Reasons != 0 && fast.Action != secvec.HTTPWouldBlock {
		full.ValueTested, full.ValueHigh = false, false
	}
	return fast == full
}

func TestHTTPShadowUncertainty(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{[]byte(shadowExample), []byte("GET / HTTP/1.1\r\n\r\n")} {
		for _, input := range []secvec.HTTPInputState{secvec.HTTPInputUnknown, secvec.HTTPInputPartial, 255} {
			_, s, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: input})
			if err != nil || s.Status&secvec.HTTPStatusUnknownContext == 0 || s.Reasons&secvec.HTTPUnverifiedInput == 0 ||
				s.Action != secvec.HTTPObserve && s.Action != secvec.HTTPReview || input == secvec.HTTPInputPartial && (s.Status&secvec.HTTPStatusIncomplete == 0 || s.Action != secvec.HTTPReview) {
				t.Fatalf("unverified input: %+v %v", s, err)
			}
		}
	}
	opts := secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}
	raw := []byte(shadowExample)
	_, missing, err := d.ShadowInto(nil, cfg, nil, w, opts)
	if err == nil || missing.Action != secvec.HTTPReview || missing.Issues != secvec.HTTPInputMissing || missing.Status&secvec.HTTPStatusIncomplete == 0 {
		t.Fatal("missing", missing, err)
	}
	for _, bad := range []*secvec.HTTPDetector{nil, {}} {
		_, s, err := bad.ShadowInto(raw, cfg, nil, w, opts)
		if err == nil || s.Action != secvec.HTTPReview || s.Status&secvec.HTTPStatusModelError == 0 || s.WouldBlock() {
			t.Fatal("model", s, err)
		}
	}
	cfg.Limits.MaxBytes = 1
	r, s, err := d.ShadowInto(raw, cfg, nil, w, opts)
	if err != nil || !r.Incomplete || s.Action != secvec.HTTPReview || s.Status&secvec.HTTPStatusBudgetExceeded == 0 {
		t.Fatal("budget", s, err)
	}
}

func TestHTTPShadowWorkers(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	records := []struct {
		raw  []byte
		opts secvec.HTTPShadowOptions
		want secvec.HTTPShadowDecision
	}{
		{raw: []byte(shadowExample), opts: secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}},
		{raw: []byte("GET /items?color=blue HTTP/1.1\r\nHost: shop.invalid\r\n\r\n")},
		{raw: []byte(shadowExample), opts: secvec.HTTPShadowOptions{Input: secvec.HTTPInputPartial, Scores: true}},
		{raw: []byte("GET /shop HTTP/1.1\r\n\r\n"), opts: secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}},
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
			var local secvec.HTTPRegionWorkspace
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
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		f.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		f.Fatal(err)
	}
	cfg.Limits.MaxRegions = 128
	f.Add([]byte(shadowExample), uint8(1))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"), uint8(2))
	f.Add([]byte("POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n"), uint8(1))
	var w secvec.HTTPRegionWorkspace
	f.Cleanup(func() { w.Close() })
	f.Fuzz(func(t *testing.T, b []byte, i uint8) {
		if len(b) > 256<<10 {
			return
		}
		o := secvec.HTTPShadowOptions{Input: secvec.HTTPInputState(i)}
		r, s, err := d.ShadowInto(b, cfg, nil, &w, o)
		if s.Action == secvec.HTTPBlock || s.Action == "" {
			t.Fatalf("invalid action %+v", s)
		}
		if s.Action == secvec.HTTPWouldBlock || s.Action == secvec.HTTPAllow {
			if err != nil || o.Input != secvec.HTTPInputComplete || r.Alert != s.WouldBlock() || r.Review || r.Incomplete || s.Status != 0 || s.Issues != 0 || r.PolicyViolation != 0 || r.Regions.Stats.ProtocolAnomaly() {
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
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var ref secvec.HTTPRegionWorkspace
	defer ref.Close()
	raw := verifiedReviewRequest()
	want, err := d.DetectInto(raw, cfg, nil, &ref)
	if err != nil || !want.BaseAlert || want.Outcome != secvec.HTTPReviewPassed || want.Alert || want.Review || want.Incomplete ||
		want.ReviewFields != 2 || want.ReviewTrees == 0 {
		t.Fatalf("ordinary review outcome=%d fields=%d, err=%v", want.Outcome, want.ReviewFields, err)
	}
	for _, input := range []secvec.HTTPInputState{secvec.HTTPInputComplete, secvec.HTTPInputPartial, secvec.HTTPInputComplete} {
		got, shadow, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: input, Scores: true})
		if err != nil || !reflect.DeepEqual(want, got) {
			t.Fatalf("shadow review outcome=%d fields=%d, want %d/%d, err=%v", got.Outcome, got.ReviewFields, want.Outcome, want.ReviewFields, err)
		}
		if input == secvec.HTTPInputPartial && shadow.Action != secvec.HTTPReview || input == secvec.HTTPInputComplete && shadow.Action != secvec.HTTPAllow {
			t.Fatalf("input=%d action=%v", input, shadow.Action)
		}
	}
}
