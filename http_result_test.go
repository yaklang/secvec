//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestHTTPDetectionResult(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	var ref HTTPRegionWorkspace
	defer ref.Close()
	if err := w.SetStructureOptions(FieldRankStructure()); err != nil {
		t.Fatal(err)
	}
	if err := ref.SetStructureOptions(FieldRankStructure()); err != nil {
		t.Fatal(err)
	}
	var detached DetectionResult
	for _, text := range []string{
		shadowExample,
		"GET /?q=private%20example&n=42 HTTP/1.1\r\nHost: app.invalid\r\n\r\n",
		"GET /?foo=123 HTTP/1.1\r\nHost: app.invalid\r\n",
		"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"tags":["a","b"],"name":"private item"}`,
		strings.Replace(shadowExample, "Cookie: k=", "Cookie: k=other; k=", 1),
		shadowExample,
	} {
		raw := []byte(text)
		before := bytes.Clone(raw)
		native, s, err := d.ShadowInto(raw, cfg, nil, &ref, HTTPShadowOptions{Input: HTTPInputComplete, Scores: true})
		if err != nil {
			t.Fatal(err)
		}
		legacy, trace, spans, err := d.DetectSpanTraceInto(raw, cfg, nil, &ref, nil, nil)
		if err != nil || !reflect.DeepEqual(native, legacy) {
			t.Fatal("invalid reference")
		}
		o, err := d.DetectResultInto(raw, cfg, nil, w, HTTPInputComplete)
		if err != nil || o.Alert != legacy.Alert || o.Review != legacy.Review || o.Attribution != string(legacy.Attribution.Source) || o.Family != s.Family || o.RiskSource != HTTPRequestRisk || o.RiskScore != s.RequestScore || o.AttackProbability != nil || o.Confidence != nil {
			t.Fatalf("independent result %+v %v", o, err)
		}
		if !bytes.Equal(before, raw) || w.trace != nil || w.wireTrace != nil || o.Coverage.InputBytes != len(raw) || o.Coverage.Selected != len(legacy.Regions.Fields) || o.Coverage.Issues != legacy.Regions.CoverageIssues() || o.Coverage.Complete != (s.Status&HTTPStatusIncomplete == 0) {
			t.Fatal("input or coverage changed")
		}
		f := o.Evidence.Field
		if legacy.Attribution.Location != "" {
			if f == nil || f.Index != legacy.Attribution.Index || f.Location != legacy.Attribution.Location || f.Component != trace[f.Index].Component || f.Container != trace[f.Index].Container || f.Rank != trace[f.Index].Rank || f.Position != trace[f.Index].PositionRole {
				t.Fatalf("lost field %+v", f)
			}
			if sp := spans[f.Index]; o.Evidence.Start != sp.Start || o.Evidence.End != sp.End {
				t.Fatal("invalid wire span")
			}
			p, ok := ref.RegionStructure(f.Rank - 1)
			if ok != (o.Syntax != nil) || ok && *o.Syntax != detectionSyntax(&p) {
				t.Fatal("wrong grammar evidence")
			}
		} else if f != nil || o.Syntax != nil || o.Evidence.End != 0 {
			t.Fatal("inferred unsupported field")
		}
		if text == shadowExample {
			if f == nil || o.Syntax == nil || o.Evidence.End <= o.Evidence.Start || f.Location != LocCookie || o.Family != ClassCMDi || !o.ShouldAlert(DetectionPolicy{}) || o.ShouldBlock(DetectionPolicy{}) {
				t.Fatalf("unexpected attributed observation %+v", o)
			}
			if detached.Evidence.Field == nil {
				detached = o
			} else if !reflect.DeepEqual(detached, o) {
				t.Fatal("workspace reuse changed prior result")
			}
		}
		clear(raw)
		data, err := json.Marshal(o)
		if err != nil || bytes.Contains(data, []byte("private")) || bytes.Contains(data, []byte("echo")) || bytes.Contains(data, []byte("attack_probability")) {
			t.Fatal("unexpected observation data")
		}
	}
}

func TestHTTPResultCoverage(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	p := DetectionPolicy{Source: HTTPRequestRisk, AlertAt: .01, BlockAt: .01}
	for _, input := range []HTTPInputState{HTTPInputComplete, HTTPInputUnknown, HTTPInputPartial, 255, HTTPInputComplete} {
		r, err := d.DetectResultInto([]byte(shadowExample), cfg, nil, w, input)
		if (err != nil) != (input == 255) {
			t.Fatalf("invalid state %d error %v", input, err)
		}
		complete := input == HTTPInputComplete
		if r.Coverage.Complete != complete || r.ShouldReview(p) == complete || r.ShouldBlock(p) != complete || r.ShouldAlert(p) != complete || r.ShouldBlock(DetectionPolicy{}) {
			t.Fatalf("input %d flags %+v", input, r)
		}
		if !complete && r.Uncertainty&UnverifiedCapture == 0 {
			t.Fatal("capture assumed")
		}
	}
	for _, worker := range []*HTTPRegionWorkspace{nil, w} {
		r, err := d.DetectResultInto(nil, cfg, nil, worker, HTTPInputComplete)
		if err == nil || !r.ShouldReview(p) || r.RiskSource != "" || r.Coverage.Complete || r.Evidence.Field != nil {
			t.Fatal("fabricated result after error")
		}
	}
	cfg.Limits.MaxBytes = 1
	r, err := d.DetectResultInto([]byte(shadowExample), cfg, nil, w, HTTPInputComplete)
	if err != nil || r.Coverage.Complete || !r.ShouldReview(p) || r.ShouldBlock(p) || r.Coverage.Issues == 0 {
		t.Fatalf("budget %+v %v", r, err)
	}
}

func TestHTTPResultScoreAndTraceReuse(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	for _, raw := range [][]byte{regionCookieRequest(48), nil, []byte(shadowExample), regionCookieRequest(2)} {
		result, err := d.DetectResultInto(raw, cfg, nil, w, HTTPInputComplete)
		if w.wireTrace != nil || !reflect.DeepEqual(w.resultTrace, httpWireTrace{}) {
			t.Fatal("borrowed trace survived detection")
		}
		if len(raw) == 0 {
			if err == nil || !result.Review {
				t.Fatal("empty input")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		// Independent reference using the original full forest.
		native, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		report := HTTPMultiReport{Regions: native.Regions}
		copy(report.Vector[:128], w.global[:])
		report.pool()
		want := sigmoid64(d.filter.request.forest.margin(report.Vector[:]))
		scored, shadow, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Scores: true, Input: HTTPInputComplete})
		if err != nil || scored.RequestTrees != native.RequestTrees || !shadow.Scored || shadow.RequestScore != want || result.RiskScore != want {
			t.Fatalf("request score or decision changed at %d trees", native.RequestTrees)
		}
	}
}

func TestHTTPResultThenBorrowedVectors(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	raw := []byte("GET /shop?item=coat&size=34 HTTP/1.1\r\nHost: example.test\r\n\r\n")
	ref, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || len(ref.Regions.Fields) == 0 {
		t.Fatalf("missing reference fields, err=%v", err)
	}
	want := ref.Regions.Fields[0].Vector
	if [8]float32(want[DimHTTPParamSketchStart:]) == [8]float32{} {
		t.Fatal("empty reference sketch")
	}
	for _, input := range [][]byte{nil, raw} {
		_, err = d.DetectResultInto(input, cfg, nil, w, HTTPInputComplete)
		if (err != nil) != (input == nil) || w.omitKeySketch {
			t.Fatalf("workspace state after detached result, err=%v", err)
		}
		for _, scores := range []bool{true, false} {
			got, _, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete, Scores: scores})
			if err != nil || len(got.Regions.Fields) == 0 || got.Regions.Fields[0].Vector != want {
				t.Fatalf("borrowed field changed, scores=%t err=%v", scores, err)
			}
		}
	}
}

func TestHTTPDetailDetached(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	if err = w.SetStructureOptions(FieldRankStructure()); err != nil {
		t.Fatal(err)
	}
	raw := []byte(shadowExample)
	run := func() DetectionResult {
		out, err := d.DetectResultInto(raw, cfg, nil, w, HTTPInputComplete)
		if err != nil || out.Syntax == nil || out.Evidence.Field == nil {
			t.Fatalf("missing detail %v", err)
		}
		return out
	}
	first := run()
	f, s := *first.Evidence.Field, *first.Syntax
	var next DetectionResult
	if n := testing.AllocsPerRun(50, func() { next = run() }); n > 1 {
		t.Fatalf("detached detail allocations=%g", n)
	}
	if !reflect.DeepEqual(first, next) {
		t.Fatal("changed on reuse")
	}
	*next.Evidence.Field = DetectionField{}
	*next.Syntax = DetectionSyntax{}
	if *first.Evidence.Field != f || *first.Syntax != s {
		t.Fatal("aliased earlier result")
	}
	position := f.Rank - 1
	v, ok := w.RegionStructure(position)
	if !ok || detectionSyntax(&v) != s {
		t.Fatal("missing projection")
	}
	v.Tracks[v.Primary].Present = false
	other, ok := w.RegionStructure(position)
	if !ok || !other.Tracks[other.Primary].Present {
		t.Fatal("public projection was borrowed")
	}
}
