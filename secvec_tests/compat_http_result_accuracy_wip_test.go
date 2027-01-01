//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"encoding/json"
	"github.com/yaklang/secvec"
	"reflect"
	"strings"
	"testing"
)

func TestHTTPDetectionResult(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	var ref secvec.HTTPRegionWorkspace
	defer ref.Close()
	if err := w.SetStructureOptions(secvec.FieldRankStructure()); err != nil {
		t.Fatal(err)
	}
	if err := ref.SetStructureOptions(secvec.FieldRankStructure()); err != nil {
		t.Fatal(err)
	}
	var detached secvec.DetectionResult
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
		native, s, err := d.ShadowInto(raw, cfg, nil, &ref, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete, Scores: true})
		if err != nil {
			t.Fatal(err)
		}
		legacy, trace, spans, err := d.DetectSpanTraceInto(raw, cfg, nil, &ref, nil, nil)
		if err != nil || !reflect.DeepEqual(native, legacy) {
			t.Fatal("invalid reference")
		}
		o, err := d.DetectResultInto(raw, cfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || o.Alert != legacy.Alert || o.Review != legacy.Review || o.Attribution != string(legacy.Attribution.Source) || o.Family != s.Family || o.RiskSource != secvec.HTTPRequestRisk || o.RiskScore != s.RequestScore || o.AttackProbability != nil || o.Confidence != nil {
			t.Fatalf("independent result %+v %v", o, err)
		}
		if !bytes.Equal(before, raw) || w.TraceState().Fields || w.TraceState().Wire || o.Coverage.InputBytes != len(raw) || o.Coverage.Selected != len(legacy.Regions.Fields) || o.Coverage.Issues != legacy.Regions.CoverageIssues() || o.Coverage.Complete != (s.Status&secvec.HTTPStatusIncomplete == 0) {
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
			if ok != (o.Syntax != nil) || ok && *o.Syntax != p.DetectionSyntax() {
				t.Fatal("wrong grammar evidence")
			}
		} else if f != nil || o.Syntax != nil || o.Evidence.End != 0 {
			t.Fatal("inferred unsupported field")
		}
		if text == shadowExample {
			if f == nil || o.Syntax == nil || o.Evidence.End <= o.Evidence.Start || f.Location != secvec.LocCookie || o.Family != secvec.ClassCMDi || !o.ShouldAlert(secvec.DetectionPolicy{}) || o.ShouldBlock(secvec.DetectionPolicy{}) {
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

func TestHTTPDetailDetached(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	if err = w.SetStructureOptions(secvec.FieldRankStructure()); err != nil {
		t.Fatal(err)
	}
	raw := []byte(shadowExample)
	run := func() secvec.DetectionResult {
		out, err := d.DetectResultInto(raw, cfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || out.Syntax == nil || out.Evidence.Field == nil {
			t.Fatalf("missing detail %v", err)
		}
		return out
	}
	first := run()
	f, s := *first.Evidence.Field, *first.Syntax
	var next secvec.DetectionResult
	if n := testing.AllocsPerRun(50, func() { next = run() }); n > 1 {
		t.Fatalf("detached detail allocations=%g", n)
	}
	if !reflect.DeepEqual(first, next) {
		t.Fatal("changed on reuse")
	}
	*next.Evidence.Field = secvec.DetectionField{}
	*next.Syntax = secvec.DetectionSyntax{}
	if *first.Evidence.Field != f || *first.Syntax != s {
		t.Fatal("aliased earlier result")
	}
	position := f.Rank - 1
	v, ok := w.RegionStructure(position)
	if !ok || v.DetectionSyntax() != s {
		t.Fatal("missing projection")
	}
	v.Tracks[v.Primary].Present = false
	other, ok := w.RegionStructure(position)
	if !ok || !other.Tracks[other.Primary].Present {
		t.Fatal("public projection was borrowed")
	}
}
