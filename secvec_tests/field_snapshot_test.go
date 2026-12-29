//go:build minirehs_regions

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"reflect"
	"testing"
)

func TestFieldSessionSyntaxViews(t *testing.T) {
	var s sv.FieldSession
	var fields []sv.FieldResult
	if err := s.Reset(plans.FlowQuery, 18, func(r sv.FieldResult) { fields = append(fields, r) }); err != nil {
		t.Fatal(err)
	}
	input := []byte("x=axios%28url%29&y=z(2)&z=5%3D5")
	if n, err := s.Feed(input, true); err != nil || n != len(input) || len(fields) != 6 {
		t.Fatal(n, err, len(fields))
	}
	clear(input)
	if !s.Coverage().TransportComplete() {
		t.Fatal("framing", s.Coverage())
	}
	a, ok := fields[1].Syntax(ragel.PercentView)
	if !ok || !a.Has(vecplan.NetworkCall) || !a.Has(vecplan.Call) || a.Labels&vecplan.Network == 0 {
		t.Fatal("missing derived invocation", ok, a)
	}
	raw, ok := fields[1].Syntax(ragel.RawView)
	if !ok || raw.Has(vecplan.NetworkCall) {
		t.Fatal("derived call leaked onto raw")
	}
	if _, ok := fields[1].Syntax(ragel.JSONView); ok {
		t.Fatal("claimed an unavailable view")
	}
	plain, ok := fields[3].Syntax(ragel.RawView)
	if !ok || plain.Has(vecplan.NetworkCall) || !plain.Has(vecplan.Call) {
		t.Fatal("cross-field labels", plain)
	}
	n, ok := fields[5].Syntax(ragel.PercentView)
	if !ok || n.Expression.True != 1 || n.Expression.False != 0 {
		t.Fatal("missing comparison", n)
	}
}

func TestFieldSessionDetachedTypes(t *testing.T) {
	var walk func(reflect.Type)
	walk = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Array:
			walk(typ.Elem())
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				walk(typ.Field(i).Type)
			}
		case reflect.Map, reflect.Func, reflect.UnsafePointer, reflect.Pointer, reflect.Chan, reflect.Interface, reflect.Slice:
			t.Errorf("borrowed or executable storage %v", typ)
		case reflect.String:
			if typ != reflect.TypeOf(sv.LocBody) && typ != reflect.TypeOf(sv.HTTPAlertRequest) {
				t.Errorf("open text field %v", typ)
			}
		}
	}
	for _, v := range []any{sv.FieldResult{}, sv.FieldCoverage{}, sv.FieldSyntax{}, sv.HTTPSelectedField{}, sv.HTTPDecision{}, ragel.GrammarEvent{}} {
		walk(reflect.TypeOf(v))
	}
}

func TestFieldSessionSelectedHTTP(t *testing.T) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPMultiConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DisableSparseActive = true
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	var m sv.HTTPSourceMap
	var fields []sv.HTTPSelectedField
	for iReq, req := range []string{"GET /items?color=green&item=8 HTTP/1.1\r\nHost: example.org\r\n\r\n", "POST /ingest?item=8 HTTP/1.1\r\nHost: example.invalid\r\nContent-Encoding: unknown-codec\r\nContent-Length: 4\r\n\r\ndata", "POST /items HTTP/1.1\r\nContent-Length: 100\r\n\r\nabc"} {
		b := []byte(req)
		r, tr, e := d.DetectSourceTraceInto(b, cfg, nil, &w, nil, &m)
		if e != nil {
			t.Fatal(e)
		}
		why := r.ReviewReasons()
		decision, got := r.SelectionInto(fields, &m)
		if len(got) == 0 || len(got) != len(r.Regions.Fields) || decision.Reasons != why || decision.Issues != r.Regions.CoverageIssues() || decision.Review != r.Review || decision.Alert != r.Alert || decision.Incomplete != r.Incomplete {
			t.Fatal(decision, len(got))
		}
		for i, v := range got {
			old := r.Regions.Fields[i]
			if old.Index != v.Index || old.Rank != v.Score || v.Position != i+1 || v.Index >= len(m.Fields) || v.Source != m.Fields[v.Index] || v.Vector != old.Vector || v.Identifier != old.Identifier || v.Prediction != old.Prediction || v.Location != old.Location || tr[v.Index].Rank != v.Position {
				t.Fatal("wrong selection", i, v.Index)
			}
		}
		if iReq == 1 && (decision.Reasons&sv.ReviewUnsupportedEncoding == 0 || !decision.Incomplete || !decision.Review || decision.Reasons&sv.ReviewCoverageIncomplete == 0) {
			t.Fatal("lost incomplete review", decision)
		}
		if iReq == 2 && (!decision.Incomplete || decision.Issues&sv.HTTPBodyLengthMismatch == 0 || decision.Reasons != 0 && decision.Alert) {
			t.Fatal("lost framing issue", decision)
		}
		saved := got[0]
		clear(b)
		clear(m.Fields)
		clear(r.Regions.Fields)
		clear(tr)
		if got[0] != saved {
			t.Fatal("snapshot aliases workspace")
		}
		fields = got
	}
}
