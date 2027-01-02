//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// Capture once, reuse the scanner, then project in reverse order without
// retaining a region or the original input. The two exclusion dictionaries
// refer to the same physical view but have independent meanings.
func TestLineShapeCommitAndProject(t *testing.T) {
	cases := []struct {
		source string
		match  func(projector.DocumentFacts) bool
	}{
		{"a,b\nc,d", func(d projector.DocumentFacts) bool { return d.PlainCSV && !d.PlainKVRecord }},
		{"a,b\nc,d,e", func(d projector.DocumentFacts) bool { return !d.PlainCSV }},
		{"one = 3\r\ntwo: 4", func(d projector.DocumentFacts) bool { return d.PlainKVRecord }},
		{"Name: value\nDate: today\n\nentry", func(d projector.DocumentFacts) bool { return d.PlainHeaderBody && d.HeaderLineCount == 2 }},
		{"GET /news HTTP/1.1\r\nHost: example.org\r\n\r\n", func(d projector.DocumentFacts) bool { return d.PlainHTTPKind == 1 }},
		{"GET /news HTTP/1.1\r\nHost: example.org\r\nhOsT: example.org\r\n\r\n", func(d projector.DocumentFacts) bool { return d.PlainHTTPKind == 0 }},
		{"(name + size)", func(d projector.DocumentFacts) bool { return d.PlainCodeJSExpr && !d.HasProjectPath }},
		{"(window)", func(d projector.DocumentFacts) bool { return !d.PlainCodeJSExpr && !d.HasProjectPath }},
		{"('/HOME')", func(d projector.DocumentFacts) bool { return d.PlainCodeJSExpr && d.HasProjectPath }},
		{"{\"title\":\"window\"}", func(d projector.DocumentFacts) bool { return d.BalancedJSONObj && !d.HasProjectPath }},
	}
	plan := plans.DocumentShapes()
	b := ragel.NewBuilder()
	if err := b.ObserveLineShapes(plan, 1, 0); err != nil {
		t.Fatal(err)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, program := range []*ragel.Program{p, p.PureGoView()} {
		cursor, err := program.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer cursor.Close()
		snapshots := make([]ragel.LineShapeFacts, 0, len(cases))
		if err := cursor.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
			v, known := plan.Capture(o.Facts(), ragel.ViewSpec{Kind: ragel.ViewRaw})
			if !known || !v.Rows {
				t.Fatalf("no fact for field %d", len(snapshots))
			}
			snapshots = append(snapshots, v)
		}); err != nil {
			t.Fatal(err)
		}
		var data [][]byte
		for i, tc := range cases {
			raw := []byte(tc.source)
			data = append(data, raw)
			if _, err := cursor.Push(i, raw); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := cursor.Finish(); err != nil {
			t.Fatal(err)
		}
		for _, raw := range data {
			clear(raw)
		}
		if len(snapshots) != len(cases) {
			t.Fatalf("received %d/%d fields", len(snapshots), len(cases))
		}
		for i := len(cases) - 1; i >= 0; i-- {
			if out := projector.Document(snapshots[i]); !cases[i].match(out) {
				t.Fatalf("case %d: %+v", i, out)
			}
		}
	}
}
