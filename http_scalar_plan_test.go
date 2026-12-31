//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"strings"
	"testing"
)

// Supply one materialized oracle separately. Neither its normalized bytes
// nor its offsets enter the submitted word and column facts.
func captureScalarColumn(t *testing.T, s *scalarColumnSubscription, data []byte, tables fieldplan.HTTPScalarPlan, list, cookie, escapes bool) scalarColumnSummary {
	t.Helper()
	r := tables.Text.Start(tables.Index)
	if list {
		r = tables.Text.StartPercentStream(tables.Index, fieldplan.PercentDecoders().Container)
	}
	if err := s.subscribe(&r, tables, len(data), list); err != nil {
		t.Fatal(err)
	}
	if status := r.FeedReduced(data, true, s.words.observe); status != 0 {
		if _, ok := r.Column(); ok {
			t.Fatal("uncommitted transfer supplied a column")
		}
	}
	result := r.ColumnResult()
	return s.words.commit(&result, list, cookie, escapes)
}
func TestScalarFormsSharing(t *testing.T) {
	tables := fieldplan.HTTPScalars()
	for _, tc := range []struct {
		raw, norm                    string
		cookie, allowPercent, joined bool
		escapes                      int
	}{
		{"Alpha.123", "", false, true, true, 0},
		{"v2.11.0", "", true, true, true, 0},
		{"0.000", "", false, true, true, 0},
		{"1..23", "", true, true, false, 0},
		{"12.34,56", "12.34,56", false, false, false, 0},
		{"12%2C34", "12,34", false, true, false, 1},
		{"12%2c34", "", false, false, false, 0},
		{"12%3a34%2C56", "12:34,56", false, true, false, 2},
		{"12:34", "", false, true, false, 0},
		{"12%7C34", "12|34", true, true, false, 1},
		{"12|34", "", false, true, false, 0},
		{"12%2e34", "", true, true, false, 0},
		{"12%252C34", "", true, true, false, 0},
		{"12%2", "", false, true, false, 0},
		{"A3,34", "a3,34", false, true, false, 0},
		{"12%2C,34", "", false, true, false, 0},
	} {
		var s scalarColumnSubscription
		data := []byte(tc.raw)
		x := captureScalarColumn(t, &s, data, tables, true, tc.cookie, tc.allowPercent)
		if x.joined != tc.joined || x.listed != (tc.norm != "") || x.listed && (x.pct != tc.escapes || x.summary.ViewWidth != len(tc.norm)) {
			t.Errorf("%q: joined %v listed %v escaped %d", tc.raw, x.joined, x.listed, x.pct)
		}
		if x.listed {
			// The production stream retains no spelling. The independent
			// materialized oracle checks the exact bytes and source spans.
			buf := make([]byte, len(data))
			source := make([]uint16, len(data))
			ref := tables.Text.StartPercent(tables.Index, fieldplan.PercentDecoders().Container, buf, source)
			if ref.Feed(data, true, nil) != 0 || strings.ToLower(string(buf[:ref.Bytes])) != tc.norm {
				t.Fatal("reference spelling")
			}
			stream := tables.Text.StartPercentStream(tables.Index, fieldplan.PercentDecoders().Container)
			if stream.ObserveWords(tables.Words) != nil {
				t.Fatal("reduction")
			}
			count := 0
			st := stream.FeedReduced(data, true, func(w ragel.TextWord) {
				count++
				span, ok := ref.Span(w.Start, w.End)
				if !ok || w.RawStart != span.RawStart || w.RawEnd != span.RawEnd || string(data[w.RawStart:w.RawEnd]) != string(buf[w.Start:w.End]) {
					t.Error("source interval")
				}
			})
			if st != 0 || count == 0 || ref.Bytes != stream.Bytes || ref.Mask != stream.Mask {
				t.Fatal("projection")
			}
			view, ok := tables.Column.ProjectColumn(ragel.FlowContent, []byte(tc.norm))
			if !ok || !view.Distribution.Complete {
				t.Fatal("missing independent view sketch")
			}
			got := x.column.Distribution.Sketch
			if x.pct > 0 {
				got = x.selected
			}
			if got != view.Distribution.Sketch {
				t.Errorf("view sketch at width %d", len(data))
			}
		}
		if x.joined {
			d := captureScalarColumn(t, &s, data, tables, false, false, false)
			if !d.joined || d.parts != x.parts || d.summary.Qualified != x.summary.Qualified || d.summary.Version != x.summary.Version {
				t.Errorf("changed primary facts for %q", tc.raw)
			}
		}
	}
	var s scalarColumnSubscription
	data := []byte("12%2C34")
	if allocs := testing.AllocsPerRun(200, func() {
		got := captureScalarColumn(t, &s, data, tables, true, false, true)
		if !got.listed {
			panic("unexpected rejection")
		}
	}); allocs != 0 {
		t.Errorf("scalar projection allocations %v", allocs)
	}

	s.release()
	if s != (scalarColumnSubscription{}) {
		t.Fatal("spelling retained after release")
	}
}

// Independent, offline window oracle for the production column.
func httpScalarSyntaxWindow(raw []byte, hasSymbols bool) ragel.SyntaxWindow {
	if !hasSymbols {
		return ragel.SyntaxWindow{End: min(64, len(raw))}
	}
	w, _ := ragel.ObserveSyntax(raw, nil, nil)
	return w
}
