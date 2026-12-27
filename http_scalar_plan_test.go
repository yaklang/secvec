//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/internal/fieldplan"
	"strings"
	"testing"
)

func TestScalarFormsSharing(t *testing.T) {
	tables := fieldplan.HTTPWords()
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
		var s scalarSpelling
		data := []byte(tc.raw)
		x := s.project(data, tables, true, tc.cookie, tc.allowPercent)
		if x.joined != tc.joined || x.listed != (tc.norm != "") || x.listed && (x.pct != tc.escapes || strings.ToLower(string(s.input[:len(data)-2*x.pct])) != tc.norm) {
			t.Errorf("%q: joined %v listed %v escaped %d", tc.raw, x.joined, x.listed, x.pct)
		}
		if x.listed {
			view := readScalarColumn([]byte(tc.norm))
			got := x.column.source.Distribution.Sketch
			if x.pct > 0 {
				got = x.column.selected
			}
			if got != view.source.Distribution.Sketch {
				t.Errorf("view sketch at width %d", len(data))
			}
		}
		if x.joined {
			d := s.project(data, tables, false, false, false)
			if !d.joined || d.joinedScalar != x.joinedScalar {
				t.Errorf("changed primary facts for %q", tc.raw)
			}
		}
	}
	var s scalarSpelling
	data := []byte("12%2C34")
	if allocs := testing.AllocsPerRun(200, func() {
		got := s.project(data, tables, true, false, true)
		if !got.listed {
			panic("unexpected rejection")
		}
	}); allocs != 0 {
		t.Errorf("scalar projection allocations %v", allocs)
	}

	s.reset()
	if s != (scalarSpelling{}) {
		t.Fatal("spelling retained after release")
	}
}
