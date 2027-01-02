package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// These goldens have a committed surface and a 64-byte terminal budget.
// A newly available coordinate is automatically checked too. Reporting a
// smaller mask, even for a known zero, must not hide a regression.
func required(i, n int, complete bool) bool {
	if complete {
		return i < 60 || (i >= 64 && i < 88)
	}
	switch i {
	case 8, 11, 12, 18, 19:
		return true
	}
	return n <= 64 && (i >= 8 && i < 16 || i >= 40 && i < 60)
}

type projectionStats struct {
	complete, partial, measured, changed int
	missing, nonzero                     [88]int
}

// Final is the old standalone vector for this spelling. Partial projections
// can already supply raw statistics, before the old semantic adjustments.
func (s *projectionStats) check(t *testing.T, p *projector.Projection, width int, final sv.PVec2x, raw map[int]float32) {
	t.Helper()
	want := final
	// All pure decimal and pure identifier goldens are short scalars.
	// Use their frozen purity, never the producer's own mask, for admission.
	if (final[sv.DimNumericPurity] == 1 || final[sv.DimAlphaIdentPurity] == 1) && !p.Complete() {
		t.Errorf("view %d lost standalone scalar projection", p.View)
	}
	if p.Complete() {
		s.complete++
		exact(t, "standalone", p.Vector[:], final[:])
	} else {
		s.partial++
		for i, value := range raw {
			want[i] = value
		}
	}
	var gaps []int
	for i, got := range p.Vector {
		if i < 88 && final[i] != 0 {
			s.nonzero[i]++
		}
		if !p.Has(i) {
			if required(i, width, p.Complete()) || math.Float32bits(got) != 0 {
				t.Errorf("view %d d[%d] unmeasured, value=%g", p.View, i, got)
			}
			if i < 88 && final[i] != 0 {
				s.missing[i]++
				gaps = append(gaps, i)
			}
			continue
		}
		if i >= 88 {
			t.Errorf("standalone field claims HTTP d[%d]", i)
			continue
		}
		s.measured++
		if want[i] != final[i] {
			s.changed++
		}
		if math.Float32bits(got) != math.Float32bits(want[i]) {
			t.Errorf("view %d d[%d]=%g want %g, legacy final=%g", p.View, i, got, want[i], final[i])
		}
	}
	if len(gaps) > 0 {
		t.Logf("view %d unavailable nonzero final coordinates %v", p.View, gaps)
	}
}

func (s *projectionStats) report(t *testing.T, label string) {
	t.Helper()
	var total, expected int
	var dims int
	var absent []int
	for i, n := range s.missing {
		expected += s.nonzero[i]
		if n > 0 {
			if n == s.nonzero[i] {
				absent = append(absent, i)
			}
			total += n
			dims++
		}
	}
	t.Logf("%s complete=%d partial=%d measured=%d raw differing from final=%d unavailable nonzero=%d/%d across %d dimensions", label, s.complete, s.partial, s.measured, s.changed, total, expected, dims)
	t.Logf("%s never measured on a nonzero reference (%d): %v", label, len(absent), absent)
}

func TestFrozenPayloadProjection(t *testing.T) {
	var p projector.Projection
	var stats projectionStats
	for _, tc := range payloads(t) {
		t.Run(tc.name, func(t *testing.T) {
			buf := []byte(tc.text)
			f := vecplan.Payload(buf)
			clear(buf) // A committed projection must survive reuse of the input.
			ok := projector.Into(&f, ragel.RawView, &p)
			if len(buf) == 0 {
				if ok || p.Complete() {
					t.Fatal("empty field reported evidence")
				}
				for i := range p.Vector {
					if p.Has(i) {
						t.Fatalf("empty field retained d[%d]", i)
					}
				}
				exact(t, "empty", p.Vector[:], tc.want[:])
				return
			}
			if !ok || p.RawStart != 0 || p.RawEnd != len(buf) || p.Role != 1 || p.View != ragel.RawView || p.Status != f.Raw.Status {
				t.Fatalf("lost raw field: ok=%t span=[%d,%d) role=%d view=%d status=%d", ok, p.RawStart, p.RawEnd, p.Role, p.View, p.Status)
			}
			switch tc.name {
			case "clean_ident", "uuid_v4", "mixed_case":
				if !p.Complete() {
					t.Error("scalar lost standalone projection")
				}
			}
			stats.check(t, &p, len(buf), tc.want, beforePolicy[tc.name])
		})
	}
	stats.report(t, "payload")
}
