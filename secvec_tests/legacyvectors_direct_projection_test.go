//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// Complete projections own the payload lanes only. Partial ones can
// publish known zeroes but cannot replace a previously committed vector.
func directMask(t *testing.T, p projector.Projection, n int) {
	t.Helper()
	var dst, want [128]float32
	for i, x := range p.Vector {
		dst[i], want[i] = -7, -7
		owned := i < 60 || i >= 64 && i < 88
		must := required(i, n, p.Complete()) || n <= 64 && (i == 0 || i == 1 || i == 6 || i == 7 || i == 23)
		if must && !p.Has(i) || p.Has(i) && !owned {
			t.Errorf("view %d bad known mask d[%d]=%t", p.View, i, p.Has(i))
		}
		if !p.Has(i) && math.Float32bits(x) != 0 || math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			t.Errorf("view %d invalid coordinate d[%d]=%g", p.View, i, x)
		}
		if p.Complete() && owned {
			want[i] = x
		}
	}
	if p.Transfer(dst[:]) != p.Complete() || dst != want {
		t.Errorf("view %d transfer changed unowned coordinates or incomplete field", p.View)
	}
}

// A final slot is a valid reference for an entire committed payload.
// For partial fields compare only isolated, frozen morphology. In
// particular, a measured zero must not fall through to the policy stage.
func directValues(t *testing.T, p projector.Projection, final sv.PVec2x, patch map[int]float32) {
	t.Helper()
	if p.Complete() {
		exact(t, "direct child", p.Vector[:88], final[:88])
	} else {
		for i, x := range patch {
			final[i] = x
		}
	}
	known, compared := 0, 0
	for i, x := range p.Vector {
		if !p.Has(i) {
			continue
		}
		known++
		if p.Complete() {
			compared++
		} else if i < 24 || i >= 40 && i < 60 {
			compared++
			if math.Float32bits(x) != math.Float32bits(final[i]) {
				t.Errorf("view %d raw d[%d]=%g want %g", p.View, i, x, final[i])
			}
		}
	}
	t.Logf("slot view=%d complete=%t known=%d compared=%d", p.View, p.Complete(), known, compared)
}

// In chunked messages a transport delimiter is absent from the spelling
// but still belongs to its original wire envelope.
type directOffsets struct {
	base     int
	cut, gap int
}

func (o directOffsets) span(start, width int) (int, int, bool) {
	a, b := o.base+start, o.base+start+width
	if start >= o.cut {
		a += o.gap
	}
	if start+width > o.cut {
		b += o.gap
	}
	return a, b, b-a != width
}

func verifyDirectChild(t *testing.T, flow string, node directNode, f ragel.MachineField, offsets directOffsets) {
	t.Helper()
	row := oldFlow(t, flow)
	start, text := node.at, node.key
	var final sv.PVec2x
	var patch map[int]float32
	if node.role != plans.JSONName {
		pos := origins[flow][node.at]
		slot := row.fields[node.at]
		start, text = pos.start, slot.value
		if pos.end != start+len(text) {
			t.Fatal("invalid legacy source width")
		}
		final, patch = slot.slot, remainingRaw[slotRef{flow, node.at}]
	}
	if row.req[start:start+len(text)] != text {
		t.Fatal("frozen wire spelling changed")
	}
	left, right, split := offsets.span(start, len(text))
	if f.Role != node.role || f.Status != 0 || f.Discontinuous != split || f.RawStart != left || f.RawEnd != right {
		t.Fatalf("role=%d status=%d span=[%d,%d) split=%t, want role=%d [%d,%d) split=%t", f.Role, f.Status, f.RawStart, f.RawEnd, f.Discontinuous, node.role, left, right, split)
	}

	// The oracle string is used solely for expected byte counts, alphabet,
	// entropy and length. Only the committed FieldFacts go to the projector.
	check := func(view ragel.GrammarView, spelling string, anchor sv.PVec2x, delta map[int]float32) projector.Projection {
		p := projectionOf(t, &f.FieldFacts, view, spelling)
		directMask(t, p, len(spelling))
		if node.role == plans.JSONName {
			// The historical corpus has value slots only. All keys in this
			// table are short lowercase identifiers without punctuation.
			if p.Vector[0] != 0 || p.Vector[1] != 1 || p.Vector[11] != 0 || p.Vector[12] != 0 || p.Vector[13] != 0 || p.Vector[18] != 0 || p.Vector[19] != 0 {
				t.Errorf("view %d lost simple key semantics", view)
			}
		} else {
			directValues(t, p, anchor, delta)
		}
		return p
	}
	raw := check(ragel.RawView, text, final, patch)
	if node.role == plans.JSONName || node.role == plans.JSONString {
		decoded := text
		if flow == "mixed" && node.role == plans.JSONString {
			// The query's independently frozen decoded spelling is identical.
			// The source envelope still belongs to the JSON string.
			d := spellings[slotRef{"mixed", 0}]
			decoded, final, patch = "color blue+green", d.derived, d.decoded
		}
		d := check(ragel.JSONView, decoded, final, patch)
		if decoded == text {
			for i := range raw.Vector {
				if raw.Has(i) != d.Has(i) || math.Float32bits(raw.Vector[i]) != math.Float32bits(d.Vector[i]) {
					t.Fatalf("unchanged JSON spelling disagrees at d[%d]", i)
				}
			}
		}
	} else if _, ok := projector.Project(f.FieldFacts, ragel.JSONView); ok {
		t.Error("literal or MIME body acquired a string view")
	}
	for _, view := range []ragel.GrammarView{ragel.FormView, ragel.PercentView} {
		if _, ok := projector.Project(f.FieldFacts, view); ok {
			t.Errorf("foreign view %d leaked into role %d", view, f.Role)
		}
	}
}
