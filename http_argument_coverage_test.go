package secvec

import (
	"math"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// An expression may exceed its depth budget even when the occurrence and
// every coordinate of the independent parameter embedding were committed.
// The full message still needs review. The ordinary detector's FieldResult
// is not eligible for ranking on that basis.
func TestOccurrenceKeepsIndependentMeasureOnExpressionOverflow(t *testing.T) {
	var ws FlowWorkspace
	var seen int
	for _, value := range []string{"v%20" + strings.Repeat("-", 128) + "end", strings.Repeat("+", 128) + "1", strings.Repeat("%28", 80) + "1", strings.Repeat("(", 80) + "1", strings.Repeat("-+", 100) + "1"} {
		for _, header := range []string{"GET /?a=", "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na="} {
			wire := header + value + "&after=2"
			if header[0] == 'G' {
				wire += " HTTP/1.1\r\n\r\n"
			}
			var fields FieldSession
			var prior FieldResult
			if err := fields.ResetHTTP(plans.FlowRequest, 0, func(r FieldResult) {
				if (r.Identity.Part == plans.FlowQueryValue || r.Identity.Part == plans.FlowFormValue) && r.Facts.Raw.Bytes > 60 {
					prior = r
				}
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := fields.Feed([]byte(wire), true); err != nil {
				t.Fatal(err)
			}
			if prior.Facts.Raw.Expr.Status&ragel.Overflow == 0 {
				continue
			}
			seen++
			if _, ok := prior.Vector(); ok || prior.State != FieldIncomplete {
				t.Fatalf("budget-incomplete detection operand was promoted: %d", prior.State)
			}
			out := DissectHTTPInto([]byte(wire), nil, &ws)
			if !ws.ScanStats().Incomplete || ws.ScanStats().Issues&HTTPExpressionLimit == 0 {
				t.Fatal("lost expression overflow")
			}
			if len(out.Params) != 2 || out.Params[0].Value != value || out.Params[1].Value != "2" {
				t.Errorf("role %d width=%d, got %d parameters, raw=%d action=%d", prior.Identity.Part, len(value), len(out.Params), prior.Facts.Raw.Status, prior.Spelling.SourceWidth)
				continue
			}
			expected := EmbedPayload2x([]byte(value))
			copy(expected[88:], out.Vec2x[88:])
			expected[Dim2xParamLocCode] = encodeParamLocation(out.Params[0].Location)
			for dim, n := range expected {
				if math.Float32bits(n) != math.Float32bits(out.Params[0].Vec2x[dim]) {
					t.Fatalf("parameter width=%d first difference %d: %v vs %v", len(value), dim, out.Params[0].Vec2x[dim], n)
				}
			}
			if out.Params[0].Vec2x != expected || out.Params[0].Vec != expected.ToPVec() {
				t.Errorf("invalid measured row %d, %d", prior.Identity.Part, len(value))
			}
		}
	}
	if seen < 2 {
		t.Fatalf("no independently over-budget operands: %d", seen)
	}
}

func TestPhysicalColumnRequiresWholeOccurrence(t *testing.T) {
	const over = ragel.Recovered | ragel.Overflow | ragel.Truncated
	var f ragel.FieldFacts
	f.RawStart, f.RawEnd = 20, 61
	f.Raw.Bytes = 41
	f.Raw.Status, f.Status, f.Raw.Expr.Status = over, over, over
	id := ragel.FlowIdentity{Part: plans.FlowFormValue}
	live := ragel.ActionSpelling{Width: 41, SourceWidth: 41}
	if !completeOccurrence(&f, id, live) {
		t.Fatal("rejected intact physical action interval")
	}
	for i := 0; i < 11; i++ {
		a, b, c := f, id, live
		switch i {
		case 0:
			a.RawEnd++
		case 1:
			a.Status |= ragel.Partial
		case 2:
			a.Raw.Expr.Status = 0
		case 3:
			a.Derived.Transform = ragel.Truncated
		case 4:
			b.Discontinuous = true
		case 5:
			b.Boundary = ragel.Pending
		case 6:
			b.Part = plans.FlowCookieValue
		case 7:
			c.Sampled = true
		case 8:
			c.Reduced = true
		case 9:
			c.Width--
		case 10:
			c.SourceWidth++
		}
		if completeOccurrence(&a, b, c) {
			t.Errorf("incomplete proof %d was accepted", i)
		}
	}
}
