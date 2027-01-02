//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"testing"
)

// TestHTTPSourceChunkBounds, TestChunkExtensionSyntax and
// TestTransferChunkFrameProjection. The encoded arithmetic symbol itself
// straddles the two physical pieces. Only its source envelope spans the gap.
func TestFeatureChunkedCoordinates(t *testing.T) {
	const head = "POST /cart HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: " + formType + "\r\n\r\n"
	const left = "4\r\nx=2%"
	const gap = "\r\n5;row=2\r\n"
	const right = "2B3*4"
	const tail = "\r\n0\r\nCheck: ok\r\n\r\n"
	const request = head + left + gap + right + tail
	m := checkFrame(t, plans.Request(), request+"next")
	form := m.only(plans.FormValue)
	if m.status != 0 || m.stats.Consumed != len(request) || len(form) != 1 || len(m.only(plans.TrailerName, plans.TrailerValue)) != 2 {
		t.Fatalf("status=%d consumed=%d values=%d", m.status, m.stats.Consumed, len(form))
	}
	f := form[0]
	start := base + len(head) + len(left) - 2
	end := base + len(request) - len(tail)
	if f.RawStart != start || f.RawEnd != end || !f.Discontinuous || f.Raw.Bytes != 7 || f.Derived.Bytes != 5 || f.Derived.Expr.Last.Numerator != 14 || f.Derived.Expr.Last.Denominator != 1 {
		t.Fatalf("form [%d,%d) raw=%d decoded=%d span across pieces=%t expr=%+v", f.RawStart, f.RawEnd, f.Raw.Bytes, f.Derived.Bytes, f.Discontinuous, f.Derived.Expr)
	}
	plus := 0
	for _, e := range m.events {
		if e.Field != f.Ordinal || e.View != ragel.FormView || e.Kind != ragel.GrammarArithmetic || e.Op != ragel.Add {
			continue
		}
		plus++
		if e.Start != 0 || e.End != 5 || e.RawStart != start || e.RawEnd != end || e.Operator.Start != 1 || e.Operator.End != 2 || e.Operator.RawStart != start+1 || e.Operator.RawEnd != end-3 {
			t.Errorf("operator lost its original gap: %+v", e)
		}
	}
	if plus != 1 || m.stats.MatcherSteps != 12 || m.stats.JoinedBytes != 2 {
		t.Fatalf("additions=%d steps=%d shared=%d", plus, m.stats.MatcherSteps, m.stats.JoinedBytes)
	}
}
