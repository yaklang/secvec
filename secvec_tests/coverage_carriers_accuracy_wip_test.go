//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"strings"
	"testing"
)

func TestCoverageHTTPExpressionCarriers(t *testing.T) {
	// The root is addition. Parsing strictly left-to-right would give 24.
	const text = "9+3*2"
	const escaped = "9%2B3*2"
	expected := ragel.Constant{Numerator: 15, Denominator: 1}
	if v := vecplan.Payload([]byte(text)).Raw.Expr; v.Last != expected || v.Numbers != 3 || v.Reductions != 2 {
		t.Fatalf("standalone arithmetic does not implement precedence: %+v", v)
	}
	for _, tc := range []struct {
		name, wire, spelling string
		carrier              *ragel.MachinePlan
		role                 ragel.Role
		view                 ragel.GrammarView
	}{
		{"query-name", "GET /?" + escaped + "=label HTTP/1.1\r\n\r\n", escaped, plans.Request(), plans.QueryName, ragel.PercentView},
		{"query-value", "GET /?cost=" + escaped + " HTTP/1.1\r\n\r\n", escaped, plans.Request(), plans.QueryValue, ragel.PercentView},
		{"form-name", post(formType, escaped+"=label"), escaped, plans.Request(), plans.FormName, ragel.FormView},
		{"form-value", post(formType, "cost="+escaped), escaped, plans.Request(), plans.FormValue, ragel.FormView},
		{"cookie", "GET / HTTP/1.1\r\nCookie: cost=" + escaped + "\r\n\r\n", escaped, plans.Request(), plans.CookieValue, ragel.PercentView},
		{"body", post("text/plain", text), text, plans.Request(), plans.Body, ragel.RawView},
		{"reply", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\n" + text, text, plans.Response(), plans.Body, ragel.RawView},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := checkFrame(t, tc.carrier, tc.wire)
			fields := got.only(tc.role)
			if len(fields) != 1 || got.status != 0 {
				t.Fatalf("expression fields=%d status=%d", len(fields), got.status)
			}
			f := fields[0]
			source := base + strings.Index(tc.wire, tc.spelling)
			stop := source + len(tc.spelling)
			v := f.Raw
			if tc.view != ragel.RawView {
				v = f.Derived
			}
			if f.RawStart != source || f.RawEnd != stop || v.View != tc.view || v.Expr.Last != expected || v.Expr.Reductions != 2 || v.Expr.Numbers != 3 || v.Expr.Status != 0 {
				t.Fatalf("carrier changed expression ownership, precedence or validity at [%d,%d)", f.RawStart, f.RawEnd)
			}
			roots := 0
			for _, e := range got.events {
				if e.Field != f.Ordinal || e.Kind != ragel.GrammarArithmetic || e.Op != ragel.Add || e.View != tc.view {
					continue
				}
				roots++
				if e.RawStart != source || e.RawEnd != stop || e.Start != 0 || e.End != len(text) || e.Operator.RawStart != source+1 || e.Operator.RawEnd != stop-3 ||
					e.Role != tc.role || e.Value != expected || e.Left <= 0 || e.Right <= 0 || e.Left >= e.Node || e.Right >= e.Node {
					t.Errorf("carrier lost the addition source or its two committed operands at [%d,%d)", e.RawStart, e.RawEnd)
				}
			}
			if roots != 1 {
				t.Errorf("number of addition roots=%d want one", roots)
			}
		})
	}
}

func TestCoverageHTTPCloseDelimited(t *testing.T) {
	const text = "total(unit)"
	const start = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
	var c ragel.MachineCursor
	for _, tc := range []struct{ label, extent string }{
		{"at-eof", "Connection: close\r\n"}, {"declared", fmt.Sprintf("Content-Length: %d\r\n", len(text))},
	} {
		t.Run(tc.label, func(t *testing.T) {
			head := start + tc.extent + "\r\n"
			wire := head + text
			for _, step := range []int{1, 4, len(wire)} {
				r := frame(t, &c, plans.Response(), wire, step)
				v := r.only(plans.Body)
				if r.status != 0 || len(v) != 1 || r.stats.Consumed != len(wire) || v[0].RawStart != base+len(head) || v[0].RawEnd != base+len(wire) ||
					!vecplan.Project(v[0].Raw).Has(vecplan.Call) {
					t.Fatalf("terminal body lost its call at step %d fields=%d status=%d", step, len(v), r.status)
				}
				calls := 0
				for _, e := range r.events {
					if e.Kind != ragel.GrammarCall || e.Field != v[0].Ordinal {
						continue
					}
					calls++
					if e.Head.RawStart != base+len(head) || e.Head.RawEnd != base+len(head)+5 || e.Body.RawEnd != base+len(wire)-1 {
						t.Error("final response call spans include header or framing bytes")
					}
				}
				if calls != 1 {
					t.Errorf("response body call count at EOF=%d", calls)
				}
			}
		})
	}
}
