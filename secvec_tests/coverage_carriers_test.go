//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// Identical body bytes exercise whole-token header folding, both sides
// of the token boundary, and state transfer from header to body.
func TestCoverageHTTPHeaderBinding(t *testing.T) {
	const body = "note=blue+sky"
	var h plans.Head
	var cursor ragel.MachineCursor
	for _, tc := range []struct {
		label, header string
		form          bool
	}{
		{"standard", "Content-Type: " + formType, true},
		{"folded-name", "coNTent-tYpe: " + formType, true},
		{"option", "CONTENT-TYPE: " + formType + "; charset=UTF-8", true},
		{"left-neighbor", "Content-Type: text/plain\r\nX-Content-Type: " + formType, false},
		{"right-neighbor", "Content-Type: text/plain\r\nContent-Type-Info: " + formType, false},
		{"inside-value", "Content-Type: text/plain\r\nX-Note: Content-Type: " + formType, false},
		{"fresh", "Content-Type: " + formType, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			head := fmt.Sprintf("POST /cart HTTP/1.1\r\n%s\r\ncOntEnt-LeNgTh: %d\r\n\r\n", tc.header, len(body))
			wire := head + body
			var start plans.StartLine
			_, rest := h.SplitStart(plans.RequestHead(), []byte(wire), &start)
			var f ragel.PropertyLine
			var ctl plans.Control
			for len(rest) > 0 {
				line, next, _ := h.SplitHeader(rest, nil, false, &f, &ctl)
				if len(next) >= len(rest) {
					t.Fatal("header cursor stalled")
				}
				rest = next
				if len(line) == 0 {
					break
				}
			}
			enabled, known := h.Body.Get(plans.EntityForm)
			if !known || enabled != tc.form || h.Status != 0 || h.Framing != plans.Fixed || h.Declared != len(body) || h.Next != len(head) || string(rest) != body {
				t.Fatalf("header fact mismatch known=%t form=%t body=%d", known, enabled, len(rest))
			}
			for _, step := range []int{1, 13, len(wire)} {
				m := frame(t, &cursor, plans.Request(), wire, step)
				form, plain := m.only(plans.FormValue), m.only(plans.Body)
				if m.status != 0 || len(form)+len(plain) != 1 || (len(form) == 1) != tc.form {
					t.Fatalf("header activated wrong body at stride %d, form=%d text=%d", step, len(form), len(plain))
				}
				if tc.form {
					if v := form[0]; v.RawStart != base+len(head)+5 || v.RawEnd != base+len(wire) || v.Derived.View != ragel.FormView || v.Derived.Mask != coverageAlphabet("blue sky") {
						t.Errorf("form lost its media-selected view at stride %d", step)
					}
				} else if v := plain[0]; v.RawStart != base+len(head) || v.RawEnd != base+len(wire) || v.Raw.Mask != coverageAlphabet(body) {
					t.Errorf("plain body inherited a preceding media type at stride %d", step)
				}
			}
		})
	}
}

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

// A body prefix cannot erase earlier facts or consume the next reply.
// Exercise every byte boundary, including an empty body and an escape
// awaiting its second digit, then immediately reuse the cursor.
func TestCoverageHTTPFixedPrefix(t *testing.T) {
	const body = "id=9&note=blue%20sky"
	head := fmt.Sprintf("POST /cart?qty=2*3 HTTP/1.1\r\nCookie: tone=mint\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", formType, len(body))
	const next = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\npear"
	var c ragel.MachineCursor
	for n := 0; n <= len(body); n++ {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			wire := head + body[:n]
			m := frame(t, &c, plans.Request(), wire, 1)
			if (m.status&ragel.Partial != 0) != (n < len(body)) || m.stats.Consumed != len(wire) {
				t.Errorf("fixed body cut %d status=%d consumed=%d", n, m.status, m.stats.Consumed)
			}
			qs, cs := m.only(plans.QueryValue), m.only(plans.CookieValue)
			if len(qs) != 1 || len(cs) != 1 || qs[0].Status != 0 || cs[0].Status != 0 || qs[0].Derived.Expr.Last != (ragel.Constant{Numerator: 6, Denominator: 1}) ||
				wire[cs[0].RawStart-base:cs[0].RawEnd-base] != "mint" {
				t.Fatalf("body cut %d changed a committed parameter", n)
			}
			if n >= len("id=9&") {
				form := m.only(plans.FormValue)
				if len(form) == 0 || form[0].RawStart != base+len(head)+3 || form[0].RawEnd != base+len(head)+4 || form[0].Status != 0 {
					t.Errorf("body cut %d lost the completed first pair", n)
				}
			}
			r := frame(t, &c, plans.Response(), next, 3)
			b := r.only(plans.Body)
			if len(b) != 1 || b[0].Status != 0 || b[0].Raw.Mask != coverageAlphabet("pear") || r.status != 0 || len(r.only(plans.FormValue, plans.QueryValue, plans.CookieValue)) != 0 {
				t.Fatalf("reply retained a partial request after cut %d", n)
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
