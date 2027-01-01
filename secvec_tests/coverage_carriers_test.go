//go:build minirehs_regions

package secvec_tests

import (
	"fmt"

	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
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
