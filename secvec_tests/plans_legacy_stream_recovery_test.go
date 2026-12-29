package secvec_tests

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestLegacyStreamNameBudgetEdges(t *testing.T) {
	const head = "GET / HTTP/1.1\r\nCookie: "
	for _, tc := range []struct {
		name, items        string
		limit              int
		unknown, duplicate int
	}{
		{"one-short", "tone=blue", 3, 0, -1},
		{"one-exact", "tone=blue", 4, -1, -1},
		{"one-spare", "tone=blue", 5, -1, -1},
		{"distinct-short", "tone=blue; tint=gold", 7, 1, -1},
		{"distinct-exact", "tone=blue; tint=gold", 8, -1, -1},
		{"repeat-and-new", "tone=blue; tone=red; tint=gold", 8, -1, 1},
		{"separate-lines", "tone=blue\r\nCookie: tone=red; tint=gold", 8, -1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := legacyStreamCase{plans.FlowRequest, 13, head + tc.items + "\r\n\r\n", ""}
			x := m.invariant(t, legacyFlowPlan(t, tc.limit))
			i := 0
			for _, f := range x.fields {
				if !f.hasItem {
					continue
				}
				e := f.item
				if e.DuplicateUnknown != (i == tc.unknown) || e.Duplicate != (i == tc.duplicate) || (e.Status&ragel.Overflow != 0) != (i == tc.unknown) {
					t.Fatalf("budget %d item %d: duplicate %v unknown %v status %d", tc.limit, i, e.Duplicate, e.DuplicateUnknown, e.Status)
				}
				i++
			}
			if i != strings.Count(tc.items, "=") || (x.status&ragel.Overflow != 0) != (tc.unknown >= 0) {
				t.Fatalf("committed %d items, status %d", i, x.status)
			}
		})
	}
}

func TestLegacyStreamIncompletePrefixes(t *testing.T) {
	const req = "GET /page?q=blue HTTP/1.1\r\nX-Note: keep\r\n"
	const reply = "HTTP/1.1 200 OK\r\nX-Note: keep\r\n"
	const chunks = req + "Transfer-Encoding: chunked\r\n\r\n"
	const partial = ragel.Invalid | ragel.Partial
	p := legacyFlowPlan(t, 0)
	for _, tc := range []struct {
		name, raw string
		kind      ragel.FlowKind
		status    ragel.GrammarStatus
	}{
		{"method", "GE", plans.FlowRequest, ragel.Partial},
		{"target", "GET /page?q=blue", plans.FlowRequest, ragel.Partial},
		{"reason", "HTTP/1.1 200 All", plans.FlowResponse, ragel.Partial},
		{"line-end", req + "\r", plans.FlowRequest, partial},
		{"name", req + "X-More", plans.FlowRequest, partial},
		{"value", reply + "X-More: open", plans.FlowResponse, partial},
		{"quoted", req + "Cookie: tone=\"open", plans.FlowRequest, partial},
		{"attribute", reply + "Set-Cookie: tone=blue; Path=", plans.FlowResponse, partial},
		{"size", chunks + "3", plans.FlowRequest, partial},
		{"chunk-end", chunks + "3\r\nabc\r", plans.FlowRequest, partial},
		{"last-chunk", chunks + "3\r\nabc\r\n0\r\n", plans.FlowRequest, partial},
		{"trailer", chunks + "3\r\nabc\r\n0\r\nCheck: open", plans.FlowRequest, partial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := legacyStreamCase{tc.kind, 71, tc.raw, ""}
			x := m.invariant(t, p)
			if x.status&tc.status != tc.status {
				t.Fatalf("truncated input status %d, missing %d", x.status, tc.status&^x.status)
			}
			if at := strings.Index(tc.raw, "keep"); at >= 0 {
				kept := 0
				for _, f := range x.fields {
					if f.id.Part == plans.FlowHeaderValue && f.facts.RawStart == m.base+at && f.facts.RawEnd == m.base+at+4 {
						kept++
					}
				}
				if kept != 1 {
					t.Fatalf("earlier complete header committed %d times", kept)
				}
			}
		})
	}
}

func TestLegacyStreamLineRecovery(t *testing.T) {
	p := legacyFlowPlan(t, 0)
	const req = "GET / HTTP/1.1\r\n"
	const res = "HTTP/1.1 204 Done\r\n"
	const valid = "X-Note: keep\r\n"
	const pair = "Cookie: next=green\r\n\r\n"
	const recovered = ragel.Invalid | ragel.Recovered
	for _, tc := range []struct {
		name, head, bad, tail string
		kind                  ragel.FlowKind
		part                  ragel.FlowPart
	}{
		{"request", req, "Missing colon\r\n", pair, plans.FlowRequest, plans.FlowCookieValue},
		{"response", res, "Missing colon\r\n", "Set-Cookie: next=green; Secure\r\n\r\n", plans.FlowResponse, plans.FlowSetCookieValue},
		{"unclosed", req, "Cookie: tone=\"blue\r\n", pair, plans.FlowRequest, plans.FlowCookieValue},
		{"bare", req, "Cookie: plain\r\n", pair, plans.FlowRequest, plans.FlowCookieValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := tc.head + tc.bad + valid
			m := legacyStreamCase{tc.kind, 29, prefix + tc.tail, "GET /next HTTP/1.1\r\n\r\n"}
			x := m.invariant(t, p)
			if x.status&recovered != recovered {
				t.Errorf("lost local failure: status %d", x.status)
			}
			note := m.base + len(tc.head+tc.bad+"X-Note: ")
			next := m.base + len(prefix) + strings.Index(tc.tail, "green")
			var kept, green int
			for _, f := range x.fields {
				v := f.facts
				if f.id.Part == plans.FlowHeaderValue && v.RawStart == note && v.RawEnd == note+4 {
					kept++
				}
				if f.id.Part == tc.part && v.RawStart == next && v.RawEnd == next+5 {
					green++
					if v.Status&recovered != 0 || f.hasItem && (f.item.Status != 0 || f.item.Unbalanced) {
						t.Fatal("following field inherited failure")
					}
				}
			}
			if kept != 1 || green != 1 {
				t.Errorf("committed following header %d times, value %d times", kept, green)
			}
		})
	}
}

func TestLegacyStreamEscapeRecovery(t *testing.T) {
	p := legacyFlowPlan(t, 0)
	const head = "POST /notes HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n"
	for _, tc := range []struct {
		raw, text string
		bad       bool
	}{
		{"bl%75e", "blue", false}, {"a%2Bb", "a+b", false}, {"tea+leaf", "tea leaf", false},
		{"blue%", "blue%", true}, {"blue%6", "blue%6", true}, {"%blue", "%blue", true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			body := "x=" + tc.raw + "&x=gr%65en"
			prefix := head + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body))
			m := legacyStreamCase{plans.FlowRequest, 103, prefix + body, "GET / HTTP/1.1\r\n\r\n"}
			x := m.invariant(t, p)
			v := m.fields(t, x, plans.FlowFormValue, tc.raw, "gr%65en")
			a, b := v[0].facts, v[1].facts
			if a.RawStart != m.base+len(prefix)+2 || a.RawEnd != a.RawStart+len(tc.raw) || b.RawStart != a.RawEnd+len("&x=") || b.RawEnd != m.base+len(m.message) {
				t.Fatal("escape consumed an adjacent field")
			}
			if (x.status&ragel.Recovered != 0) != tc.bad || (a.Derived.Transform&ragel.Recovered != 0) != tc.bad || a.Derived.Bytes != len(tc.text) ||
				b.Derived.Transform&ragel.Recovered != 0 || b.Derived.Bytes != 5 || !b.Derived.ContainsByte('e') {
				t.Fatalf("message %d transforms %d/%d derived lengths %d/%d", x.status, a.Derived.Transform, b.Derived.Transform, a.Derived.Bytes, b.Derived.Bytes)
			}
			for i := range 256 {
				if a.Derived.ContainsByte(byte(i)) != (strings.IndexByte(tc.text, byte(i)) >= 0) {
					t.Fatalf("decoded membership %02x", i)
				}
			}
		})
	}
}
