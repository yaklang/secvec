package secvec_tests

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Register offsets when writing the synthetic data. In particular identical
// spellings in a query, property and pair cannot stand in for one another.
func TestLegacyStreamGeneratedLayouts(t *testing.T) {
	p := legacyFlowPlan(t, 0)
	rng := rand.New(rand.NewSource(812))
	names := []string{"shade", "Shade", "book", "theme"}
	values := []string{"", "blue", "茶", "naïve", "green=leaf", "bl%75e", "blue+sky", "\"sky\"", "\"a\\\"b\""}
	type slot struct {
		part       ragel.FlowPart
		role       ragel.Role
		start, end int
		duplicate  bool
	}
	for n := range 24 {
		reply := n%2 == 1
		kind, plan := plans.FlowRequest, plans.Request()
		var b strings.Builder
		if reply {
			kind, plan = plans.FlowResponse, plans.Response()
			b.WriteString("HTTP/1.1 204 Fine\r\n")
		} else {
			b.WriteString("GET /read?shade=blue HTTP/1.1\r\n")
		}
		b.WriteString("X-Note: shade=blue\r\n")
		var want []slot
		seen := map[string]bool{}
		add := func(text string, part ragel.FlowPart, role ragel.Role, duplicate bool) {
			start := offset + b.Len()
			b.WriteString(text)
			want = append(want, slot{part, role, start, offset + b.Len(), duplicate})
		}
		count := 2 + rng.Intn(4)
		for i := range count {
			name := names[rng.Intn(len(names))]
			value := values[rng.Intn(len(values))]
			if reply {
				b.WriteString("Set-Cookie: ")
				add(name, plans.FlowSetCookieName, plans.CookieName, false)
				b.WriteByte('=')
				add(value, plans.FlowSetCookieValue, plans.CookieValue, false)
				b.WriteString("; Path=/notes; Secure\r\n")
			} else {
				if i == 0 {
					b.WriteString("Cookie: ")
				} else if rng.Intn(2) == 0 {
					b.WriteString("; ")
				} else {
					b.WriteString("\r\ncoOKie:\t")
				}
				add(name, plans.FlowCookieName, plans.CookieName, false)
				b.WriteByte('=')
				add(value, plans.FlowCookieValue, plans.CookieValue, seen[name])
				seen[name] = true
			}
		}
		if !reply {
			b.WriteString("\r\n")
		}
		b.WriteString("\r\n")
		m := legacyStreamCase{kind, offset, b.String(), ""}
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			var c ragel.FlowCursor
			x := m.read(t, p, &c)
			direct := parse(t, plan, m.message, 0)
			if x.status != 0 || direct.status != 0 {
				t.Fatalf("complete layout: statuses %d/%d", x.status, direct.status)
			}
			for range 5 {
				var cuts []int
				for i := 0; i < len(m.message); i += 1 + rng.Intn(11) {
					cuts = append(cuts, i)
				}
				if !reflect.DeepEqual(m.read(t, p, &c, cuts...), x) {
					t.Fatalf("flow differs at cuts %v", cuts)
				}
			}
			if !reflect.DeepEqual(direct, parse(t, plan, m.message, -1)) {
				t.Fatal("machine changed under single-byte feeds")
			}
			i := 0
			for _, f := range x.fields {
				switch f.id.Part {
				case plans.FlowCookieName, plans.FlowCookieValue, plans.FlowSetCookieName, plans.FlowSetCookieValue:
					if i >= len(want) {
						t.Fatal("extra property child", i)
					}
					w := want[i]
					if f.id.Part != w.part || f.facts.RawStart != w.start || f.facts.RawEnd != w.end || f.hasItem != (w.part == plans.FlowCookieValue) ||
						f.hasItem && (f.item.Duplicate != w.duplicate || f.item.DuplicateUnknown) {
						t.Fatalf("flow slot %d: part %d span [%d,%d), duplicate %v want %+v", i, f.id.Part, f.facts.RawStart, f.facts.RawEnd, f.item.Duplicate, w)
					}
					i++
				}
			}
			if i != len(want) {
				t.Fatalf("flow projected %d/%d slots", i, len(want))
			}
			i = 0
			for _, f := range direct.fields {
				if f.Role != plans.CookieName && f.Role != plans.CookieValue {
					continue
				}
				if i >= len(want) || f.Role != want[i].role || f.RawStart != want[i].start || f.RawEnd != want[i].end {
					t.Fatalf("machine slot %d: role %d span [%d,%d)", i, f.Role, f.RawStart, f.RawEnd)
				}
				i++
			}
			if i != len(want) {
				t.Fatalf("machine projected %d/%d slots", i, len(want))
			}
		})
	}
}

// The outer contract is exact even as richer projections are installed for
// individual members. Do not prescribe a parent count or a single body span.
func TestLegacyStreamStructuredBoundaries(t *testing.T) {
	const text = "{\"label\":\"茶 \\\"blue\\\"\",\"items\":[\"\",\"one\"]}"
	const mixed = "--opal\r\nContent-Disposition: form-data; name=\"label\"\r\n\r\n青\r\n" +
		"--opal\r\nContent-Disposition: form-data; name=\"label\"\r\n\r\n\r\n--opal--\r\n"
	p := legacyFlowPlan(t, 0)
	for _, tc := range []struct {
		name, start, media, body string
		kind                     ragel.FlowKind
	}{
		{"request-json", "POST /notes HTTP/1.1\r\n", "application/json", text, plans.FlowRequest},
		{"response-json", "HTTP/1.1 200 OK\r\n", "application/json", text, plans.FlowResponse},
		{"request-parts", "POST /notes HTTP/1.1\r\n", "multipart/form-data; boundary=opal", mixed, plans.FlowRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const next = "GET /next HTTP/1.1\r\nX-Note: later\r\n\r\n"
			before := tc.start + "Content-Type: " + tc.media + "\r\nContent-Length: "
			length := fmt.Sprint(len(tc.body))
			head := before + length + "\r\n\r\n"
			m := legacyStreamCase{tc.kind, 79, head + tc.body, next}
			x := m.invariant(t, p)
			if x.status != 0 {
				t.Fatalf("complete frame status %d", x.status)
			}
			edge := m.base + len(head)
			found := false
			for _, f := range x.fields {
				v := f.facts
				if v.RawStart < edge && v.RawEnd > edge {
					t.Fatalf("part %d [%d,%d) crossed entity boundary %d", f.id.Part, v.RawStart, v.RawEnd, edge)
				}
				if f.id.Part == plans.FlowHeaderValue && f.id.Property.Role == plans.HeaderContentLength && v.RawStart == m.base+len(before) && v.RawEnd == m.base+len(before+length) {
					found = true
				}
				if v.RawStart >= edge && (f.hasItem || f.id.Part == plans.FlowCookieValue || f.id.Part == plans.FlowSetCookieValue) {
					t.Fatal("body acquired outer property scope")
				}
			}
			if !found {
				t.Fatal("no exact outer length span")
			}
		})
	}
}
