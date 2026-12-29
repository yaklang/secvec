//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	cookieplan "github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/projector"
)

// Headers and paths are framing roles. A committed envelope alone cannot
// supply numerical evidence. An active subscription must match its spelling.
func TestBoundaryHeaderAndPath(t *testing.T) {
	for _, ref := range []slotRef{{"dashboard", 1}, {"spa", 0}, {"protocol_header", 0}, {"path", 0}, {"report", 0}} {
		t.Run(ref.flow, func(t *testing.T) {
			tc := oldFlow(t, ref.flow)
			pos := origins[tc.name][ref.slot]
			v := tc.fields[ref.slot]
			m := readMessage(t, plans.Request(), tc.req, messageBase, len(tc.req))
			role := plans.HeaderValue
			left, right := pos.start, pos.end
			if tc.name == "path" || tc.name == "report" {
				role = plans.Path
				left = 4 // A path segment belongs to the committed target, without the query.
				if tc.req[right] != '?' {
					t.Fatal("path crossed query")
				}
			}
			f := m.at(t, role, messageBase+left, messageBase+right)
			if tc.req[pos.start:pos.end] != v.value || pos.start < left {
				t.Fatal("slot outside its wire envelope")
			}
			if !f.Raw.Surface.Committed && !f.Raw.HasTerminal {
				if _, ok := projector.Project(*f, ragel.RawView); ok {
					t.Error("unsubscribed envelope yielded a projection")
				}
				t.Logf("framing only: role=%d [%d,%d), legacy slot [%d,%d)", role, left, right, pos.start, pos.end)
			} else if left != pos.start {
				projectionOf(t, f, ragel.RawView, tc.req[left:right])
				t.Log("whole path projection only, segment needs a distinct field")
			} else {
				checkRawSlot(t, tc, ref.slot, f)
			}
		})
	}
}

func TestBoundaryQuery(t *testing.T) {
	tc := oldFlow(t, "separators")
	m := readMessage(t, plans.Request(), tc.req, messageBase, 144)
	pair := origins[tc.name][0]
	if !pair.pair || !pair.formPlus {
		t.Fatal("missing historical pair provenance")
	}
	key := m.at(t, plans.QueryName, messageBase+pair.start, messageBase+10)
	for _, view := range []ragel.GrammarView{ragel.RawView, ragel.PercentView} {
		projectionOf(t, key, view, tc.fields[0].name)
	}
	for _, row := range []struct {
		slot       int
		role       ragel.Role
		start, end int
	}{{0, plans.QueryValue, 11, 18}, {1, plans.QueryName, 19, 28}} {
		f := m.at(t, row.role, messageBase+row.start, messageBase+row.end)
		checkRawSlot(t, tc, row.slot, f)
		v := tc.fields[row.slot]
		p := projectionOf(t, f, ragel.PercentView, v.value)
		checkStage(t, p, len(v.value), v.slot, remainingRaw[slotRef{tc.name, row.slot}])
		if _, ok := projector.Project(*f, ragel.FormView); ok {
			t.Error("form interpretation leaked into a query")
		}
	}
	// The bare key has no value field. The explicit empty assignment commits
	// a position but supplies no measured coordinates in either spelling.
	for _, f := range m.fields {
		if f.Role == plans.QueryValue && f.RawStart >= messageBase+19 && f.RawStart <= messageBase+28 {
			t.Fatal("bare key acquired a value")
		}
	}
	f := m.at(t, plans.QueryValue, messageBase+44, messageBase+44)
	if tc.fields[3].value != "" || origins[tc.name][3].end != 0 {
		t.Fatal("expected an empty slot without evidence")
	}
	p, _ := projector.Project(*key, ragel.RawView)
	for _, view := range []ragel.GrammarView{ragel.RawView, ragel.PercentView} {
		if projector.Into(f, view, &p) || p.Complete() {
			t.Error("empty value produced evidence")
		}
		for i, x := range p.Vector {
			if p.Has(i) || x != 0 {
				t.Fatalf("empty value retained d[%d]", i)
			}
		}
	}
}

func TestBoundaryCookiePadding(t *testing.T) {
	tc := oldFlow(t, "separators")
	pos := origins[tc.name][6]
	// A separate compiled Cookie list owns trimming and emits the exact
	// legacy value interval. Keep the full message check independent.
	t.Run("list", func(t *testing.T) {
		const begin, end = 62, 94
		b := []byte(tc.req[begin:end])
		c := cookieplan.Fields().Read(b)
		var dst ragel.ListProjection
		if err := c.Project(plans.CookieText(), messageBase+begin, &dst, nil); err != nil {
			t.Fatal(err)
		}
		var e ragel.ListEvent
		var names ragel.ListNames
		var last ragel.FieldFacts
		n := 0
		for c.Next(&e, &names, false) {
			_, v := dst.Fields()
			last = *v
			n++
		}
		names.Reset()
		clear(b)
		if n != 4 || last.Role != plans.CookieValue || last.RawStart != messageBase+pos.start || last.RawEnd != messageBase+pos.end {
			t.Fatalf("entries=%d final span [%d,%d) want [%d,%d)", n, last.RawStart-messageBase, last.RawEnd-messageBase, pos.start, pos.end)
		}
		checkRawSlot(t, tc, 6, &last)
	})
	t.Run("request", func(t *testing.T) {
		m := readMessage(t, plans.Request(), tc.req, messageBase, 144)
		f := m.at(t, plans.CookieValue, messageBase+pos.start, messageBase+pos.end)
		checkRawSlot(t, tc, 6, f)
	})
}

func TestBoundaryForm(t *testing.T) {
	for _, row := range []struct {
		name        string
		start, slot int
		decoded     []string
	}{
		{"separators", 144, 7, []string{"one two", "2"}},
		{"layers", 68, 0, []string{"some words", "YWJjZA==", "%20"}},
	} {
		tc := oldFlow(t, row.name)
		m, base := framedEntity(t, tc, row.start)
		if m.flags&plans.Form == 0 {
			t.Errorf("%s did not activate form", row.name)
		}
		for k, decoded := range row.decoded {
			j := row.slot + k
			t.Run(fmt.Sprintf("%s/%d", tc.name, j), func(t *testing.T) {
				s := origins[tc.name][j]
				f := m.at(t, plans.FormValue, base+s.start, base+s.end)
				checkRawSlot(t, tc, j, f)
				p := projectionOf(t, f, ragel.FormView, decoded)
				var delta map[int]float32
				if s.layers == 2 {
					delta = onceDecoded
					if s.normalizedBytes != 1 || f.Derived.Bytes != 3 {
						t.Error("a one-step spelling was conflated with the final decoded value")
					}
				}
				checkStage(t, p, len(decoded), tc.fields[j].slot, delta)
			})
		}
	}
}

func TestBoundaryLengthConflict(t *testing.T) {
	tc := oldFlow(t, "duplicate_length")
	m := readMessage(t, plans.Request(), tc.req, messageBase, len(tc.req))
	if m.status&ragel.Invalid == 0 || m.flags&plans.AmbiguousLength == 0 {
		t.Error("lost duplicate-length ambiguity")
	}
	for _, f := range m.fields {
		if f.Role == plans.FormValue {
			t.Fatal("ambiguous frame activated a form")
		}
	}
	s := origins[tc.name][1]
	f := m.at(t, plans.Body, messageBase+68, messageBase+s.end)
	projectionOf(t, f, ragel.RawView, "x=7")
	// The same entity in a well-framed form has an authoritative value.
	const head = "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\n"
	plain := head + "x=7"
	good := readMessage(t, plans.Request(), plain, messageBase, len(plain))
	v := good.at(t, plans.FormValue, messageBase+len(head)+s.start-68, messageBase+len(plain))
	checkRawSlot(t, tc, 1, v)
}
