//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"testing"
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
