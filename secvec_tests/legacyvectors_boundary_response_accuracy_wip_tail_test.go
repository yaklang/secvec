//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"testing"
)

// These control responses carry independent literals from the old fixtures.
// Never feed bytes returned by a parser back to a second parser.
func TestBoundaryResponseBody(t *testing.T) {
	for _, c := range []slotRef{{"text", 0}, {"parts", 0}, {"parts", 1}, {"parts", 2}} {
		tc := oldFlow(t, c.flow)
		t.Run(fmt.Sprintf("%s/%d", c.flow, c.slot), func(t *testing.T) {
			text := tc.fields[c.slot].value
			head := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n", len(text))
			wire := head + text
			m := readMessage(t, plans.Response(), wire, messageBase, len(wire))
			if m.status != 0 || m.flags&plans.HasLength == 0 || m.flags&plans.NoBody != 0 {
				t.Fatalf("plain response status=%v flags=%x", m.status, m.flags)
			}
			f := m.at(t, plans.Body, messageBase+len(head), messageBase+len(wire))
			checkRawSlot(t, tc, c.slot, f)
		})
	}
}

// Independent direct and request controls localize failures in a response
// body without deriving the expected vector from another live projection.
func TestBoundaryTextControls(t *testing.T) {
	for _, c := range []slotRef{
		{"parts", 0}, {"parts", 1}, {"parts", 2}, {"dashboard", 1}, {"spa", 0},
		{"protocol_header", 0}, {"path", 0}, {"report", 0},
	} {
		tc := oldFlow(t, c.flow)
		text := tc.fields[c.slot].value
		key := fmt.Sprintf("%s/%d", c.flow, c.slot)
		t.Run(key+"/payload", func(t *testing.T) {
			b := []byte(text)
			f := vecplan.Payload(b)
			clear(b)
			if f.RawStart != 0 || f.RawEnd != len(text) {
				t.Fatalf("payload span [%d,%d)", f.RawStart, f.RawEnd)
			}
			checkRawSlot(t, tc, c.slot, &f)
		})
		if c.flow == "parts" {
			t.Run(key+"/request", func(t *testing.T) {
				head := fmt.Sprintf("POST /notes HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n", len(text))
				wire := head + text
				m := readMessage(t, plans.Request(), wire, messageBase, len(wire))
				if m.status != 0 || m.flags&plans.HasLength == 0 {
					t.Fatalf("plain request status=%v flags=%x", m.status, m.flags)
				}
				f := m.at(t, plans.Body, messageBase+len(head), messageBase+len(wire))
				checkRawSlot(t, tc, c.slot, f)
			})
		}
	}
}
