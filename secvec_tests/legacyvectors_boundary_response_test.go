//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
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

func TestBoundaryResponseDuplicate(t *testing.T) {
	tc := oldFlow(t, "numeric_fields")
	const prefix = "HTTP/1.1 204 No Content\r\nSet-Cookie: "
	const next = prefix + "n=1; Path=/\r\nSet-Cookie: "
	const reply = next + "n=%32; Secure\r\n\r\n"
	req := readMessage(t, plans.Request(), tc.req, messageBase, len(tc.req))
	base := messageBase + len(tc.req)
	res := readMessage(t, plans.Response(), reply, base, len(reply))
	if res.flags&plans.NoBody == 0 || res.status != 0 {
		t.Fatalf("response flags=%x status=%v", res.flags, res.status)
	}
	res.at(t, plans.AttributeName, base+len(prefix+"n=1; "), base+len(prefix+"n=1; Path"))
	res.at(t, plans.AttributeName, base+len(next+"n=%32; "), base+len(next+"n=%32; Secure"))
	var names, values int
	for _, f := range res.fields {
		switch f.Role {
		case plans.CookieName:
			names++
		case plans.CookieValue:
			values++
		case plans.Body, plans.FormValue, plans.QueryValue:
			t.Fatal("unexpected request or entity role in empty response")
		}
	}
	if names != 2 || values != 2 {
		t.Fatalf("Set-Cookie names=%d values=%d", names, values)
	}
	for i, at := range []int{len(prefix), len(next)} {
		j := i + 1
		src := origins[tc.name][j]
		v := tc.fields[j]
		if src.occurrence != i || v.name != "n" || reply[at+2:at+2+len(v.value)] != v.value {
			t.Fatal("frozen duplicate key order changed")
		}
		for _, row := range []struct {
			name  string
			msg   boundaryMessage
			start int
		}{{"request", req, messageBase + src.start}, {"response", res, base + at + 2}} {
			t.Run(fmt.Sprintf("%s/%d", row.name, i), func(t *testing.T) {
				k := row.msg.at(t, plans.CookieName, row.start-2, row.start-1)
				projectionOf(t, k, ragel.RawView, "n")
				f := row.msg.at(t, plans.CookieValue, row.start, row.start+len(v.value))
				s := spellings[slotRef{tc.name, j}]
				raw := projectionOf(t, f, ragel.RawView, v.value)
				checkStage(t, raw, len(v.value), v.slot, s.raw)
				want := v.slot
				if i == 1 {
					want = s.derived
				}
				d := projectionOf(t, f, ragel.PercentView, []string{"1", "2"}[i])
				checkStage(t, d, 1, want, s.decoded)
				exact(t, "decoded scalar", d.Vector[:88], want[:88])
			})
		}
	}
}
