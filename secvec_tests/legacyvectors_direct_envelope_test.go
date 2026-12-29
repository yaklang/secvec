//go:build minirehs_regions

package secvec_tests

import (
	"errors"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Keep the default stream independently testable while the additional
// subscription is being introduced. Missing support is a test failure.
func observeBody(c *ragel.MachineCursor, sink func(ragel.MachineField)) error {
	observer, ok := any(c).(interface {
		ObserveEnvelope(func(ragel.MachineField)) error
	})
	if !ok {
		return errors.New("MachineCursor.ObserveEnvelope is not available")
	}
	return observer.ObserveEnvelope(sink)
}

func checkEnvelope(t *testing.T, out *directOutput, body string, start, end int) {
	t.Helper()
	if len(out.envelopes) != 1 {
		t.Fatalf("observed %d envelopes, want one", len(out.envelopes))
	}
	f := out.envelopes[0]
	if f.Role != plans.Body || f.RawStart != start || f.RawEnd != end || f.Discontinuous != (end-start != len(body)) || f.Status != 0 {
		t.Fatalf("wrong envelope role=%d status=%d span=[%d,%d)", f.Role, f.Status, f.RawStart, f.RawEnd)
	}
	p := projectionOf(t, &f.FieldFacts, ragel.RawView, body)
	directMask(t, p, len(body))
}

func TestDirectEnvelope(t *testing.T) {
	for i, tc := range directCases {
		for _, response := range []bool{false, true} {
			dir, plan := "request", plans.Request()
			if response {
				dir, plan = "response", plans.Response()
			}
			t.Run(tc.flow+"/"+dir, func(t *testing.T) {
				wire, head := tc.packet(t, response)
				next, _ := directCases[(i+1)%len(directCases)].packet(t, response)
				var c ragel.MachineCursor
				bare := readDirect(t, &c, plan, wire, next, messageBase, 0, nil)
				if len(bare.children(t)) != len(tc.nodes) {
					t.Fatal("wrong child count without observer")
				}
				for _, step := range []int{0, 1} {
					out := readDirect(t, &c, plan, wire, next, messageBase, step, observeBody)
					if !reflect.DeepEqual(out.regular, bare.regular) || out.flags != bare.flags || out.status != bare.status {
						t.Fatal("observer changed the main stream")
					}
					checkEnvelope(t, out, wire[head:], messageBase+head, messageBase+len(wire))
					// Reset onto a neighboring structured entity. The first
					// subscription may not survive in a retained callback.
					after := readDirect(t, &c, plan, next, "", messageBase+len(wire), 1, nil)
					if after.status != 0 || len(after.children(t)) != len(directCases[(i+1)%len(directCases)].nodes) {
						t.Error("lost adjacent entity")
					}
					if len(out.envelopes) != 1 {
						t.Fatal("observer survived Reset")
					}
				}
			})
		}
	}
}

func TestDirectEnvelopeControls(t *testing.T) {
	for _, row := range []struct {
		name string
		plan *ragel.MachinePlan
		wire string
		role ragel.Role
	}{
		{"text", plans.Request(), oldFlow(t, "text").req, plans.Body},
		{"form", plans.Request(), oldFlow(t, "numeric_fields").req, plans.FormValue},
		{"reply", plans.Response(), "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nHello", plans.Body},
	} {
		t.Run(row.name, func(t *testing.T) {
			var c ragel.MachineCursor
			bare := readDirect(t, &c, row.plan, row.wire, "", messageBase, 0, nil)
			got := readDirect(t, &c, row.plan, row.wire, "", messageBase, 1, observeBody)
			if len(got.envelopes) != 0 || !reflect.DeepEqual(bare, got) || got.status != 0 {
				t.Fatal("observer changed a nonstructured message")
			}
			hits := 0
			for _, f := range got.regular {
				if f.Role != row.role {
					continue
				}
				hits++
				tc, j := oldFlow(t, "text"), 0
				if row.role == plans.FormValue {
					tc, j = oldFlow(t, "numeric_fields"), 4
				}
				v := tc.fields[j]
				if f.RawEnd != messageBase+len(row.wire) || f.RawStart != f.RawEnd-len(v.value) {
					t.Fatal("control body moved")
				}
				p := projectionOf(t, &f.FieldFacts, ragel.RawView, v.value)
				directMask(t, p, len(v.value))
				directValues(t, p, v.slot, spellings[slotRef{tc.name, j}].raw)
			}
			if hits != 1 {
				t.Fatalf("got %d main fields for role %d", hits, row.role)
			}
		})
	}
}

func TestDirectEnvelopeTiming(t *testing.T) {
	wire, _ := directCases[0].packet(t, false)
	var c ragel.MachineCursor
	seen := 0
	sink := func(ragel.MachineField) { seen++ }
	if err := observeBody(&c, sink); err == nil {
		t.Error("observer accepted before Reset")
	}
	var fields directOutput
	if err := c.Reset(plans.Request(), messageBase, func(f ragel.MachineField) { fields.regular = append(fields.regular, f) }); err != nil {
		t.Fatal(err)
	}
	b := []byte(wire)
	if n, err := c.Feed(b[:1], false); n != 1 || err != nil {
		t.Fatal("failed to commit first byte")
	}
	clear(b[:1])
	if err := observeBody(&c, sink); err == nil {
		t.Error("observer accepted after first byte")
	}
	if n, err := c.Feed(b[1:], true); n != len(b)-1 || err != nil || !c.Done() {
		t.Fatal("late subscription damaged cursor")
	}
	clear(b)
	if err := observeBody(&c, sink); err == nil {
		t.Error("observer accepted after EOF")
	}
	if seen != 0 || c.Status() != 0 || len(fields.children(t)) != 2 {
		t.Fatalf("late observer calls=%d status=%d", seen, c.Status())
	}
	// A missing API or an implementation that always returns an error must
	// not pass the three negative checks above.
	if err := c.Reset(plans.Request(), messageBase, func(ragel.MachineField) {}); err != nil {
		t.Fatal(err)
	}
	if err := observeBody(&c, sink); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Feed([]byte(wire), true); n != len(wire) || err != nil || seen != 1 || !c.Done() {
		t.Fatal("valid subscription failed after rejected calls")
	}
}
