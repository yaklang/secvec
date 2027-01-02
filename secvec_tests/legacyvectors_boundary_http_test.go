//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// All starts in origins are relative to one message. Force the adapters to
// preserve a nonzero base, even when the input buffer is immediately reused.
const messageBase = 37

type boundaryMessage struct {
	fields   []ragel.MachineField
	status   ragel.GrammarStatus
	flags    uint64
	entity   ragel.MachineField
	observed int
}

func oldFlow(t *testing.T, name string) *flowCase {
	t.Helper()
	for i := range flows {
		if flows[i].name == name {
			return &flows[i]
		}
	}
	t.Fatalf("missing frozen transaction %q", name)
	return nil
}

func readMessage(t *testing.T, plan *ragel.MachinePlan, wire string, base, consumed int) boundaryMessage {
	t.Helper()
	var c ragel.MachineCursor
	var first boundaryMessage
	for _, step := range []int{len(wire), 1} {
		var m boundaryMessage
		if err := c.Reset(plan, base, func(f ragel.MachineField) { m.fields = append(m.fields, f) }); err != nil {
			t.Fatal(err)
		}
		// The full-body numerical projection is opt-in. It observes the same
		// cursor as the children and has its own budget and ordinal space.
		if err := c.ObserveEnvelope(func(f ragel.MachineField) {
			m.fields = append(m.fields, f)
			m.observed++
			m.entity = f
		}); err != nil {
			t.Fatal(err)
		}
		for at := 0; at < len(wire) && !c.Done(); {
			end := min(at+step, len(wire))
			b := []byte(wire[at:end])
			n, err := c.Feed(b, end == len(wire))
			clear(b)
			if err != nil || n <= 0 || n > len(b) || n < len(b) && !c.Done() {
				t.Fatalf("at %d consumed %d/%d: %v", at, n, len(b), err)
			}
			at += n
		}
		if !c.Done() || c.Offset() != base+consumed || c.Stats().Consumed != consumed {
			t.Fatalf("offset %d consumed %d, expected %d at %d", c.Offset(), c.Stats().Consumed, consumed, base)
		}
		m.status, m.flags = c.Status(), c.Flags()
		if step == 1 {
			if !reflect.DeepEqual(first, m) {
				t.Fatal("changed committed facts across byte cuts")
			}
		} else {
			first = m
		}
	}
	return first
}

func (m boundaryMessage) at(t *testing.T, role ragel.Role, start, end int) *ragel.FieldFacts {
	t.Helper()
	var hit *ragel.FieldFacts
	for i := range m.fields {
		f := &m.fields[i]
		if f.Role != role || f.RawStart != start {
			continue
		}
		if hit != nil || f.RawEnd != end || f.Raw.Bytes != end-start || f.Discontinuous {
			t.Fatalf("role %d span [%d,%d) width=%d repeated=%t, want [%d,%d) exactly once", role, start, f.RawEnd, f.Raw.Bytes, hit != nil, start, end)
		}
		hit = &f.FieldFacts
	}
	if hit == nil {
		t.Fatalf("no role %d at [%d,%d)", role, start, end)
	}
	return hit
}

func projectionOf(t *testing.T, f *ragel.FieldFacts, view ragel.GrammarView, text string) projector.Projection {
	t.Helper()
	v := &f.Raw
	if view != ragel.RawView {
		v = &f.Derived
	}
	if v.View != view || v.Bytes != len(text) || v.Transform != 0 {
		t.Fatalf("view %d width %d transform=%v, want view %d width %d", v.View, v.Bytes, v.Transform, view, len(text))
	}
	p, ok := projector.Project(*f, view)
	if !ok || p.RawStart != f.RawStart || p.RawEnd != f.RawEnd || p.View != view || p.Role != f.Role || p.Status != v.Status {
		t.Fatalf("missing or misattributed view %d for role %d at [%d,%d), status=%v", view, f.Role, f.RawStart, f.RawEnd, v.Status)
	}
	var counts [256]int
	for i := 0; i < len(text); i++ {
		counts[text[i]]++
	}
	var h float64
	for i, n := range counts {
		if v.ContainsByte(byte(i)) != (n != 0) {
			t.Fatalf("view %d byte membership differs at %d", view, i)
		}
		if n > 0 {
			q := float64(n) / float64(len(text))
			h -= q * math.Log2(q)
		}
	}
	for i, x := range map[int]float32{8: float32(math.Log1p(float64(len(text))) / math.Log1p(4096)), 9: float32(h / 8)} {
		if i == 9 && len(text) > 64 {
			continue
		}
		if !p.Has(i) || math.Float32bits(p.Vector[i]) != math.Float32bits(x) {
			t.Errorf("view %d d[%d]=%g known=%t want %g", view, i, p.Vector[i], p.Has(i), x)
		}
	}
	return p
}

// Only the isolated stage is comparable for a pair, a form spelling, or a
// container child. A new semantic coordinate needs its own final context.
func checkStage(t *testing.T, p projector.Projection, width int, anchor sv.PVec2x, patch map[int]float32) {
	t.Helper()
	for i, x := range patch {
		anchor[i] = x
	}
	for i, x := range p.Vector {
		if i >= 88 && p.Has(i) {
			t.Errorf("field claimed HTTP coordinate %d", i)
		}
		if i >= 60 || i >= 24 && i < 40 {
			continue
		}
		if !p.Has(i) {
			if required(i, width, p.Complete()) || math.Float32bits(x) != 0 {
				t.Errorf("view %d missing d[%d]", p.View, i)
			}
		} else if math.Float32bits(x) != math.Float32bits(anchor[i]) {
			t.Errorf("view %d d[%d]=%g want raw %g", p.View, i, x, anchor[i])
		}
	}
	if (anchor[0] == 1 || anchor[1] == 1) && !p.Complete() {
		t.Errorf("lost clean scalar projection, width=%d view=%d d0=%g (known=%t) d1=%g (known=%t)", width, p.View, p.Vector[0], p.Has(0), p.Vector[1], p.Has(1))
	}
}

func checkRawSlot(t *testing.T, tc *flowCase, j int, f *ragel.FieldFacts) {
	t.Helper()
	slot := tc.fields[j]
	p := projectionOf(t, f, ragel.RawView, slot.value)
	checkStage(t, p, len(slot.value), slot.slot, remainingRaw[slotRef{tc.name, j}])
	if p.Complete() {
		exact(t, "slot prefix", p.Vector[:88], slot.slot[:88])
	}
}

// Unframed request bodies in these frozen tests are known to the caller.
// Verify where the HTTP machine stops. Exercise the same entity again in
// an independent message with an explicit length, leaving the original intact.
func framedEntity(t *testing.T, tc *flowCase, bodyStart int) (boundaryMessage, int) {
	t.Helper()
	return framedChild(t, tc, bodyStart, false)
}
func framedChild(t *testing.T, tc *flowCase, bodyStart int, partial bool) (boundaryMessage, int) {
	t.Helper()
	old := readMessage(t, plans.Request(), tc.req, messageBase, bodyStart)
	if old.flags&(plans.HasLength|plans.HasTransfer) != 0 {
		t.Fatal("unexpected framing")
	}
	for _, f := range old.fields {
		if f.RawEnd > messageBase+bodyStart || f.Role == plans.Body || f.Role == plans.FormValue {
			t.Fatal("unframed suffix admitted as request body")
		}
	}
	eol := "\n"
	if strings.HasSuffix(tc.req[:bodyStart], "\r\n\r\n") {
		eol = "\r\n"
	}
	if !strings.HasSuffix(tc.req[:bodyStart], eol+eol) {
		t.Fatal("frozen body boundary changed")
	}
	line := fmt.Sprintf("Content-Length: %d%s", len(tc.req)-bodyStart, eol)
	at := bodyStart - len(eol)
	packet := tc.req[:at] + line + tc.req[at:]
	m := readMessage(t, plans.Request(), packet, messageBase, len(packet))
	// A complete length-delimited entity can contain an unfinished child.
	// Assert the two contracts independently and require both observations.
	if m.flags&plans.HasLength == 0 {
		t.Fatal("lost explicit length")
	}
	if m.flags&plans.Form != 0 {
		if partial || m.status&(ragel.Partial|ragel.Overflow) != 0 || m.observed != 0 {
			t.Fatal("invalid form coverage", m.status, m.observed)
		}
		return m, messageBase + len(line)
	}
	if m.observed != 1 || m.entity.Status&(ragel.Partial|ragel.Overflow) != 0 || m.entity.Raw.Bytes != len(tc.req)-bodyStart ||
		m.entity.RawStart != messageBase+bodyStart+len(line) || m.entity.RawEnd != messageBase+len(packet) {
		t.Fatalf("lost explicit length, flags=%x status=%v width=%d", m.flags, m.entity.Status, m.entity.Raw.Bytes)
	}
	if (m.status&ragel.Partial != 0) != partial || m.status&ragel.Overflow != 0 || partial && m.status&(ragel.Invalid|ragel.Recovered) != ragel.Invalid|ragel.Recovered {
		t.Fatalf("child status=%v want partial=%v", m.status, partial)
	}
	return m, messageBase + len(line)
}
