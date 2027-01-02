//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

type headerFields []ragel.FieldFacts

func (h *headerFields) CommitField(o ragel.FlowOutput) {
	if o.Identity().Part == plans.FlowHeaderValue {
		// The Flow API publishes its terminal separately from the envelope.
		// Join only the two results of this exact commit, with no buffer access.
		f := o.Facts()
		f.Raw.Terminal, f.Raw.HasTerminal = o.Terminal(ragel.RawView)
		*h = append(*h, f)
	}
}

// Request() exposes the header envelope. An explicitly subscribed Flow
// is a separate entry point with its own availability contract.
func TestBoundaryHeaderSubscription(t *testing.T) {
	s := ragel.FlowSchema{Sources: plans.Sources()}
	seen := make(map[ragel.FlowPart]bool)
	for _, src := range s.Sources {
		for _, port := range src.Bindings {
			if seen[port.Part] {
				continue
			}
			seen[port.Part] = true
			b := ragel.FlowBinding{Part: port.Part, Role: port.Role}
			if port.Part == plans.FlowHeaderValue {
				b = vecplan.TextBinding()
				s.Grammar.Grammar.Triggers = []ragel.Trigger{{When: ragel.InRole(port.Role), Enable: ragel.ProjectGroups}}
				s.Grammar.Surface = &ragel.SurfaceSpec{Flags: vecplan.Alphabet(), Syntax: true, CheckUTF8: true, Quotes: "'\"", Pairs: "()[]{}", Escape: '\\'}
				s.Grammar.Terminal = &ragel.TerminalSpec{Forms: b.Forms, Word: b.WholeWord, Rollup: b.Rollup}
				b.Part, b.Role = port.Part, port.Role
			}
			s.Bindings = append(s.Bindings, b)
		}
	}
	p, err := ragel.CompileFlow(s)
	if err != nil {
		t.Fatal(err)
	}
	var c ragel.FlowCursor
	for _, ref := range []slotRef{{"dashboard", 1}, {"spa", 0}, {"protocol_header", 0}} {
		t.Run(ref.flow, func(t *testing.T) {
			tc := oldFlow(t, ref.flow)
			pos := origins[tc.name][ref.slot]
			var fields headerFields
			if err := c.Reset(p, plans.FlowRequest, messageBase, &fields); err != nil {
				t.Fatal(err)
			}
			b := []byte(tc.req)
			n, err := c.Feed(b, true)
			clear(b)
			if err != nil || n != len(b) || !c.Done() {
				t.Fatalf("flow: consumed %d/%d: %v", n, len(b), err)
			}
			hits := 0
			for i := range fields {
				f := &fields[i]
				if f.RawStart == messageBase+pos.start {
					if f.RawEnd != messageBase+pos.end {
						t.Fatalf("header width %d want %d", f.RawEnd-f.RawStart, pos.end-pos.start)
					}
					hits++
					if !f.Raw.HasTerminal || !f.Raw.Surface.Committed {
						t.Errorf("subscribed header missing facts: terminal=%t surface=%t", f.Raw.HasTerminal, f.Raw.Surface.Committed)
					}
					checkRawSlot(t, tc, ref.slot, f)
				}
			}
			if hits != 1 {
				t.Fatalf("header committed %d times", hits)
			}
		})
	}
}
