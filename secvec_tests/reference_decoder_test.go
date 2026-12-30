package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

// referenceDecoder has no field dictionary or policy. It observes only
// committed bytes, after the decoder has completed each transform.
func referenceDecoder(t *testing.T, accept func(byte)) *ragel.ClosedActions {
	t.Helper()
	b := ragel.NewBuilder()
	b.InMachine(ragel.MachineMain, func(m *ragel.MachineBuilder) {
		m.OnAnyByte(func(c *ragel.ActionCtx) {
			if c.Track() != ragel.TrackDecoded {
				return
			}
			accept(c.CurrentByte())
		})
	})
	program, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { program.Close() })
	plan, err := ragel.CompileFlowActions(program, ragel.FlowActionSpec{
		MaxBytes: 65536, Lookahead: 384, Options: ragel.StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 65536},
	})
	if err != nil {
		t.Fatal(err)
	}
	reference, err := plan.NewClosedActions(true)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { reference.Close() })
	return reference
}
