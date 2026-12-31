package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func argumentContractFeed(t testing.TB, s *FieldSession, kind ragel.FlowKind, input []byte) {
	t.Helper()
	if err := s.Reset(kind, 0, func(FieldResult) {}); err != nil {
		t.Fatal(err)
	}
	n, err := s.Feed(input, true)
	c := s.Coverage()
	if err != nil || n != len(input) || !c.Done || c.WireBytes != len(input) {
		t.Fatalf("incomplete collection %d/%d done=%t width=%d err=%v", n, len(input), c.Done, c.WireBytes, err)
	}
}

// Supply an independent collection to the declared form plan. This helper
// only drives the cursor, and drops all references before assertions run.
func captureArgumentAssignments(kind ragel.FlowKind, input []byte) (c argumentCollection) {
	cur := argumentAssignments.Read(input)
	var pair ragel.FormPair
	for cur.Next(&pair, nil) {
		c.observe(pair, cur.AssignmentEdges(), cur.Assignment(), cur.Details(), len(input))
	}
	c.finish(kind, len(input))
	return
}
