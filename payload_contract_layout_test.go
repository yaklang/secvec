package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Layout observations are tied to one complete action delivery. Test
// oracles can inspect the spelling; the consumer only sees committed facts.
type contractLayout struct {
	facts   payloadLayoutFacts
	actions ragel.FlowActions
	compact bool
	runs    int
}

func contractLayoutReader(t testing.TB, portable, extended bool) func(testing.TB, []byte, func(contractLayout)) {
	t.Helper()
	program, _ := declaredPayload()
	if portable {
		program = program.PureGoView()
	}
	plan, err := layoutSubscription()
	if err != nil {
		t.Fatal(err)
	}
	lane, err := program.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lane.Close() })
	opts := contractColumnOptions()
	opts.CollectRawLayout = true
	opts.ExtendedLayout = extended
	var sub ragel.ColumnSubscription
	return func(t testing.TB, raw []byte, inspect func(contractLayout)) {
		t.Helper()
		_, a, reduced, err := plan.ScanColumn(&sub, program, segmentLanguages(), raw, 0, opts, lane, 0)
		if err != nil || a.Status() != 0 || a.Statistics().BytesTotal != len(raw) {
			t.Fatalf("layout width=%d status=%v err=%v", len(raw), a.Status(), err)
		}
		runs := lane.TrackRuns(ragel.TrackRaw).Len()
		facts := takeLayout(reduced.Result(), a, runs > 0)
		if facts.Status != 0 || facts.Width != len(raw) {
			t.Fatalf("layout facts: status=%v width=%d", facts.Status, facts.Width)
		}
		inspect(contractLayout{facts: facts, actions: a, compact: lane.RawLayout() != nil, runs: runs})
	}
}

// Project the actual model columns and layout from one physical delivery.
// The test owns the caller's workspace and drops the lease before returning.
func contractScalarReader(t *testing.T, extended bool) func([]byte) scalarLayoutContext {
	t.Helper()
	read := contractLayoutReader(t, false, extended)
	p, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	return func(raw []byte) (x scalarLayoutContext) {
		t.Helper()
		read(t, raw, func(l contractLayout) {
			x.layout, x.compact = l.facts, l.compact
			x.stats = l.actions.Statistics()
			x.roles = p.scalarRoles(l.actions)
			var c coordinateFacts
			sp := SegmentSpan{Kind: SegKindPlain, End: x.stats.BytesTotal}
			x.sum, x.vector = projectTestColumn(t, &c, l.actions, sp, SensitivityBalanced)
			x.pre = payloadSignals(&x.vector)
		})
		return x
	}
}
