package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

type argumentIndexFacts struct {
	object, list, explained bool
	ordinal                 int32
	positions               ragel.ChainPositions
}

// A separate declaration is needed to toggle the optional position
// collector. Both variants use the production partition receiver and
// policy. The test never resolves an index from syntax flags alone.
func argumentContractIndex(t testing.TB, portable, positions bool) func(testing.TB, []byte) argumentIndexFacts {
	t.Helper()
	prog, ids := declaredPayload()
	if portable {
		prog = prog.PureGoView()
	}
	opts := contractColumnOptions()
	opts.CollectChainPositions = positions
	p, err := ragel.CompileFlowActions(prog, ragel.FlowActionSpec{
		Views: vecplan.DocumentOutputs(), Selection: vecplan.DocumentSelection(),
		HistogramEntropy: true, Through: vecplan.ShortActions(ids.subs.uriRedir, ids.subs.shortShellTail),
		Languages: segmentLanguages(), Partitions: vecplan.DocumentSections(), Intervals: vecplan.DocumentIntervals(),
		Window: vecplan.LocalWindow(ids.regs.scriptEnd), Runs: vecplan.WindowRuns(),
		MaxBytes: 65536, Lookahead: 384, Options: opts,
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithContent()
	if err != nil {
		t.Fatal(err)
	}
	layout, err := ragel.CompilePartitionDelivery(vecplan.SectionLayout(), p, vecplan.LexicalKeyPlan(), vecplan.DocumentSourceLimit)
	if err != nil {
		t.Fatal(err)
	}
	actions, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	return func(t testing.TB, input []byte) (got argumentIndexFacts) {
		t.Helper()
		var z payloadIntervals
		z.reset(actions, nil, ContentOff, nil, nil, nil, nil, len(input))
		defer z.release()

		r := contractReceiver{payloadIntervals: &z, t: t}
		r.check = func(s *contractInterval) {
			a := s.event.Parent.Results()
			pos, known := a.ChainPositions(ragel.TrackRaw)
			if known != positions {
				t.Fatalf("collector enabled=%v, positions present=%v", positions, known)
			}
			if s.event.Span.Start == 0 && s.event.Span.End == len(input) {
				got.object = a.Flag(ragel.TrackRaw, ids.flags.indexedRef)
				got.list = a.Flag(ragel.TrackRaw, ids.flags.indexedList)
				got.ordinal = a.Slot(ragel.TrackRaw, ids.slots.linkedOrdinal)
				got.positions = pos
			}
			if !s.explained(ClassDeserialization) {
				return
			}
			got.explained = true
			if s.event.Span.Start != 0 || s.event.Span.End != len(input) || !known || pos.Incomplete || pos.Count == 0 {
				t.Errorf("incomplete reference accepted: interval=%+v positions=%+v", s.event.Span, pos)
			}
		}
		status, err := z.stream.Deliver(layout, input, ragel.SyntaxOptions{}, &r)
		if err != nil || z.failed || status.Status != 0 || status.Bytes != len(input) || r.deliveries != status.Intervals || r.deliveries != z.count ||
			(len(input) != 0 && r.deliveries == 0) {
			t.Fatalf("incomplete record %d/%d width=%d result=%+v err=%v", r.deliveries, z.count, len(input), status, err)
		}
		return got
	}
}
