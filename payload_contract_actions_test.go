package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

// Closed declarations exercise the requested track options and kernel in
// isolation. No borrowed results survive the action delivery.
func contractActions(t testing.TB, portable bool, opts ragel.StreamOptions) *ragel.ClosedActions {
	t.Helper()
	program, _ := declaredPayload()
	r, err := program.NewClosedActions(opts, 1<<22, portable)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	return r
}

func contractScan(t testing.TB, r *ragel.ClosedActions, input []byte, visit func(ragel.FlowActions)) {
	t.Helper()
	count := 0
	err := r.Scan(input, func(a ragel.FlowActions) {
		count++
		if a.Status() != 0 || a.Statistics().BytesTotal != len(input) {
			t.Fatalf("field width=%d got=%d status=%v", len(input), a.Statistics().BytesTotal, a.Status())
		}
		visit(a)
	})
	if err != nil || count != 1 {
		t.Fatalf("deliveries=%d err=%v", count, err)
	}
}

// These spellings are detached only for comparison with independent test
// inputs. The live assertions use the literal projections of the delivery.
func contractTracks(t testing.TB, reader *ragel.ClosedActions, input []byte, check func(ragel.FlowActions, []byte)) {
	t.Helper()
	count := 0
	err := reader.ScanDerived(input, func(a ragel.FlowActions, views ragel.DerivedViews) {
		count++
		st := a.Statistics()
		if a.Status() != 0 || st.BytesTotal != len(input) || st.NormLen != len(views.Normalized) {
			t.Fatalf("track widths %d/%d, supplied %d/%d, status %v", st.BytesTotal, st.NormLen, len(input), len(views.Normalized), a.Status())
		}
		check(a, views.Normalized)
	})
	if err != nil || count != 1 {
		t.Fatalf("deliveries=%d err=%v", count, err)
	}
}

func contractLiterals(a ragel.FlowActions, tr ragel.TrackKind, width int) literalEvidence {
	src := projector.CompleteLiterals(a, tr, width)
	return contractProjection(src, width)
}

func contractProjection(src ragel.LiteralProjection, width int) literalEvidence {
	bits, ok := src.Bits()
	return literalEvidence{source: src, size: width, bits: bits, known: ok}
}
