package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

// Both kernels read the compiled declarations. A language column is
// required here, unlike the action-only lexical contract.
func contractColumnOptions() ragel.StreamOptions {
	return ragel.StreamOptions{
		EnableInlineDecode: true, MaxDecodeBytes: summaryDecodeBytes, EnableBase64Peek: true,
		CollectMorphology: true, RoleLUT: &syntaxRoleLUT, EnableWindowEntropy: true, EnableSketch12: true,
		NarrowingText: ghostNarrowText, NarrowingMask: ghostNarrowMask,
	}
}

func contractColumn(t testing.TB, portable bool) func([]byte, func(ragel.FlowActions, []byte)) {
	t.Helper()
	p, _ := declaredPayload()
	if portable {
		p = p.PureGoView()
	}
	lane, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lane.Close() })
	var sub ragel.ColumnSubscription
	return func(input []byte, inspect func(ragel.FlowActions, []byte)) {
		t.Helper()
		_, a, err := sub.Scan(p, segmentLanguages(), input, 0, contractColumnOptions(), lane)
		if err != nil || a.Status() != 0 || a.Statistics().BytesTotal != len(input) {
			t.Fatalf("column %d status=%v err=%v", len(input), a.Status(), err)
		}
		inspect(a, lane.NormBytes())
	}
}

// The return value from vectorWitness denotes an unavailable dependency.
// It must never double as a positive hit or a verified absence.
func contractWitness(t testing.TB, a ragel.FlowActions, tr ragel.TrackKind, terms witnessTerms) (classicalInspectMatch, bool) {
	t.Helper()
	_, spec := declaredPayload()
	st := a.Statistics()
	width, trim, mask := st.BytesTotal, st.RawTrim, st.RawByteMask
	if tr == ragel.TrackDecoded {
		width, trim, mask = st.NormLen, st.NormTrim, st.NormByteMask
	}
	var w segmentWitness
	if terms.vectorWitness(width, &trim, &mask, st.URLEncBytes, a.Results(), tr, &spec.flags, a, &w) {
		t.Fatalf("incomplete classical witness track=%d bytes=%d", tr, width)
	}
	if tr == ragel.TrackDecoded {
		return w.decoded, w.decodedOK
	}
	return w.raw, w.rawOK
}
