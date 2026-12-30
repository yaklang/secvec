package secvec_tests

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

type literalReading struct {
	stats   ragel.StreamStats
	claim   secvec.LiteralObservation
	profile secvec.ContentProfile
}

func literalReaders(t testing.TB) []*secvec.PayloadSummaryReader {
	t.Helper()
	var ret []*secvec.PayloadSummaryReader
	for _, pure := range []bool{false, true} {
		reader, err := secvec.NewPayloadSummaryReader(pure)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := reader.Close(); err != nil {
				t.Error(err)
			}
		})
		ret = append(ret, reader)
	}
	return ret
}

func readLiteral(t testing.TB, r *secvec.PayloadSummaryReader, raw []byte) (out literalReading) {
	t.Helper()
	if err := r.Scan(raw, func(a ragel.FlowActions) {
		var c secvec.ContentObservation
		// Empty inputs still commit actions, but have no byte histogram.
		if !out.claim.Capture(a) || c.Capture(a, secvec.ContentDecodeLimit) != (len(raw) != 0) {
			t.Fatal("missing committed result")
		}
		out.profile = c.Views().Raw
		out.stats = a.Statistics()
	}); err != nil {
		t.Fatal(err)
	}
	return
}

func TestLiteralResultOwnership(t *testing.T) {
	for _, r := range literalReaders(t) {
		var a ragel.FlowActions
		var saved secvec.LiteralObservation
		buf := []byte("{current} / {max} pages")
		if err := r.Scan(buf, func(x ragel.FlowActions) {
			a = x
			if !saved.Capture(x) {
				t.Fatal("no result")
			}
			if r.Close() == nil || r.Scan(bytes.Repeat([]byte("s"), 513), func(ragel.FlowActions) {}) == nil {
				t.Fatal("reentry")
			}
		}); err != nil {
			t.Fatal(err)
		}
		clear(buf)
		readLiteral(t, r, bytes.Repeat([]byte("x"), 516))
		readLiteral(t, r, []byte("ordinary"))
		if !saved.Explains(secvec.LiteralSignals{}, secvec.ClassCMDi) {
			t.Fatal("lost independent observation")
		}
		if saved.Capture(a) || saved.Explains(secvec.LiteralSignals{}, secvec.ClassCMDi) {
			t.Fatal("used expired result")
		}
	}
}

func TestLiteralSignalsFromVector(t *testing.T) {
	var v secvec.PVec2x
	v[secvec.DimPrimPathTraversal] = .1
	v[secvec.DimPrimCmdShellMeta] = .09
	v[0] = .99
	s := secvec.MeasureLiteralSignals(&v)
	if s.Peak != .1 || s.Active != 1<<(secvec.DimPrimPathTraversal-24) {
		t.Fatalf("unexpected projection %+v", s)
	}
}
