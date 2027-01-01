//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"testing"
)

func TestMultiSegmentRankStillExportsEveryView(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	f, err := secvec.DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{bytes.Repeat([]byte("a"), 8192+1), bytes.Repeat([]byte("example paragraph.\n\n"), 1800)} {
		var slots int
		native, err := m.DetectPayloadWithGrams(b, func(v secvec.PayloadInterpretation, g ragel.FieldGrams) {
			if int(v.Encoding) != slots%len(secvec.PayloadInterpretations{}) {
				t.Fatal("interpretation order")
			}
			slots++
		})
		if err != nil || native.Segments < 2 || slots != native.Segments*len(secvec.PayloadInterpretations{}) {
			t.Fatal("export", native.Segments, slots, err)
		}
		d, q, err := m.DetectPayloadSemanticResult(b, f)
		if err != nil || q.Available || d.Syntax != nil || d.Coverage.Segments != native.Segments || !d.Coverage.Complete || d.RiskSource != secvec.PayloadSemanticRisk || d.Alert != native.Alert || d.Review != native.Review {
			t.Fatal("segmented inference", q, err)
		}
	}
}
