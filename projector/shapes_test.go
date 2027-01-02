package projector_test

import (
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
	"math"
	"testing"
)

func TestGenericFieldShape(t *testing.T) {
	for _, text := range []string{"3.14", " -53.0 ", ".8", "9.", "+8", "1.0.2", "b.c", "blue green", "hello world", "a (b)", "subtotal(unit(qty))", "frame(x)", "A4_B2", "n=4/6", "[5, 7]", "a\tb", "a + b = 2", "\x00\x01\x04", "alpha\x7f", "中文文字"} {
		t.Run(text, func(t *testing.T) {
			b := []byte(text)
			facts := vecplan.Payload(b)
			clear(b)
			got, ok := projector.Project(facts, ragel.RawView)
			if !ok {
				t.Fatal("missing projection")
			}
			ref := sv.EmbedPayload2xString(text)
			for _, i := range []int{sv.DimAlphaIdentPurity, sv.DimNumericPurity, sv.DimNaturalTextLike, sv.DimHeadTailDiverge, sv.DimBinaryCtrlRatio} {
				if !got.Has(i) || math.Float32bits(got.Vector[i]) != math.Float32bits(ref[i]) {
					t.Errorf("d[%d] got %g (known=%v), want %g", i, got.Vector[i], got.Has(i), ref[i])
				}
			}
		})
	}
}
