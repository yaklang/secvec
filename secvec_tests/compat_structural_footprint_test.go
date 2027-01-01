package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestFootprintMass(t *testing.T) {
	p := ragel.SyntaxFootprint{Extent: 6, Tokens: 0x3f, Keywords: 0x05, Values: 0x30, Punctuation: 0x18,
		ByLanguage: [7]uint64{0x07, 0x0c, 0x20}, Calls: 0x07, Names: 0x18, Recovery: 0x10}
	projection, ok := secvec.ProjectInterpretation(ragel.FieldView{Summary: &ragel.SyntaxSummary{}, Profile: &ragel.FieldProfile{}, Footprint: &p})
	if !ok {
		t.Fatal("footprint projection")
	}
	v := projection.Vector[352:]
	// Five occupied bytes, one shared by two grammars. Two relation
	// runs separated by one byte. Only one of two separators is in a value.
	if v[23] != .2 || v[24] != float32(5)/6 || v[25] != .5 || v[26] != 1 || v[27] != 0 || v[28] != 0 || v[29] != 0 || v[30] != .5 || v[31] != float32(5)/6 {
		t.Fatal(v)
	}
}
