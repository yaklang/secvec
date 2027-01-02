package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

func TestGlyphExpansionStaysInWord(t *testing.T) {
	for v, want := range map[string]string{"ﬁle": "file", "ofﬁce": "office", "oﬃce": "office", "ﬂag": "flag", "Ｌａｂｅｌ": "Label"} {
		var b [vecplan.MaxNumericView]byte
		if n := vecplan.FoldSyntax([]byte(v), &b, false, nil); string(b[:n]) != want {
			t.Errorf("%s -> %q", v, b[:n])
		}
	}
}
