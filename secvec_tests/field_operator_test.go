package secvec_tests

import (
	"bytes"
	"math"
	"testing"

	"github.com/yaklang/secvec"
)

// Driver coordinates belong to physical input. Changing one reported
// interval must reproduce its ablation, even if the document was sampled.
func TestOperatorEvidenceScope(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const expr = "item UNION SELECT city FROM directory"
	for _, tc := range []struct {
		name, text string
		require    bool
	}{
		{"direct", expr, true},
		{"prefix", "Catalog\n\n" + expr, true},
		{"short-multiple", "List\n\n" + expr + "\n\nNotes", true},
		{"long", string(bytes.Repeat([]byte("book title\n"), 300)) + "\n" + expr, false},
		{"sample", string(bytes.Repeat([]byte("section title.\n"), 72000)) + "\n" + expr, false},
		{"word-continues", "<!entityName 'local label'>", false},
		{"encoded-word", "%3C!entityName%20%27local%20label%27%3E", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := []byte(tc.text)
			vector := secvec.EmbedPayload2x(src)
			if !secvec.PayloadVectorAvailable(vector[:]) {
				t.Fatal("missing vector")
			}
			r, err := secvec.ExplainPayloadEvidence2xChecked(src, m)
			if err != nil {
				t.Fatal(err)
			}
			if tc.require && len(r.Evidence) == 0 {
				t.Fatal("missing evidence")
			}
			for _, d := range r.Evidence {
				lo, hi := d.ByteStart, d.ByteEnd
				if lo < 0 || lo >= hi || hi > len(src) {
					t.Fatalf("bad range [%d,%d)", lo, hi)
				}
				var masked = bytes.Clone(src)
				for k := lo; k < hi; k++ {
					masked[k] = ' '
				}
				v := secvec.EmbedPayload2x(masked)
				if !secvec.PayloadVectorAvailable(v[:]) || math.Float32bits(v[d.Driver.Index]) != math.Float32bits(d.ValueWithoutSpan) || !(d.ValueWithoutSpan < vector[d.Driver.Index]) {
					t.Fatalf("invalid driver %d for [%d,%d)", d.Driver.Index, lo, hi)
				}
			}
			if string(src) != tc.text {
				t.Fatal("source modified by attribution")
			}
		})
	}
}
