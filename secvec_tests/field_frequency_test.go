package secvec_tests

import (
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// An exact measurement of the spelling must be retained when a compact
// ordinal or a local syntax stack runs out of room. No missing feature is
// promoted to a model-ready zero.
func TestFieldFrequencyPromotion(t *testing.T) {
	var all [256]byte
	for i := range all {
		all[i] = byte(i)
	}
	for _, s := range []string{
		strings.Repeat("x", 64) + "y", strings.Repeat("z", 4095) + "茶",
		strings.Repeat("abc", 1025), string(all[:]), strings.Repeat("(", 96) + "end",
		strings.Repeat("0", 65536) + "1",
	} {
		f := vecplan.Payload([]byte(s))
		p, ok := projector.Project(f, ragel.RawView)
		if !ok || p.Complete() || !p.Has(projector.DimShannonEntropy) || !p.Has(projector.DimPayloadLenLog) {
			t.Errorf("width=%d missing distribution or claimed a full vector", len(s))
			continue
		}
		var bins [256]int
		for i := 0; i < len(s); i++ {
			bins[s[i]]++
		}
		var want float64
		for _, n := range bins {
			if n != 0 {
				q := float64(n) / float64(len(s))
				want -= q * math.Log2(q)
			}
		}
		if math.Abs(float64(p.Vector[projector.DimShannonEntropy])-want/8) > 1e-7 {
			t.Errorf("frequency lost for width %d", len(s))
		}
	}
}

func TestFieldFrequencyFork(t *testing.T) {
	var str ragel.GrammarStream
	var ref ragel.FieldFacts
	raw := strings.Repeat("xy", 98) + "%7A"
	for i := 0; i <= len(raw); i++ {
		str.Reset(vecplan.View(ragel.PercentView), nil)
		if err := str.Begin(1, 35); err != nil {
			t.Fatal(err)
		}
		b := []byte(raw)
		if err := str.Feed(b[:i]); err != nil {
			t.Fatal(err)
		}
		clear(b[:i])
		if err := str.Feed(b[i:]); err != nil {
			t.Fatal(err)
		}
		clear(b)
		f, err := str.End()
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			ref = f
		} else if !reflect.DeepEqual(f, ref) {
			t.Fatal("split", i)
		}
		orig, a := projector.Project(f, ragel.RawView)
		dec, bOK := projector.Project(f, ragel.PercentView)
		if !a || !bOK || !orig.Has(9) || !dec.Has(9) || orig.Vector[9] == dec.Vector[9] || str.Stats().MatcherSteps != len(raw)+1 {
			t.Fatal("raw and derived distributions merged", i, str.Stats())
		}
	}
}
