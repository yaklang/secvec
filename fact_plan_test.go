package secvec

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
)

type flowScalarObservation struct {
	kind           scalarKind
	boolean, ready bool
}

func (x *flowScalarObservation) CommitField(o ragel.FlowOutput) {
	f := o.Facts()
	forms, known := o.Forms(ragel.RawView)
	word, ok := o.Word(ragel.RawView)
	x.kind, x.ready = scalarClass(f.Raw, forms, word)
	x.boolean = forms&fieldplan.ScalarBoolean != 0
	x.ready = x.ready && known && ok
}

func TestFactScalarAdmissionParity(t *testing.T) {
	p, err := compiledFieldPlan()
	if err != nil {
		t.Fatal(err)
	}
	var c ragel.FlowCursor
	var x flowScalarObservation
	sim := func(b []byte) {
		t.Helper()
		x = flowScalarObservation{}
		if err := c.Reset(p, plans.FlowPayload, 0, &x); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(b); i += 3 {
			if _, err := c.Feed(b[i:min(i+3, len(b))], false); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := c.Feed(nil, true); err != nil {
			t.Fatal(err)
		}
		expected := flowScalarObservation{boolean: strings.EqualFold(string(b), "true") || strings.EqualFold(string(b), "false")}
		switch {
		case isStrictCleanNumericScalar(b):
			expected.kind, expected.ready = cleanNumber, true
		case isStrictCleanUUIDOrHex(b):
			expected.kind, expected.ready = cleanHex, true
		case isStrictCleanAlphaIdent(b, getRulesEngine()):
			expected.kind, expected.ready = cleanIdent, true
		}
		if x != expected {
			t.Fatalf("width %d got %v expected %v", len(b), x, expected)
		}
	}
	for _, s := range []string{"", "True", "FALSE", "teal", "12.3", "_", "-mint", "Peach_00", "PDOrange", "pdOrange", "%31", "12345678-1234-1234-1234-123456781234"} {
		sim([]byte(s))
	}
	for _, n := range []int{1, 2, 3, 4, 5, 7, 8, 15, 16, 22, 23, 24, 25, 31, 32, 33, 36, 40, 63, 64, 65} {
		for _, s := range []string{"a", "9", "abcdef", "00FF88", "_9A", "-1", "a2A"} {
			sim([]byte(strings.Repeat(s, n)[:n]))
		}
	}
	r := rand.New(rand.NewSource(112))
	for i := 0; i < 6000; i++ {
		const abc = "abcdefABCDxywz001237_-"
		a := make([]byte, 1+r.Intn(34))
		for j := range a {
			a[j] = abc[r.Intn(len(abc))]
		}
		sim(a)
	}
}
