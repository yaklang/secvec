package secvec_tests

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

type flowScalarObservation struct {
	kind           scalarKind
	boolean, ready bool
}

func (x *flowScalarObservation) CommitField(o secvec.FieldResult) {
	f := o.Facts.Raw
	v := f.Terminal
	x.kind, x.ready = projector.Classify(f, v.Forms, v.Word)
	x.boolean = v.Forms&fieldplan.ScalarBoolean != 0
	x.ready = x.ready && f.HasTerminal && !v.StatisticsOnly
}

func TestFactScalarAdmissionParity(t *testing.T) {
	var c secvec.FieldSession
	var x flowScalarObservation
	sim := func(b []byte) {
		t.Helper()
		x = flowScalarObservation{}
		if err := c.Reset(plans.FlowPayload, 0, x.CommitField); err != nil {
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
		case fixtureInteger(b):
			expected.kind, expected.ready = cleanNumber, true
		case fixtureDigest(b):
			expected.kind, expected.ready = cleanHex, true
		case fixtureIdentifier(b):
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
