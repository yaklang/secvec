package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"testing"
)

type paddedRecord struct {
	named          int
	extended, seen bool
	start, end     int
}

func (a *paddedRecord) CommitField(o ragel.FlowOutput) {
	id := o.Identity()
	if id.Part == plans.FlowFormName {
		a.named++
		if a.named == 1 {
			a.extended = id.Extended
			if id.Extended {
				a.seen = id.Bare
				f, _ := o.FactsPtr()
				a.start, a.end = f.RawStart, f.RawEnd
			}
		}
	}
	if id.Part == plans.FlowFormValue && a.named == 1 {
		f, _ := o.FactsPtr()
		a.start, a.end = f.RawStart, f.RawEnd
		a.seen = true
	}
}

func TestCommittedPaddingScope(t *testing.T) {
	p, err := compiledParameterPlan()
	if err != nil {
		t.Fatal(err)
	}
	const start = "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
	const key = "Ab9+Ab9+Ab9+Ab9+Ab9+YZ"
	for _, tc := range []struct {
		pair, operand string
		joined        bool
	}{
		{key + "==", key + "==", true},
		{key + "a=", key + "a=", true},
		{key + "=", "", false},
		{key + "===", "==", false},
		{key + "=too=late", "too=late", false},
		{key + "==after", "=after", false},
		{"=z", "z", false},
		{"short==", "=", false},
		{"Ab9+Ab9+Ab9+Ab9+Ab9+Y%==", "=", false},
		{"Abc+Abc+Abc+Abc+Abc+YZ==", "=", false},
	} {
		for _, suffix := range []string{"", "&next=a+b"} {
			line := start + tc.pair + suffix
			var c ragel.FlowCursor
			for cut := len(start) - 1; cut <= len(line); cut++ {
				var a paddedRecord
				if err := c.Reset(p, plans.FlowRequest, 0, &a); err != nil {
					t.Fatal(err)
				}
				raw := []byte(line)
				if n, e := c.Feed(raw[:cut], false); e != nil || n != cut {
					t.Fatal(n, e)
				}
				clear(raw[:cut])
				if n, e := c.Feed(raw[cut:], true); e != nil || n != len(line)-cut {
					t.Fatal(n, e)
				}
				if !a.seen || a.extended != tc.joined || a.end != len(start)+len(tc.pair) || a.start != a.end-len(tc.operand) || line[a.start:a.end] != tc.operand || a.named != 1 && suffix == "" || a.named != 2 && suffix != "" {
					t.Fatalf("width %d cut %d got %+v", len(tc.pair), cut, a)
				}
			}
		}
	}
}
