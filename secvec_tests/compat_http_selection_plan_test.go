package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func TestSelectionSyntaxCuts(t *testing.T) {
	for _, tc := range []struct {
		field string
		want  uint8
	}{
		{"query Book { title }", vecplan.SelectionPlain | vecplan.SelectionLayout | vecplan.SelectionLocal},
		{"  fragment Name { id }", vecplan.SelectionPlain | vecplan.SelectionLayout},
		{"QUERY Book { title }", vecplan.SelectionPlain | vecplan.SelectionLayout},
		{"fragment Name { id }", vecplan.SelectionPlain | vecplan.SelectionLayout | vecplan.SelectionLocal},
		{"query Foo { label(x:\\\"\\\") }", vecplan.SelectionLayout},
		{"query Foo { label(x:\\\"a\\\") }", 0},
		{"query Book { \\n title }", vecplan.SelectionLayout},
		{"query Book { ...Item }", vecplan.SelectionPlain | vecplan.SelectionLayout},
		{"query Book { ......Item }", 0},
		{"query Book { label--word }", 0},
		{"query Book { price(v: $) }", 0},
		{"query Book { price(v: $x) }", vecplan.SelectionPlain | vecplan.SelectionLayout},
		{"query Book { items[0] }", 0},
		{"query Book { __info }", vecplan.SelectionPlain | vecplan.SelectionLayout},
		{"query Book { prototype }", vecplan.SelectionLocal},
		{"query Book }{", vecplan.SelectionPlain | vecplan.SelectionLayout},
		{"query Book {{ title }}", vecplan.SelectionLocal},
	} {
		b := []byte(tc.field)
		for i := 0; i <= len(b); i++ {
			r := vecplan.SelectionText(false).Start(nil)
			r.Feed(b[:i], false, nil)
			if status := r.Feed(b[i:], true, nil); status != 0 {
				t.Fatal(status)
			}
			if got := projector.Selection(vecplan.CommittedSelection(&r), false); got != tc.want {
				t.Fatalf("%q at %d got %d want %d", tc.field, i, got, tc.want)
			}
		}
	}
}
