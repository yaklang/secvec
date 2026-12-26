package secvec

import "testing"

func TestSelectionSyntaxCuts(t *testing.T) {
	for _, tc := range []struct {
		field string
		want  uint8
	}{
		{"query Book { title }", selectionPlain | selectionLayout | selectionLocal},
		{"  fragment Name { id }", selectionPlain | selectionLayout},
		{"QUERY Book { title }", selectionPlain | selectionLayout},
		{"fragment Name { id }", selectionPlain | selectionLayout | selectionLocal},
		{"query Foo { label(x:\\\"\\\") }", selectionLayout},
		{"query Foo { label(x:\\\"a\\\") }", 0},
		{"query Book { \\n title }", selectionLayout},
		{"query Book { ...Item }", selectionPlain | selectionLayout},
		{"query Book { ......Item }", 0},
		{"query Book { label--word }", 0},
		{"query Book { price(v: $) }", 0},
		{"query Book { price(v: $x) }", selectionPlain | selectionLayout},
		{"query Book { items[0] }", 0},
		{"query Book { __info }", selectionPlain | selectionLayout},
		{"query Book { prototype }", selectionLocal},
		{"query Book }{", selectionPlain | selectionLayout},
		{"query Book {{ title }}", selectionLocal},
	} {
		b := []byte(tc.field)
		for i := 0; i <= len(b); i++ {
			r := selectionFull.Start(nil)
			r.Feed(b[:i], false, nil)
			if status := r.Feed(b[i:], true, nil); status != 0 {
				t.Fatal(status)
			}
			if got := committedSelection(&r, false); got != tc.want {
				t.Fatalf("%q at %d got %d want %d", tc.field, i, got, tc.want)
			}
		}
	}
}
