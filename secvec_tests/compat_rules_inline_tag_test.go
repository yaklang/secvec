package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestInlineTagAttributeBounds(t *testing.T) {
	const token = " onlabel="
	gap := strings.Repeat(" ", 120-len(token))
	name := strings.Repeat("a", 19)
	cases := []struct {
		text     string
		raw, dec bool
	}{
		{"<item" + token + "blue>", true, false},
		{"<x:9-test/ONLABEL\t=blue>", true, false},
		{"<item>" + token + "blue", false, false},
		{"<item" + token, false, false},
		{"<item" + token + "=blue", false, false},
		{"<item" + gap + token + "blue", true, false},
		{"<item " + gap + token + "blue", false, false},
		{"<" + name + token + "blue", true, false},
		{"<" + name + "a" + token + "blue", false, false},
		{"<" + name + strings.Repeat(" ", 105) + token + "blue", true, false},
		{"<" + name + strings.Repeat(" ", 106) + token + "blue", false, false},
		{"<x a='<7'" + token + "blue", true, false},
		{"<x a='<7>'" + token + "blue", false, false},
		{"<item%20onlabel%3dblue>", false, true},
		{"%3citem%20onlabel%3d%3dblue%3e", false, false},
		{"<1x" + token + "blue>", false, false},
	}
	for _, inputCase := range actionInputs(t) {
		for _, tt := range cases {
			inputCase.read(t, []byte(tt.text), func(a ragel.FlowActions) {
				f := "inline_tag_on_event"
				raw := namedFlag(t, a, ragel.TrackRaw, f)
				dec := a.Statistics().HasDecoded && namedFlag(t, a, ragel.TrackDecoded, f)
				if raw != tt.raw || dec != tt.dec {
					t.Fatalf("%q raw=%t decoded=%t, want %t %t", tt.text, raw, dec, tt.raw, tt.dec)
				}
			})
		}
		input := []byte("~~~\n<x onlabel=ok>\n~~~\n<x onlabel=late>")
		inputCase.read(t, input, func(a ragel.FlowActions) {
			if !namedFlag(t, a, ragel.TrackRaw, "inline_tag_on_event") || namedUnfenced(t, a, ragel.TrackRaw, "inline_tag_on_event") {
				t.Fatal("later attribute changed the fence of the first match")
			}

		})
	}
}
