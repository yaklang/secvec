package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestInlineTagAttributeBounds(t *testing.T) {
	e := getRulesEngine()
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
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		s, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for _, tt := range cases {
			if _, err := p.ScanStream([]byte(tt.text), 0, summaryStreamOptions(e, len(tt.text)), s); err != nil {
				t.Fatal(err)
			}
			f := e.flags.inlineTagOnEvent
			raw := s.TrackHasFlag(ragel.TrackRaw, f)
			dec := s.Stats.HasDecoded && s.TrackHasFlag(ragel.TrackDecoded, f)
			if raw != tt.raw || dec != tt.dec {
				t.Fatalf("%q raw=%t decoded=%t, want %t %t", tt.text, raw, dec, tt.raw, tt.dec)
			}
		}
		input := []byte("~~~\n<x onlabel=ok>\n~~~\n<x onlabel=late>")
		if _, err := p.ScanStream(input, 0, summaryStreamOptions(e, len(input)), s); err != nil {
			t.Fatal(err)
		}
		if !s.TrackHasFlag(ragel.TrackRaw, e.flags.inlineTagOnEvent) || s.TrackHasUnfencedFlag(ragel.TrackRaw, e.flags.inlineTagOnEvent) {
			t.Fatal("later attribute changed the fence of the first match")
		}

	}
}
