//go:build minirehs_regions

package secvec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans/cookie"
)

func TestCookieDecodedSubscribers(t *testing.T) {
	cases := []string{"a", "ab", "Rhubarb", "Pineapple", "Colour+Alpha", "abcdef0123456789~red==|green", "page01|page02", "abc=", "abc~def==", "abc=d", "eyJColour", "EYJColour", "+Azure", "UGFnZSBvbmU=", "A1A1A1A1A1A1A1A1~" + strings.Repeat("Blue", 9)}
	for _, n := range []int{15, 16, 36, 64, 256, 258, 262, 263, 264, 511, 1024} {
		for _, ch := range []byte{'u', 'U', 'x', '='} {
			a := []byte(strings.Repeat("a", n))
			if n > 257 {
				a[257] = ch
			} else {
				a[n-1] = ch
			}
			cases = append(cases, string(a))
		}
	}
	prog := getRulesEngine().prog
	for _, p := range []*ragel.Program{prog, prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for i, s := range cases {
			raw := []byte(fmt.Sprintf("%%%02X", s[0]) + s[1:])
			if _, err := p.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true}, sc); err != nil {
				t.Fatal(err)
			}
			view := sc.NormBytes()
			n := len(view)
			if n == 0 {
				t.Fatalf("case %d missing view", i)
			}
			f, h := cookieplan.DerivedForms(sc.ProjectLiterals(ragel.TrackDecoded, n), n)
			// Standalone projection is a test oracle only. A decoded
			// view never goes back through the wire admission grammar.
			want, mask := cookieplan.ScreenFields().ProjectSpelling(view)
			forms := uint16(cookieplan.FormPadded | cookieplan.FormSensor | cookieplan.FormExcludedHead | cookieplan.FormTransferPrefix)
			if n >= 263 {
				forms |= cookieplan.FormExcludedPosition
			}
			const lead = cookieplan.Serialization | cookieplan.EscapeHead | cookieplan.HexOctet | cookieplan.Quartet
			if f != formChecked|uint16(want)&forms || h != cookieplan.HeadKnown|uint16(want>>16)&lead {
				t.Fatalf("case %d width %d forms %x/%x prefix %x/%x", i, n, f, formChecked|uint16(want)&forms, h, cookieplan.HeadKnown|uint16(want>>16)&lead)
			}
			if f, h := cookieplan.DerivedForms(sc.ProjectLiterals(ragel.TrackRaw, len(raw)), len(raw)); f|uint16(h) != 0 {
				t.Fatal("raw track borrowed decoded facts")
			}
			if f, h := cookieplan.DerivedForms(sc.ProjectLiterals(ragel.TrackDecoded, n-1), n-1); f|uint16(h) != 0 {
				t.Fatal("prefix borrowed a whole track")
			}
			if ProjectCookieValue(cookieplan.Spelling{Width: n, Mask: mask}).SensorToken {
				t.Fatal("uncommitted track accepted")
			}
		}
	}
}
