package secvec

import (
	"regexp"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Independently verify the grammar on each lane, including the suffix
// and paired delimiters. No part of the oracle runs in the detector.
func FuzzPathOperation(f *testing.F) {
	e := getRulesEngine()
	a, err := e.prog.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { a.Close() })
	p := e.prog.PureGoView()
	b, err := p.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { b.Close() })
	const num = `sleep[+\t ]{1,4}[0-9]{1,5}`
	delay := regexp.MustCompile(`(?is).(?:\x60` + num + `\x60|\n` + num + `\n|;` + num + `;|&` + num + `&|'[;]` + num + `;'|'&` + num + `&'|";` + num + `;"|"&` + num + `&"|(?:\|{1,2}|&&)` + num + `#?)$`)
	pred := regexp.MustCompile(`(?i)[a-z0-9_)"'](?:\+(?:and|or|xor)\+| (?:and|or|xor) )[+ \t]*[0-9]{1,20}[+ \t]*(?:=|<>|!=|[<>]=?)[+ \t]*[0-9]{1,20}[+ \t]*(?:--|#)[+ \t]*-?[+ \t]*$`)
	for _, s := range []string{"v%60sleep+9%60", "x|sleep 7#", "x'&sleep+3&'", "a&sleep+2", "a%3bsleep+5%26", "a+or+15%3D32+--", "x+AND+20<>5--", "one+or+two", "a+and+1=2--X"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, v []byte) {
		if len(v) > 2048 {
			return
		}
		opts := ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}
		if _, err := e.prog.ScanStream(v, 0, opts, a); err != nil {
			t.Fatal(err)
		}
		if _, err := p.ScanStream(v, 0, opts, b); err != nil {
			t.Fatal(err)
		}
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			lane := v
			if tr == ragel.TrackDecoded {
				if !a.Stats.HasDecoded && !b.Stats.HasDecoded {
					continue
				}
				lane = a.NormBytes()
			}
			for _, tc := range [...]struct {
				id     ragel.FlagID
				oracle *regexp.Regexp
			}{{e.flags.pathDelay, delay}, {e.flags.pathPredicate, pred}} {
				x := a.TrackHasFlag(tr, tc.id)
				if x != b.TrackHasFlag(tr, tc.id) {
					t.Fatal("path grammar backend mismatch")
				}
				if x && !tc.oracle.Match(lane) {
					t.Fatalf("incomplete proof on track %d flag %d", tr, tc.id)
				}
			}
		}
	})
}
