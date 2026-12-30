package secvec_tests

import (
	"regexp"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

// Independently verify the grammar on each lane, including the suffix
// and paired delimiters. No part of the oracle runs in the detector.
func FuzzPathOperation(f *testing.F) {
	readers := actionProfiles(f, secvec.PayloadActionOptions{InlineDecode: true, Morphology: true})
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
		a := readActionTracks(t, readers[0], v, "path_delay", "path_predicate")
		b := readActionTracks(t, readers[1], v, "path_delay", "path_predicate")
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			lane := v
			if tr == ragel.TrackDecoded {
				if !a.stats.HasDecoded && !b.stats.HasDecoded {
					continue
				}
				lane = a.views.Normalized
			}
			for _, tc := range [...]struct {
				id     string
				oracle *regexp.Regexp
			}{{"path_delay", delay}, {"path_predicate", pred}} {
				x := a.flags[tr][tc.id]
				if x != b.flags[tr][tc.id] {
					t.Fatal("path grammar backend mismatch")
				}
				if x && !tc.oracle.Match(lane) {
					t.Fatalf("incomplete proof on track %d flag %s", tr, tc.id)
				}
			}
		}
	})
}
