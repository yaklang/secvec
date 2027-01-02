package secvec_tests

import (
	"regexp"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

// This independent oracle accepts the composite predicate, without
// consulting chain counts or model scores.
func FuzzQuotedComparison(f *testing.F) {
	readers := actionProfiles(f, secvec.PayloadActionOptions{InlineDecode: true, Morphology: true})
	for _, s := range []string{"alpha' OR 876=325--", "x') and 37!=21#", "x\" xor 18>1--", "x' or 32=2", "x' or 3=3--\n", "x%27%20or%203%3D3--", "x' or 0 ' or 31=8--"} {
		f.Add([]byte(s))
	}
	suffix := regexp.MustCompile(`(?i)(?:^|[^\\])['"](?: (?:or|and|xor)|\) (?:or|and)) [\t ]*[0-9]{1,20}[\t ]*(?:=|<>|!=|[<>]=?)[\t ]*[0-9]{1,20}[\t ]*(?:--|#)[\t ]*-?[\t ]*$`)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 2048 {
			return
		}
		cgo := readActionTracks(t, readers[0], b, "quoted_comparison")
		pure := readActionTracks(t, readers[1], b, "quoted_comparison")
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			if tr == ragel.TrackDecoded && !cgo.stats.HasDecoded && !pure.stats.HasDecoded {
				continue
			}
			flag := "quoted_comparison"
			hit := cgo.flags[tr][flag]
			if hit != pure.flags[tr][flag] {
				t.Fatal("comparison differs across backends")
			}
			if !hit {
				continue
			}
			data := b
			if tr == ragel.TrackDecoded {
				data = cgo.views.Normalized
			}
			if !suffix.Match(data) {
				t.Fatal("comparison without a complete predicate")
			}
		}
	})
}
