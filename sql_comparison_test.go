package secvec

import (
	"regexp"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// This independent oracle accepts the composite predicate, without
// consulting chain counts or model scores.
func FuzzQuotedComparison(f *testing.F) {
	e := getRulesEngine()
	cgo, err := e.prog.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { cgo.Close() })
	p := e.prog.PureGoView()
	pure, err := p.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { pure.Close() })
	for _, s := range []string{"alpha' OR 876=325--", "x') and 37!=21#", "x\" xor 18>1--", "x' or 32=2", "x' or 3=3--\n", "x%27%20or%203%3D3--", "x' or 0 ' or 31=8--"} {
		f.Add([]byte(s))
	}
	suffix := regexp.MustCompile(`(?i)(?:^|[^\\])['"](?: (?:or|and|xor)|\) (?:or|and)) [\t ]*[0-9]{1,20}[\t ]*(?:=|<>|!=|[<>]=?)[\t ]*[0-9]{1,20}[\t ]*(?:--|#)[\t ]*-?[\t ]*$`)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 2048 {
			return
		}
		opts := ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}
		if _, err := e.prog.ScanStream(b, 0, opts, cgo); err != nil {
			t.Fatal(err)
		}
		if _, err := p.ScanStream(b, 0, opts, pure); err != nil {
			t.Fatal(err)
		}
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			if tr == ragel.TrackDecoded && !cgo.Stats.HasDecoded && !pure.Stats.HasDecoded {
				continue
			}
			flag := e.flags.quotedComparison
			hit := cgo.TrackHasFlag(tr, flag)
			if hit != pure.TrackHasFlag(tr, flag) {
				t.Fatal("comparison differs across backends")
			}
			if !hit {
				continue
			}
			data := b
			if tr == ragel.TrackDecoded {
				data = cgo.NormBytes()
			}
			if !suffix.Match(data) {
				t.Fatal("comparison without a complete predicate")
			}
		}
	})
}
