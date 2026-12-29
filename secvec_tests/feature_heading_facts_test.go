package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestDecodedHeadingEdges(t *testing.T) {
	b := ragel.NewBuilder()
	vecplan.DeclareHeading(b)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, q := range []*ragel.Program{p, p.PureGoView()} {
		sc, err := q.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		opts := ragel.StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 8192, CollectMorphology: true}
		for n := 1; n <= 7; n++ {
			for _, f := range []struct {
				s           string
				second, end bool
			}{{"中文标题", false, false}, {" café", true, false}, {"Weekly notes ", false, true}, {" both ", true, true}} {
				a := strings.Repeat("#", n) + " " + f.s
				var want vecplan.HeadingEdges
				if n <= 6 {
					want = vecplan.HeadingEdges{Levels: 1 << (n - 1), ExtraSeparator: f.second}
				}
				want.TrailingSeparator = f.end
				raw := []byte(url.PathEscape(a))
				if _, e := q.ScanStream(raw, 0, opts, sc); e != nil {
					t.Fatal(e)
				}
				if !sc.Stats.HasDecoded {
					t.Fatal("missing decoded view")
				}
				// No storage remains for a deferred edge check.
				clear(raw)
				clear(sc.NormBytes())
				got, ok := vecplan.CaptureHeading(sc.ProjectLiterals(ragel.TrackDecoded, sc.Stats.NormLen))
				if _, rawOK := vecplan.CaptureHeading(sc.ProjectLiterals(ragel.TrackRaw, len(raw))); rawOK {
					t.Fatal("decoded subscription leaked into source")
				}
				if _, e := q.ScanStream([]byte("ordinary"), 0, opts, sc); e != nil {
					t.Fatal(e)
				}
				if !ok || got != want {
					t.Fatalf("depth=%d separators=%t/%t got=%+v available=%t want=%+v", n, f.second, f.end, got, ok, want)
				}
			}
		}
	}
}
