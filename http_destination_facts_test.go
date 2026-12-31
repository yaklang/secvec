//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestDestinationWindowFacts(t *testing.T) {
	b := ragel.NewBuilder()
	if err := b.ObserveClassifier(destinationPrefix); err != nil {
		t.Fatal(err)
	}
	program, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer program.Close()
	reader, err := program.NewClosedActions(ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, maxProofBytes, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	for _, tc := range []struct {
		key, data string
		want      bool
	}{
		{"doc", strings.Repeat("a", 32) + ":note", true},
		{"doc", strings.Repeat("a", 33) + ":note", false},
		{"doc", "/assets/image.png", false},
		{"doc", "/ assets", true},
		{"doc", "//assets", true},
		{"doc", " /assets", true},
		{"File", "/assets/items", true},
		{"f\xffxy", "/assets/items", true},
		{"key", "/assets", false},
	} {
		contractScan(t, reader, []byte(tc.data), func(out ragel.FlowActions) {
			st, acts := out.Statistics(), out.Results()
			prefix, observed := acts.Classes(ragel.TrackRaw, destinationPrefix)
			if !observed {
				t.Fatal("unobserved prefix")
			}
			m := httpFieldMeta{component: httpValueOnly}
			m.binding(tc.key)
			p := m.keyFacts
			if got := p.destinationCandidate(len(tc.data), st, prefix, observed); got != tc.want {
				t.Fatalf("key %q len %d want %v", tc.key, len(tc.data), tc.want)
			}
			var absent ragel.ActionFacts
			missing, known := absent.Classes(ragel.TrackRaw, destinationPrefix)
			if !tc.want && !p.destinationCandidate(len(tc.data), st, missing, known) {
				t.Fatal("missing prefix subscription was used as a negative")
			}
		})
	}
}
