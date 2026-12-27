//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestDestinationWindowFacts(t *testing.T) {
	e := getRulesEngine()
	ws := e.acquireWorkspace()
	defer e.releaseWorkspace(ws)
	opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}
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
		s := ws.sc
		if _, err := e.prog.ScanStream([]byte(tc.data), 0, opts, s); err != nil {
			t.Fatal(err)
		}
		m := httpFieldMeta{component: httpValueOnly}
		m.binding(tc.key)
		if got := mayCaptureDestination(&m, len(tc.data), &s.Stats, s.Actions()); got != tc.want {
			t.Fatalf("key %q len %d want %v", tc.key, len(tc.data), tc.want)
		}
		if !tc.want && !mayCaptureDestination(&m, len(tc.data), &s.Stats, ragel.ActionFacts{}) {
			t.Fatal("missing prefix subscription was used as a negative")
		}
	}
}
