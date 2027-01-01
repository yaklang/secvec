//go:build minirehs_regions

package secvec_tests

import (
	"encoding/json"

	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestPageEscapesStayInOneJSONString(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const doc = "<html><body><h2>Reading room</h2><p>Books</p></body></html>"
	j, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for i, change := range [][2]string{
		{`\u003e`, ">"},
		{"Reading room", `Reading\u0020room`},
		{"Books", `\u0042ooks`},
		{"body", `bo\u0064y`},
		{"Books", `Books\u003cbr\u003e`},
		{`/html\u003e`, `/html\u003e\nmore`},
		{`/body\u003e`, `/body\u003e","second":"`},
	} {
		value := strings.Replace(string(j), change[0], change[1], 1)
		if value == string(j) {
			t.Fatal(i)
		}
		raw := bulkRequest("application/json", `{"content":`+value+"}")
		got, err := f.ScreenInto(raw, cfg, nil, w)
		if err != nil || got.Resolution&secvec.HTTPResolvedMetadata != 0 {
			t.Errorf("case %d received resolution %d err %v", i, got.Resolution, err)
		}
	}
}
