package secvec

import (
	"github.com/yaklang/secvec/plans"
	"strings"
	"testing"
)

func TestJSONLeafQuotedFallback(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		structural bool
	}{
		{"escaped prose", `{"title":"春季\n读书活动","topic":"Poetry and Music"}`, false},
		{"near ending", `{"title":"Reading\nClub","topic":"proof"}`, false},
		{"raw endings", `{"title":"春季\n","labels":["anyOf","OneOf","ALLof","anyOf","oneOF"]}`, true},
		{"escaped opening", `{"topics":["a\"anyOf","b\"oneOf","c\"allOf","d\"anyOf","e\"oneOf"]}`, true},
		{"decoded only", `{"topics":["\u0061nyOf","\u0061nyOf","\u0061nyOf","\u0061nyOf","\u0061nyOf"]}`, false},
		{"long key", `{"` + strings.Repeat("n", 1024) + `":"page"}`, true},
		{"truncated", `{"title":"Reading\n","topic":"unfinished`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.text)
			want := (*quoteIndex)(nil).scan(raw, true, true, true, nil)
			if (want.family != "") != tc.structural {
				t.Fatal("unexpected reference classification")
			}
			for _, boundaries := range []bool{false, true} {
				r := httpRegionBudget{screen: true, jsonRoot: true, jsonBoundariesOnly: boundaries}
				p := httpParamBatch{regions: &r, views: &httpParamViews{}}
				p.init()

				collectDocumentEvents(raw, &p, plans.JSONSingle, 64)
				// The independent quote program observes original spelling, including a
				// quote escaped inside a value. The JSON cursor supplies only committed
				// key/value boundaries and cannot manufacture a match by decoding.
				r.members = observeRecordTerms(raw, &p)
				if r.members.proof != want || tc.structural && r.members.slot != 0 {
					t.Fatalf("changed proof or first slot, boundaries=%t", boundaries)
				}
			}
		})
	}
}
