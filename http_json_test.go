//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"github.com/yaklang/secvec/plans"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzScreenJSONFraming(f *testing.F) {
	f.Add([]byte(`{"entries":[{"url":"https://example.org/?a=s%7Cb"}]}`))
	f.Add([]byte(`{"csp-report":{"original-policy":"default-src 'self'; connect-src 'self'"}}`))
	f.Add([]byte(`{"title":"Le caf\u00e9 pr\u00e9f\u00e9r\u00e9 de Ren\u00e9"}`))
	f.Add([]byte(strings.Repeat("[", 128) + "0" + strings.Repeat("]", 128)))
	f.Add([]byte(strings.Repeat("[", 129) + "0" + strings.Repeat("]", 129)))
	for _, s := range []string{"[1,2]", "[1,e]", "{}x", "true", "[null]", "{\"\":2.5e-4,\"x\":[{\"y\":\"\\u0020\"}]}", "\"\\n\"", "{}{}", "{\"x\":[1,]}", "00"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			t.Skip()
		}
		var v httpParamViews
		pb := httpParamBatch{regions: &httpRegionBudget{screen: true, decodeBytes: 8192}, views: &v}
		pb.init()
		_, depth := collectDocumentEvents(b, &pb, plans.JSONSingle, math.MaxInt)
		want := json.Valid(b) && utf8.Valid(b) && depth <= plans.JSONDepthLimit
		if got := pb.stats.Issues&HTTPJSONFraming == 0; got != want {
			t.Fatalf("complete %t expected %t depth %d bytes %d", got, want, depth, len(b))
		}
		if pb.regions.used > 32*len(b) {
			t.Fatal("excess field expansion")
		}
	})
}
