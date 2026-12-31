//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"reflect"
	"testing"
)

func TestCommittedFieldNameSpelling(t *testing.T) {
	var f FieldSession
	for _, tc := range []struct {
		kind  ragel.FlowKind
		input string
		keys  []string
	}{
		{plans.FlowQuery, "a=1&callback=2&=v&url=&target=x=y&%75rl=y&b", []string{"a", "callback", "", "url", "target", "%75rl"}},
		{plans.FlowForm, "url=a+b&x+y=c&x+y=a&redirect_uri=x", []string{"url", "x+y", "x+y", "redirect_uri"}},
		{plans.FlowRequest, "POST /?next=/x HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"a":[{"url":"x"},{"link":"y"},"z"],"":"q","a":{"Host":0},"a":false}`, []string{"next", "url", "link", "a", "", "Host", "a"}},
	} {
		for _, block := range []int{1, 3, 33, 8192} {
			var got []string
			b := []byte(tc.input)
			const base = 27
			if err := f.ResetHTTP(tc.kind, base, func(r FieldResult) {
				switch r.Identity.Part {
				case plans.FlowQueryValue, plans.FlowFormValue, plans.FlowJSONString, plans.FlowJSONLiteral:
				default:
					return
				}
				if r.Signals.Key.Start < base || r.Signals.Key.End < r.Signals.Key.Start || r.Signals.Key.End > r.Facts.RawStart || r.Signals.Key.Parent != r.Identity.Parent {
					t.Fatalf("unbound parent %d role %d: %+v", r.Identity.Parent, r.Identity.Part, r.Signals.Key)
				}
				name := tc.input[r.Signals.Key.Start-base : r.Signals.Key.End-base]
				if want := vecplan.NameSpelling().ReadString(name); r.Signals.Key.Spelling != want {
					t.Fatalf("name %.20q got %+v want %+v", name, r.Signals.Key.Spelling, want)
				}
				got = append(got, name)
			}); err != nil {
				t.Fatal(err)
			}
			for len(b) > 0 {
				n := min(block, len(b))
				m, e := f.Feed(b[:n], n == len(b))
				if e != nil || m != n {
					t.Fatal(m, n, e)
				}
				b = b[n:]
			}
			if !reflect.DeepEqual(got, tc.keys) {
				t.Errorf("block %d got %q want %q", block, got, tc.keys)
			}
		}
	}
}
