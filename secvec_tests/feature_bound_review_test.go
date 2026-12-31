//go:build minirehs_regions

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

// A valid second operand in a different field, a repeated key or the next
// request cannot complete an earlier command. Alternate successes and
// lookalikes on the same workspace, including the scored shadow route.
func TestCommittedBoundReview(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	input := func(s string) []byte { return []byte(strings.Replace(shadowExample, "k=x|echo 'a'|echo \"b\"", s, 1)) }
	for _, scores := range []bool{false, true} {
		for _, tc := range []struct {
			value string
			bound bool
		}{
			{"k=x|echo 'a'|echo \"b\"", true},
			{"k=x|echo 'a'; k=y|echo \"b\"", false},
			{"k=echo; other=echo", false},
			{"k=x|echo 'a'|echo \"b\"", true},
			{"k=colors|red|blue; mode=compact", false},
			{"k='a' or \"b\"; d=x|echo yes", false},
		} {
			raw := input(tc.value)
			got, verdict, e := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete, Scores: scores})
			if e != nil || (verdict.Basis == secvec.HTTPBasisPipeline) != tc.bound || tc.bound && (!got.Alert || got.Evidence.Location != secvec.LocCookie || !verdict.WouldBlock()) || !tc.bound && verdict.WouldBlock() {
				t.Errorf("bound=%v basis=%d alert=%v action=%v err=%v", tc.bound, verdict.Basis, got.Alert, verdict.Action, e)
			}
		}
	}
}

func TestBoundFieldAttribute(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"%3Cimg%20onerror%3Dconfirm%281%29%3E", true},
		{"%3Cimg%20onerror%3Dcaption%3E", false},
		{"%3Cimg%20onerror%3Dconfirm%281", false},
		{"%3Cimg%20onerror%3D&next=confirm%281%29%3E", false},
		{"caption%20onerror%3Dconfirm%281%29", false},
		{"%3Cimg%20onerror%3Dconfirm%281%29%3E", true},
		{"%3Cimg%20onerror%3Dname%20title%3Dconfirm%281%29%3E", false},
	} {
		r, e := d.DetectInto([]byte("GET /?q="+tc.value+" HTTP/1.1\r\n\r\n"), cfg, nil, w)
		if e != nil || (r.Evidence.Kind == secvec.HTTPBehaviorActiveMarkup) != tc.want || tc.want && (!r.Alert || r.Evidence.Location != secvec.LocQuery) {
			t.Errorf("attribute want=%v kind=%d alert=%t err=%v", tc.want, r.Evidence.Kind, r.Alert, e)
		}
	}
}
