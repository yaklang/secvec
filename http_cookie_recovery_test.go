//go:build minirehs_regions

package secvec

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Local expression recovery is independent of raw byte coverage. A bad
// group must not turn a failed transfer into a partial model prediction.
func TestCommittedCookieSoftSyntaxAndFailedTransfer(t *testing.T) {
	var s FieldSession
	for j, suffix := range []string{")%2", "}abc%xy", "(*x%2", "foo]a%2", "'abc%2", "a\xff%2", "abc%20]%Q2"} {
		for _, n := range []int{0, 96, 2050, 4080} {
			value := strings.Repeat("q4", n/2) + suffix
			raw := []byte("GET / HTTP/1.1\r\nCookie: check=" + value + "; next=b\r\n\r\n")
			want := EmbedPayload2x([]byte(value))
			for _, step := range []int{1, 31, len(raw)} {
				at := 0
				key := fmt.Sprintf("suffix=%d length=%d step=%d", j, n, step)
				e := s.resetHTTPPtr(plans.FlowRequest, 0, func(f *FieldResult) {
					if f.Identity.Part != plans.FlowCookieValue {
						return
					}
					at++
					v, ok := f.Vector()
					if !ok || f.View != ragel.RawView {
						t.Errorf("%s occ=%d status=%d source=%d transform=%d missing=%d", key, at, f.State, f.Facts.Raw.Status, f.Facts.Derived.Transform, f.Projection.Missing)
						return
					}
					if at == 1 {
						if f.Facts.Derived.Transform&(ragel.Recovered|ragel.Invalid) != (ragel.Recovered|ragel.Invalid) || f.Facts.RawEnd-f.Facts.RawStart != len(value) {
							t.Fatal("lost spelling or span")
						}
						for i, x := range want {
							if math.Float32bits(x) != math.Float32bits(v[i]) {
								t.Errorf("%s dimension=%d", key, i)
								break
							}
						}
					} else if f.Facts.Derived.Transform != 0 || f.Facts.Raw.Bytes != 1 {
						t.Fatal("sibling")
					}
				})
				if e != nil {
					t.Fatal(e)
				}
				for p := 0; p < len(raw); p += step {
					to := min(p+step, len(raw))
					if k, e := s.Feed(raw[p:to], to == len(raw)); k != to-p || e != nil {
						t.Fatal(k, e)
					}
				}
				if at != 2 {
					t.Fatal("lost occurrence", key, at)
				}
			}
		}
	}
}

func TestCommittedJSONRecoveryUsesWholeSpelling(t *testing.T) {
	for _, value := range []string{"left\\qright", "before\\u0z99mid", "green\\u0020blue\\q", "{\\u0063\\z", "a" + strings.Repeat("b3", 1040) + "\\q"} {
		data := []byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"p\":\"" + value + "\",\"next\":\"ok\"}")
		expected := EmbedPayload2x([]byte(value))
		var s FieldSession
		for _, step := range []int{1, 17, len(data)} {
			seen := 0
			err := s.resetHTTPPtr(plans.FlowRequest, 0, func(f *FieldResult) {
				if f.Role != plans.JSONString {
					return
				}
				v, ok := f.Vector()
				if !ok || f.View != ragel.RawView {
					t.Errorf("step=%d field=%d state=%d bits=%d/%d", step, seen, f.State, f.Facts.Raw.Status, f.Facts.Derived.Transform)
				} else if seen == 0 {
					if f.Facts.Derived.Transform&ragel.Recovered == 0 || f.Facts.Raw.Bytes != len(value) {
						t.Fatal("unexplained source")
					}
					for k, x := range v {
						if math.Float32bits(expected[k]) != math.Float32bits(x) {
							t.Fatalf("physical value dim %d", k)
						}
					}
				} else if f.Facts.Derived.Transform != 0 || f.Facts.Raw.Bytes != 2 {
					t.Fatal("sibling")
				}
				seen++
			})
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < len(data); i += step {
				end := min(i+step, len(data))
				if n, e := s.Feed(data[i:end], end == len(data)); e != nil || n != end-i {
					t.Fatal(n, e)
				}
			}
			if seen != 2 {
				t.Fatalf("seen=%d", seen)
			}
		}
	}
}
