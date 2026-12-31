//go:build minirehs_regions

package secvec

import (
	"fmt"
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// The protocol owns delimiters and '+' interpretation. A spelling that
// cannot decode is still a complete source and must not lose its identity.
func TestCommittedTransportRecoveryAcrossRoles(t *testing.T) {
	for _, mode := range []struct {
		role ragel.FlowPart
		make func(string) string
	}{
		{plans.FlowQueryValue, func(x string) string { return "GET /?q=" + x + "&q=z HTTP/1.1\r\nHost: app.invalid\r\n\r\n" }},
		{plans.FlowFormValue, func(x string) string {
			body := "q=" + x + "&q=z"
			return fmt.Sprintf("POST / HTTP/1.1\r\nHost: app.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		}},
		{plans.FlowCookieValue, func(x string) string { return "GET / HTTP/1.1\r\nCookie: q=" + x + "; q=z\r\n\r\n" }},
		{plans.FlowTarget, func(x string) string { return "GET /" + x + " HTTP/1.1\r\nHost: app.invalid\r\n\r\n" }},
	} {
		var sess FieldSession
		for k, c := range []struct {
			in, literal, form string
			invalid           bool
		}{
			{"red+blue", "red+blue", "red blue", false}, {"red%2Bblue", "red+blue", "red+blue", false}, {"red%26x%3D1%3Bgreen", "red&x=1;green", "red&x=1;green", false},
			{"%25AA", "%AA", "%AA", false}, {"ABC%", "ABC%", "ABC%", true}, {"%2", "%2", "%2", true}, {"%zz%3D+%2", "%zz%3D+%2", "%zz%3D+%2", true}, {"%41+%2", "%41+%2", "%41+%2", true}, {"green", "green", "green", false},
		} {
			t.Run(fmt.Sprintf("%d-%d", mode.role, k), func(t *testing.T) {
				raw := []byte(mode.make(c.in))
				wantText := c.literal
				if mode.role == plans.FlowFormValue {
					wantText = c.form
				}
				if mode.role == plans.FlowTarget {
					wantText = "/" + wantText
				}
				want := EmbedPayload2x([]byte(wantText))
				for _, step := range []int{len(raw), 1, 7} {
					seen := 0
					err := sess.resetHTTPPtr(plans.FlowRequest, 0, func(r *FieldResult) {
						if r.Identity.Part != mode.role {
							return
						}
						seen++
						f := r.liveFacts()
						if seen > 1 {
							if string(raw[f.RawStart:f.RawEnd]) != "z" {
								t.Error("foreign occurrence")
							}
							return
						}
						wire := c.in
						if mode.role == plans.FlowTarget {
							wire = "/" + wire
						}
						if string(raw[f.RawStart:f.RawEnd]) != wire {
							t.Fatalf("span %d:%d", f.RawStart, f.RawEnd)
						}
						v, ok := r.Vector()
						if !ok || (f.Derived.Transform&ragel.Recovered != 0) != c.invalid || c.invalid && r.View != ragel.RawView {
							t.Fatalf("missing or wrong spelling step=%d state=%v view=%v transform=%v", step, r.State, r.View, f.Derived.Transform)
						}
						for j, x := range v {
							if math.Float32bits(x) != math.Float32bits(want[j]) {
								t.Fatalf("step=%d d%d got=%08x want=%08x", step, j, math.Float32bits(x), math.Float32bits(want[j]))
							}
						}
					})
					if err != nil {
						t.Fatal(err)
					}
					for i := 0; i < len(raw); i += step {
						end := min(len(raw), i+step)
						if n, e := sess.Feed(raw[i:end], end == len(raw)); e != nil || n != end-i {
							t.Fatal(n, e)
						}
					}
					if seen != 2 && mode.role != plans.FlowTarget || seen != 1 && mode.role == plans.FlowTarget {
						t.Fatal("fields", seen)
					}
				}
			})
		}
	}
}
