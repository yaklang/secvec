//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// The text feature plan for a header must also carry the protocol's selector
// words. A neighboring value, parameter, or a previous message has no vote.
func TestFieldSessionMediaSubscription(t *testing.T) {
	var session sv.FieldSession
	const form = "name=blue"
	const object = "{\"name\":\"blue\"}"
	for _, tc := range []struct {
		name, head, body string
		part             ragel.FlowPart
	}{
		{"form", "Content-Type: application/x-www-form-urlencoded", form, plans.FlowFormValue},
		{"json", "Content-Type: application/json", object, plans.FlowJSONString},
		{"case-parameter", "content-type: APPLICATION/JSON; charset=UTF-8", object, plans.FlowJSONString},
		{"suffix", "Content-Type: application/vnd.example+json", object, plans.FlowJSONString},
		{"neighbor", "X-Format: application/json", object, 0},
		{"parameter", "Content-Type: text/plain; label=application/json", object, 0},
		{"ambiguous", "Content-Type: application/json\r\nContent-Type: text/plain", object, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := []byte(fmt.Sprintf("POST /colors HTTP/1.1\r\n%s\r\nContent-Length: %d\r\n\r\n%s", tc.head, len(tc.body), tc.body))
			for cut := 0; cut < len(msg); cut++ {
				var found int
				err := session.ResetHTTP(plans.FlowRequest, 0, func(r sv.FieldResult) {
					switch r.Identity.Part {
					case plans.FlowJSONString, plans.FlowFormValue:
						start, end := r.Facts.RawStart, r.Facts.RawEnd
						if r.Identity.Part != tc.part || end-start != 4 || int(end) > len(msg) || string(msg[start:end]) != "blue" {
							t.Fatalf("cut %d unexpected part %d span [%d,%d)", cut, r.Identity.Part, start, end)
						}
						found++
					}
				})
				if err != nil {
					t.Fatal(err)
				}
				if cut > 0 {
					if n, err := session.Feed(msg[:cut], false); err != nil || n != cut {
						t.Fatalf("cut %d prefix n=%d err=%v", cut, n, err)
					}
				}
				if n, err := session.Feed(msg[cut:], true); err != nil || n != len(msg)-cut {
					t.Fatalf("cut %d suffix n=%d err=%v", cut, n, err)
				}
				if (tc.part != 0 && found != 1) || (tc.part == 0 && found != 0) {
					t.Fatalf("cut %d got %d child values for part %d", cut, found, tc.part)
				}
			}
		})
	}
}
