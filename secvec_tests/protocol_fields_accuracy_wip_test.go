//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"reflect"
	"strings"
	"testing"
)

// TestCompiledFormViewsAndSource, TestCookieFieldSeparation,
// TestArgumentAssignment and TestInvocationOwnership, on the new plans.
func TestFeatureFramedPayloadParity(t *testing.T) {
	for _, input := range []string{"axios(item)", "cost=6*4", "(7-2)*3", "plain", "99.5", "名称"} {
		payload := vecplan.Payload([]byte(input)).Raw
		// A raw '=' terminates a key. Keep that separator encoded in the
		// key tests and compare the decoded projection to the same payload.
		key := strings.ReplaceAll(input, "=", "%3D")
		for _, tc := range []struct {
			name    string
			role    ragel.Role
			message string
			view    ragel.GrammarView
		}{
			{"query-key", plans.QueryName, "GET /?" + key + "=x HTTP/1.1\r\n\r\n", ragel.PercentView},
			{"query-value", plans.QueryValue, "GET /?x=" + input + " HTTP/1.1\r\n\r\n", ragel.PercentView},
			{"form-key", plans.FormName, post(formType, key+"=x"), ragel.FormView},
			{"form-value", plans.FormValue, post(formType, "x="+input), ragel.FormView},
			{"cookie", plans.CookieValue, "GET / HTTP/1.1\r\nCookie: x=" + input + "\r\n\r\n", ragel.PercentView},
			{"body", plans.Body, post("text/plain", input), ragel.RawView},
		} {
			t.Run(tc.name+"/"+input, func(t *testing.T) {
				m := checkFrame(t, plans.Request(), tc.message)
				v := m.only(tc.role)
				if len(v) != 1 || m.stats.Consumed != len(tc.message) || m.status != 0 {
					t.Fatalf("fields=%d consumed=%d status=%d", len(v), m.stats.Consumed, m.status)
				}
				f := v[0]
				spelling, raw := input, payload
				if tc.role == plans.QueryName || tc.role == plans.FormName {
					spelling = key
					raw = vecplan.Payload([]byte(spelling)).Raw
				}
				if f.Raw != raw || f.Derived.View != tc.view || tc.message[f.RawStart-base:f.RawEnd-base] != spelling {
					t.Fatalf("role=%d raw facts or field spelling differ, view=%d", f.Role, f.Derived.View)
				}
				if tc.view != ragel.RawView {
					derived := f.Derived
					derived.View = ragel.RawView
					want := payload
					if spelling != input {
						// The assignment operator came from the encoded key.
						// It has the same value but additional provenance.
						want.Expr.Gaps |= ragel.GapEncoded
						want.Boundaries |= ragel.MorphBoundEncEscape | ragel.MorphBoundDecodeDelta
					}
					if derived != want {
						actual, expected := reflect.ValueOf(derived), reflect.ValueOf(want)
						for i := 0; i < actual.NumField(); i++ {
							if !actual.Field(i).Equal(expected.Field(i)) {
								t.Errorf("decoded %s differs: %+v want %+v", actual.Type().Field(i).Name, actual.Field(i), expected.Field(i))
							}
						}
					}
				}
				n := len(spelling)
				if spelling != input {
					n += len(input) - strings.IndexByte(input, '=')
				}
				if tc.role != plans.Body {
					n++ // the companion x
				}
				starts := 0
				if input == "axios(item)" {
					starts = 1
				}
				if m.stats.MatcherSteps != n || m.stats.IslandStarts != starts {
					t.Fatalf("matcher or island restarted: %+v want steps=%d", m.stats, n)
				}
			})
		}
	}
}
