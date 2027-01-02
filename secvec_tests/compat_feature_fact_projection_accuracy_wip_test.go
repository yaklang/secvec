//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"testing"
)

func TestFeatureFactToCoordinate(t *testing.T) {
	const start = 19
	const nested = "price(sum(item))"
	const plain = "2048"
	type scenario struct {
		name                  string
		kind                  ragel.FlowKind
		part                  ragel.FlowPart
		prefix, value, suffix string
	}
	cases := []scenario{
		{"scalar", plans.FlowPayload, ragel.FlowContent, "", plain, ""},
		{"query-scalar", plans.FlowQuery, plans.FlowQueryValue, "n=", plain, ""},
		{"cookie-scalar", plans.FlowCookie, plans.FlowCookieValue, "n=", plain, ""},
		{"form-scalar", plans.FlowForm, plans.FlowFormValue, "n=", plain, ""},
		{"payload", plans.FlowPayload, ragel.FlowContent, "", nested, ""},
		{"query-name", plans.FlowQuery, plans.FlowQueryName, "", nested, "=n"},
		{"query-value", plans.FlowQuery, plans.FlowQueryValue, "note=", nested, ""},
		{"form-name", plans.FlowForm, plans.FlowFormName, "", nested, "=n"},
		{"form-value", plans.FlowForm, plans.FlowFormValue, "note=", nested, ""},
		{"cookie", plans.FlowCookie, plans.FlowCookieValue, "note=", nested, ""},
		{"request", plans.FlowRequest, plans.FlowQueryValue, "GET /?note=", nested, " HTTP/1.1\r\n\r\n"},
		{"response", plans.FlowResponse, plans.FlowSetCookieValue, "HTTP/1.1 200 OK\r\nSet-Cookie: note=", nested, "; Secure\r\nContent-Length: 0\r\n\r\n"},
		{"body", plans.FlowRequest, plans.FlowBody, fmt.Sprintf("POST / HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n", len(nested)), nested, ""},
	}
	var s secvec.FieldSession
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sink featureFieldSink
			if err := s.Reset(tc.kind, start, sink.keep); err != nil {
				t.Fatal(err)
			}
			left, right := start+len(tc.prefix), start+len(tc.prefix)+len(tc.value)
			var inner, outer, events int
			err := s.ObserveGrammar(func(e ragel.GrammarEvent) {
				events++
				if e.Kind != ragel.GrammarCall || e.View != ragel.RawView {
					return
				}
				switch {
				case e.RawStart == left && e.RawEnd == right:
					outer++
				case e.RawStart == left+6 && e.RawEnd == right-1:
					inner++
				default:
					t.Errorf("unexpected call [%d,%d)", e.RawStart, e.RawEnd)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			wire := tc.prefix + tc.value + tc.suffix
			for i := 0; i < len(wire); i++ {
				buf := [1]byte{wire[i]}
				n, err := s.Feed(buf[:], i+1 == len(wire))
				buf[0] = 0
				if err != nil || n != 1 {
					t.Fatalf("failed at byte %d: n=%d err=%v", i, n, err)
				}
			}
			cov := s.Coverage()
			st := cov.Flow
			if !cov.Done || st.Events != events || st.WireBytes != len(wire) || st.Fields != cov.Fields || cov.Projected != len(sink) || st.DerivedStarts != 0 || st.Dropped != 0 || st.UnboundBytes != 0 || cov.Status != 0 {
				t.Fatalf("delivery %+v coverage %+v events=%d", st, cov, events)
			}
			index, want, calls := secvec.DimBracketNesting, float32(.28), 1
			if tc.value == plain {
				index, want, calls = secvec.DimNumericPurity, 1, 0
			}
			if inner != calls || outer != calls {
				t.Errorf("grammar calls inner=%d outer=%d want %d each", inner, outer, calls)
			}
			found := 0
			for _, row := range sink {
				o := row.origin
				if o.Identity.Part != tc.part {
					continue
				}
				found++
				if o.Identity.Input != tc.kind || o.RawStart != left || o.RawEnd != right || o.Identity.Discontinuous || o.View != ragel.RawView || row.vector[index] != want {
					t.Errorf("field %+v coordinate %d = %g want %g at [%d,%d)", o, index, row.vector[index], want, left, right)
				}
				matches := 0
				for _, e := range secvec.ExplainSlice(row.vector[:], 0) {
					if e.Index == index && e.Value == want && e.Name == secvec.AllDimSpecs()[index].Name {
						matches++
					}
				}
				if matches != 1 {
					t.Errorf("coordinate %d explained %d times", index, matches)
				}
			}
			if found != 1 {
				t.Errorf("got %d field projections at [%d,%d), want 1 with dim[%d]=%g; calls=%d unavailable=%d", found, left, right, index, want, inner+outer, cov.Unavailable)
			}
		})
	}
}
