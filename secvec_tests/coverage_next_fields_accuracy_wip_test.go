//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"math"
	"strconv"
	"strings"
	"testing"
)

// A long item can have a selected window in the standalone API. Preserve a
// separate observation for that policy, and test the byte coverage at the
// field boundary independently. Avoid assuming which window is selected.
func TestNextCoverageSegmentBoundary(t *testing.T) {
	var ws sv.FlowWorkspace
	for _, width := range []int{1025, 1536, 2047, 2048, 2049, 3072, 3073, 4096} {
		t.Run(strconv.Itoa(width), func(t *testing.T) {
			text := strings.Repeat("a", width-1) + "Z"
			blob := []byte(text)
			standalone := sv.EmbedPayload2x(blob)
			// A diagnostic comparison to the actual trailing 129 bytes
			// distinguishes selecting an entire window from clipping just
			// the length and entropy coordinates. Never use it as an oracle.
			tail := sv.EmbedPayload2x(blob[len(blob)-129:])
			t.Logf("segment width=%d first-coordinate-vs-tail=%d", width, nextDifference(standalone[:], tail[:]))
			batched := sv.EmbedPayload2xBatch([][]byte{[]byte("27"), blob}, make([]sv.PVec2x, 2))
			if len(batched) != 2 || nextDifference(standalone[:], batched[1][:]) >= 0 {
				t.Errorf("batch and scalar selected different projections at width %d", width)
			}
			entropy, length := nextByteMetrics(text)
			raw := vecplan.Payload(blob).Raw
			if raw.Bytes != width || raw.Mask != coverageAlphabet(text) {
				t.Fatalf("payload grammar does not own all %d bytes", width)
			}
			for _, q := range []bool{true, false} {
				wire := nextPairWire(q, "note="+text)
				m := checkFrame(t, plans.Request(), wire)
				loc, role := sv.LocBody, plans.FormValue
				if q {
					loc, role = sv.LocQuery, plans.QueryValue
				}
				fields := m.only(role)
				if len(fields) != 1 || fields[0].Raw != raw || fields[0].RawEnd-fields[0].RawStart != width || m.stats.MatcherSteps != 4+width {
					t.Errorf("field scanner cut a scalar at width %d query=%t, members=%d steps=%d", width, q, len(fields), m.stats.MatcherSteps)
				}
				fd := coverageDissect(t, &ws, wire, "")
				found := 0
				for _, f := range fd.Fields {
					if f.Location != loc {
						continue
					}
					found++
					if len(f.Value) != width || f.Value != text {
						t.Fatalf("field truncated width %d to %d bytes", width, len(f.Value))
					}
					if math.Abs(float64(f.Field[sv.DimShannonEntropy])-entropy) > 1e-6 || math.Abs(float64(f.Field[sv.DimPayloadLenLog])-length) > 1e-6 {
						t.Errorf("field histogram is not full length at width %d query=%t, length=%g entropy=%g", width, q, f.Field[sv.DimPayloadLenLog], f.Field[sv.DimShannonEntropy])
					}
					if dim := nextDifference(f.Field[:sv.Dim2xHasHTTPCtx], standalone[:sv.Dim2xHasHTTPCtx]); dim >= 0 {
						t.Errorf("long scalar and public field differ at width=%d query=%t coordinate=%d", width, q, dim)
					}
					t.Logf("width=%d query=%t field-length=%g payload-length=%g", width, q, f.Field[sv.DimPayloadLenLog], standalone[sv.DimPayloadLenLog])
				}
				if found != 1 {
					t.Errorf("width=%d query=%t retained %d public fields", width, q, found)
				}
			}
		})
	}
}

// Both carriers see the same spelling as a key AND as a value in one
// request. Count shared bytes before each carrier's first transformation
// independently. No assumption is made about physical cache admission.
func TestNextCoveragePairedViews(t *testing.T) {
	for _, tc := range []struct {
		name, raw, query, form string
		joinQuery, joinForm    int
	}{
		{"plus", "2+5", "2+5", "2 5", 3, 1},
		{"operator", "2%2b5", "2+5", "2+5", 1, 1},
		{"space", "blue%20sky", "blue sky", "blue sky", 4, 4},
		{"mixed", "tea+cup%2Bpot", "tea+cup+pot", "tea cup+pot", 7, 3},
		{"accent", "caf%C3%A9", "café", "café", 3, 3},
		{"multibyte", "茶%20cup", "茶 cup", "茶 cup", 3, 3},
		{"literal", "茶🍵", "茶🍵", "茶🍵", 7, 7},
		{"two-delimiters", "pear%26tea%3D2", "pear&tea=2", "pear&tea=2", 4, 4},
		{"one-transform", "tea%2520cup", "tea%20cup", "tea%20cup", 3, 3},
		{"assignment", "cost%3D3%2B4", "cost=3+4", "cost=3+4", 4, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := tc.raw + "=" + tc.raw
			wire := strings.Replace(post(formType, pair), "/cart ", "/cart?"+pair+" ", 1)
			first, last := base+len("POST /cart?"), base+len(wire)-len(pair)
			m := checkFrame(t, plans.Request(), wire)
			all := m.only(plans.QueryName, plans.QueryValue, plans.FormName, plans.FormValue)
			if len(all) != 4 || m.status != 0 {
				t.Fatalf("one physical pair per carrier expected, fields=%d status=%d", len(all), m.status)
			}
			raw := vecplan.Payload([]byte(tc.raw)).Raw
			roles := [4]ragel.Role{plans.QueryName, plans.QueryValue, plans.FormName, plans.FormValue}
			for i, f := range all {
				decoded, view, off := tc.query, ragel.PercentView, first
				if i >= 2 {
					decoded, view, off = tc.form, ragel.FormView, last
				}
				if i%2 == 1 {
					off += len(tc.raw) + 1
				}
				v := f.Derived
				if f.Role != roles[i] || f.RawStart != off || f.RawEnd != off+len(tc.raw) || f.Raw != raw || v.View != view || v.Transform != 0 ||
					v.Bytes != len(decoded) || v.Mask != coverageAlphabet(decoded) {
					t.Errorf("paired spelling, field location or decoder changed in physical slot %d", i)
				}
				expected := vecplan.Payload([]byte(decoded)).Raw
				if v.Expr.Reductions != expected.Expr.Reductions || v.Expr.Assignments != expected.Expr.Assignments || v.Expr.Last != expected.Expr.Last ||
					v.Expr.Numbers != expected.Expr.Numbers || v.Words != expected.Words || v.Classes != expected.Classes {
					t.Errorf("semantic projection differs from the independently spelled value in slot %d", i)
				}
				if decoded == "2+5" || decoded == "cost=3+4" {
					if v.Expr.Last != (ragel.Constant{Numerator: 7, Denominator: 1}) {
						t.Errorf("literal operator did not retain its numeric meaning at %d", i)
					}
				} else if decoded == "2 5" && v.Expr.Reductions != 0 {
					t.Errorf("form space was promoted to an operator in slot %d", i)
				}
			}
			wantJoined := 2 * (tc.joinQuery + tc.joinForm)
			wantSteps := 4*len(tc.raw) + 2*(len(tc.query)+len(tc.form)) - wantJoined
			if m.stats.JoinedBytes != wantJoined || m.stats.MatcherSteps != wantSteps {
				t.Errorf("paired view work joined=%d/%d steps=%d/%d", m.stats.JoinedBytes, wantJoined, m.stats.MatcherSteps, wantSteps)
			}
		})
	}
}
