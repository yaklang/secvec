//go:build minirehs_regions

package secvec

import (
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// The external spelling is an independent reference. The production
// subscription cannot access it, including during EOF and diagnostics.
func TestIslandSpellingProducts(t *testing.T) {
	rs, err := getRulesEngine().prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	for _, mode := range []morpheme.InputMode{morpheme.ModeForm, morpheme.ModeJSON, morpheme.ModeHTTPField} {
		for k, s := range []string{
			"𝑎𝑏", "𝒂𝒃", "order_𝑁ame(𝟭𝟮, cost)", "账簿 𝘘𝘵𝘺, 𝟮+1=𝟯",
			"𝟮%2b𝟯=5 &qty=𝟬", "𝕋ea+𝑎nd%20\\u0041pple", "𝑎𝑏\\uD801", "𝑎..𝑏%zz",
			"𝒄𝒂𝒕𝒂𝒍𝒐𝒈 " + strings.Repeat("(item,price,qty) ", 38),
			strings.Repeat("𝒙(𝒚,", 47), "𝐴(𝑏, " + strings.Repeat("tea", 100) + ")",
			"𝒂𝒃\xff", "𝑎𝑏\xea\x83", strings.Repeat("𝑜𝑘 ", 2000),
		} {
			raw := []byte(s)
			plain := IgniteL1PureASCIIFast(raw)
			var want []ragel.ActivationHit
			field := islandIdentifiers.BeginField(raw, 0, ragel.RunIndex{}, nil, nil)
			logical, ok := field.Activate(islandActivation, islandSymbolPlan(mode), &want)
			if !ok {
				t.Fatal("reference activation")
			}
			role := secVecSQLExprPlan.EvalFoldedRoleBytes(raw)
			ref := morpheme.NewWorkspace()
			ref.ReduceField(raw, mode, morpheme.FieldRequest{})
			b, _, _, tape := ragel.FoldMathSpelling(raw, nil, nil, true, nil)
			if tape == nil || tape.Width() != len(raw) {
				t.Fatalf("source %d", k)
			}
			clear(raw)
			p := islandSource(mode)
			n := 0
			if err := rs.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
				n++
				products := ragel.ProductsOf(out).Source()
				if products.Width() != len(s) {
					t.Fatalf("case %d mode %d width=%d", k, mode, products.Width())
				}
				if x, ok := p.Classification(products); !ok || ragel.SQLScalarRole(x) != role {
					t.Fatalf("case %d mode %d classifier %d/%d", k, mode, x, role)
				}
				for j := 0; j < 2; j++ {
					if lit, ok := p.Activation(products, false, nil); !ok || LampMask(lit) != plain {
						t.Fatalf("case %d physical %x/%x", k, lit, plain)
					}
					var hits []ragel.ActivationHit
					if lit, ok := p.Activation(products, true, &hits); !ok || lit != logical || !slices.Equal(hits, want) {
						t.Fatalf("case %d mode %d logical %x/%x hits %d/%d", k, mode, lit, logical, len(hits), len(want))
					}
				}
				got := morpheme.NewWorkspace()
				if !islandFields.Capture(got, products, mode, morpheme.FieldSelection{}, nil) || got.Status != ref.Status ||
					got.ProjectVector() != ref.ProjectVector() || got.ProjectContentVector() != ref.ProjectContentVector() ||
					!slices.Equal(got.PrimaryAtoms(), ref.PrimaryAtoms()) || !slices.Equal(got.DerivedAtoms(), ref.DerivedAtoms()) ||
					!slices.Equal(got.PrimaryBoundaries(), ref.PrimaryBoundaries()) || !slices.Equal(got.DerivedBoundaries(), ref.DerivedBoundaries()) {
					t.Fatalf("source %d mode %d disagreed, status %v/%v", k, mode, got.Status, ref.Status)
				}
				if v, ok := islandFields.Overflow(products, mode); !ok || v != ref.Status.HasOverflow() {
					t.Fatalf("limit %d mode %d", k, mode)
				}
			}); err != nil {
				t.Fatal(err)
			}
			if err := subscribeIslandField(rs, mode); err != nil {
				t.Fatal(err)
			}
			if err := tape.SubscribeNext(rs, 0, len(raw), p); err != nil {
				t.Fatal(err)
			}
			if ok, err := rs.Push(0, b); err != nil || !ok {
				t.Fatalf("enqueue %v", err)
			}
			if _, err := rs.Finish(); err != nil || n != 1 {
				t.Fatalf("submissions=%d err=%v", n, err)
			}
		}
	}
}
