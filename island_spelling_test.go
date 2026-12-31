//go:build minirehs_regions

package secvec

import (
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// The external spelling is an independent reference. The production
// subscription cannot access it, including during EOF and diagnostics.
func TestIslandSpellingProducts(t *testing.T) {
	prog, _ := declaredPayload()
	rs, err := prog.NewRegionScanner()
	fields := contractFieldPlan(t)
	sources := vecplan.IslandSources(islandActivation, secVecSQLExprPlan)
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
			transport := vecplan.SymbolsPlain
			switch mode {
			case morpheme.ModeForm:
				transport = vecplan.SymbolsForm
			case morpheme.ModeJSON:
				transport = vecplan.SymbolsString
			}
			p := sources[transport]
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
				if !fields.Capture(got, products, mode, morpheme.FieldSelection{}, nil) || got.Status != ref.Status ||
					got.ProjectVector() != ref.ProjectVector() || got.ProjectContentVector() != ref.ProjectContentVector() ||
					!slices.Equal(got.PrimaryAtoms(), ref.PrimaryAtoms()) || !slices.Equal(got.DerivedAtoms(), ref.DerivedAtoms()) ||
					!slices.Equal(got.PrimaryBoundaries(), ref.PrimaryBoundaries()) || !slices.Equal(got.DerivedBoundaries(), ref.DerivedBoundaries()) {
					t.Fatalf("source %d mode %d disagreed, status %v/%v", k, mode, got.Status, ref.Status)
				}
				if v, ok := fields.Overflow(products, mode); !ok || v != ref.Status.HasOverflow() {
					t.Fatalf("limit %d mode %d", k, mode)
				}
			}); err != nil {
				t.Fatal(err)
			}
			if err := fields.SubscribeNext(rs, mode, 0); err != nil {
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

func TestIslandSourceIdentityBeforeReuse(t *testing.T) {
	normalized, offs, _, tape := ragel.FoldMathSpelling([]byte("a=𝑎𝑏&b=ab&c=𝑎𝑏&d=ab"), nil, nil, true, nil)
	if string(normalized) != "a=ab&b=ab&c=ab&d=ab" {
		t.Fatal("test map")
	}
	prog, _ := declaredPayload()
	fields := contractFieldPlan(t)
	sources := vecplan.IslandSources(islandActivation, secVecSQLExprPlan)
	if tape == nil || len(offs) != len(normalized)+1 {
		t.Fatalf("unavailable spelling source, offsets=%d", len(offs))
	}
	// Probe each pair in isolation. An intervening spelling can evict
	// an otherwise eligible source from the scanner's bounded table.
	for _, pair := range [][2]int{{0, 1}, {1, 2}, {0, 2}, {1, 3}} {
		for _, arena := range []bool{false, true} {
			rs, err := prog.NewRegionScanner()
			if err != nil {
				t.Fatal(err)
			}
			defer rs.Close()
			var src [2]ragel.RegionSource
			n := 0
			if err = rs.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
				m := o.Meta()
				if n >= len(pair) {
					t.Fatal("extra delivery")
				}
				start := 2 + 5*pair[n]
				if m.Index != pair[n] || m.Width != 2 || m.RawStart != 5+int(offs[start]) || !m.Origin.Owns(normalized[start:start+2]) {
					t.Fatalf("field %d lost occurrence identity, got index %d start %d", n, m.Index, m.RawStart)
				}
				width := int(offs[start+2] - offs[start])
				if got := ragel.ProductsOf(o).Source().Width(); (width > 2 && got != width) || (width == 2 && got != 0) {
					t.Fatalf("field %d source width %d from %d wire bytes", n, got, width)
				}
				src[n] = m.Source
				n++
				// Source identities expire at Finish. Compare during delivery.
				if n == len(src) {
					if src[0].Slot() == 0 || src[1].Slot() == 0 {
						t.Fatalf("missing scanner identity for %v", pair)
					}
					if (src[0] == src[1]) != (pair == [2]int{1, 3}) {
						t.Fatalf("wire identity %v arena=%v yielded %v", pair, arena, src)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			if (arena && !rs.EnableArena()) || !rs.ReuseEqualRegions() {
				t.Fatal("field sharing unavailable")
			}
			for _, i := range pair {
				start := 2 + 5*i
				raw := normalized[start : start+2]
				if string(raw) != "ab" {
					t.Fatalf("field %d is not the expected value", i)
				}
				lo, hi := int(offs[start]), int(offs[start+len(raw)])
				if err := rs.OutputNext(ragel.RegionIdentity{RawStart: 5 + lo}, false); err != nil {
					t.Fatal(err)
				}
				if err := fields.SubscribeNext(rs, morpheme.ModeForm, 0); err != nil {
					t.Fatal(err)
				}
				if hi-lo != len(raw) {
					if err := tape.SubscribeNext(rs, lo, hi, sources[vecplan.SymbolsForm]); err != nil {
						t.Fatal(err)
					}
				}
				if ok, err := rs.Push(i, raw); !ok || err != nil {
					t.Fatalf("enqueue %d: %v", i, err)
				}
			}
			if _, err := rs.Finish(); err != nil || n != len(src) {
				t.Fatalf("fields=%d err=%v", n, err)
			}
		}
	}
}
