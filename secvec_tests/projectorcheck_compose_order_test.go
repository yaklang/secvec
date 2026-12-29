package secvec_tests

import (
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// P selects raw by value, I selects the declared spelling into an existing
// slot, C composes both spellings, T writes the current slot. T may be first.
const composeOrders = "CIPT CITP CPIT CPTI CTIP CTPI ICPT ICTP IPCT IPTC ITCP ITPC " +
	"PCIT PCTI PICT PITC PTCI PTIC TCIP TCPI TICP TIPC TPCI TPIC"

func TestComposeReadOrder(t *testing.T) {
	const role, start = 17, 131
	for _, tc := range []struct {
		name, wire, selected string
		view                 ragel.GrammarView
		layers               int
	}{
		{"no-decoder", "1122", "1122", ragel.RawView, 0},
		{"joined-number", "1122", "1122", ragel.PercentView, 0},
		{"plain-word", "mint", "mint", ragel.RawView, 0},
		{"joined", "mint", "mint", ragel.PercentView, 0},
		{"joined-structure", "frame(size(width))", "frame(size(width))", ragel.PercentView, 0},
		{"form-space", "lime+pie", "lime pie", ragel.FormView, 0},
		{"explicit-percent", "lime%20pie", "lime pie", ragel.PercentView, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s ragel.GrammarStream
			s.Reset(vecplan.View(tc.view), nil)
			base := partition(t, &s, role, start, tc.wire, 0)
			end := start + len(tc.wire)
			raw := project(t, base, ragel.RawView, role, start, end)
			selected := project(t, base, tc.view, role, start, end)
			wantDim(t, &raw, lengthLog, math.Log1p(float64(len(tc.wire)))/math.Log(4097))
			wantDim(t, &raw, entropy, spellingEntropy(tc.wire))
			wantDim(t, &selected, lengthLog, math.Log1p(float64(len(tc.selected)))/math.Log(4097))
			wantDim(t, &selected, entropy, spellingEntropy(tc.selected))

			var combined projector.Field
			cold := base
			composed := projector.Compose(&cold, &combined)
			t.Run("contract", func(t *testing.T) {
				t.Logf("raw complete=%t selected complete=%t composed=%t layers=%d", raw.Complete(), selected.Complete(), composed, combined.Layers)
				if tc.wire == "mint" {
					wantDim(t, &raw, alphaPurity, 1)
					wantDim(t, &selected, alphaPurity, 1)
				}
				if !composed || combined.Start != start || combined.End != end ||
					combined.Status != 0 || combined.Layers != tc.layers {
					t.Fatalf("composition failed or lost source: [%d,%d) layers=%d status=%v",
						combined.Start, combined.End, combined.Layers, combined.Status)
				}
				if combined.Prefix[lengthLog] != raw.Vector[lengthLog] {
					t.Error("composition lost the original spelling length")
				}
				if tc.layers == 1 {
					// Independent encoding formula for a single %XX. Keep
					// this separate from the ordering and spelling checks:
					// any composition-specific weighting needs its own contract.
					wantDensity := float32(1.5 * 3 / float64(len(tc.wire)))
					if combined.Prefix[projector.DimURLEncodeDensity] != wantDensity || combined.Prefix[projector.DimNestedEncodeDepth] != .45 {
						t.Errorf("one escape: density=%g want %g, depth=%g want .45", combined.Prefix[projector.DimURLEncodeDensity], wantDensity, combined.Prefix[projector.DimNestedEncodeDepth])
					}
				}
				if tc.view == ragel.FormView && combined.Prefix[symbolDensity] != 0 {
					t.Error("form plus retained as a symbol in the composed field")
				}
			})
			for _, order := range strings.Fields(composeOrders) {
				t.Run(order, func(t *testing.T) {
					f := base
					slot, want := raw, raw
					var c projector.Field
					buf := newTransferBuffer()
					for _, op := range order {
						switch op {
						case 'P':
							slot = project(t, f, ragel.RawView, role, start, end)
							want = raw
						case 'I':
							if !projector.Into(&f, tc.view, &slot) {
								t.Fatal("selected spelling became unavailable")
							}
							want = selected
						case 'C':
							if ok := projector.Compose(&f, &c); ok != composed || c != combined {
								t.Fatal("composed result depends on read order")
							}
						case 'T':
							for _, n := range []int{128, 64, 256} {
								transferChecked(t, &slot, &buf, n, want.Complete())
							}
						}
						equalProjection(t, &slot, &want)
					}
					if !reflect.DeepEqual(f, base) || c != combined {
						t.Error("read changed field facts or a previously composed result")
					}
				})
			}
		})
	}
}
