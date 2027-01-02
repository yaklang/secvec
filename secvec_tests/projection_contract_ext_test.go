//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"math/bits"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// A known zero and an absent coordinate have the same backing value.
// Compare both components, reporting only coordinates and field metadata.
func extProjectValue(t *testing.T, p *projector.Projection, i int, want float32) {
	t.Helper()
	if !p.Has(i) || math.Float32bits(p.Vector[i]) != math.Float32bits(want) {
		t.Errorf("view=%d d%d known=%t got=%g want measured %g", p.View, i, p.Has(i), p.Vector[i], want)
	}
}

func extProjectMask(t *testing.T, p *projector.Projection) {
	t.Helper()
	for i, v := range p.Vector {
		owned := i < 60 || i >= 64 && i < 88
		known := p.Has(i)
		if known && !owned || p.Complete() && owned && !known {
			t.Errorf("view=%d d%d known=%t complete=%t owner mismatch", p.View, i, known, p.Complete())
		}
		if !known && math.Float32bits(v) != 0 || math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			t.Errorf("view=%d d%d invalid value for known=%t", p.View, i, known)
		}
	}
}

// Independent signed quarter counts from ragel/stream_test.go's reference
// 3/4-gram formula (weights 4 and 3). Only the normalization happens here.
func extProjectSketch(q [12]int) (v [12]float32) {
	var squared int
	for _, x := range q {
		squared += x * x
	}
	scale := float32(1 / math.Sqrt(float64(squared)))
	for i, x := range q {
		v[i] = float32(x) * scale
	}
	return
}

// A channel is the positive count in one signed row. The test derives
// the negative count and the denominator independently of WriteSpectrum.
func extProjectSpectrum(t *testing.T, v ragel.ViewFacts, n int) (want [8]float32) {
	t.Helper()
	r := v.Terminal.Rollup
	if !v.HasTerminal || !r.Complete || r.Width != n || n < 2 {
		t.Fatalf("view=%d missing compact input for width %d", v.View, n)
	}
	for i := range want {
		positive := int(byte(r.Channels >> (8 * i)))
		negative := n - 1 - positive
		if negative < 0 {
			t.Fatalf("view=%d row=%d overcount", v.View, i)
		}
		want[i] = float32(max(-1., min(1., 1.5*float64(positive-negative)/float64(n-1))))
	}
	return
}

// The source selection behind TestFieldPercentEvidence and
// TestScalarAndStreamingSketchBits is observable without the former engine.
func TestProjectionContractExtViewSources(t *testing.T) {
	const plain = "lime pie"
	folded := extProjectSketch([12]int{4, 0, 3, 0, 4, 0, 0, -3, 3, -3, 4, 7})
	for _, tc := range []struct {
		name, wire string
		view       ragel.GrammarView
		wireBins   [12]int
		layers     int
	}{
		{"percent", "lime%20pie", ragel.PercentView, [12]int{0, 4, 1, 0, 4, 3, 6, 4, 0, 0, 4, 1}, 1},
		{"form-space", "lime+pie", ragel.FormView, [12]int{3, 0, 0, 0, 4, -4, 0, 0, 0, 4, -3, 1}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s ragel.GrammarStream
			s.Reset(vecplan.View(tc.view), nil)
			f := commit(t, &s, 23, 41, tc.wire[:5], tc.wire[5:6], tc.wire[6:])
			raw, okRaw := projector.Project(f, ragel.RawView)
			dec, okDec := projector.Project(f, tc.view)
			if !okRaw || !okDec || !dec.Complete() {
				t.Fatalf("raw=%t derived=%t ready=%t", okRaw, okDec, dec.Complete())
			}
			wireRows := extProjectSpectrum(t, f.Raw, len(tc.wire))
			textRows := extProjectSpectrum(t, f.Derived, len(plain))
			wireSketch := extProjectSketch(tc.wireBins)
			for _, a := range []struct {
				p       *projector.Projection
				text    string
				rows    [8]float32
				sketch  [12]float32
				symbols int
			}{{&raw, tc.wire, wireRows, wireSketch, 1}, {&dec, plain, textRows, folded, 0}} {
				extProjectMask(t, a.p)
				h, l := nextByteMetrics(a.text)
				extProjectValue(t, a.p, projector.DimPayloadLenLog, float32(l))
				extProjectValue(t, a.p, projector.DimShannonEntropy, float32(h))
				extProjectValue(t, a.p, projector.DimSymbolDensity, float32(a.symbols)/float32(len(a.text)))
				for i, x := range a.rows {
					extProjectValue(t, a.p, projector.TransitionDimStart+i, x)
				}
				for i, x := range a.sketch {
					extProjectValue(t, a.p, projector.SketchDimStart+i, x)
				}
			}

			var c projector.Field
			if !projector.Compose(&f, &c) || c.Start != 41 || c.End != 41+len(tc.wire) || c.Role != 23 || c.Layers != tc.layers {
				t.Fatal("lost field envelope, role or encoding layer")
			}
			source, rows := tc.wire, wireRows
			if tc.view == ragel.FormView {
				source, rows = plain, textRows
			}
			h, l := nextByteMetrics(source)
			saved := c
			model := c.ModelPrefix()
			for stage, values := range [][88]float32{c.Prefix, model} {
				if values[8] != float32(l) || values[9] != float32(h) {
					t.Errorf("model=%t d8/9 got %g/%g want %g/%g", stage == 1, values[8], values[9], l, h)
				}
				if i := nextDifference(values[40:48], rows[:]); i >= 0 {
					t.Errorf("model=%t transition mismatch at d%d", stage == 1, 40+i)
				}
				if i := nextDifference(values[48:60], folded[:]); i >= 0 {
					t.Errorf("model=%t folded sketch mismatch at d%d", stage == 1, 48+i)
				}
			}
			// For this clean two-word fixture the legacy model used 1/4
			// of the measured URL density and zero depth. Form '+' is not
			// a percent escape. Explanations retain the actual measurements.
			density, depth := float32(0), float32(0)
			if tc.layers == 1 {
				density, depth = float32(4.5/float64(len(tc.wire))), .45
			}
			if c.Prefix[16] != density || c.Prefix[17] != depth || model[16] != density/4 || model[17] != 0 {
				t.Errorf("measured d16/17=%g/%g model=%g/%g", c.Prefix[16], c.Prefix[17], model[16], model[17])
			}
			model[8] = -1
			if c != saved || c.ModelPrefix()[8] != float32(l) {
				t.Error("ModelPrefix mutated or aliased the measured prefix")
			}
		})
	}
}

// Only the subscriber that measured a fact can publish its zero. Alternate
// the available facts between two equal-width views of one logical field.
func TestProjectionContractExtMaturity(t *testing.T) {
	const width = 97
	histogram := ragel.ViewFacts{Bytes: width, HasTerminal: true, Terminal: ragel.TerminalFacts{
		StatisticsOnly: true, Rollup: ragel.Rollup{Width: width, EntropyKnown: true},
	}}
	surface := ragel.ViewFacts{Bytes: width, Surface: ragel.SurfaceFacts{Committed: true}}
	f := ragel.FieldFacts{Role: 13, RawStart: 7, RawEnd: 7 + width, Active: ragel.ProjectPercent}
	var p projector.Projection
	for _, swap := range []bool{false, true} {
		f.Raw, f.Derived = histogram, surface
		if swap {
			f.Raw, f.Derived = surface, histogram
		}
		f.Derived.View = ragel.PercentView
		for _, view := range []ragel.GrammarView{ragel.RawView, ragel.PercentView} {
			if !projector.Into(&f, view, &p) || p.Complete() || p.View != view {
				t.Fatalf("view %d swap=%t: partial observations lost or promoted", view, swap)
			}
			extProjectMask(t, &p)
			hasHistogram := (view == ragel.RawView) != swap
			for _, i := range []int{9, 11, 12, 18, 19} {
				known := (i == 9) == hasHistogram
				if p.Has(i) != known || math.Float32bits(p.Vector[i]) != 0 {
					t.Errorf("view=%d swap=%t d%d known=%t, want known=%t and zero", view, swap, i, p.Has(i), known)
				}
			}
			for i := 40; i < 60; i++ {
				if p.Has(i) {
					t.Errorf("view=%d d%d inferred order from unordered observations", view, i)
				}
			}
		}
	}
}

// The old compact scalar boundary and the count of a single repeated
// symbol are separate limits. A late fork increments only the decoded bin.
// Project the saved facts after another field has overwritten both readers.
func TestProjectionContractExtOrdinalFork(t *testing.T) {
	var s ragel.GrammarStream
	var p projector.Projection
	for _, run := range []int{61, 62, 63, 64, 65, 254, 255, 256, 65534, 65535, 65536} {
		t.Run(strconv.Itoa(run), func(t *testing.T) {
			s.Reset(vecplan.View(ragel.PercentView), nil)
			lead := strings.Repeat("p", run)
			wire, text := lead+"%70q", lead+"pq"
			first := commit(t, &s, 11, 37, lead[:run-1], lead[run-1:], "%", "7", "0q")
			last := commit(t, &s, 12, 38+len(wire), "2", "244")
			for _, x := range []struct {
				f       *ragel.FieldFacts
				v       ragel.GrammarView
				text    string
				symbols int
			}{
				{&last, ragel.RawView, "2244", 0},
				{&first, ragel.PercentView, text, 0},
				{&first, ragel.RawView, wire, 1},
				{&last, ragel.PercentView, "2244", 0},
			} {
				if !projector.Into(x.f, x.v, &p) || p.View != x.v || p.Role != x.f.Role || p.RawStart != x.f.RawStart || p.RawEnd != x.f.RawEnd {
					t.Fatalf("width=%d view=%d lost identity or evidence", len(x.text), x.v)
				}
				extProjectMask(t, &p)
				n := len(x.text)
				h, l := nextByteMetrics(x.text)
				extProjectValue(t, &p, 8, float32(l))
				extProjectValue(t, &p, 11, float32(x.symbols)/float32(min(20, n)))
				extProjectValue(t, &p, 12, float32(float64(x.symbols)/float64(n)))
				extProjectValue(t, &p, 19, 0)
				if !p.Has(9) || math.Abs(float64(p.Vector[9])-h) > 1e-7 {
					t.Errorf("width=%d view=%d entropy known=%t got=%g want=%g", n, x.v, p.Has(9), p.Vector[9], h)
				}
				if x.f == &last {
					if !p.Complete() {
						t.Error("wide predecessor disabled the next compact scalar")
					}
					extProjectValue(t, &p, 0, 1)
					extProjectValue(t, &p, 1, 0)
				} else if n <= 64 {
					extProjectValue(t, &p, 13, 0)
					extProjectValue(t, &p, 14, float32(float64(n-2)/float64(n-1)))
				}
			}
		})
	}
}

// A caller may start with a previous model prefix and nontrivial context.
// A later field can replace the payload only when it is complete. Include
// signed zero and subnormals so numerical equality cannot mask a write.
func TestProjectionContractExtTransferOwnership(t *testing.T) {
	var s ragel.GrammarStream
	s.Reset(vecplan.View(ragel.PercentView), nil)
	prose := commit(t, &s, 4, 11, "lime%20pie")
	var c projector.Field
	if !projector.Compose(&prose, &c) {
		t.Fatal("missing composed prefix")
	}
	for i := 60; i < 64; i++ {
		c.Prefix[i] = math.Float32frombits(0x80000000 + uint32(i-60))
	}
	model := c.ModelPrefix()
	if nextDifference(model[60:64], c.Prefix[60:64]) >= 0 {
		t.Fatal("model weighting rewrote transaction context")
	}
	wide := commit(t, &s, 5, 25, strings.Repeat("v", 80))
	number := commit(t, &s, 6, 110, "%32%32%34%34")
	var p projector.Projection
	for _, width := range []int{64, 128, 256} {
		var dst [256]float32
		copy(dst[:], model[:])
		for i := 88; i < len(dst); i++ {
			dst[i] = math.Float32frombits(0x80000000 + uint32(i-88))
		}
		if width == 64 {
			for i := 64; i < 88; i++ {
				dst[i] = float32(i) / 128
			}
		}
		before := dst
		if !projector.Into(&wide, ragel.RawView, &p) || p.Complete() || p.Transfer(dst[:width]) || nextDifference(dst[:], before[:]) >= 0 {
			t.Fatalf("width=%d histogram-only input replaced payload or context", width)
		}
		if !projector.Into(&number, ragel.PercentView, &p) || !p.Complete() || !p.Transfer(dst[:width]) {
			t.Fatalf("width=%d decoded scalar did not replace previous prefix", width)
		}
		extProjectMask(t, &p)
		if dst[0] != 1 || dst[9] != .125 || dst[16] != 0 || dst[17] != 0 {
			t.Errorf("width=%d former composition survived scalar replacement", width)
		}
		sketch := extProjectSketch([12]int{0, 0, 0, -4, 0, 3, 0, 4, 0, 0, 0, 0})
		if i := nextDifference(dst[48:60], sketch[:]); i >= 0 {
			t.Errorf("width=%d decoded sketch mismatch at d%d", width, 48+i)
		}
		for i := range dst {
			if i >= width || i >= 60 && i < 64 || i >= 88 {
				if math.Float32bits(dst[i]) != math.Float32bits(before[i]) {
					t.Fatalf("width=%d caller-owned d%d overwritten", width, i)
				}
			}
		}
	}
}

// Numerical part of TestB64LengthFromMorphology. Supply only the observed
// lengths and settled form bits. No token, input scanner or old engine.
func TestProjectionContractExtShapeOrigins(t *testing.T) {
	for _, form := range []uint64{projector.ShapeJWTBody, projector.ShapeTrailingDotJWT} {
		for _, prefix := range []int{0, 6} {
			for _, n := range []int{11, 12, 13} {
				const spaces = 4
				trimmed := n + prefix
				if prefix != 0 {
					trimmed++ // one internal separator, three outer spaces
				}
				s := projector.Shape{Forms: form, Trimmed: trimmed, Spaces: spaces, Prefixed: prefix != 0}
				want := float32(0)
				if n >= 12 {
					want = 1
				}
				if got := s.B64JWTLike(n+prefix+spaces, 0, 0, 0, 0, 0, 0); got != want {
					t.Errorf("form=%d prefix=%d width=%d got=%g want=%g", form, prefix, n, got, want)
				}
			}
		}
	}
	for _, tc := range []struct {
		width, chars int
		want         float32
	}{{11, 11, 0}, {12, 12, .90}, {13, 12, 0}} {
		s := projector.Shape{Trimmed: tc.chars, Spaces: tc.width - tc.chars}
		if got := s.B64JWTLike(tc.width, tc.chars, 1, 1, tc.chars-2, 1, 0); got != tc.want {
			t.Errorf("plain width=%d alphabet=%d got=%g want=%g", tc.width, tc.chars, got, tc.want)
		}
	}
}

// Separate distinct-symbol pressure from the single-bin promotion above.
// All prefix bytes are unique. Only '%' adds a new raw symbol; the two
// digits and the decoded letter already occur in the shared prefix.
func TestProjectionContractExtAlphabetFork(t *testing.T) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
	var s ragel.GrammarStream
	var p projector.Projection
	s.Reset(vecplan.View(ragel.PercentView), nil)
	for i, n := range []int{62, 63, 64, 65, 63} {
		f := commit(t, &s, 19, 100*i, alphabet[:n], "%4", "1")
		for _, tc := range []struct {
			facts                    ragel.ViewFacts
			width, distinct, doubled int
		}{
			{f.Raw, n + 3, n + 1, 2},
			{f.Derived, n + 1, n, 1},
		} {
			count := 0
			for _, word := range tc.facts.Mask {
				count += bits.OnesCount64(word)
			}
			if tc.facts.Bytes != tc.width || count != tc.distinct {
				t.Fatalf("step=%d view=%d width=%d distinct=%d", i, tc.facts.View, tc.facts.Bytes, count)
			}
			if !projector.Into(&f, tc.facts.View, &p) {
				t.Fatalf("step=%d view=%d lost projection", i, tc.facts.View)
			}
			extProjectMask(t, &p)
			// H = log2(N) - sum(count*log2(count))/N. Only doubled
			// symbols contribute to the sum, each contributes two.
			w := float64(tc.width)
			extProjectValue(t, &p, 9, float32((math.Log2(w)-2*float64(tc.doubled)/w)/8))
			if tc.width <= 64 {
				for d := 40; d < 60; d++ {
					if !p.Has(d) {
						t.Errorf("step=%d compact spelling lost d%d after wider neighbor", i, d)
					}
				}
			}
		}
	}
}
