package secvec_tests

import (
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

var projectionWidths = [...]int{1, 2, 3, 23, 24, 25, 47, 48, 49, 63, 64, 65}

// A declared measurement may be exactly zero. An unavailable one must
// have no residual value, even when a destination is reused.
func checkMeasurements(t *testing.T, p *projector.Projection) {
	t.Helper()
	for i, v := range p.Vector {
		if !p.Has(i) {
			if v != 0 {
				t.Errorf("view %d: unknown d[%d] contains %g", p.View, i, v)
			}
			continue
		}
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			t.Errorf("view %d: known d[%d] is not finite: %g", p.View, i, v)
		}
	}
	if p.Has(httpMethodRisk) || p.Has(responseStatus) {
		t.Error("an isolated field claimed HTTP method or response evidence")
	}
}

// Compute the reference from the independently constructed spelling, never
// from the number of observed symbols reported by the producer.
func spellingEntropy(text string) float64 {
	var frequency [256]int
	for i := 0; i < len(text); i++ {
		frequency[text[i]]++
	}
	var h float64
	for _, count := range frequency {
		if count > 0 {
			q := float64(count) / float64(len(text))
			h -= q * math.Log2(q)
		}
	}
	return h / 8
}

// Surface measurements survive the 64-byte terminal limit. If a longer
// spelling also supplies entropy, it must include the entire tail.
func checkSurface(t *testing.T, p *projector.Projection, text string, distinct, symbols int, nesting float64) {
	t.Helper()
	checkMeasurements(t, p)
	n := len(text)
	known := 0
	for i := range p.Vector {
		if p.Has(i) {
			known++
		}
	}
	t.Logf("view=%d width=%d complete=%t measured=%d alpha=%t entropy=%t", p.View, n, p.Complete(), known, p.Has(alphaPurity), p.Has(entropy))
	wantDim(t, p, lengthLog, min(1., math.Log1p(float64(n))/math.Log(4097)))
	wantDim(t, p, symbolRichness, float64(distinct)/float64(min(20, n)))
	wantDim(t, p, symbolDensity, float64(symbols)/float64(n))
	wantDim(t, p, projector.DimQuoteImbalance, 0)
	wantDim(t, p, bracketNesting, nesting)
	if n <= 64 || p.Has(entropy) {
		wantDim(t, p, entropy, spellingEntropy(text))
	}
}

func TestProjectWidthBoundaries(t *testing.T) {
	for _, n := range projectionWidths {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			// A single different byte at EOF catches a dropped last symbol.
			text := strings.Repeat("m", n-1) + "q"
			f := vecplan.Payload([]byte(text))
			p := project(t, f, ragel.RawView, 1, 0, n)
			checkSurface(t, &p, text, 0, 0, 0)
			if n <= 64 || p.Has(alphaPurity) {
				wantDim(t, &p, alphaPurity, 1)
			}
			if n <= 64 || p.Has(projector.DimCaseFlipRate) {
				wantDim(t, &p, projector.DimCaseFlipRate, 0)
			}
			if n <= 64 || p.Has(projector.DimTokenSwitchRate) {
				wantDim(t, &p, projector.DimTokenSwitchRate, 0)
			}
		})
	}
}

func TestProjectLateStructure(t *testing.T) {
	for _, n := range []int{63, 64, 65, 67, 129, 4095, 4096, 4097} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			// From 67 bytes onward the only delimiters are beyond byte 64.
			// At 4096 the length coordinate saturates; density must not.
			text := strings.Repeat("m", n-3) + "f()"
			f := vecplan.Payload([]byte(text))
			p := project(t, f, ragel.RawView, 1, 0, n)
			checkSurface(t, &p, text, 2, 2, .14)
		})
	}
}

func TestSelectedWidthAfterDecoding(t *testing.T) {
	for _, n := range projectionWidths {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			// A late fork puts the two spellings on opposite sides of the
			// terminal limit for n=63 and n=64. Source coordinates stay raw.
			prefix := strings.Repeat("m", n-1)
			raw, decoded := prefix+"%71", prefix+"q"
			var s ragel.GrammarStream
			s.Reset(vecplan.View(ragel.PercentView), nil)
			f := commitProjectorField(t, &s, 73, 121, prefix, "%", "7", "1")
			a := project(t, f, ragel.RawView, 73, 121, 121+len(raw))
			b := project(t, f, ragel.PercentView, 73, 121, 121+len(raw))
			checkSurface(t, &a, raw, 1, 1, 0)
			checkSurface(t, &b, decoded, 0, 0, 0)
			if n <= 64 || b.Has(alphaPurity) {
				wantDim(t, &b, alphaPurity, 1)
			}
		})
	}
}

func TestAlphabetControlAtScalarBoundary(t *testing.T) {
	// In each pair the byte count is unchanged. The control has no long
	// runs, punctuation, digits, or mixed case.
	const letters = "abcdefghijklmnopqrstuvwxyz"
	for _, n := range []int{23, 24, 25, 47, 48, 63, 64} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			text := strings.Repeat(letters, 3)[:n]
			f := vecplan.Payload([]byte(text))
			p := project(t, f, ragel.RawView, 1, 0, n)
			checkSurface(t, &p, text, 0, 0, 0)
			wantDim(t, &p, alphaPurity, 1)
		})
	}
}

func TestProjectionWindowStatistics(t *testing.T) {
	for _, n := range []int{3, 23, 24, 47, 48, 63, 64} {
		t.Run("uniform-"+strconv.Itoa(n), func(t *testing.T) {
			text := strings.Repeat("m", n)
			f := vecplan.Payload([]byte(text))
			p := project(t, f, ragel.RawView, 1, 0, n)
			wantDim(t, &p, entropy, 0)
			wantDim(t, &p, projector.DimEntropyJump, 0)
			wantDim(t, &p, projector.DimRepeatRunRatio, 1)
		})
	}

	t.Run("contrast-48", func(t *testing.T) {
		// The first and last 24-byte windows attain the minimum and
		// maximum possible entropy. All intermediate windows lie in this range.
		const alphabet = "abcdefghijklmnopqrstuvwx"
		text := strings.Repeat("m", 24) + alphabet
		f := vecplan.Payload([]byte(text))
		p := project(t, f, ragel.RawView, 1, 0, 48)
		wantDim(t, &p, projector.DimEntropyJump, math.Log2(24)/5)
	})
}
