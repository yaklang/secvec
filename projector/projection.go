// Package projector turns committed observations into SecVec coordinates.
// It owns neither input storage nor parsers. The mask is independent of the
// numerical value: a measured zero is distinct from a missing observation.
package projector

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Projection is safe to retain across field boundaries, even if the parser
// reuses all of its workspace. RawStart and RawEnd describe the wire envelope.
type Projection struct {
	Vector           [128]float32
	RawStart, RawEnd int
	Role             ragel.Role
	View             ragel.GrammarView
	Status           ragel.GrammarStatus
	Missing          Requirement
	known            [2]uint64
	complete         bool
}

// Has reports whether the requested coordinate has been measured.
func (p *Projection) Has(i int) bool {
	return uint(i) < uint(len(p.Vector)) && p.known[i>>6]&(1<<(i&63)) != 0
}

// Complete reports whether a full standalone field vector is available.
// Message and transport dimensions still require separate context.
func (p *Projection) Complete() bool { return p.complete && p.Status == 0 }

func (p *Projection) set(i int, x float32) {
	p.Vector[i] = x
	p.known[i>>6] |= 1 << (i & 63)
}

// Project selects precisely one spelling. The boolean denotes available
// evidence, not a complete model input. A syntax error need not invalidate
// independent statistics, but a failed decoder cannot supply its output.
func Project(f ragel.FieldFacts, view ragel.GrammarView) (Projection, bool) {
	var p Projection
	ok := p.project(&f, f.Role, view)
	return p, ok
}

// Into reuses caller-owned output without taking ownership of f.
func Into(f *ragel.FieldFacts, view ragel.GrammarView, p *Projection) bool {
	var role ragel.Role
	if f != nil {
		role = f.Role
	}
	return IntoBound(f, role, view, p)
}

// IntoBound projects a borrowed field with its bound role. The original
// production and its role remain immutable for all other subscribers.
func IntoBound(f *ragel.FieldFacts, role ragel.Role, view ragel.GrammarView, p *Projection) bool {
	if p == nil {
		return false
	}
	*p = Projection{}
	return p.project(f, role, view)
}

func (p *Projection) project(f *ragel.FieldFacts, role ragel.Role, view ragel.GrammarView) bool {
	if f == nil || role == 0 || f.RawStart < 0 || f.RawEnd < f.RawStart || view > ragel.JSONView {
		return false
	}
	v := &f.Raw
	if view != ragel.RawView {
		v = &f.Derived
	}
	if v.View != view || v.Transform != 0 || v.Bytes < 0 || v.Status&(ragel.Pending|ragel.Partial) != 0 ||
		// A bounded expression may be incomplete after the entire spelling
		// was measured. A truncated spelling is never a complete observation.
		v.Status&ragel.Truncated != 0 && v.Expr.Status&ragel.Truncated == 0 {
		return false
	}
	p.RawStart, p.RawEnd, p.Role, p.View, p.Status = f.RawStart, f.RawEnd, role, view, v.Status
	n := v.Bytes
	if n == 0 || !v.Surface.Committed && !v.HasTerminal {
		return false
	}
	if v.HasTerminal && v.Terminal.Rollup.Complete && v.Terminal.Rollup.Width == n {
		t := &v.Terminal
		// The projection can establish all coordinates even when the
		// conservative screening gate requires further processing. This
		// proof must not suppress any independently required observation.
		word := committedWord(v)
		if k, ok := classifyWidth(n, t.Forms, word); ok && !t.StatisticsOnly && v.Status == 0 {
			if writeScalar(&p.Vector, &t.Rollup, k, t.Forms&fieldplan.ScalarBoolean != 0, false) {
				p.finalize()
				return true
			}
		}
		p.rollup(t.Rollup)
		if t.Rollup.Partitioned && v.Surface.UTF8Checked {
			p.shapes(v)
		}
	}
	if r := &v.Terminal.Rollup; v.HasTerminal && r.Width == n && !r.Complete && r.EntropyKnown {
		p.set(DimShannonEntropy, Ratio(r.Entropy/8))
	}
	p.set(DimPayloadLenLog, Length(n))
	if s := &v.Surface; s.Committed {
		p.set(DimSymbolDensity, Ratio(float64(s.Count)/float64(n)))
		p.set(DimSymbolRichness, Ratio(float64(s.Distinct)/float64(min(n, 20))))
		p.set(DimBracketNesting, Clamp(.14*float64(min(s.Depth, 4))+.28*float64(s.Imbalance)))
		q := float64(s.Quotes) / float64(max(n, 8)) * 2.4
		if !s.Unclosed {
			p.set(DimQuoteImbalance, Clamp(min(.42, q)))
		} else if s.Quotes != 1 || s.Totals[0] < 2 {
			p.set(DimQuoteImbalance, Clamp(q+.58))
		}
	}
	return true
}

func (p *Projection) rollup(r ragel.Rollup) {
	n := r.Width
	p.set(DimShannonEntropy, Ratio(r.Entropy/8))
	p.set(DimEntropyJump, Ratio(r.Spread/5))
	if n > 1 {
		WriteSpectrum(r.Channels, n-1, n-1, p.Vector[TransitionDimStart:SketchDimStart])
	}
	FinishSketch((*[SketchDimCount]float32)(p.Vector[SketchDimStart:SketchDimStart+SketchDimCount]), r.Sketch, n)
	p.known[0] |= (1<<(TransitionDimCount+SketchDimCount) - 1) << TransitionDimStart
	pair := byte(r.Counts >> (fieldplan.LaneAlphaPairs * 8))
	flip := byte(r.Counts >> (fieldplan.LaneFlips * 8))
	p.set(DimCaseFlipRate, Ratio(float64(flip)/float64(max(1, pair))*1.6))
	var repeat, switches float64
	if n > 2 {
		repeat = math.Max(float64(r.Adjacent)/float64(n-1), .75*float64(r.Lag3+r.Lag2Only)/float64(n-1))
		switches = float64(byte(r.Counts>>(fieldplan.LaneSwitches*8))) / float64(n-1) * 1.4
	}
	p.set(DimRepeatRunRatio, Ratio(repeat))
	p.set(DimTokenSwitchRate, Ratio(switches))
}

func committedWord(v *ragel.ViewFacts) ragel.FlowWord {
	t := &v.Terminal
	word := t.Word
	if word.Hits != 0 && word.Whole && t.Forms&fieldplan.TextWord != 0 && v.Words == 0 && v.Classes == 0 && v.Islands == 0 {
		word.Hits = fieldplan.RelevantHits(word.Hits, v.Bytes)
	}
	return word
}

// TextTerminal reports whether the bound text plan supplies the entire
// scalar projection. Only whole all-letter words can discharge a prefix
// through its compiled minimum width. Independent products still need
// their own subscriptions.
func TextTerminal(v *ragel.ViewFacts) bool {
	if v == nil || v.Status != 0 || v.Transform != 0 || !v.HasTerminal {
		return false
	}
	t := &v.Terminal
	if t.StatisticsOnly || !t.Rollup.Complete || t.Rollup.Width != v.Bytes {
		return false
	}
	_, ok := classifyWidth(v.Bytes, t.Forms, committedWord(v))
	return ok
}
