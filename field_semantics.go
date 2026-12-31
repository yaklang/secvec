package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Keep structural labels separate from the learned classifier rows.
var structuralLabels = [...]string{ClassHPP, ClassJSONParser, ClassHTTPSmuggling, ClassFileUpload, ClassOpenRedirect, ClassCRLF, ClassProtoPollution, ClassDeserialization}

func (a fieldIsland) family() string {
	if int(a.label) > len(islandWeights) {
		return structuralLabels[int(a.label)-len(islandWeights)-1]
	}
	if a.label == 0 {
		return ""
	}
	return islandWeights[a.label-1].Label
}

func islandRecord(d islandDecision) fieldIsland {
	for i, family := range structuralLabels {
		if d.family == family {
			return fieldIsland{start: d.start, end: d.end, label: uint8(len(islandWeights) + 1 + i), decoded: d.decoded, wire: d.wire, contextual: true, visual: d.visual, percentLiteral: d.percentLiteral}
		}
	}
	for i := range islandWeights {
		if islandWeights[i].Label == d.family {
			return fieldIsland{start: d.start, end: d.end, label: uint8(i + 1), decoded: d.decoded, wire: d.wire, contextual: d.contextual, percentLiteral: d.percentLiteral}
		}
	}
	return fieldIsland{}
}

var compiledColumns = sync.OnceValues(func() (*morpheme.ColumnPlan, error) {
	return morpheme.CompileColumns(plans.ExpressionColumns(), morpheme.DefaultBudget())
})

// ColumnSemantics is a detached result. Width counts effective symbols before
// sampling. RawStart and RawEnd are relative to this physical field.
// A reading that cannot be mapped never supplies actionable coordinates.
type ColumnSemantics struct {
	Delivery          ragel.SymbolDelivery
	Status            morpheme.AnalysisStatus
	Alternative       bool
	witness           fieldIsland
	score             float32
	structural, typed bool
}

// readColumnSyntax consumes only completed reductions and their position
// map. No event subscription can be started by a projection.
func readColumnSyntax(out ragel.FlowOutput) (s ColumnSemantics) {
	p, e := compiledColumns()
	if e != nil {
		s.Delivery.Status = ragel.Invalid
		return s
	}
	main, other, delivery := p.Read(out)
	s.Delivery = delivery
	if main == nil {
		return s
	}
	facts, _ := out.FactsPtr()
	if facts == nil {
		return s
	}
	var trace *familyTrace
	for i, v := range [2]morpheme.Reading{main, other} {
		if v == nil {
			continue
		}
		status := v.ReadStatus()
		s.Status |= status
		if status.IsIncomplete() || status&morpheme.StatusInvalidEncoding != 0 {
			continue
		}
		d := trace.islandDecisionFor(v)
		if !d.recover || d.end <= d.start {
			continue
		}
		start, end, ok := out.SymbolSpan(int(d.start), int(d.end))
		if !ok || start < facts.RawStart || end > facts.RawEnd || uint64(end-facts.RawStart) > uint64(^uint32(0)) {
			s.Delivery.Status |= ragel.Invalid
			continue
		}
		s.Alternative = i != 0
		d.start, d.end = uint32(start-facts.RawStart), uint32(end-facts.RawStart)
		d.decoded = d.decoded || i != 0 || delivery.View != ragel.RawView
		s.witness = islandRecord(d)
		s.score, s.structural, s.typed = d.strength, d.structural, d.typedSource
		break
	}
	return s
}

// Assessment names the structural label after detachment. The stored
// field contains a closed label code and fixed-size evidence only.
func (s ColumnSemantics) Assessment() IslandAssessment {
	a := s.witness
	return IslandAssessment{RawStart: a.start, RawEnd: a.end, Family: a.family(), Score: s.score, Available: a.label != 0,
		Recovered: a.label != 0, Decoded: a.decoded, Contextual: a.contextual, Structural: s.structural,
		PercentLiteral: a.percentLiteral, TypedSource: s.typed, Visual: a.visual, Status: s.Status}
}
