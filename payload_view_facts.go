package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// PayloadViewSelection describes the inputs admitted to view ranking.
// Limited describes incomplete alternatives, including identity (bit 0).
// Grid controls the last 32 coordinates of each interpretation.
type PayloadViewSelection struct {
	Candidates, Terminal, Limited ragel.FieldSet
	Grid                          bool
}

// PayloadViewWorkspace is reusable storage for projecting detached facts.
// It has no parser. Use a separate workspace in each concurrent reader.
type PayloadViewWorkspace struct{ inputs interpretationInputs }

// VisitViewVectors emits the 856 coordinates a view ranker would consume,
// in encoding order. A subscribed input with no candidates returns true
// without a callback. Missing facts return false. A limited set or a set
// without terminals cannot be ranked, even if some candidates are valid.
func (f *StructureFacts) VisitViewVectors(ws *PayloadViewWorkspace, visit func(ragel.FieldEncoding, PayloadViewVector)) (PayloadViewSelection, bool) {
	if f == nil || !f.viewInputs || ws == nil || visit == nil {
		return PayloadViewSelection{}, false
	}
	wire, ok := f.Lexical()
	if !ok {
		return PayloadViewSelection{}, false
	}
	var views payloadReadings
	ws.inputs.load(&views, &f.readings)
	var q PayloadViewRanking
	views.projectViewInputs(&wire, nil, &q, visit)
	return PayloadViewSelection{Candidates: q.Candidates, Terminal: q.Terminal, Limited: q.Limited, Grid: f.grid}, true
}

// DetectPayloadViewFacts visits the rank input for a single, independently
// framed payload. Use a ranker's UsesGrid setting for the corresponding
// feature layout. As in DetectPayloadViewResult, oversized or multi-segment
// documents have no whole-value input. The underlying detector still runs.
// Capture in StructureObservation before returning to retain the delivery.
func (m *Model) DetectPayloadViewFacts(raw []byte, grid bool, visit func(StructureFacts)) (PayloadDetection, error) {
	if m == nil || m.effectiveDim() != DimPVec2x || visit == nil {
		return PayloadDetection{Review: true, Incomplete: true}, errors.New("secvec: a 128d model and view observer are required")
	}
	return m.detectPayload(raw, ContentOff, nil, nil, &payloadStructureObserver{
		options:    rankInterpretationOptions(grid),
		wholeFacts: true,
		facts:      func(_, _ int, f StructureFacts) { visit(f) },
	})
}
