package secvec

import (
	"errors"
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// The embedding API has one consumer. Do not subscribe it to argument
// evidence, message ledgers or wide positional grams for the 64/128 prefix.
type payloadColumnsPlan struct {
	actions                                    *payloadActions
	prefix, wide, explain, score, explainScore *ragel.FlowPlan
}

var payloadPlans = sync.OnceValues(func() (*payloadColumnsPlan, error) {
	a, err := standaloneActions()
	if err != nil {
		return nil, err
	}
	public, err := a.plan.WithSplitAtMinimum(false)
	if err != nil {
		return nil, err
	}
	column := vecplan.TextBinding()
	column.Part, column.Role, column.Actions = ragel.FlowContent, flowScalar, public
	spec := ragel.FlowSchema{Sources: []ragel.FlowSource{plans.PayloadSource()}, Bindings: []ragel.FlowBinding{column}, MaxFields: 1}
	q := &payloadColumnsPlan{actions: a}
	if q.prefix, err = ragel.CompileFlow(spec); err != nil {
		return nil, err
	}
	spec.Bindings[0].GramStride = vecplan.LexicalKeyPlan()
	if q.score, err = ragel.CompileFlow(spec); err != nil {
		return nil, err
	}
	explain, err := vecplan.OperatorIntervals(public)
	if err != nil {
		return nil, err
	}
	spec.Bindings[0].Actions = explain
	if q.explainScore, err = ragel.CompileFlow(spec); err != nil {
		return nil, err
	}
	spec.Bindings[0].GramStride = nil
	if q.explain, err = ragel.CompileFlow(spec); err != nil {
		return nil, err
	}
	spec.Bindings[0].Actions = public
	spec.Bindings[0].GramSample = vecplan.PayloadGrams()
	if q.wide, err = ragel.CompileFlow(spec); err != nil {
		return nil, err
	}
	return q, nil
})

// One exclusive cursor per caller. No input slice survives a submission.
type payloadColumn struct {
	fold       payloadFold
	report     documentProjection
	cursor     ragel.FlowCursor
	actions    *payloadActions
	profile    SensitivityProfile
	committed  bool
	ordered    bool
	signal     lexicalSignal
	projection projector.Projection
	wide       projector.Wide
}

var payloadColumns = sync.Pool{New: func() any { return new(payloadColumn) }}

// ErrProjectionUnavailable means a required observation could not commit.
var ErrProjectionUnavailable = errors.New("secvec: incomplete payload observations")

func (r *payloadColumn) ColumnFold() ragel.ActionFold {
	var detail *documentProjection
	if r.report.limit != 0 {
		detail = &r.report
	}
	return r.fold.bind(r.actions, r.profile, detail, nil)
}

// The short diagnostic spelling historically has one EOF and one
// fence context, even if the document ranker has several intervals.
func (r *payloadColumn) ObserveWholeActions() bool {
	return r.report.operators != nil && r.report.operators.whole
}
func (r *payloadColumn) CommitField(o ragel.FlowOutput) {
	a, ok := o.Actions()
	if !ok || o.Identity().Part != ragel.FlowContent {
		return
	}
	spelling := o.ActionSpelling()
	var detail *documentProjection
	if r.report.limit != 0 {
		detail = &r.report
	}
	row := r.fold.main
	if detail != nil && row.Complete() {
		if detail.selected != nil {
			*detail.selected = PVec2x(row.Vector)
		}
		if e := detail.operators; e != nil && e.whole {
			n := spelling.Width
			e.observe(a, 0, 0, n, 0, n, ragel.LocalWindow{})
		}
		detail.mapEvidence(o, spelling)
	}
	// The model session exposes the selected syntax window. Public document
	// embeddings retain the source histogram also used by AnalyzeDocument.
	if row.Complete() && spelling.SourceMeasured {
		row.Vector[DimPayloadLenLog], row.Vector[DimShannonEntropy] = projector.SourceDistribution(ragel.RunResult{Width: spelling.SourceWidth, Entropy: spelling.SourceEntropy})
	}
	if r.ordered {
		n, status, present := o.OrderedKeys(r.signal.keys.Index[:])
		if !present || status != 0 {
			return
		}
		r.signal.keys.Count = n
	}
	r.projection = row
	if sample, _, present := o.IndexedGrams(); present {
		r.wide = projector.NormalizeWide(sample)
	}
	r.committed = true
}

func (r *payloadColumn) project(data []byte, profile SensitivityProfile, wide bool) (PVec2x, error) {
	r.projection, r.wide, r.committed = projector.Projection{}, projector.Wide{}, false
	if len(data) == 0 {
		return PVec2x{}, nil
	}
	p, err := payloadPlans()
	if err != nil {
		return PVec2x{}, err
	}
	plan := p.prefix
	if r.ordered {
		plan = p.score
		if r.report.operators != nil {
			plan = p.explainScore
		}
	} else if r.report.operators != nil {
		plan = p.explain
	} else if wide {
		plan = p.wide
	}
	r.actions, r.profile = p.actions, profile
	if err = r.cursor.Reset(plan, plans.FlowPayload, 0, r); err != nil {
		return PVec2x{}, err
	}
	if r.ordered || len(data) > vecplan.DocumentViewLimit {
		if err = r.cursor.ExpectSingleField(len(data)); err != nil {
			return PVec2x{}, err
		}
	}
	n, err := r.cursor.Feed(data, true)
	if err != nil {
		return PVec2x{}, err
	}
	if n != len(data) || !r.cursor.Done() || !r.committed || !r.projection.Complete() || wide && !r.wide.Available {
		return PVec2x{}, ErrProjectionUnavailable
	}
	return PVec2x(r.projection.Vector), nil
}

// EmbedPayloadInto writes a complete 64, 128 or 256 coordinate payload
// embedding. It leaves dst unchanged on error, including a budget overrun.
// Empty input has a valid zero embedding. A wider row has the same prefix.
func EmbedPayloadInto(dst []float32, data []byte, profile SensitivityProfile) error {
	if !ValidInputDim(len(dst)) {
		return errPayloadDimension
	}
	r := payloadColumns.Get().(*payloadColumn)
	err := r.write(dst, data, profile)
	payloadColumns.Put(r)
	return err
}

var errPayloadDimension = errors.New("secvec: payload destination must have 64, 128 or 256 coordinates")

func (r *payloadColumn) write(dst []float32, data []byte, profile SensitivityProfile) error {
	v, err := r.project(data, profile, len(dst) == DimPVec4x)
	if err != nil {
		return err
	}
	copy(dst, v[:])
	if len(dst) == DimPVec4x {
		clear(dst[DimPVec2x:Dim4xWideSketchStart])
		copy(dst[Dim4xWideSketchStart:], r.wide.Vector[:])
	}
	return nil
}

// Array-returning APIs predate explicit status. A failed row is marked
// outside the source domain. No valid row can have negative log length.
// Never publish measured coordinates mixed with guessed values.
func markUnavailable(dst []float32) {
	for i := range dst {
		dst[i] = -1
	}
}

// PayloadVectorAvailable distinguishes a failed legacy embedding from a
// successful embedding of the empty string, even after prefix conversion.
// Use EmbedPayloadInto for an explicit error and transactional writes.
func PayloadVectorAvailable(row []float32) bool {
	return ValidInputDim(len(row)) && !unavailablePayload(row)
}

func unavailablePayload(row []float32) bool {
	if len(row) < DimPVec || row[DimPayloadLenLog] != -1 {
		return false
	}
	for _, v := range row[:DimPVec] {
		if v != -1 {
			return false
		}
	}
	return true
}

func payloadVector(data []byte, profile SensitivityProfile) (v PVec2x) {
	if EmbedPayloadInto(v[:], data, profile) != nil {
		markUnavailable(v[:])
	}
	return
}
func payloadPrefix(data []byte, profile SensitivityProfile) (v PVec) {
	if EmbedPayloadInto(v[:], data, profile) != nil {
		markUnavailable(v[:])
	}
	return
}
func payloadWide(data []byte) (v PVec4x) {
	if EmbedPayloadInto(v[:], data, SensitivityBalanced) != nil {
		markUnavailable(v[:])
	}
	return
}

func projectRows[V PVec | PVec2x](inputs [][]byte, profile SensitivityProfile, out []V, selectVector func(PVec2x) V) []V {
	if cap(out) < len(inputs) {
		out = make([]V, len(inputs))
	} else {
		out = out[:len(inputs)]
	}
	if len(inputs) == 0 {
		return out
	}
	r := payloadColumns.Get().(*payloadColumn)
	for i, data := range inputs {
		row, err := r.project(data, profile, false)
		if err != nil {
			markUnavailable(row[:])
		}
		out[i] = selectVector(row)
	}
	payloadColumns.Put(r)
	return out
}
