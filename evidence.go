package secvec

import "github.com/yaklang/minirehs/ragel"

// DriverEvidence links a completed operator chain to a white-box driver whose
// activation decreases when the reported source bytes are replaced with spaces.
type DriverEvidence struct {
	Driver           DimExplanation `json:"driver"`
	ByteStart        int            `json:"byte_start"`
	ByteEnd          int            `json:"byte_end"`
	Chain            string         `json:"chain"`
	Track            string         `json:"track"`
	ValueWithoutSpan float32        `json:"value_without_span"`
}

type PayloadEvidence struct {
	Prediction Prediction       `json:"prediction"`
	Evidence   []DriverEvidence `json:"evidence,omitempty"`
}

// One independent, owned witness in interval coordinates. The diagnostic
// subscription never retains the action lease, a source buffer or a vector.
type operatorWitness struct {
	interval, from, to int
	chain              ragel.ChainID
	track              ragel.TrackKind
}
type sourceScope struct {
	start, end int
	fenced     bool
}

type operatorEvidence struct {
	whole  bool
	scopes [DefaultTopNFindings]sourceScope
	count  int

	spans  []operatorWitness
	source bool
	state  ragel.GrammarStatus
}

func (e *operatorEvidence) observe(a ragel.FlowActions, index, start, end, left, right int, local ragel.LocalWindow) {
	facts := a.Results()
	if !facts.Available(ragel.TrackRaw) {
		return
	}
	_, program := declaredPayload()
	for cid := ragel.ChainID(0); cid < program.ids.numAttackChains; cid++ {
		lastFrom, lastTo := -1, -1
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			from, to, ok := operatorRange(a, &facts, tr, cid)
			if ok && (from+start < left || to+start > right) && local.Selected {
				inside := local.Actions.Results()
				from, to, ok = operatorRange(local.Actions, &inside, tr, cid)
				from += local.Start
				to += local.Start
			}
			if !ok || from < 0 || to <= from || to > end-start || from+start < left || to+start > right || from == lastFrom && to == lastTo {
				continue
			}
			lastFrom, lastTo = from, to
			e.spans = append(e.spans, operatorWitness{index, start + from, start + to, cid, tr})
		}
	}
}
func operatorRange(a ragel.FlowActions, f *ragel.ActionFacts, tr ragel.TrackKind, cid ragel.ChainID) (int, int, bool) {
	if f.Chain(tr, cid).Unfenced == 0 {
		return 0, 0, false
	}
	sf, st := f.UnfencedSpan(tr, cid)
	if sf < 0 || st <= sf {
		return 0, 0, false
	}
	from, to := int(sf), int(st)
	if tr == ragel.TrackDecoded {
		pos := a.Coordinates()
		from, to = pos.Original(from, to)
	}
	return from, to, from >= 0 && to > from
}

// Source intervals carry their own coordinates and may straddle an
// arbitrary number of shortened model intervals. Membership is resolved
// only against the committed physical bounds of the ranked findings.
func (r *payloadColumn) BeginSourceIntervals(o ragel.FlowOutput) {
	e := r.report.operators
	for _, f := range r.report.out.Findings {
		lo, left := o.ActionSourceOffset(f.ByteStart)
		hi, right := o.ActionSourceOffset(f.ByteEnd)
		if !left || !right || hi <= lo || e.count >= len(e.scopes) {
			e.state |= ragel.Invalid
			return
		}
		e.scopes[e.count] = sourceScope{lo, hi, f.InCodeFence}
		e.count++
	}
}
func (r *payloadColumn) SourceIntervalContext(p ragel.Partition) (ragel.ContextFlag, bool) {
	e := r.report.operators
	for _, scope := range e.scopes[:e.count] {
		if p.Start < scope.end && p.End > scope.start {
			if scope.fenced || p.Enclosed {
				return ragel.CtxCodeFenceMask, true
			}
			return 0, true
		}
	}
	return 0, false
}
func (r *payloadColumn) ObserveSourceInterval(p ragel.Partition, a ragel.FlowActions) {
	r.report.operators.observe(a, -1, p.Start, p.End, p.Start, p.End, ragel.LocalWindow{})
}
func (r *payloadColumn) EndSourceIntervals(status ragel.GrammarStatus) {
	e := r.report.operators
	e.state = (e.state &^ ragel.Pending) | status
}

// ExplainPayloadEvidence2x is a diagnostic slow path. Offsets are half-open
// byte ranges in the original input. It reports raw and inline-decoded chain
// matches only where Ragel provides source coordinates and ablation confirms
// a decrease in a top white-box operator feature.
func ExplainPayloadEvidence2x(raw []byte, m *Model) PayloadEvidence {
	report, _ := ExplainPayloadEvidence2xChecked(raw, m)
	return report
}

// ExplainPayloadEvidence2xChecked distinguishes an incomplete explanation
// from an empty set of attributable drivers. An unavailable counterfactual
// cannot establish a reduction. Evidence already verified remains usable.
func ExplainPayloadEvidence2xChecked(raw []byte, m *Model) (PayloadEvidence, error) {
	operators := operatorEvidence{whole: len(raw) <= singleSegmentFastThreshold}
	var signal lexicalSignal
	acquired := m.acquireApplicationResidual(raw, &signal)
	req := documentRequest{findings: true, operators: &operators}
	if m.usesOrderedKeys() {
		req.ordered = &signal
	}
	doc, err := projectDocument(raw, SensitivityBalanced, req)
	if err != nil {
		return PayloadEvidence{Prediction: unavailablePrediction()}, err
	}
	v := doc.AggregatedVec
	report := PayloadEvidence{Prediction: m.predictAcquired(v[:], acquired, true, true, nil, nil)}
	drivers := make([]DimExplanation, 0, len(report.Prediction.TopDrivers))
	for _, d := range report.Prediction.TopDrivers {
		if d.Kind == InterpWhiteBox && ((d.Index >= DimPrimSQLDML && d.Index <= DimPrimPromptInj) ||
			(d.Index >= Dim2xSubSQLiUnionStack && d.Index <= Dim2xFormatProtoAnomaly) ||
			(d.Index >= Dim2xMultiPrimConfirm && d.Index <= Dim2xSubURLAuthorityRisk)) {
			drivers = append(drivers, d)
		}
	}
	if operators.state != 0 {
		return report, ErrProjectionUnavailable
	}
	if len(drivers) == 0 {
		return report, nil
	}

	program, _ := declaredPayload()
	var masked []byte
	// Ablation is a distinct counterfactual input, never an evidence scan of
	// the original. Several chains can refer to the same physical interval.
	var prior [2]int
	var without PVec2x
	inspect := func(index, left, right int) {
		for _, s := range operators.spans {
			lo, hi := s.from, s.to
			if s.interval >= 0 && s.interval != index || lo < left || hi > right || lo < 0 || hi > len(raw) || lo >= hi {
				continue
			}
			if prior != [2]int{lo, hi} {
				if masked == nil {
					masked = append([]byte(nil), raw...)
				}
				for i := lo; i < hi; i++ {
					masked[i] = ' '
				}
				without = EmbedPayload2x(masked)
				copy(masked[lo:hi], raw[lo:hi])
				prior = [2]int{lo, hi}
			}
			if !PayloadVectorAvailable(without[:]) {
				err = ErrProjectionUnavailable
				continue
			}
			track := "raw"
			if s.track == ragel.TrackDecoded {
				track = "decoded"
			}
			for _, d := range drivers {
				if without[d.Index] < v[d.Index] {
					report.Evidence = append(report.Evidence, DriverEvidence{Driver: d, ByteStart: lo, ByteEnd: hi, Chain: program.ChainName(s.chain), Track: track, ValueWithoutSpan: without[d.Index]})
				}
			}
		}
	}
	if len(raw) <= singleSegmentFastThreshold {
		inspect(0, 0, len(raw))
	} else {
		for _, f := range doc.Findings {
			inspect(f.Index, f.ByteStart, f.ByteEnd)
		}
	}
	return report, err
}
