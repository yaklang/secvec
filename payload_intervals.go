package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// payloadIntervals receives disjoint, source-complete observations. A
// provisional winner contains only detached model and evidence data. A
// later interval can never change the span or grammar of that evidence.
type payloadIntervals struct {
	document                DocumentRoles
	stream                  ragel.PartitionDelivery
	buf                     *structureBuffers
	plan                    *payloadActions
	model                   *Model
	mode                    ContentMode
	content                 func(int, ContentProfile)
	views                   func(int, ContentViews)
	structure               *payloadStructureObserver
	trace                   *familyTrace
	width, count            int
	outer, unclosed         bool
	imbalance               int
	init                    ragel.ContextFlag
	seed                    segmentSeed
	stats                   ragel.StreamStats
	coord                   coordinateFacts
	signal                  lexicalSignal
	selected, failed, ready bool
	formats                 SerializedContentFlags
	best                    PayloadDetection
	bestWeight              float32
}

func (z *payloadIntervals) reset(p *payloadActions, m *Model, mode ContentMode, content func(int, ContentProfile), views func(int, ContentViews), obs *payloadStructureObserver, tr *familyTrace, width int) {
	z.plan, z.model, z.mode, z.content, z.views, z.structure, z.trace = p, m, mode, content, views, obs, tr
	z.width, z.count, z.init = width, 0, 0
	z.document = DocumentRoles{}
	z.selected, z.failed, z.ready, z.formats = false, false, false, 0
	z.best, z.bestWeight = PayloadDetection{}, 0
	z.signal = lexicalSignal{}
}
func (z *payloadIntervals) release() {
	z.model, z.content, z.views, z.structure, z.trace = nil, nil, nil, nil, nil
	z.seed.policy = segmentPolicy{}
}
func (z *payloadIntervals) OpenPartitions(v ragel.PartitionOverview) {
	z.count, z.unclosed, z.imbalance = v.Count, v.Unclosed, v.Imbalance
	if v.HasForms && v.Forms.Width == z.width && v.Count == 1 && !v.Unclosed {
		z.document = ProjectDocumentRoles(&v.Forms)
	}
	z.outer = vecplan.OuterObject(v.Envelope, v.Mask[0]&(uint64(1)<<';') != 0)
}
func (z *payloadIntervals) BeginInterval(i int, part ragel.Partition) ragel.ContextFlag {
	if !part.Enclosed && part.Kind != ragel.PartRun && part.Kind != ragel.PartBlock {
		z.init = 0
	}
	return z.init
}
func (z *payloadIntervals) ObservePartition(ev ragel.IntervalDelivery) ragel.WindowRequest {
	a, st, p := ev.Parent, &z.stats, z.plan
	z.ready = false
	if !a.CopyStatistics(st) {
		z.failed = true
		return ragel.WindowRequest{}
	}
	act := a.Results()
	sp := partSpan(ev.Span)
	in := p.inputs(st, act)
	sum, _ := in.summarize(sp, z.init, z.outer, a.Coordinates())
	z.init = a.FinalContext()
	z.formats |= sum.serializedContent
	d := segmentPolicy{sp: sp, whole: z.width, focus: true, unclosed: z.unclosed, imbalance: z.imbalance, outer: z.outer, profile: SensitivityBalanced}
	if z.structure != nil && z.structure.facts != nil {
		z.coord = coordinateFacts{}
		d.retain = &z.coord
	}
	win, ok := p.prepareMeasured(&z.seed, a, d, sum, st, act)
	z.ready = ok
	if !ok {
		z.failed = true
	}
	return win
}
func (z *payloadIntervals) CommitPartition(ev ragel.IntervalDelivery, local ragel.LocalWindow) {
	if !z.ready {
		return
	}
	a := ev.Parent
	v, missing := z.plan.finishInterval(&z.seed, a, local)
	if missing != 0 {
		z.failed = true
		return
	}
	var sig *lexicalSignal
	if z.model.lexical != nil {
		sig = &z.signal
		if z.model.usesOrderedKeys() {
			n, ok := ev.CopyKeys(sig.keys.Index[:])
			if !ok {
				z.failed = true
				return
			}
			sig.keys.Count = n
		}
	}
	var choice familyTrace
	var tr *familyTrace
	if z.trace != nil {
		tr = &choice
	}
	pred := z.model.predictAcquired(v[:], sig, false, true, nil, tr)
	if tr != nil {
		tr.observeSignals(&v, -1, "")
	}
	current, weight := z.intervalDecision(ev, pred, &v)
	if !z.selected || weight > z.bestWeight {
		z.best, z.bestWeight, z.selected = current, weight, true
		if tr != nil {
			*z.trace = choice
		}
	}
	z.emitSupplement(ev, &v)
}
func (z *payloadIntervals) emitSupplement(ev ragel.IntervalDelivery, v *PVec2x) {
	i, a := ev.Index, ev.Parent
	if z.content != nil || z.views != nil {
		var co ContentObservation
		if co.Capture(a, summaryDecodeBytes) {
			co.mode = z.mode
			views := co.Views()
			if z.content != nil {
				z.content(ev.Span.Start, views.Raw)
			} else {
				z.views(ev.Span.Start, views)
			}
		}
	}
	x := z.structure
	if x == nil {
		return
	}
	start, n := ev.Span.Start, ev.Span.End-ev.Span.Start
	f := StructureFacts{viewInputs: x.wholeFacts, grid: x.options.Footprint}
	a.ReadSyntax(&f.syntax)
	if x.whole != nil || x.interpretations != nil || x.facts != nil {
		a.ReadInterpretations(&f.readings, false)
	}
	switch {
	case x.whole != nil:
		if z.count == 1 {
			x.whole.observe(&f.readings, v, z.buf.inputs())
		}
	case x.interpretations != nil:
		visitInterpretations(z.buf.viewStorage(), &f.readings, x.options.Field, false, func(ip Interpretation, grams *ragel.FieldGrams) {
			x.interpretations(PayloadInterpretation{Offset: start, Length: n, Lexical: *v, Interpretation: ip}, grams)
		})
	case x.facts != nil:
		f.lexical = &z.coord
		x.facts(start, n, f)
	default:
		s := PayloadStructure{Offset: start, Length: n, Lexical: *v}
		f.projectWith(&z.buf.input, &s.Structure)
		if x.rank != nil {
			x.rank.Observe(i, &s)
			x.rank.Retain(z.best.Evidence.Index, -1)
		} else if x.visit != nil {
			x.visit(s)
		}
	}
}
