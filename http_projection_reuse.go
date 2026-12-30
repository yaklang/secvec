//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// The scanner alone establishes identity. These entries retain neither
// raw keys nor scratch lanes. A private syntax plan has no shared source.
// Each assignment keeps its own role, decoded offsets, context and rank.
type sharedProjection struct {
	source            ragel.RegionSource
	prefix            PVec2x
	width             int
	normalized, merge bool
	businessVeto      uint8
}

// A repeated field borrows its own current summary. The cache holds only
// the numerical prefix and the selection of the outstanding coordinates.
// It must not extend the lifetime of the first field's reduction handle.
func (s *sharedProjection) save(v *PVec2x, p *pendingSpectrum) {
	s.prefix = *v
	s.width, s.normalized, s.merge = p.n, p.normalized, p.merge
}

type projectionTable struct {
	slots    [ragel.MaxArenaRegions]sharedProjection
	reused   int
	slotMask uint64
	active   bool
}

func (p *projectionTable) end() {
	clear(p.slots[:])
	p.active = false
}

func canShareProjection(m *httpFieldMeta, loc ParamLocation, valueWidth, limit int, v ragel.ViewProfile) bool {
	return (HTTPValueSharing{
		Width: valueWidth, Limit: limit, Semantic: m.semanticValue(), Quoted: m.quotedRecord, Argument: m.argument != 0, Filename: m.filename,
		EligibleRole: loc == LocQuery || loc == LocBody && (m.container == httpJSON || m.container == httpForm),
	}).Accepts(v)
}

// HTTPValueSharing describes one candidate for sharing an already
// committed value. Identity remains the responsibility of the field plan.
type HTTPValueSharing struct {
	Width, Limit                                       int
	Semantic, Quoted, Argument, Filename, EligibleRole bool
}

// Accepts checks the profile without revisiting the source spelling.
func (f HTTPValueSharing) Accepts(v ragel.ViewProfile) bool {
	return v.Width >= 8 && v.Width <= 64 && v.Width <= f.Limit && f.Width == v.Width && !maskHas(&v.Mask, '+') &&
		f.Semantic && !f.Quoted && !f.Argument && !f.Filename && f.EligibleRole
}

func (p *projectionTable) selectSource(o ragel.RegionOutput, m *httpFieldMeta, loc ParamLocation, n, limit int) (*sharedProjection, bool) {
	if p == nil || !p.active {
		return nil, false
	}
	source := o.Meta().Source
	slot := source.Slot()
	if slot <= 0 || slot > len(p.slots) {
		return nil, false
	}
	v, ok := o.Facts().Profile(ragel.TrackRaw)
	if !ok || !canShareProjection(m, loc, n, limit, v) {
		return nil, false
	}
	e := &p.slots[slot-1]
	if e.source != source {
		e.source = source
		return e, false
	}
	p.reused++
	p.slotMask |= 1 << uint(slot-1)
	return e, true
}

type fieldProjectionDemand struct {
	step                         fielddecision.FieldStep
	shape                        uint8
	fit                          float32
	shared                       *sharedProjection
	header                       *headerProbe
	memo                         int
	hit                          bool
	selected, started, projected bool
	choice                       projectionChoice
}

func (w *HTTPRegionWorkspace) projectRegionRank(i int, out ragel.RegionOutput, st *ragel.StreamStats, keep bool, late *pendingSpectrum, allowRefocus, resumeDraft bool) (ragel.RegionOutput, *ragel.StreamStats) {
	return w.projectRegionRankWith(i, out, st, out.Actions(), keep, late, allowRefocus, resumeDraft)
}

func (w *HTTPRegionWorkspace) projectRegionRankWith(i int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, keep bool, late *pendingSpectrum, allowRefocus, resumeDraft bool) (ragel.RegionOutput, *ragel.StreamStats) {
	if ragel.WorkEnabled && w.work != nil {
		w.work.add("rank-request", w.frame.batch.slots[i].loc, out.Width())
	}
	e, r := w.engine, &w.rankOutput
	plan := e.valuePlan()
	n := out.Width()
	if !(resumeDraft && !allowRefocus) {
		if !allowRefocus && !w.refocus && w.audit.contentMin() == 0 && !featureplan.Eager {
			fx := w.fieldEffectsOutput(i, out)
			choice := resolveMorphology(st, fx, n, w.decodeLimit(), acts)
			settled := choice != 0
			if settled && !choice.complete() {
				var narr ragel.NarrowingFacts
				if choice&needNarrowing != 0 {
					narr = out.Facts().Narrowing()
				}
				var avail bool
				settled, avail = w.corroborateMorphologyOutput(i, out, acts, narr, plan.flags, plan.regs, plan.subs,
					choice&projectWordOnly != 0, choice&needRawDocument != 0, choice&needDerivedDocument != 0,
					choice&needNarrowing != 0, choice&needRawClassical != 0, choice&needDerivedClassical != 0)
				settled = settled && avail
			}
			if settled {
				out.Ensure(ragel.EnsureSpectrumReq())
				r.witness = segmentWitness{ready: true, decodedReady: true, morphologyOnly: true}
				r.summary = segmentSummary{}
				r.prepare(choice, st, fx, rankedEntropy(out, st), late)
				return out, st
			}
		}
		out.Ensure(ragel.EnsureSpectrumReq())
		in := rankInput{w: w, index: i, out: out, stats: st, acts: acts, terms: out.Literals(ragel.TrackRaw), keep: keep}
		plan.open(r, &in, n, false)
		if n == 0 {
			r.seal()
			return out, st
		}
		var ans documentAnswers
		if !r.draft.context.empty() {
			ans = resolveDocumentAnswers(in.acts, plan.flags, plan.ids, r.draft.context, st.HasDecoded)
		}
		plan.bind(r, &in, &w.embed.operators, ans)
		if allowRefocus && r.draft.frame.allowsFocus() {
			if subOut, ok := out.RefocusedOutput(); ok {
				if subSt := subOut.BorrowStats(); subSt != nil {
					subOut.Ensure(ragel.EnsureSpectrumReq())
					if late != nil {
						late.deferred = subOut.Facts().DeferredSketch()
					}
					w.resetPostC99Cache(i)
					w.refocused++
					out, st = subOut, subSt
					r.draft.frame.width = subOut.Width()
					in = rankInput{w: w, index: i, out: out, stats: st, acts: out.Actions(), terms: out.Literals(ragel.TrackRaw), keep: keep}
				}
			}
		}
		plan.emit(r, &in, rankedEntropy(out, st), late)
		if r.draft.phase == rankClosedWitness {
			r.seal()
		} else if r.draft.phase == rankWitness {
			r.draft.frame.consumeWitness(&r.witness, &r.value, &r.summary, st)
			plan.afterWitness(r, &in, late)
		}
		if r.draft.phase == rankDocument {
			doc := resolveRankDocumentScores(in.out, in.acts, plan.regs, plan.subs, r.draft.frame.decoded, st.Freq[0] == 0, r.draft.frame.width, st.NormLen, r.view.urlEncBytes, r.draft.frame.mayUseConfig(plan.ids, &r.value), r.draft.frame.act.cleanSystemd)
			plan.close(r, &in, doc, late)
		}
		return out, st
	}
	in := rankInput{w: w, index: i, out: out, stats: st, acts: acts, terms: out.Literals(ragel.TrackRaw), keep: keep}
	if r.draft.phase == rankClosedWitness {
		r.seal()
	} else if r.draft.phase == rankWitness {
		r.draft.frame.consumeWitness(&r.witness, &r.value, &r.summary, st)
		plan.afterWitness(r, &in, late)
	}
	if r.draft.phase == rankDocument {
		doc := resolveRankDocumentScores(in.out, in.acts, plan.regs, plan.subs, r.draft.frame.decoded, st.Freq[0] == 0, r.draft.frame.width, st.NormLen, r.view.urlEncBytes, r.draft.frame.mayUseConfig(plan.ids, &r.value), r.draft.frame.act.cleanSystemd)
		plan.close(r, &in, doc, late)
	}
	return out, st
}

// receiveField is the ordered, synchronous fact-only receiver for every
// non-cached field delivered by RegionScanner.BeginOutputs / BeginOptionsOutputs.
func (w *HTTPRegionWorkspace) receiveField(out ragel.RegionOutput) {
	i := out.Index()
	if ragel.WorkEnabled && w.work != nil {
		w.work.path(i, "field-received")
	}
	m := &w.views.fields[i]
	w.resetPostC99Cache(i)
	w.batchStart = i + 1
	if out.Meta().Role != 0 {
		if w.resolveCookie(out) == ragel.RegionResolved {
			return
		}
		if r := &w.cookieOutput; r.ready {
			r.ready = false
			if r.index == i && r.role == cookieOutputRole(m) {
				w.postCache.effects = r.effects
				w.postCache.cookie = r.step
				w.fieldViews(m).records = &r.records
			}
		}
	}
	if m.copies != 0 {
		w.beginRun(i, m)
	}
	d := fieldProjectionDemand{memo: -1, header: w.headers.consume(i)}
	if reuseNeutralValues {
		d.memo, _ = w.neutral.consume(i)
	}
	if reuseHTTPValues && w.sharedPrefixes != nil {
		f := &w.frame.batch.slots[i]
		d.shared, d.hit = w.sharedPrefixes.selectSource(out, m, f.loc, len(f.value), w.decodeLimit())
	}
	w.receipt.bind(out, w.execution != nil)
	if w.structure != nil || w.semantic != nil {
		w.bindSyntax(out)
	}
	w.registerField(i)
	// A Cookie grammar already binds the name. Other parameter
	// grammars publish the key role once before choosing consumers.
	if w.context.screen && !m.identifier {
		f := &w.frame.batch.slots[i]
		if f.loc == LocHeader && f.name == "referer" && w.context.active && !isProxyTrustHeaderName(f.name) && m.referencePage() {
			w.context.page = true
		}
		if m.nameBinding == 0 && m.component == httpValueOnly && (f.loc == LocBody || f.loc == LocQuery || f.loc == LocCookie) {
			m.binding(f.name)
		}
	}
	if reuseHTTPValues && d.hit {
		if ragel.WorkEnabled && w.work != nil {
			w.work.add("projection-reuse", w.frame.batch.slots[i].loc, out.Width())
		}
		w.embed.keepTypeEvidence = false
		w.embed.witness.ready = false
		m.businessVeto = d.shared.businessVeto
		var borrowed *pendingSpectrum
		if w.delaySpectrum && d.shared.width != 0 {
			borrowed = &pendingSpectrum{n: d.shared.width, normalized: d.shared.normalized, merge: d.shared.merge, deferred: out.Facts().DeferredSketch()}
		}
		st := out.BorrowStats()
		w.observeRunOutput(i, m.copies, out, st, &d.shared.prefix, borrowed)
		m.copies = 0
		return
	}
	if w.sparseActive && d.shared == nil && d.memo < 0 && i >= w.rankUntil {
		d.step = w.admitRegion(out)
		if d.step.Stage == fielddecision.FieldSettled {
			w.skipZeroSignalIdentifier(i, out.Width())
			return
		}
		if d.step.Stage == fielddecision.FieldInspect && m.copies == 0 {
			loc := w.frame.batch.slots[i].loc
			ok := m.headerRef != 0 && w.admitReference(out, &d) ||
				(loc == LocQuery || loc == LocBody) && w.admitWord(out, &d)
			if ok && d.header == nil && w.structure == nil && w.semantic == nil && !w.needsSparseProjection(i) {
				w.commitSparseOutput(out, d.shape, d.fit)
				return
			}
		}
	}
	e := w.engine
	plan := e.valuePlan()
	st := out.BorrowStats()
	acts := out.Actions()
	populatedMeta := false
	if d.step.Stage == fielddecision.FieldInspect && d.shape == 0 && !d.hit {
		w.populatePostScanRoleMeta(i, out)
		populatedMeta = true
		if m.copies == 0 {
			if shape, fit, ok := w.admitSparseLayoutOutput(i, out, st, acts, d.step); ok {
				w.commitSparsePrefixOutput(i, out, st, d.header, shape, fit)
				return
			}
		} else if w.admitSharedLayoutOutput(i, m.copies, out, st, acts, d.step) {
			m.copies = 0
			return
		}
	}
	if w.rankObservedWith(out, st, acts, &d, plan, &w.embed.operators) {
		return
	}
	if d.shape != 0 {
		w.commitSparsePrefixOutput(i, out, st, d.header, d.shape, d.fit)
		return
	}
	if !populatedMeta {
		w.populatePostScanRoleMeta(i, out)
	}
	w.embed.keepTypeEvidence = m.quotedRecord && !w.legacyJSONStrings && !m.accountedTypes(st, acts, e.ids.deserJavaJSON)
	if w.refocus && w.content.mode != ContentOff {
		w.content.beforeRefocus = describeViewsOutput(e, out, st, w.decodeLimit(), w.content.mode)
	}
	rank := &w.rankOutput
	v := &rank.value
	projection := &rank.spectrum
	var pending *pendingSpectrum
	if w.delaySpectrum {
		pending = projection
	}
	var summary segmentSummary
	if d.projected {
		if d.choice == 0 {
			w.embed.witness = rank.witness
			summary = rank.summary
		} else {
			w.embed.witness = segmentWitness{ready: true, decodedReady: true, morphologyOnly: true}
		}
		w.embed.cv = rank.view
	} else {
		if !d.started {
			*projection = pendingSpectrum{}
			if pending != nil {
				pending.deferred = out.Facts().DeferredSketch()
			}
		}
		prevOut := out
		out, st = w.projectRegionRankWith(i, out, st, acts, w.embed.keepTypeEvidence, pending, w.refocus, d.started)
		if out != prevOut {
			acts = out.Actions()
		}
		w.embed.witness, w.embed.cv = rank.witness, rank.view
		summary = rank.summary
	}
	if reuseHTTPValues && d.shared != nil {
		d.shared.save(v, projection)
		if vm, ok := out.Literals(ragel.TrackRaw).Mask(businessVetoTerms.LiteralMask); ok {
			d.shared.businessVeto = uint8(vm[0] & 0x7)
		} else {
			d.shared.businessVeto = 0
		}
		m.businessVeto = d.shared.businessVeto
	}
	if m.copies != 0 {
		if pending != nil && pending.n != 0 {
			pending.finish(v, st)
		}
		w.observeRunOutput(i, m.copies, out, st, v, pending)
		m.copies = 0
		return
	}
	if reuseNeutralValues && d.memo >= 0 && maxParamSlotAttack(v) != 0 {
		d.memo = -1
	}
	w.observeOutput(i, out, v, st, st.SyntaxWindow, pending, false, false)
	w.audit.fieldOutput(w, i, out, v, st, &summary)
	if reuseNeutralValues && d.memo >= 0 {
		w.neutral.rememberOutput(w, i, d.memo, acts, out.Meta().ZeroDecisionEffects, st, v, pending)
	}
	if d.header != nil {
		if projection.n != 0 {
			projection.finish(v, st)
		}
		d.header.remember(w, st, v)
	}
}
