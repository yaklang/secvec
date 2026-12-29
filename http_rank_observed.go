//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// rankedRole carries decisions already made by the message and key
// grammars. It cannot recover a value, launch a matcher or request a
// secondary read. Keep structural and transport vetoes independent.
type rankedRole struct {
	loc                                 ParamLocation
	screen, identifier, island, blocked bool
}

// rankedProjection contains only the pre-screen vector and numerical
// telemetry. The sketch borrows the currently selected lane until the
// recipient either finishes it or pins it in the bounded top-K.
type rankedProjection struct {
	value    PVec2x
	spectrum pendingSpectrum
	view     canonicalView
	summary  segmentSummary
	draft    rankDraft
	witness  segmentWitness
}

// prepare has no access to field contents, routing or policy state.
func (r *rankedProjection) prepare(c projectionChoice, st *ragel.StreamStats, fx fielddecision.Effects, entropy float64, late *pendingSpectrum) {
	r.value = PVec2x{}
	c.project(byteStatistics{stats: st, form: fx.Raw, entropy: entropy}, fx.Decoded, &r.view, &r.value, late)
}

func (r rankedRole) word(st *ragel.StreamStats, x ragel.EdgeResult, leads uint64, fx fielddecision.Effects) bool {
	if st.BytesTotal < 5 || st.BytesTotal > 4096 || wordNeedsStructure(st, x, fx) || leads&fieldplan.LeadObjectStream != 0 {
		return false
	}
	if !r.screen || r.identifier && r.loc != LocPath {
		return true
	}
	if r.blocked || (r.loc != LocBody && r.loc != LocCookie && r.loc != LocQuery) ||
		!behaviorExec(fx.Execution(true)).quiet(false) || (!fx.Zero && fx.Raw&fielddecision.Markup != 0) ||
		leads&(fieldplan.LeadSerial|fieldplan.LeadTransfer) != 0 || wordNeedsTransfer(st, x) {
		return false
	}
	// Dotted inputs and active islands have additional contextual consumers.
	// Do not infer a clean interpretation from a terminal shape alone.
	if maskHas(&st.RawByteMask, '.') || r.island {
		return false
	}
	return true
}

func (x byteStatistics) projectWord(v *PVec2x, pending *pendingSpectrum) {
	n := x.stats.BytesTotal
	x.projectByteStats(n, n, 0, v)
	if v[DimB64JWTLike] >= .85 && x.stats.RawTrim.LastByte != '.' {
		v[Dim2xSuppressCleanStruct] = .95
	}
	projectSpectrum(v, x.stats, n, nil, false, nil, pending)
}

// needsBroadScreening distinguishes observers that need additional
// evidence from those that consume a completed prefix. It never
// suppresses an observer because of the value of its model score.
func (w *HTTPRegionWorkspace) needsBroadScreening() bool {
	if w.context.securityReport.active || w.context.telemetry.active || w.context.builder != nil || w.context.route != nil ||
		w.values.shadowing || w.budget.business != nil || w.budget.source != nil || w.families != nil || w.trace != nil || w.wireTrace != nil ||
		w.budget.fold.original != nil || w.islandDiag != nil || w.forceAllLamps || w.structure != nil || w.semantic != nil || w.probe != nil ||
		w.sampling.active != 0 || w.execution != nil || w.content.mode != ContentOff {
		return true
	}
	return false
}

// If the ranker requires full coordinates, the field cannot settle as
// sparse. Prove exclusion of every role-specific sparse exception first.
// For a decoded field the active width, not the wire width, controls the
// one-byte, structured and metadata exceptions.
func (w *HTTPRegionWorkspace) requiredRank(out ragel.RegionOutput, loc ParamLocation, m *httpFieldMeta, st *ragel.StreamStats) bool {
	if w.ranker == nil || m.component != httpValueOnly || m.identifier || m.filename || m.fileContent {
		return false
	}
	n, x := st.BytesTotal, &st.RawByteMask
	if st.HasDecoded {
		if st.NormLen == 0 || st.URLEncBytes == 0 && st.QueryPlusDecoded {
			return false
		}
		n, x = st.NormLen, &st.NormByteMask
	}
	if n <= 1 {
		return false
	}
	switch loc {
	case LocCookie:
		if n >= 5 || isPureCleanCookiePipeMask(x) || n == 2 && fieldEnvelope(st, st.HasDecoded) == envelopeObject {
			return false
		}
	case LocBody, LocQuery:
		if n >= 12 && n <= 512 && maskHas(x, ':') && maskHas(x, ',') || n <= 4096 && (maskHas(x, '{') || maskHas(x, '[')) {
			return false
		}
	default:
		return false
	}
	return w.ranker.mayExceedZeroSignalBand0(out, st)
}

// After a committed alert the remaining observer owns only resource
// status. A negative bound is inconclusive, never evidence of overflow.
func (w *HTTPRegionWorkspace) needsTailLimit(n int, loc ParamLocation, m *httpFieldMeta, st *ragel.StreamStats) bool {
	return !w.context.islandOverflow && w.context.evidence.Kind != HTTPBehaviorJSONParser &&
		(loc == LocQuery || loc == LocBody) && !m.literal && st.ValidUTF8 && n >= 16 && !fieldCannotOverflowStats(n, loc, m, st, 0)
}

func (w *HTTPRegionWorkspace) finishedRole(out ragel.RegionOutput, loc ParamLocation, m *httpFieldMeta, st *ragel.StreamStats, fx fielddecision.Effects, choice projectionChoice, plan rankPlan, risk float32) bool {
	if w.needsBroadScreening() || m.truncated || m.broken || m.overflow || m.noTrack || m.conflict || m.invalidEscapes != 0 || m.terminalCommand {
		return false
	}
	if !w.context.screen || m.identifier && loc != LocPath {
		return true
	}
	if m.identifier {
		return false
	}
	if w.context.evidence.Kind != 0 && w.values.lazyRatios {
		return !w.needsTailLimit(out.Width(), loc, m, st)
	}
	if choice == 0 {
		if !st.HasFences && (!w.rankOutput.witness.ready || st.HasDecoded && !w.rankOutput.witness.decodedReady) {
			return false
		}
		screen := rankScreen{loc: loc, explain: !w.values.lazyRatios || w.budget.indexReplacement != 0 || w.budget.memberReplacement != 0 || w.budget.descriptorWitness != 0, watchIsland: w.context.xml || w.context.settings.observe(out.Index()), fx: fx, plan: plan}
		return screen.ready(out, st, m, &w.rankOutput.value, risk)
	}
	// A zero-width interior satisfies only the exact two-byte
	// obfuscation witness. All independent checks must be inactive.
	if m.component != httpValueOnly || m.nameBinding == 0 || m.nameBinding.affectsValue() ||
		m.argument != 0 || m.filename || m.fileContent || !fx.Zero &&
		((fx.Raw|fx.Decoded)&fielddecision.Markup != 0 || !behaviorExec(fx.Execution(true)).quiet(st.HasDecoded)) {
		return false
	}
	if loc == LocCookie && st.BytesTotal < 16 && !m.literal {
		if st.HasDecoded {
			if st.SingleLayerURL && st.URLEncBytes > 0 && st.NormLen == 2 && fieldEnvelope(st, true) != 0 {
				return true
			}
		} else if st.BytesTotal == 2 && fieldEnvelope(st, false) != 0 {
			return true
		}
	}
	if choice&projectWordOnly == 0 {
		return false
	}
	island := (loc == LocQuery || loc == LocBody) && !m.literal && (m.textPair || w.context.xml || m.residual || w.context.settings.observe(out.Index()))
	if (loc == LocBody || loc == LocQuery || loc == LocCookie) && st.BytesTotal <= 2 && !maskHas(&st.RawByteMask, '.') && !island {
		return true
	}
	x, ok := wordEdges.EvalCommittedOn(out)
	if !ok {
		return false
	}
	leads, ok := out.Literals(ragel.TrackRaw).Anchors(fieldplan.Leads())
	if !ok {
		return false
	}
	r := rankedRole{loc: loc, screen: true}
	r.blocked = m.nameUses&useDirective != 0 || m.literal && st.BytesTotal >= 8
	r.island = island
	return r.word(st, x, leads, fx)
}

// A field's vector can be complete while contextual evidence is still
// pending. Produce the vector once at the typed output boundary. Keep
// the two acknowledgements distinct until ranking and evidence agree.
func (w *HTTPRegionWorkspace) rankObserved(out ragel.RegionOutput, d *fieldProjectionDemand, plan rankPlan, cols *operatorColumns) bool {
	st := out.BorrowStats()
	if st == nil {
		return false
	}
	return w.rankObservedWith(out, st, out.Actions(), d, plan, cols)
}

func (w *HTTPRegionWorkspace) rankObservedWith(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, d *fieldProjectionDemand, plan rankPlan, cols *operatorColumns) bool {
	if featureplan.Eager || w.refocus || w.audit.contentMin() != 0 || d.hit || d.shape != 0 || st == nil {
		return false
	}
	i := out.Index()
	m := &w.views.fields[i]
	loc := w.frame.batch.slots[i].loc
	inspect := d.step.Stage == fielddecision.FieldInspect
	if inspect && (m.copies != 0 || loc != LocQuery && loc != LocBody && loc != LocCookie || loc == LocCookie && (out.Length(ragel.TrackDecoded) == 0 || out.Length(ragel.TrackDecoded) >= 5)) {
		return false
	}
	fx := w.postCache.effects
	if !fx.Known {
		fx = fieldEffects(out.Effects(w.effectPlan))
		w.postCache.effects = fx
	}
	if inspect {
		if !w.requiredRank(out, loc, m, st) {
			return false
		}
		d.step.Stage = fielddecision.FieldProject
	}
	choice := resolveMorphology(st, fx, out.Width(), w.decodeLimit(), acts)
	d.selected, d.choice = true, choice
	if choice != 0 && !choice.complete() {
		var narr ragel.NarrowingFacts
		if choice&needNarrowing != 0 {
			narr = out.Narrowing()
		}
		settled, avail := w.corroborateMorphologyOutput(i, out, acts, narr, &w.engine.flags, &w.engine.regs, &w.engine.subs,
			choice&projectWordOnly != 0, choice&needRawDocument != 0, choice&needDerivedDocument != 0,
			choice&needNarrowing != 0, choice&needRawClassical != 0, choice&needDerivedClassical != 0)
		if !avail {
			return false
		}
		if !settled {
			choice = 0
			d.choice = 0
		}
	}
	r := &w.rankOutput
	r.spectrum = pendingSpectrum{}
	var pending *pendingSpectrum
	if w.delaySpectrum {
		pending = &r.spectrum
		pending.deferred = out.DeferredSketch()
	}
	var risk float32
	if choice != 0 {
		out.Ensure(ragel.EnsureSpectrumReq())
		r.witness = segmentWitness{ready: true, decodedReady: true, morphologyOnly: true}
		r.prepare(choice, st, fx, rankedEntropy(out, st), pending)
	} else {
		keep := m.quotedRecord && !w.legacyJSONStrings && !m.accountedTypes(st, acts, plan.ids.deserJavaJSON)
		if !plan.project(w, i, r, out, st, acts, cols, keep, pending) {
			return false
		}
		if r.draft.phase != rankComplete {
			d.started = true
			return false
		}
		risk = maxParamSlotAttack(&r.value)
	}
	d.projected = true
	if m.copies != 0 || w.values.active && w.values.filtering && risk >= minHTTPValueRisk || !w.finishedRole(out, loc, m, st, fx, choice, plan, risk) {
		return false
	}
	if d.header != nil {
		if pending != nil && pending.n != 0 {
			pending.finish(&r.value, st)
		}
		d.header.remember(w, st, &r.value)
	}
	if reuseHTTPValues && d.shared != nil {
		d.shared.prefix, d.shared.spectrum = r.value, r.spectrum
	}
	neutral := w.context.active && w.context.screen && !m.identifier && risk < minHTTPValueRisk && neutralRankedShape(loc, len(w.frame.batch.slots[i].value), m, st, risk) && (fx.Zero || out.ChainFree(ragel.TrackRaw))
	if slot := w.commitProjectedOutput(i, &r.value, out, st, st.SyntaxWindow, pending, false, neutral, risk); slot >= 0 {
		vp := valueProjection{acts: acts, plan: plan}
		n := len(w.frame.batch.slots[i].value)
		vp.vector(&w.values.slots[slot], &r.value, st, loc, m, n, out.Width() != n, w.values.lazyRatios)
	}
	if reuseNeutralValues && d.memo >= 0 && maxParamSlotAttack(&r.value) == 0 {
		w.neutral.rememberOutput(w, i, d.memo, acts, fx.Zero, st, &r.value, pending)
	}
	return true
}

// projectText consumes an already accepted pair of tracks. Keep raw and
// normalized forms separate even if both views have the same length.
func (x byteStatistics) projectText(rawShape, decShape bool, decodedForm uint64, cv *canonicalView, v2 *PVec2x, pending *pendingSpectrum) {
	st := x.stats
	n, dec := st.BytesTotal, st.HasDecoded
	x.projectByteStats(n, n, st.B64Len, v2)
	// With no independent genre slots, prose can only come from
	// morphology. The normalized view may change that interpretation.
	x.projectEncodingAndDelimiters(cv, n, n, st.LexUnclosedQuote, st.LexBracketImb, v2)
	if rawShape {
		v2[DimStructuredLike] = structuredLike(st, false, x.form, false, false)
	}
	if decShape {
		v2[DimStructuredLike] = maxF32(v2[DimStructuredLike], structuredLike(st, true, decodedForm, false, false))
	}
	if rawShape || st.Slashes >= 2 {
		v2[DimURIPathLike] = uriPathLike(st, x.form, st.Slashes, 0, st.Spaces, 0)
	}
	if st.Spaces != 0 {
		v2[DimNaturalTextLike] = computeNaturalTextLike(n, true, 0, st.Alphas, st.Vowels, st.Spaces, st.Symbols)
	}
	if dec {
		projectNormalizedText(st, v2)
	}
	if v2[DimQuoteImbalance] < .48 {
		suppressPlainText(st, dec, st.URLEncBytes >= 3, false, v2)
	}
	if (rawShape || decShape) && v2[DimQuoteImbalance] < .45 {
		active := x.form
		if dec {
			active = decodedForm
		}
		suppressSafeURI(st, dec, active, v2)
	}
	suppressCleanStructure(st, v2)
	var b64 *[SketchDimCount]float32
	if st.B64Len >= 6 {
		b64 = &st.B64Sketch12
	}
	projectSpectrum(v2, st, n, nil, dec, b64, pending)
	if dec && st.NormHighBytes != 0 {
		finishDecodedLetterProse(st, v2)
	}
}
