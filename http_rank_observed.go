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

func (r rankedRole) word(st *ragel.StreamStats, x ragel.EdgeResult, leads uint64, fx fielddecision.Effects) bool {
	if !fx.Known || (!fx.Zero && fx.Raw&(fielddecision.Shape|fielddecision.ProjectionFull) != 0) ||
		st == nil || st.HasDecoded || st.B64Len != 0 || st.HasFences || st.CommentHits != 0 || st.EvasionUnicodeHits != 0 ||
		st.HexUniEsc != 0 || st.NullBytes != 0 || st.NestedLayers != 0 || st.URLEncBytes != 0 || st.HasAnyRawByte(&nonFieldWord) ||
		st.BytesTotal < 5 || st.BytesTotal > 4096 || wordNeedsStructure(st, x, fx) || leads&fieldplan.LeadObjectStream != 0 {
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

// rankObserved accepts the result of a completed view. No prefix is
// published until all competing observers have been discharged.
func (w *HTTPRegionWorkspace) rankObserved(out ragel.RegionOutput) bool {
	if featureplan.Eager || w.refocus || w.audit.contentMin() != 0 {
		return false
	}
	x, ok := out.Edges(wordEdges)
	if !ok || out.Length(ragel.TrackDecoded) != 0 || out.Length(ragel.TrackBase64) != 0 {
		return false
	}
	if w.context.securityReport.active || w.context.telemetry.active || w.context.builder != nil || w.context.route != nil ||
		w.values.shadowing || w.budget.business != nil || w.budget.source != nil || w.families != nil || w.trace != nil || w.wireTrace != nil ||
		w.budget.fold.original != nil || w.islandDiag != nil || w.forceAllLamps || w.structure != nil || w.semantic != nil || w.probe != nil ||
		w.sampling.active != 0 || w.execution != nil || w.content.mode != ContentOff || w.values.active && !w.values.filtering {
		return false
	}
	leads, ok := out.Literals(ragel.TrackRaw).Anchors(fieldplan.Leads())
	if !ok {
		return false
	}
	i := out.Index()
	m := &w.views.fields[i]
	if m.truncated || m.broken || m.overflow || m.noTrack || m.conflict || m.invalidEscapes != 0 {
		return false
	}
	loc := w.frame.batch.slots[i].loc
	r := rankedRole{loc: loc, screen: w.context.screen, identifier: m.identifier}
	r.blocked = m.nameBinding == 0 || m.nameBinding.affectsValue() || m.nameUses&useDirective != 0 || m.component != httpValueOnly ||
		m.argument != 0 || m.filename || m.fileContent || m.terminalCommand || m.literal
	r.island = (loc == LocQuery || loc == LocBody) && (m.textPair || w.context.xml || m.residual || w.context.settings.observe(i))
	fx := w.postCache.effects
	if !fx.Known {
		fx = fieldEffects(out.Effects(w.effectPlan))
		w.postCache.effects = fx
	}
	var stats ragel.StreamStats
	st := out.Statistics().Read(&stats)
	if !r.word(st, x, leads, fx) || st.BytesTotal != out.Width() {
		return false
	}
	var v PVec2x
	var delayed pendingSpectrum
	var pending *pendingSpectrum
	if w.delaySpectrum {
		pending = &delayed
		if w.deferRawSketch {
			pending.deferred = out.DeferredSketch()
		}
	}
	q := byteStatistics{stats: st, form: fx.Raw, entropy: shannonEntropyMasked(&st.Freq, &st.RawByteMask, st.BytesTotal)}
	q.projectWord(&v, pending)
	neutral := neutralRankedShape(loc, len(w.frame.batch.slots[i].value), m, st, 0) && (fx.Zero || out.ChainFree(ragel.TrackRaw))
	w.commitProjected(i, &v, st, st.SyntaxWindow, pending, false, neutral, 0)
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
