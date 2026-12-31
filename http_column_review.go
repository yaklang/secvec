//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// valueObservations owns the reductions used by a single admitted value.
// A summary describes the subscribed view. It never certifies another
// view, a prefix, a sampled column or an uncommitted sibling.
type valueObservations struct {
	staticPage                                                          bool
	plain, decoded                                                      reviewTrack
	destination                                                         columnDestination
	relation                                                            fieldRelation
	stats                                                               ragel.StreamStats
	source                                                              fieldProvenance
	measures                                                            valueMeasures
	width                                                               int
	separated, inert, quotedLink, metadata, preference, caption, dotted bool
}

func (o *valueObservations) captureSpelling(out ragel.FlowOutput, complete bool) {
	a, _ := out.Actions()
	if plans.InspectSpelling(out.Identity().Part) {
		a, _ = out.OriginalActions()
	}
	o.capture(a, complete)
	if complete {
		o.destination = destinationColumn(out)
	}
	if !complete {
		// A malformed inner expression is not a transport gap. Inspect the
		// independently completed action spelling only. Keep the field's
		// recovery status and never borrow the normal clean-field measures.
		z, _ := out.FactsPtr()
		if z == nil || z.Raw.Status != ragel.Invalid|ragel.Recovered || z.Status&(ragel.Pending|ragel.Truncated|ragel.Overflow|ragel.Partial) != 0 ||
			z.Raw.Bytes != z.RawEnd-z.RawStart || out.Identity().Discontinuous || out.ActionView() != ragel.RawView {
			return
		}
		m := out.ActionSpelling()
		if m.Sampled || m.Reduced || m.Width != z.Raw.Bytes || m.SourceWidth != z.Raw.Bytes {
			return
		}
	}
	// The selected field spelling can differ from the physical spelling.
	// Do not combine the flags of these two views.
	primary, ok := out.Actions()
	if !ok {
		return
	}
	o.relation = relateActions(primary, out.ActionView(), out.Identity().Part)
	if o.relation.kind == 0 && out.ActionView() != ragel.RawView && plans.InspectSpelling(out.Identity().Part) {
		o.relation = relateActions(a, ragel.RawView, out.Identity().Part)
	}
}

func (o *valueObservations) capture(a ragel.FlowActions, complete bool) {
	*o = valueObservations{}
	st := &o.stats
	if !complete || !a.CopyStatistics(st) || st.BytesTotal <= 0 {
		return
	}
	o.width = st.BytesTotal
	o.measures.raw(st)
	o.source.width = st.BytesTotal
	o.source.relation, o.source.tracks = a.Relation()
	o.source.activity = a.Activity()
	acts := a.Results()
	_, ids := declaredPayload()
	o.plain.capture(&acts, ragel.TrackRaw, ids, a.Literals(ragel.TrackRaw), st.HasFences)
	if st.HasDecoded {
		o.decoded.capture(&acts, ragel.TrackDecoded, ids, a.Literals(ragel.TrackDecoded), st.HasFences)
	}
	track := ragel.TrackRaw
	mask := st.RawByteMask
	if st.HasDecoded {
		o.measures.normalized(st, acts)
		mask, track = st.NormByteMask, ragel.TrackDecoded
	}
	if st.B64Len != 0 || st.NullBytes != 0 || st.Ctrls != 0 || !st.ValidUTF8 || (st.HasDecoded && !st.NormValidUTF8) {
		return
	}
	o.dotted = !st.HasDecoded && st.Alphas > 0 && st.Freq['.'] != 0
	o.inert = o.width <= 96 && (st.HasDecoded || o.width <= 24) && ids.regs.links.Constant(acts, track)
	if !st.HasDecoded {
		return
	}
	o.metadata = !httpValueIntersects(mask, unsafeURLBytes)
	o.caption = st.NormSpaces >= 2 && st.NormAlphas >= 12 && !httpValueIntersects(mask, activeSyntax)
	o.preference = st.NormTrim.FirstByte == 'a' && st.NormTrim.LastByte == '}' && st.NormHighBytes == 0 && !httpValueIntersects(mask, preferenceSyntax) && mask[1]&^(1<<('a'-64)|1<<('i'-64)|1<<('{'-64)|1<<('}'-64)) == 0
	o.quotedLink = ids.regs.links.Inert(acts, st, ids.ids.xssPseudoProto, a.Literals(ragel.TrackRaw), a.Coordinates())
	if st.NormLen <= 0 || st.NormLen > 2048 || st.HasFences || acts.FenceTransitions(track) != 0 {
		return
	}
	n := acts.Chain(track, ids.ids.xssBreakoutTag).Unfenced
	if n == 0 || n == 1 && acts.Chain(track, ids.ids.xssEventAttr).Unfenced == 0 && acts.Chain(track, ids.ids.xssPseudoProto).Unfenced == 0 {
		return
	}
	before, ok := acts.ChainPositions(ragel.TrackRaw)
	after, valid := acts.ChainPositions(track)
	if !ok || !valid || before.Incomplete || before.Count != 0 || after.Incomplete || after.Disjoint < 2 || after.FirstTo > after.LastFrom || int(after.LastTo) > st.NormLen {
		return
	}
	pos := a.Coordinates()
	first, end := pos.Original(int(after.FirstFrom), int(after.FirstTo))
	next, last := pos.Original(int(after.LastFrom), int(after.LastTo))
	o.separated = first >= 0 && first < end && end <= next && next < last && last <= o.width
}

// apply only consumes facts and upstream features. A contradiction from
// another independent primitive prevents an isolated-cue resolution.
func (o *valueObservations) apply(dst *httpValueSlot, loc ParamLocation, m *httpFieldMeta, base *PVec2x) {
	dst.closedPage = o.staticPage
	if o.width == 0 || m.truncated || m.component != httpValueOnly || m.identifier || m.filename || m.noTrack || m.overflow || m.residual || m.invalidEscapes != 0 || base[Dim2xSuppressSourceCode] >= minHTTPValueRisk {
		return
	}
	v := &dst.vector
	has := func(i int) bool { return v[i] >= minHTTPValueRisk }
	if has(DimValueMixed) {
		return
	}
	o.plain.project(dst, false)
	if v.decoded() {
		o.decoded.project(dst, true)
	}
	dst.serviceReference = o.destination.service && m.keyFacts.has(usePassive) && !m.keyFacts.has(useRoute|useFetch|useNavigation) &&
		!dst.redirect && !dst.canary && !dst.obfuscated && singleFamily(v[:], networkID|1<<(Dim2xSubOpenRedirect-24))
	dst.tripleSlash = o.destination.multiple && v[Dim2xSubOpenRedirect] > 0
	if o.destination.resource && m.keyFacts.has(usePassive) && !m.keyFacts.has(useRoute|useTarget|useFetch) && !dst.template && dst.bare && !dst.canary && !dst.obfuscated && !dst.redirect && !has(DimValueNewOperators) && singleFamily(v[:], 1<<(DimPrimSSRFNetScheme-24)|1<<(Dim2xSubOpenRedirect-24)) {
		dst.cleanBare = true
		dst.resolution = HTTPResolvedMetadataURL
		return
	}
	dst.markupPair = o.separated && (loc == LocQuery || loc == LocBody && (m.container == httpJSON || m.container == httpForm)) && has(DimPrimXSSTagDOM) && has(Dim2xSubXSSBreakout)
	if dst.canary || dst.bare || dst.redirect || dst.obfuscated || dst.template {
		return
	}
	title := loc == LocQuery && o.caption && has(Dim2xSubCMDiUnix) && !has(DimValueNewOperators)
	id := (loc == LocHeader || loc == LocCookie) && o.dotted && has(Dim2xSubURLAuthorityRisk) && has(DimValueURLSafe)
	if id && singleFamily(v[:], networkID) || title && has(Dim2xSubSQLiTimeError) && singleFamily(v[:], titleHints|timeHints) {
		dst.passive = true
		return
	}
	switch {
	case has(DimPrimXSSEventProto) && singleFamily(v[:], 1<<(DimPrimXSSEventProto-24)) && ((loc == LocBody || loc == LocQuery) && o.inert || loc == LocCookie && o.quotedLink && has(DimValueDecodedPairs)):
		dst.resolution = HTTPResolvedInertLink
	case o.metadata && !m.keyFacts.has(useNavigation) && has(Dim2xSubOpenRedirect) && has(DimValueDecodedURL) && (loc == LocCookie || has(DimValueDecodedPairs) && !has(DimValueNewOperators)) && singleFamily(v[:], 1<<(DimPrimSSRFNetScheme-24)|1<<(Dim2xSubOpenRedirect-24)):
		dst.resolution = HTTPResolvedMetadataURL
	case loc == LocCookie && o.preference && has(Dim2xSubDeserPHPPy) && singleFamily(v[:], 1<<(DimPrimDeserMagic-24)|1<<(Dim2xSubDeserPHPPy-24)):
		dst.resolution = HTTPResolvedPreference
	case title && singleFamily(v[:], titleHints):
		dst.resolution = HTTPResolvedTitle
	}
}

// A page explains markup syntax on its own complete value only. Neither
// neighboring fields nor other primitive families inherit this result.
func (r *FieldResult) staticPage(m *httpFieldMeta, v *PVec2x) bool {
	p := r.Signals.Page
	if !p.Committed || p.Status != 0 || p.Forms|p.Alternate == 0 || p.Width == 0 ||
		p.View != r.View || p.Width != r.Spelling.SourceWidth || r.Spelling.Sampled || r.Spelling.Reduced ||
		r.State != FieldReady || r.Facts.Status != 0 || r.Identity.Discontinuous ||
		!m.semanticValue() || m.filename || m.fileContent || m.jointBinding || m.residual || m.invalidEscapes != 0 {
		return false
	}
	const markup = 1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24) | 1<<(DimPrimXXEEntity-24)
	return singleFamily(v[:], markup)
}

// Wait for all siblings, not just those already ranked at the end of a
// field. Every contributing value must be covered and unambiguous. Slots
// below the input cut can still belong to previously evicted fields.
func (w *HTTPRegionWorkspace) commitClosedPages(report *HTTPRegionReport, remaining int) {
	ranks := w.top.Finish()
	if remaining > len(ranks) {
		return
	}
	for j, r := range ranks {
		v := &report.Fields[j].Vector
		if v[DimHTTPParamRisk] < minHTTPValueRisk {
			continue
		}
		if !w.values.slots[r.Slot].closedPage || v[DimHTTPParamRepeated] != 0 || v[DimHTTPParamComplete] == 0 || v[DimHTTPParamIncomplete] != 0 || v[DimHTTPParamContainerConflict] != 0 {
			return
		}
		remaining--
	}
	if remaining != 0 {
		return
	}
	for j, r := range ranks {
		if report.Fields[j].Vector[DimHTTPParamRisk] >= minHTTPValueRisk {
			dst := &w.values.slots[r.Slot]
			dst.verifiedStructuredDoc = true
			dst.verified = HTTPResolvedMetadata
		}
	}
}
