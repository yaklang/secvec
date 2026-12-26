//go:build minirehs_regions

package secvec

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// A file stem and extension can both occur strictly inside a longer
// identifier in an asset path. Require both boundaries to be absent
// around the same dotted match. Real extensions, backups, directory
// matches, encoded paths and mixed content keep their original vote.
func embeddedFileWord(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine) bool {
	s, b := &sc.Stats, f.value
	if (f.loc != LocPath && !(f.loc == LocBody && m.container == httpJSON)) ||
		m.component != httpValueOnly || m.identifier || m.literal || m.filename || m.noTrack || m.truncated ||
		m.broken || m.conflict || m.overflow || s.BytesTotal != len(b) || len(b) < 8 || len(b) > maxArgumentBytes ||
		b[0] != '/' || b[1] == '/' || s.HasDecoded || s.B64Len != 0 || s.HighBytes != 0 || s.Freq['.'] != 1 ||
		s.Alphas+s.Digits+int(s.Freq['_']+s.Freq['-']+s.Freq['/'])+1 != len(b) ||
		sc.TrackChainHits(ragel.TrackRaw, e.ids.pathSensitiveFile) != 1 {
		return false
	}
	h, ok := unfencedSpan(sc, ragel.TrackRaw, e.ids.pathSensitiveFile)
	if !ok || h.from < 2 || h.to+3 > len(b) || h.to-h.from > 32 || !isASCIIAlphaByte(b[h.from]) ||
		!isASCIIAlphaByte(b[h.to-1]) || b[h.from-1] != '_' && !isASCIIAlphaByte(b[h.from-1]) ||
		!isASCIIAlphaByte(b[h.to]) || !isASCIIAlphaByte(b[h.to+1]) || !isASCIIAlphaByte(b[h.to+2]) {
		return false
	}
	match := b[h.from:h.to]
	return strings.IndexByte(match, '.') > 0 && strings.IndexByte(match, '/') < 0
}

// A single terminal NUL can dominate the control ratio in a tiny entity.
// Verify its exact position, both alphabets and the absence of even partial
// chains on both tracks. The framing check independently bounds the body.
func (w *HTTPRegionWorkspace) isolatedTerminator(i int, sc *ragel.Scratch) bool {
	f, m := w.frame.batch.slots[i], &w.views.fields[i]
	s, n := &sc.Stats, int(w.budget.markerBytes)
	if f.loc != LocBody || m.container != httpOpaque || m.component != httpValueOnly ||
		m.truncated || m.conflict || m.broken || m.identifier || m.overflow || m.filename ||
		n < 2 || n > 5 || len(f.value) != n || f.value[n-1] != 0 || s.BytesTotal != n ||
		s.Alphas != n-1 || s.NullBytes != 1 || s.Ctrls != 1 || s.B64Len > 0 ||
		!s.HasDecoded || s.NormLen != n || s.NormAlphas != n-1 || s.NormSpaces != 1 || sc.NormBytes()[n-1] != ' ' {
		return false
	}
	lo, hi := sc.NormRawRange(n-1, n)
	empty := [ragel.DirtyChainWords]uint64{}
	return lo == n-1 && hi == n && sc.TrackActiveChainWords(ragel.TrackRaw) == empty &&
		sc.TrackActiveChainWords(ragel.TrackDecoded) == empty
}

// A high retrieval rank does not by itself imply another active chain.
// Require every byte to be a letter or one punctuation mark on a complete
// scalar. Preserve the original conflict bit for all other resolutions.
func neutralRankedField(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, sc *ragel.Scratch) bool {
	return neutralRankedFieldStats(f, m, st, false, sc)
}

func neutralRankedFieldStats(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, fastNoChains bool, sc *ragel.Scratch) bool {
	return st != nil && (fastNoChains || sc != nil && (sc.ZeroDecisionEffects() || sc.TrackActiveChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{})) &&
		m.risk == 0 && !m.noTrack && !m.overflow && !m.filename &&
		(f.loc == LocQuery || f.loc == LocBody) && m.component == httpValueOnly &&
		!st.HasDecoded && st.B64Len == 0 && st.BytesTotal == len(f.value) && st.Alphas > 0 &&
		st.Alphas+int(st.Freq['.']+st.Freq['_']+st.Freq['-']) == st.BytesTotal && st.BytesTotal-st.Alphas <= 1
}

func (w *HTTPRegionWorkspace) placedLabels(report *HTTPRegionReport) bool {
	c := &w.context
	if c.cues == 0 || !c.page || c.readHit || c.unresolvedConflict || w.values.blockPass {
		return false
	}
	required := c.cues
	var kind labelPlacement
	for j, rank := range w.top.Finish() {
		v := &report.Fields[j].Vector
		if v[DimHTTPParamRisk] < minHTTPValueRisk {
			continue
		}
		slot := &w.values.slots[rank.Slot]
		if slot.placement == noPlacement || slot.sqlEvidence || slot.tracks.blockPass ||
			v[DimHTTPParamRepeated] != 0 || v[DimHTTPParamComplete] == 0 ||
			v[DimHTTPParamContainerConflict] != 0 || v[DimHTTPParamIncomplete] != 0 ||
			kind != noPlacement && kind != slot.placement {
			return false
		}
		kind = slot.placement
		required--
	}
	return required == 0 && (!c.conflict || kind == wordList)
}

// Resolve only a complete set of individually accounted-for cues. Slots
// are reused, including when a low-risk field evicts a previous winner.
func (w *HTTPRegionWorkspace) verifiedResolution(report *HTTPRegionReport, required int) HTTPResolution {
	if w.context.readHit && required != 1 {
		return 0
	}
	ranks := w.top.Finish()
	if required > len(ranks) {
		return 0
	}
	var why HTTPResolution
	for j, rank := range ranks {
		if report.Fields[j].Vector[DimHTTPParamRisk] < minHTTPValueRisk {
			continue
		}
		proof := w.values.slots[rank.Slot].verified
		if proof == HTTPResolvedMetadata && report.Fields[j].Vector[DimPrimSensitivePath] >= minHTTPValueRisk &&
			report.Fields[j].Vector[DimHTTPParamRepeated] != 0 {
			return 0
		}
		if (w.values.slots[rank.Slot].verifiedTemplate || w.values.slots[rank.Slot].verifiedORM || w.values.slots[rank.Slot].verifiedStructuredDoc) &&
			(report.Fields[j].Vector[DimHTTPParamRepeated] != 0 ||
				report.Fields[j].Vector[DimHTTPParamComplete] == 0 ||
				report.Fields[j].Vector[DimHTTPParamIncomplete] != 0 ||
				report.Fields[j].Vector[DimHTTPParamContainerConflict] != 0) {
			return 0
		}
		if w.views.fields[report.Fields[j].Index].encodedLabels && (w.context.cues != 1 || report.Fields[j].Vector[DimHTTPParamRepeated] != 0) {
			return 0
		}
		if proof == HTTPResolvedReportQuery && w.views.fields[report.Fields[j].Index].dotQuote &&
			(w.context.cues != 1 || report.Fields[j].Vector[DimHTTPParamRepeated] != 0) {
			return 0
		}
		// A nested, entity-quoted record only explains a single cue.
		// A repeated parent can change which value the application uses.
		if proof == HTTPResolvedMetadata && !w.values.slots[rank.Slot].verifiedStructuredDoc &&
			w.values.slots[rank.Slot].vector[DimValueHTMLEntities] > 0 &&
			(w.context.cues != 1 || report.Fields[j].Vector[DimHTTPParamRepeated] != 0) {
			return 0
		}
		if (proof == HTTPResolvedInertLink || proof == HTTPResolvedTitle) &&
			(w.context.cues != 1 || !w.context.page || report.Fields[j].Vector[DimHTTPParamRepeated] != 0) {
			return 0
		}
		if proof == 0 || w.values.blockPass && (proof != HTTPResolvedMetadata || report.Fields[j].Index+1 != w.values.letterIndex) {
			return 0
		}
		why |= proof
		required--
	}
	if required != 0 {
		return 0
	}
	return why
}

func (w *HTTPRegionWorkspace) verifyStructure(index int, m *httpFieldMeta, sc *ragel.Scratch, v *PVec2x, dst *httpValueSlot) HTTPResolution {
	f := w.frame.batch.slots[index]
	e := w.engine
	if m.truncated || m.broken || m.conflict || m.overflow || m.identifier {
		return 0
	}
	if m.closedSearch {
		if dst != nil {
			dst.verifiedStructuredDoc = true
		}
		return HTTPResolvedMetadata
	}
	if v[Dim2xSubCRLFHeaderSplit] >= minHTTPValueRisk && uint(index) < uint(len(w.frame.batch.rawSlices)) &&
		(verifiedLineRecord(w.frame.batch.rawSlices[index], f, m, sc) ||
			verifiedHTTPMessageRecord(w.frame.batch.rawSlices[index], f, m, sc, e, v)) {
		if dst != nil {
			dst.verifiedStructuredDoc = true
		}
		return HTTPResolvedMetadata
	}
	if (sc.Stats.HighBytes >= 6 || sc.Stats.NormHighBytes >= 6) && uint(index) < uint(len(w.frame.batch.rawSlices)) &&
		verifiedCaption(w.frame.batch.rawSlices[index], f, m, sc) {
		if dst != nil {
			dst.verifiedStructuredDoc = true
		}
		return HTTPResolvedMetadata
	}
	if uint(index) < uint(len(w.frame.batch.rawSlices)) && (v[DimPrimXXEEntity] >= minHTTPValueRisk || v[DimPrimXSSTagDOM] >= minHTTPValueRisk) &&
		!reservedHTTPKey([]byte(f.name)) && !linkRole([]byte(f.name)) && !isNavigationTarget(f.name) {
		if verifiedHTMLExample(w.frame.batch.rawSlices[index], f, m, sc) {
			if dst != nil {
				dst.verifiedStructuredDoc = true
			}
			return HTTPResolvedMetadata
		}
	}
	if m.dotQuote && verifiedMetricQuery(f, m, sc, v) {
		return HTTPResolvedReportQuery
	}
	if m.encodedLabels && f.loc == LocCookie {
		return HTTPResolvedMetadata
	}
	if v[DimPrimSQLDML] >= minHTTPValueRisk || v[DimPrimSQLFunc] >= minHTTPValueRisk ||
		v[DimPrimTautology] >= minHTTPValueRisk || v[Dim2xSubSQLiTimeError] >= minHTTPValueRisk ||
		v[Dim2xSubSQLiUnionStack] >= minHTTPValueRisk {
		if v[DimPrimSQLDML] >= minHTTPValueRisk &&
			(reportQueryField(f, m, sc, e, v) || w.context.readPath != "" && w.publishedRead(f, m, sc, v)) {
			return HTTPResolvedReportQuery
		}
		if uint(index) < uint(len(w.frame.batch.rawSlices)) &&
			verifiedORMQuery(w.frame.batch.rawSlices[index], f, m, sc, e, v) {
			if dst != nil {
				dst.verifiedORM = true
			}
			return HTTPResolvedReportQuery
		}
	}
	st := &sc.Stats
	if f.loc == LocCookie && f.name == "s_sq" && v[DimPrimXSSEventProto] >= minHTTPValueRisk &&
		clickEnvelope(f, m, sc, e) && verifiedClick(sc, e, v) {
		return HTTPResolvedInertLink
	}
	if m.escapedLetters && escapedLetterText(f, m, sc, e, v) {
		return HTTPResolvedMetadata
	}
	if v[Dim2xEvasionPackerObfusc] == .92 && st.HTMLEntCount >= 6 && entityRecord(f, m, sc, e, v) {
		return HTTPResolvedMetadata
	}
	const templateHints = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24)
	simple := simpleHTTPText(st)
	if v[DimPrimTemplateExpr] >= minHTTPValueRisk && singleFamily(v[:], templateHints) {
		if sc.HasFlag(e.flags.sizedIcon) && (m.component != httpValueOnly || m.filename || f.loc == LocPath ||
			f.loc == LocHeader || len(f.value) != st.BytesTotal || isNavigationTarget(f.name)) {
			return 0
		}
		if simple && displayField(e, sc, m.container == httpJSON) ||
			quotedJSONDisplay(f, m, sc, e) || w.context.xml && escapedXMLDisplay(f, m, sc, e) {
			if dst != nil && uint(index) < uint(len(w.frame.batch.rawSlices)) &&
				verifiedDeclarativeTemplate(w.frame.batch.rawSlices[index], f, m, sc, e, v) {
				dst.verifiedTemplate = true
			}
			return HTTPResolvedTemplate
		}
	}
	if (v[DimPrimTemplateExpr] >= minHTTPValueRisk || v[Dim2xSubSSTIEngine] >= minHTTPValueRisk ||
		sc.HasFlag(e.flags.erbOpenTag) || sc.HasFlag(e.flags.tmplDelims) ||
		(v[DimPrimPathTraversal] >= minHTTPValueRisk && hasPugExtensionCue(w.frame.batch.rawSlices, index, sc))) &&
		uint(index) < uint(len(w.frame.batch.rawSlices)) &&
		verifiedDeclarativeTemplate(w.frame.batch.rawSlices[index], f, m, sc, e, v) {
		if dst != nil {
			dst.verifiedTemplate = true
		}
		return HTTPResolvedTemplate
	}
	if (v[DimPrimXXEEntity] >= minHTTPValueRisk || v[DimPrimXSSTagDOM] >= minHTTPValueRisk || v[DimPrimPathTraversal] >= minHTTPValueRisk) &&
		uint(index) < uint(len(w.frame.batch.rawSlices)) &&
		verifiedInertXMLDocument(w.frame.batch.rawSlices[index], f, m, sc, e, v) {
		if dst != nil {
			dst.verifiedStructuredDoc = true
		}
		return HTTPResolvedMetadata
	}
	if (v[DimPrimDeserMagic] >= minHTTPValueRisk || v[Dim2xSubDeserJavaJSON] >= minHTTPValueRisk ||
		v[Dim2xFormatProtoAnomaly] >= minHTTPValueRisk || v[DimPrimPathTraversal] >= minHTTPValueRisk) &&
		uint(index) < uint(len(w.frame.batch.rawSlices)) &&
		verifiedInertCodeConfigSnippet(w.frame.batch.rawSlices[index], f, m, sc, e, v) {
		if dst != nil {
			dst.verifiedStructuredDoc = true
		}
		return HTTPResolvedMetadata
	}
	if !simple {
		return 0
	}
	if (v[DimPrimWebShellCode] >= minHTTPValueRisk || v[DimPrimSQLDML] >= minHTTPValueRisk) &&
		verifiedCatalogText(f, m, sc, e, v) {
		return HTTPResolvedTitle
	}
	const (
		typeHints  = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserJavaJSON-24)
		arrayHints = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserPHPPy-24)
		eventHints = 1 << (DimPrimXSSEventProto - 24)
	)
	if m.component == httpNameOnly && m.container == httpJSON && f.name == "@type" && singleFamily(v[:], typeHints) && w.frame.batch.localTypeLabel(index, m) {
		return HTTPResolvedMetadata
	}
	if m.component != httpValueOnly || m.filename || st.BytesTotal != len(f.value) {
		return 0
	}
	if v[DimPrimSensitivePath] >= minHTTPValueRisk && singleFamily(v[:], 1<<(DimPrimSensitivePath-24)) && embeddedFileWord(f, m, sc, e) {
		return HTTPResolvedMetadata
	}
	// Only a typed variable declaration in the top-level document of
	// a GraphQL JSON request can explain this NoSQL operator. Variables
	// and sibling fields retain their own independent evidence.
	const graphHint = 1 << (DimPrimNoSQLLDAP - 24)
	if v[DimPrimNoSQLLDAP] >= minHTTPValueRisk && m.container == httpJSON && m.depth == 1 && f.name == "query" &&
		!st.HasDecoded && singleFamily(v[:], graphHint) && sc.TrackChainHits(ragel.TrackRaw, e.ids.nosqlOp) == 1 &&
		sc.TrackChainHits(ragel.TrackRaw, e.ids.nosqlSSJS) == 0 {
		start, end := sc.TrackUnfencedSpan(ragel.TrackRaw, e.ids.nosqlOp)
		if start > 0 && start+1 == sc.TrackReg(ragel.TrackRaw, e.regs.graphVariable) &&
			end > start+2 && int(end) <= len(f.value) && f.value[start] == '$' && f.value[end-1] == ':' {
			return HTTPResolvedMetadata
		}
	}
	tr := ragel.TrackRaw
	if st.HasDecoded {
		tr = ragel.TrackDecoded
	}
	if v[Dim2xSubDeserPHPPy] >= minHTTPValueRisk && f.loc != LocPath && sc.TrackHasFlag(tr, e.flags.scalarArray) && singleFamily(v[:], arrayHints) {
		return HTTPResolvedPreference
	}
	if v[DimPrimXSSEventProto] >= minHTTPValueRisk && m.container == httpJSON && !st.HasDecoded &&
		st.BytesTotal <= 64 && st.Freq[':'] == 1 && st.HighBytes == 0 && st.Symbols == 1+int(st.Freq['.'])+int(st.Freq['_']) && st.Spaces == 0 &&
		httpVersionKey(f.name) && sc.TrackHasFlag(tr, e.flags.versionTag) && singleFamily(v[:], eventHints) {
		return HTTPResolvedMetadata
	}
	return 0
}

// An inert numbered caption can contain a word that looks like a call,
// and a field filter can contain OR followed by a group. Require the
// grammar on the same track and account for every partial chain as well
// as completed matches. The caller separately checks all sibling fields.
func verifiedCatalogText(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x) bool {
	st, id := &sc.Stats, &e.ids
	if f.loc != LocBody || m.component != httpValueOnly || m.filename || m.literal || m.noTrack ||
		st.BytesTotal != len(f.value) || st.BytesTotal > 1024 || m.residual || m.invalidEscapes != 0 || isNavigationTarget(f.name) {
		return false
	}
	const raw, dec = ragel.TrackRaw, ragel.TrackDecoded
	if m.container == httpJSON && !st.HasDecoded && sc.TrackHasFlag(raw, e.flags.facetFilter) {
		const hints = timeHints | 1<<(DimPrimSQLDML-24) | 1<<(DimPrimTautology-24)
		possible := uint64(1)<<id.sqlTimeBlind | uint64(1)<<id.sqlQuoteTaut
		return singleFamily(v[:], hints) && !sc.HasFlag(e.flags.hardSQLCore) &&
			sc.TrackActiveChainMask(raw)&^possible == 0 && sc.TrackChainHits(raw, id.sqlTimeBlind) == 0 &&
			sc.TrackChainHits(raw, id.sqlQuoteTaut) == 0
	}
	if m.container != httpForm || !st.HasDecoded || !sc.TrackHasFlag(dec, e.flags.numberedTitles) ||
		!singleFamily(v[:], 1<<(DimPrimWebShellCode-24)) || sc.TrackActiveChainMask(raw) != 0 {
		return false
	}
	bare := id.webshellExecBare
	possible := uint64(1)<<bare | uint64(1)<<id.webshellExecIn
	start, end := sc.TrackUnfencedSpan(dec, bare)
	return sc.TrackActiveChainMask(dec)&^possible == 0 && sc.TrackChainHits(dec, id.webshellExecIn) == 0 &&
		sc.TrackChainHits(dec, bare) == 1 && start >= 0 && int(end) <= st.NormLen && end-start == 8 &&
		string(sc.NormBytes()[start:end]) == "system ("
}

func clickEnvelope(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine) bool {
	st := &sc.Stats
	return m.component == httpValueOnly && !m.filename && !m.noTrack && st.BytesTotal == len(f.value) && st.BytesTotal <= clickLimit &&
		sc.TrackHasFlag(ragel.TrackRaw, e.flags.inertLinkRecord) && st.HasDecoded && st.ValidUTF8 && st.NormValidUTF8 &&
		st.B64Len == 0 && st.NestedLayers == 3 && !m.residual && m.invalidEscapes == 0 && !st.QueryPlusDecoded && st.NullBytes == 0 &&
		st.Ctrls == 0 && st.CommentHits == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 && st.EvasionUnicodeHits == 0 && !sc.HasFlag(e.flags.hardXSS)
}

func verifiedClick(sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x) bool {
	const dec = ragel.TrackDecoded
	if !singleFamily(v[:], 1<<(DimPrimXSSEventProto-24)) {
		return false
	}
	proto := e.ids.xssPseudoProto
	return sc.TrackActiveChainMask(ragel.TrackRaw) == 0 && sc.TrackActiveChainMask(dec) == uint64(1)<<proto &&
		sc.TrackUnfencedHits(dec, proto) == 1 && sc.TrackChainHits(dec, proto) == 1
}

// A title can begin with a SQL verb or contain a conjunction. This
// weaker interpretation applies only to an otherwise unconfirmed
// request. Never use it for the early, confirmed-click exception.
func clickCaption(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x) bool {
	const raw, dec = ragel.TrackRaw, ragel.TrackDecoded
	const hints = timeHints | 1<<(DimPrimXSSEventProto-24) | 1<<(DimPrimSQLDML-24)
	if f.loc != LocCookie || f.name != "s_sq" || m.truncated || m.broken || m.conflict || m.overflow || m.identifier ||
		v[DimPrimXSSEventProto] < minHTTPValueRisk || !sc.TrackHasFlag(raw, e.flags.captionRecord) ||
		!clickEnvelope(f, m, sc, e) || !singleFamily(v[:], hints) || sc.HasFlag(e.flags.hardSQLCore) ||
		sc.HasFlag(e.flags.hardSQLConfirm) || sc.HasFlag(e.flags.doubleDash) || sc.TrackActiveChainWords(raw) != [ragel.DirtyChainWords]uint64{} {
		return false
	}
	p := sc.TrackSubState(raw, e.subs.docCtx).(*docContextTrackState).click
	a, z, i := int(p.page), int(p.link), int(p.pid)
	end := i + z - a
	if a == 0 || a >= z || z >= i || end > len(f.value) || z-a > 256 || f.value[a:z] != f.value[i:end] ||
		!httpHasPrefixFold([]byte(f.value[end:]), "%2526") {
		return false
	}
	words := sc.TrackActiveChainWords(dec)
	id := e.ids.xssPseudoProto
	if sc.TrackChainHits(dec, id) != 1 || sc.TrackUnfencedHits(dec, id) != 1 ||
		sc.TrackChainDepth(dec, e.ids.sqlSelectFrom) > 1.0/3 || sc.TrackChainHits(dec, e.ids.sqlTimeBlind) != 0 {
		return false
	}
	for _, k := range [...]ragel.ChainID{id, e.ids.sqlSelectFrom, e.ids.sqlTimeBlind} {
		words[k/64] &^= 1 << (k % 64)
	}
	return words == [ragel.DirtyChainWords]uint64{}
}

// A complete JSON string has at least one backslash for every interior
// double quote. Account separately for layout escapes recorded by the
// parser. Only quotes may collapse on the normalized lane. The caller
// requires all other risk-bearing fields to have independent proofs.
func quotedJSONDisplay(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine) bool {
	st := &sc.Stats
	if f.loc != LocBody || m.container != httpJSON || m.literal || m.filename ||
		st.BytesTotal != len(f.value) || !st.HasDecoded || !cleanHTTPTextTracks(st) ||
		st.NestedLayers != 1 || st.URLEncBytes != 0 || st.Backslashes < 2 {
		return false
	}
	quotes := st.QuotesDouble
	switch m.component {
	case httpValueOnly:
	case httpNameOnly:
		// The synthetic key lane includes its two delimiting quotes.
		if len(f.value) != len(f.name)+3 || f.value[0] != '"' || f.value[len(f.value)-2:] != `":` {
			return false
		}
		quotes -= 2
	default:
		return false
	}
	return quotes+int(m.layoutEscapes) == st.Backslashes && st.BytesTotal-st.NormLen == quotes &&
		sameDisplayTracks(sc, e, displayJSON)
}

// Treat an XML media type as a hint only. Require the same complete
// display expressions before and after expanding just escaped brackets.
// This proof makes no assertion about the validity of the XML envelope.
func escapedXMLDisplay(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine) bool {
	st := &sc.Stats
	n := st.HTMLEntCount
	if f.loc != LocBody || f.name != "_body" || m.container != httpOpaque || m.component != httpValueOnly ||
		m.filename || !st.HasDecoded || st.BytesTotal != len(f.value) || st.BytesTotal > 4096 ||
		!st.ValidUTF8 || !st.NormValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.QueryPlusDecoded || st.NestedLayers != 1 || st.URLEncBytes != 0 || st.HexUniEsc != 0 ||
		st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.Backslashes != 0 ||
		st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0 ||
		st.RawTrim.FirstByte != '<' || st.RawTrim.LastByte != '>' || st.Freq['!'] != 0 ||
		n < 2 || n != int(st.Freq['&']) || st.BytesTotal-st.NormLen != 3*n ||
		int(sc.TrackSlot(ragel.TrackRaw, e.slots.displayAngles)) != n {
		return false
	}
	return sameDisplayTracks(sc, e, displayLiteral)
}

func sameDisplayTracks(sc *ragel.Scratch, e *payloadRulesEngine, spelling int32) bool {
	const raw, decoded = ragel.TrackRaw, ragel.TrackDecoded
	return sc.TrackReg(raw, e.regs.displayExpression) == spelling &&
		sc.TrackReg(decoded, e.regs.displayExpression) == displayLiteral &&
		sc.TrackChainHits(raw, e.ids.sstiExprGadget) == sc.TrackChainHits(decoded, e.ids.sstiExprGadget) &&
		verifiedDisplay(e, sc, raw) && verifiedDisplay(e, sc, decoded) &&
		sc.TrackHasFlag(raw, e.flags.sizedIcon) == sc.TrackHasFlag(decoded, e.flags.sizedIcon) &&
		corroborateIcon(e, sc, decoded)
}

var escapedTextSyntax = ragel.BuildByteSetMask("/%:=\"'<>\x60$|{}[];#&@")

// Only the entity-count heuristic is explained. The raw parser accounts for
// every quote. Require exactly its contraction on the normalized track,
// and no partial or complete attack chain on either track.
func entityRecord(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x) bool {
	const raw, dec = ragel.TrackRaw, ragel.TrackDecoded
	st := &sc.Stats
	if f.loc != LocBody || m.component != httpValueOnly || m.container != httpJSON || m.literal ||
		m.filename || m.noTrack || m.residual || m.invalidEscapes != 0 || st.BytesTotal != len(f.value) ||
		st.BytesTotal > maxEntityRecord || !sc.TrackHasFlag(raw, e.flags.entityRecord) || !st.HasDecoded ||
		st.NestedLayers != 1 || !st.ValidUTF8 || !st.NormValidUTF8 || st.B64Len != 0 ||
		st.QueryPlusDecoded || st.URLEncBytes != 0 || st.HexUniEsc != 0 || st.CommentHits != 0 ||
		st.EvasionUnicodeHits != 0 || st.NullBytes != 0 || st.Ctrls != 0 || st.HTMLEntCount != int(st.Freq['&']) ||
		st.BytesTotal-st.NormLen != 5*st.HTMLEntCount || st.NormTrim.FirstByte != '{' || st.NormTrim.LastByte != '}' ||
		!singleFamily(v[:], 1<<(Dim2xEvasionPackerObfusc-24)) || sc.TrackActiveChainMask(raw)|sc.TrackActiveChainMask(dec) != 0 {
		return false
	}
	role, _ := httpFieldRole(f.name, f.loc, m.shape, m.fit)
	return role == HTTPRoleDocument && !isNavigationTarget(f.name)
}

// Resolve the escape-count heuristic only. Actual packer chains, mixed
// escapes, control bytes and independent cues remain protected. The JSON
// parser already checked every escape while walking the string.
func escapedLetterText(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x) bool {
	st := &sc.Stats
	if m.container != httpJSON || m.component != httpValueOnly || m.filename || st.BytesTotal != len(f.value) ||
		st.BytesTotal > 4096 || st.NullBytes > 0 || st.Ctrls > 0 || !st.ValidUTF8 || !st.HasDecoded ||
		st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0 || st.HexUniEsc < 5 ||
		st.HexUniEsc != int(st.Freq['\\']) || st.NestedLayers > 1 || st.BytesTotal-st.NormLen != 5*st.HexUniEsc ||
		st.URLEncBytes != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 || st.CommentHits != 0 ||
		st.B64Len != 0 || st.NormAlphas < 6 || st.NormBlanks == 0 || httpValueIntersects(st.RawByteMask, escapedTextSyntax) ||
		v[Dim2xEvasionPackerObfusc] != .92 || !singleFamily(v[:], 1<<(Dim2xEvasionPackerObfusc-24)) {
		return false
	}
	role, _ := httpFieldRole(f.name, f.loc, m.shape, m.fit)
	return role == HTTPRoleText && !isNavigationTarget(f.name) &&
		sc.TrackChainHits(ragel.TrackRaw, e.ids.packerObfusc) == 0 && sc.TrackChainHits(ragel.TrackDecoded, e.ids.packerObfusc) == 0
}

func httpVersionKey(k string) bool {
	n := len(k) - len("version")
	if n < 0 || !httpEqualFold([]byte(k[n:]), "version") {
		return false
	}
	return n == 0 || k[n] == 'V' && k[n-1] >= 'a' && k[n-1] <= 'z' || k[n-1] == '_' || k[n-1] == '-'
}

// In a JSON metric query, a matcher ending in two wildcard dots can
// create the raw bytes "..\\" at a string boundary. Require a complete
// selector with a regex and a range or aggregation. Every backslash must
// be accounted for by a quoted label boundary. The field grammar admits
// no slash, escape or nested expression inside a matcher. Preserve all
// other families, repeated-parameter ambiguity and independent cues.
func verifiedMetricQuery(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, v *PVec2x) bool {
	const path = 1 << (DimPrimPathTraversal - 24)
	if f.loc != LocBody || m.container != httpJSON || m.component != httpValueOnly ||
		m.literal || m.filename || m.noTrack || m.invalidEscapes != 0 || m.unstable || m.residual ||
		v[DimPrimPathTraversal] < minHTTPValueRisk || !singleFamily(v[:], path) {
		return false
	}
	field := sc.FieldSyntax()
	if !nativeFieldMapped(field, ragel.FieldJSONString) {
		return false
	}
	st, g := &sc.Stats, &field.Summary.PromQL
	return g.Status == ragel.SyntaxComplete && g.Depth <= 16 && g.Patterns > 0 && (g.Range || g.Grouped) &&
		st.BytesTotal == len(f.value) && st.BytesTotal <= 1024 && st.Ctrls == 0 && st.HighBytes == 0 &&
		st.NullBytes == 0 && st.Freq['/'] == 0 && st.B64Len == 0 && st.URLEncBytes == 0 &&
		st.Backslashes == 2*int(g.Matchers) && st.Backslashes == int(field.Changes) &&
		int(field.Mapped)+st.Backslashes == st.BytesTotal && uint64(field.Mapped) == field.Summary.Bytes
}

// Negative means the only anomalous bytes so far fit packed RPC data.
// Zero after blockPass rules out a marker, even if later fields look safe.
const packedRPCPrefix = -1

// markerCandidate never skips a field or clears blockPass. A positive index
// still requires the sole cue across all N to be a control-ratio signal in
// this exact slot, with complete coverage and no independent confirmation.
func (w *HTTPRegionWorkspace) markerCandidate(i int, sc *ragel.Scratch) int {
	prev := w.values.markerIndex
	if w.values.blockPass && prev == 0 {
		return 0
	}
	if !w.values.blockPass && w.budget.markerBytes != 0 && w.isolatedTerminator(i, sc) {
		return i + 1
	}
	f, m, s := w.frame.batch.slots[i], &w.views.fields[i], &sc.Stats
	if f.loc != LocBody || m.container != httpRPC || m.component != httpValueOnly ||
		m.truncated || m.conflict || m.broken || m.identifier || m.overflow || m.filename ||
		s.B64Len != 0 || !s.ValidUTF8 || s.BytesTotal != len(f.value) ||
		!strings.HasPrefix(f.name, "grpc.") {
		return 0
	}
	if s.NullBytes != 0 || s.HasDecoded {
		if prev <= 0 && packedRPCPadding(w.frame.batch.rawSlices[i], sc) {
			return i + 1
		}
		return 0
	}
	if len(f.value) == 1 && f.value[0] < ' ' && s.Ctrls == 1 && prev <= 0 {
		return i + 1
	}
	// A separate packed fixed32/64 may contain control bytes. Only admit
	// isolated binary fragments without textual runs or active syntax.
	if (len(f.value) != 4 && len(f.value) != 8) || s.HighBytes+s.Digits == 0 || s.Ctrls == 0 ||
		sc.TrackActiveChainWords(ragel.TrackRaw) != [ragel.DirtyChainWords]uint64{} {
		return 0
	}
	run := 0
	for j := 0; j < len(f.value); j++ {
		c := f.value[j]
		if c < ' ' || c >= 0x7f || c >= '0' && c <= '9' {
			run = 0
			continue
		}
		run++
		if run >= 3 || strings.IndexByte("<>$;|`'\"%/\\{}()", c) >= 0 {
			return 0
		}
	}
	if prev > 0 {
		return prev
	}
	return packedRPCPrefix
}

// A single little-endian fixed-width value can have all its low bytes
// cleared. Without a schema this is only a possible explanation for the
// control ratio. Require an isolated high byte, no text, and no change
// other than replacing the contiguous NUL padding with spaces.
func packedRPCPadding(raw []byte, sc *ragel.Scratch) bool {
	n, st := len(raw), &sc.Stats
	if n != 4 && n != 8 || st.NullBytes < n-2 || st.Ctrls != n-1 ||
		st.Alphas != 0 || st.HighBytes != 0 || !st.HasDecoded || !st.NormValidUTF8 ||
		st.NormLen != n || hasProtoASCIIExploitPunct(raw) ||
		sc.TrackActiveChainWords(ragel.TrackRaw) != [ragel.DirtyChainWords]uint64{} ||
		sc.TrackActiveChainWords(ragel.TrackDecoded) != [ragel.DirtyChainWords]uint64{} {
		return false
	}
	norm := sc.NormBytes()
	for i, c := range raw {
		if i < st.NullBytes {
			if c != 0 || norm[i] != ' ' {
				return false
			}
		} else if c != norm[i] || c == '\r' || c == '\n' {
			return false
		}
	}
	return raw[n-1] >= ' ' && raw[n-1] < 0x7f
}

// Use the original field and its actual transport. A generic decoded
// lane may also strip comments, delimiters or nested escapes. Those
// transformations cannot establish that a field was just a caption.
func verifiedCaption(raw []byte, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) bool {
	st := &sc.Stats
	form := f.loc == LocQuery || f.loc == LocBody && m.container == httpForm
	if !form && !(f.loc == LocBody && m.container == httpJSON) ||
		len(raw) > 3*maxNumericView || m.component != httpValueOnly || m.filename || m.noTrack ||
		m.invalidEscapes != 0 || !isFullFieldScan(raw, f, m, st) || !st.ValidUTF8 || st.NullBytes != 0 ||
		st.B64Len != 0 || st.BidiMarkHits != 0 || st.HexUniEsc != 0 || st.HasFences ||
		reservedHTTPKey([]byte(f.name)) || linkRole([]byte(f.name)) || isNavigationTarget(f.name) {
		return false
	}
	if !form || st.URLEncBytes == 0 && !st.QueryPlusDecoded {
		return classifyCaption(raw) != TextUnclassified
	}
	var buf [3 * maxNumericView]byte
	view, ok := singlePercentDecodeUTF8(raw, true, buf[:0])
	if !ok || len(view) > maxNumericView {
		return false
	}
	// regexp may retain its input during matching. Keep the transport
	// buffer on the stack and reuse the short alternative-view storage.
	scratch := numericViewPool.Get().(*[maxNumericView]byte)
	n := copy(scratch[:], view)
	identified := classifyCaption(scratch[:n]) != TextUnclassified
	clear(scratch[:n])
	numericViewPool.Put(scratch)
	return identified
}
