//go:build minirehs_regions

package secvec

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

// A file stem and extension can both occur strictly inside a longer
// identifier in an asset path. Require both boundaries to be absent
// around the same dotted match. Real extensions, backups, directory
// matches, encoded paths and mixed content keep their original vote.
func embeddedFileWord(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine) bool {
	b := f.value
	if (f.loc != LocPath && !(f.loc == LocBody && m.container == httpJSON)) ||
		m.component != httpValueOnly || m.identifier || m.literal || m.filename || m.noTrack || m.truncated ||
		m.broken || m.conflict || m.overflow || st.BytesTotal != len(b) || len(b) < 8 || len(b) > fieldplan.MaxArgumentBytes ||
		b[0] != '/' || b[1] == '/' || st.HasDecoded || st.B64Len != 0 || st.HighBytes != 0 || st.Freq['.'] != 1 ||
		st.Alphas+st.Digits+int(st.Freq['_']+st.Freq['-']+st.Freq['/'])+1 != len(b) ||
		acts.Chain(ragel.TrackRaw, e.ids.pathSensitiveFile).Hits != 1 {
		return false
	}
	h, ok := (trackRelations{acts, ragel.TrackRaw, len(b)}).span(e.ids.pathSensitiveFile)
	if !ok || h.from < 2 || h.to+3 > len(b) || h.to-h.from > 32 || !isASCIIAlphaByte(b[h.from]) ||
		!isASCIIAlphaByte(b[h.to-1]) || b[h.from-1] != '_' && !isASCIIAlphaByte(b[h.from-1]) ||
		!isASCIIAlphaByte(b[h.to]) || !isASCIIAlphaByte(b[h.to+1]) || !isASCIIAlphaByte(b[h.to+2]) {
		return false
	}
	match := b[h.from:h.to]
	return strings.IndexByte(match, '.') > 0 && strings.IndexByte(match, '/') < 0
}

// A high retrieval rank does not by itself imply another active chain.
// Require every byte to be a letter or one punctuation mark on a complete
// scalar. Preserve the original conflict bit for all other resolutions.
// NeutralRank measures the part of rank admission depending on the field
// alone. A live consumer must additionally establish that the action
// result has no active decision chain before using this classification.
type NeutralRank struct {
	Location                                ParamLocation
	Width                                   int
	Risk                                    float32
	NonValue, Untracked, Overflow, Filename bool
}

func neutralRankedFieldOutput(loc ParamLocation, m *httpFieldMeta, st *ragel.StreamStats, acts ragel.ActionFacts, zeroEffects bool) bool {
	return neutralRankedShape(loc, m.valueWidth, m, st, m.risk) &&
		(zeroEffects || acts.ChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{})
}

// A shape alone does not discharge a conflict. Its originating view must
// independently certify that it has no decision chain.
func neutralRankedShape(loc ParamLocation, width int, m *httpFieldMeta, st *ragel.StreamStats, risk float32) bool {
	return (NeutralRank{Location: loc, Width: width, Risk: risk, NonValue: m.component != httpValueOnly, Untracked: m.noTrack, Overflow: m.overflow, Filename: m.filename}).Matches(st)
}

// Matches takes only committed statistics. A missing measurement cannot qualify.
func (r NeutralRank) Matches(st *ragel.StreamStats) bool {
	return st != nil && r.Risk == 0 && !r.Untracked && !r.Overflow && !r.Filename &&
		(r.Location == LocQuery || r.Location == LocBody) && !r.NonValue && !st.HasDecoded && st.B64Len == 0 && st.BytesTotal == r.Width && st.Alphas > 0 &&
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

func (w *HTTPRegionWorkspace) verifyStructure(index int, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, v *PVec2x, dst *httpValueSlot) HTTPResolution {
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
	if v[Dim2xSubCRLFHeaderSplit] >= minHTTPValueRisk &&
		(verifiedLineRecord(out, st, acts, f, m, e) ||
			verifiedHTTPMessageRecord(out, st, acts, f, m, e, v)) {
		if dst != nil {
			dst.verifiedStructuredDoc = true
		}
		return HTTPResolvedMetadata
	}
	if (st.HighBytes >= 6 || st.NormHighBytes >= 6) &&
		verifiedCaption(out, st, acts, f, m, e) {
		if dst != nil {
			dst.verifiedStructuredDoc = true
		}
		return HTTPResolvedMetadata
	}
	if (v[DimPrimXXEEntity] >= minHTTPValueRisk || v[DimPrimXSSTagDOM] >= minHTTPValueRisk) &&
		!m.keyFacts.has(useReserved) && !m.keyFacts.link() && m.keyFacts.uses&useNavigation == 0 {
		if w.verifiedHTMLExample(out, st, acts, f, m) {
			if dst != nil {
				dst.verifiedStructuredDoc = true
			}
			return HTTPResolvedMetadata
		}
	}
	if m.dotQuote && verifiedMetricQuery(f, m, st, acts, v) {
		return HTTPResolvedReportQuery
	}
	if m.encodedLabels && f.loc == LocCookie {
		return HTTPResolvedMetadata
	}
	if v[DimPrimSQLDML] >= minHTTPValueRisk || v[DimPrimSQLFunc] >= minHTTPValueRisk ||
		v[DimPrimTautology] >= minHTTPValueRisk || v[Dim2xSubSQLiTimeError] >= minHTTPValueRisk ||
		v[Dim2xSubSQLiUnionStack] >= minHTTPValueRisk {
		if v[DimPrimSQLDML] >= minHTTPValueRisk &&
			(reportQueryFieldOutput(f, m, st, acts, e, v) || w.context.readPath != "" && w.publishedReadOutput(f, m, out, st, acts, v)) {
			return HTTPResolvedReportQuery
		}
		if verifiedORMQuery(out, st, acts, f, m, e, v) {
			if dst != nil {
				dst.verifiedORM = true
			}
			return HTTPResolvedReportQuery
		}
	}
	if f.loc == LocCookie && f.name == "s_sq" && v[DimPrimXSSEventProto] >= minHTTPValueRisk &&
		clickEnvelope(f, m, st, acts, e) && verifiedClick(acts, e, v) {
		return HTTPResolvedInertLink
	}
	if m.escapedLetters && escapedLetterText(f, m, st, acts, e, v) {
		return HTTPResolvedMetadata
	}
	if v[Dim2xEvasionPackerObfusc] == .92 && st.HTMLEntCount >= 6 && entityRecord(f, m, st, acts, e, v) {
		return HTTPResolvedMetadata
	}
	const templateHints = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24)
	simple := simpleHTTPText(st)
	if v[DimPrimTemplateExpr] >= minHTTPValueRisk && singleFamily(v[:], templateHints) {
		if acts.AnyFlag(e.flags.sizedIcon) && (m.component != httpValueOnly || m.filename || f.loc == LocPath ||
			f.loc == LocHeader || len(f.value) != st.BytesTotal || m.keyFacts.has(useNavigation)) {
			return 0
		}
		if simple && displayFieldOutput(e, out, st, acts, m.container == httpJSON) ||
			quotedJSONDisplay(f, m, out, st, acts, e) || w.context.xml && escapedXMLDisplay(f, m, out, st, acts, e) {
			if dst != nil && verifiedDeclarativeTemplate(out, st, acts, f, m, e, v) {
				dst.verifiedTemplate = true
			}
			return HTTPResolvedTemplate
		}
	}
	if (v[DimPrimTemplateExpr] >= minHTTPValueRisk || v[Dim2xSubSSTIEngine] >= minHTTPValueRisk ||
		acts.AnyFlag(e.flags.erbOpenTag) || acts.AnyFlag(e.flags.tmplDelims) ||
		(v[DimPrimPathTraversal] >= minHTTPValueRisk && hasPugExtensionCue(out, st.HasDecoded))) &&
		verifiedDeclarativeTemplate(out, st, acts, f, m, e, v) {
		if dst != nil {
			dst.verifiedTemplate = true
		}
		return HTTPResolvedTemplate
	}
	if (v[DimPrimXXEEntity] >= minHTTPValueRisk || v[DimPrimXSSTagDOM] >= minHTTPValueRisk || v[DimPrimPathTraversal] >= minHTTPValueRisk) &&
		verifiedInertXMLDocument(out, st, acts, f, m, e, v) {
		if dst != nil {
			dst.verifiedStructuredDoc = true
		}
		return HTTPResolvedMetadata
	}
	if (v[DimPrimDeserMagic] >= minHTTPValueRisk || v[Dim2xSubDeserJavaJSON] >= minHTTPValueRisk ||
		v[Dim2xFormatProtoAnomaly] >= minHTTPValueRisk || v[DimPrimPathTraversal] >= minHTTPValueRisk) &&
		verifiedInertCodeConfigSnippet(out, st, acts, f, m, e, v) {
		if dst != nil {
			dst.verifiedStructuredDoc = true
		}
		return HTTPResolvedMetadata
	}
	if !simple {
		return 0
	}
	if (v[DimPrimWebShellCode] >= minHTTPValueRisk || v[DimPrimSQLDML] >= minHTTPValueRisk) &&
		verifiedCatalogText(out, f, m, st, acts, e, v) {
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
	if v[DimPrimSensitivePath] >= minHTTPValueRisk && singleFamily(v[:], 1<<(DimPrimSensitivePath-24)) && embeddedFileWord(f, m, st, acts, e) {
		return HTTPResolvedMetadata
	}
	// Only a typed variable declaration in the top-level document of
	// a GraphQL JSON request can explain this NoSQL operator. Variables
	// and sibling fields retain their own independent evidence.
	const graphHint = 1 << (DimPrimNoSQLLDAP - 24)
	if v[DimPrimNoSQLLDAP] >= minHTTPValueRisk && m.container == httpJSON && m.depth == 1 && f.name == "query" &&
		!st.HasDecoded && singleFamily(v[:], graphHint) && acts.Chain(ragel.TrackRaw, e.ids.nosqlOp).Hits == 1 &&
		acts.Chain(ragel.TrackRaw, e.ids.nosqlSSJS).Hits == 0 {
		start, end := acts.UnfencedSpan(ragel.TrackRaw, e.ids.nosqlOp)
		if start > 0 && start+1 == acts.Register(ragel.TrackRaw, e.regs.graphVariable) &&
			end > start+2 && int(end) <= len(f.value) && f.value[start] == '$' && f.value[end-1] == ':' {
			return HTTPResolvedMetadata
		}
	}
	tr := ragel.TrackRaw
	if st.HasDecoded {
		tr = ragel.TrackDecoded
	}
	if v[Dim2xSubDeserPHPPy] >= minHTTPValueRisk && f.loc != LocPath && acts.Flag(tr, e.flags.scalarArray) && singleFamily(v[:], arrayHints) {
		return HTTPResolvedPreference
	}
	if v[DimPrimXSSEventProto] >= minHTTPValueRisk && m.container == httpJSON && !st.HasDecoded &&
		st.BytesTotal <= 64 && st.Freq[':'] == 1 && st.HighBytes == 0 && st.Symbols == 1+int(st.Freq['.'])+int(st.Freq['_']) && st.Spaces == 0 &&
		httpVersionKey(f.name) && acts.Flag(tr, e.flags.versionTag) && singleFamily(v[:], eventHints) {
		return HTTPResolvedMetadata
	}
	return 0
}

// An inert numbered caption can contain a word that looks like a call,
// and a field filter can contain OR followed by a group. Require the
// grammar on the same track and account for every partial chain as well
// as completed matches. The caller separately checks all sibling fields.
func verifiedCatalogText(out ragel.RegionOutput, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine, v *PVec2x) bool {
	id := &e.ids
	if f.loc != LocBody || m.component != httpValueOnly || m.filename || m.literal || m.noTrack ||
		st.BytesTotal != len(f.value) || st.BytesTotal > 1024 || m.residual || m.invalidEscapes != 0 || m.keyFacts.has(useNavigation) {
		return false
	}
	const raw, dec = ragel.TrackRaw, ragel.TrackDecoded
	if m.container == httpJSON && !st.HasDecoded && acts.Flag(raw, e.flags.facetFilter) {
		const hints = timeHints | 1<<(DimPrimSQLDML-24) | 1<<(DimPrimTautology-24)
		possible := uint64(1)<<id.sqlTimeBlind | uint64(1)<<id.sqlQuoteTaut
		return singleFamily(v[:], hints) && !acts.AnyFlag(e.flags.hardSQLCore) &&
			acts.ActiveChains(raw)&^possible == 0 && acts.Chain(raw, id.sqlTimeBlind).Hits == 0 &&
			acts.Chain(raw, id.sqlQuoteTaut).Hits == 0
	}
	if m.container != httpForm || !st.HasDecoded || !acts.Flag(dec, e.flags.numberedTitles) ||
		!singleFamily(v[:], 1<<(DimPrimWebShellCode-24)) || acts.ActiveChains(raw) != 0 {
		return false
	}
	bare := id.webshellExecBare
	possible := uint64(1)<<bare | uint64(1)<<id.webshellExecIn
	return acts.ActiveChains(dec)&^possible == 0 && acts.Chain(dec, id.webshellExecIn).Hits == 0 &&
		acts.Chain(dec, bare).Hits == 1 && outLexBits(out, dec)&(1<<lexSysParen) != 0
}

func clickEnvelope(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine) bool {
	return m.component == httpValueOnly && !m.filename && !m.noTrack && st.BytesTotal == len(f.value) && st.BytesTotal <= clickLimit &&
		acts.Flag(ragel.TrackRaw, e.flags.inertLinkRecord) && st.HasDecoded && st.ValidUTF8 && st.NormValidUTF8 &&
		st.B64Len == 0 && st.NestedLayers == 3 && !m.residual && m.invalidEscapes == 0 && !st.QueryPlusDecoded && st.NullBytes == 0 &&
		st.Ctrls == 0 && st.CommentHits == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 && st.EvasionUnicodeHits == 0 && !acts.AnyFlag(e.flags.hardXSS)
}

func verifiedClick(acts ragel.ActionFacts, e *payloadRulesEngine, v *PVec2x) bool {
	const dec = ragel.TrackDecoded
	if !singleFamily(v[:], 1<<(DimPrimXSSEventProto-24)) {
		return false
	}
	proto := e.ids.xssPseudoProto
	p := acts.Chain(dec, proto)
	return acts.ActiveChains(ragel.TrackRaw) == 0 && acts.ActiveChains(dec) == uint64(1)<<proto &&
		p.Unfenced == 1 && p.Hits == 1
}

// A title can begin with a SQL verb or contain a conjunction. This
// weaker interpretation applies only to an otherwise unconfirmed
// request. Never use it for the early, confirmed-click exception.
func clickCaption(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine, v *PVec2x) bool {
	const raw, dec = ragel.TrackRaw, ragel.TrackDecoded
	const hints = timeHints | 1<<(DimPrimXSSEventProto-24) | 1<<(DimPrimSQLDML-24)
	if f.loc != LocCookie || f.name != "s_sq" || m.truncated || m.broken || m.conflict || m.overflow || m.identifier ||
		v[DimPrimXSSEventProto] < minHTTPValueRisk || !acts.Flag(raw, e.flags.captionRecord) ||
		!clickEnvelope(f, m, st, acts, e) || !singleFamily(v[:], hints) || acts.AnyFlag(e.flags.hardSQLCore) ||
		acts.AnyFlag(e.flags.hardSQLConfirm) || acts.AnyFlag(e.flags.doubleDash) || acts.ChainWords(raw) != [ragel.DirtyChainWords]uint64{} {
		return false
	}
	if acts.Register(raw, e.regs.docObsFacts)&docObsClickMatched == 0 {
		return false
	}
	words := acts.ChainWords(dec)
	id := e.ids.xssPseudoProto
	p := acts.Chain(dec, id)
	if p.Hits != 1 || p.Unfenced != 1 ||
		acts.Chain(dec, e.ids.sqlSelectFrom).Depth > 1.0/3 || acts.Chain(dec, e.ids.sqlTimeBlind).Hits != 0 {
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
func quotedJSONDisplay(f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine) bool {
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
		sameDisplayTracks(out, st, acts, e, displayJSON)
}

// Treat an XML media type as a hint only. Require the same complete
// display expressions before and after expanding just escaped brackets.
// This proof makes no assertion about the validity of the XML envelope.
func escapedXMLDisplay(f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine) bool {
	n := st.HTMLEntCount
	if f.loc != LocBody || f.name != "_body" || m.container != httpOpaque || m.component != httpValueOnly ||
		m.filename || !st.HasDecoded || st.BytesTotal != len(f.value) || st.BytesTotal > 4096 ||
		!st.ValidUTF8 || !st.NormValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.QueryPlusDecoded || st.NestedLayers != 1 || st.URLEncBytes != 0 || st.HexUniEsc != 0 ||
		st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.Backslashes != 0 ||
		st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0 ||
		st.RawTrim.FirstByte != '<' || st.RawTrim.LastByte != '>' || st.Freq['!'] != 0 ||
		n < 2 || n != int(st.Freq['&']) || st.BytesTotal-st.NormLen != 3*n ||
		int(acts.Slot(ragel.TrackRaw, e.slots.displayAngles)) != n {
		return false
	}
	return sameDisplayTracks(out, st, acts, e, displayLiteral)
}

func sameDisplayTracks(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine, spelling int32) bool {
	const raw, decoded = ragel.TrackRaw, ragel.TrackDecoded
	return acts.Register(raw, e.regs.displayExpression) == spelling &&
		acts.Register(decoded, e.regs.displayExpression) == displayLiteral &&
		acts.Chain(raw, e.ids.sstiExprGadget).Hits == acts.Chain(decoded, e.ids.sstiExprGadget).Hits &&
		verifiedDisplayOutput(e, acts, raw) && verifiedDisplayOutput(e, acts, decoded) &&
		acts.Flag(raw, e.flags.sizedIcon) == acts.Flag(decoded, e.flags.sizedIcon) &&
		corroborateIconOutput(e, out, st, acts, decoded)
}

var escapedTextSyntax = ragel.BuildByteSetMask("/%:=\"'<>\x60$|{}[];#&@")

// Only the entity-count heuristic is explained. The raw parser accounts for
// every quote. Require exactly its contraction on the normalized track,
// and no partial or complete attack chain on either track.
func entityRecord(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine, v *PVec2x) bool {
	const raw, dec = ragel.TrackRaw, ragel.TrackDecoded
	if f.loc != LocBody || m.component != httpValueOnly || m.container != httpJSON || m.literal ||
		m.filename || m.noTrack || m.residual || m.invalidEscapes != 0 || st.BytesTotal != len(f.value) ||
		st.BytesTotal > maxEntityRecord || !acts.Flag(raw, e.flags.entityRecord) || !st.HasDecoded ||
		st.NestedLayers != 1 || !st.ValidUTF8 || !st.NormValidUTF8 || st.B64Len != 0 ||
		st.QueryPlusDecoded || st.URLEncBytes != 0 || st.HexUniEsc != 0 || st.CommentHits != 0 ||
		st.EvasionUnicodeHits != 0 || st.NullBytes != 0 || st.Ctrls != 0 || st.HTMLEntCount != int(st.Freq['&']) ||
		st.BytesTotal-st.NormLen != 5*st.HTMLEntCount || st.NormTrim.FirstByte != '{' || st.NormTrim.LastByte != '}' ||
		!singleFamily(v[:], 1<<(Dim2xEvasionPackerObfusc-24)) || acts.ActiveChains(raw)|acts.ActiveChains(dec) != 0 {
		return false
	}
	role, _ := assignFieldRole(m.keyFacts.role, f.loc, m.shape, m.fit)
	return role == HTTPRoleDocument && m.keyFacts.uses&useNavigation == 0
}

// Resolve the escape-count heuristic only. Actual packer chains, mixed
// escapes, control bytes and independent cues remain protected. The JSON
// parser already checked every escape while walking the string.
func escapedLetterText(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine, v *PVec2x) bool {
	if m.container != httpJSON || m.component != httpValueOnly || m.filename || st.BytesTotal != len(f.value) ||
		st.BytesTotal > 4096 || st.NullBytes > 0 || st.Ctrls > 0 || !st.ValidUTF8 || !st.HasDecoded ||
		st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0 || st.HexUniEsc < 5 ||
		st.HexUniEsc != int(st.Freq['\\']) || st.NestedLayers > 1 || st.BytesTotal-st.NormLen != 5*st.HexUniEsc ||
		st.URLEncBytes != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 || st.CommentHits != 0 ||
		st.B64Len != 0 || st.NormAlphas < 6 || st.NormBlanks == 0 || httpValueIntersects(st.RawByteMask, escapedTextSyntax) ||
		v[Dim2xEvasionPackerObfusc] != .92 || !singleFamily(v[:], 1<<(Dim2xEvasionPackerObfusc-24)) {
		return false
	}
	role, _ := assignFieldRole(m.keyFacts.role, f.loc, m.shape, m.fit)
	return role == HTTPRoleText && m.keyFacts.uses&useNavigation == 0 &&
		acts.Chain(ragel.TrackRaw, e.ids.packerObfusc).Hits == 0 && acts.Chain(ragel.TrackDecoded, e.ids.packerObfusc).Hits == 0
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
func verifiedMetricQuery(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, acts ragel.ActionFacts, v *PVec2x) bool {
	const path = 1 << (DimPrimPathTraversal - 24)
	if f.loc != LocBody || m.container != httpJSON || m.component != httpValueOnly ||
		m.literal || m.filename || m.noTrack || m.invalidEscapes != 0 || m.unstable || m.residual ||
		v[DimPrimPathTraversal] < minHTTPValueRisk || !singleFamily(v[:], path) {
		return false
	}
	obs := acts.FieldReduction()
	var sum ragel.SyntaxSummary
	if obs.Summary.Read(&sum) == nil {
		return false
	}
	cov := obs.Coverage()
	mapped, ok := obs.MappedBytes()
	if !ok || cov.Encoding != ragel.FieldJSONString || cov.ErrorAt != -1 || cov.Limited || cov.Runs > ragel.MaxSyntaxEdits {
		return false
	}
	g := &sum.PromQL
	return g.Status == ragel.SyntaxComplete && g.Depth <= 16 && g.Patterns > 0 && (g.Range || g.Grouped) &&
		st.BytesTotal == len(f.value) && st.BytesTotal <= 1024 && st.Ctrls == 0 && st.HighBytes == 0 &&
		st.NullBytes == 0 && st.Freq['/'] == 0 && st.B64Len == 0 && st.URLEncBytes == 0 &&
		st.Backslashes == 2*int(g.Matchers) && st.Backslashes == int(cov.Changes) &&
		int(mapped)+st.Backslashes == st.BytesTotal && uint64(mapped) == sum.Bytes
}

// Negative means the only anomalous bytes so far fit packed RPC data.
// Zero after blockPass rules out a marker, even if later fields look safe.
const packedRPCPrefix = -1

// Use the original field and its actual transport. A generic decoded
// lane may also strip comments, delimiters or nested escapes. Those
// transformations cannot establish that a field was just a caption.
func verifiedCaption(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, m *httpFieldMeta, e *payloadRulesEngine) bool {
	rawWidth := out.Width()
	form := f.loc == LocQuery || f.loc == LocBody && m.container == httpForm
	if !form && !(f.loc == LocBody && m.container == httpJSON) ||
		rawWidth > 3*maxNumericView || m.component != httpValueOnly || m.filename || m.noTrack ||
		m.invalidEscapes != 0 || !isFullFieldScanMeta(rawWidth, f, m, st) || !st.ValidUTF8 || st.NullBytes != 0 ||
		st.B64Len != 0 || st.BidiMarkHits != 0 || st.HexUniEsc != 0 || st.HasFences ||
		m.keyFacts.has(useReserved) || m.keyFacts.link() || m.keyFacts.has(useNavigation) {
		return false
	}
	var view *ragel.PercentPlan
	if form && (st.URLEncBytes != 0 || st.QueryPlusDecoded) {
		view = viewPctFormUTF8
	}
	cls, ok := vecplan.Caption().Read(out.Facts(), view)
	return ok && cls != 0
}
