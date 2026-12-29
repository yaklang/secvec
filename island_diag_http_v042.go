//go:build minirehs_regions

package secvec

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// islandDiagFieldEntry captures zero-intrusion diagnostic observations for one HTTP field
// ONLY when HTTPRegionWorkspace.islandDiag != nil.
type islandDiagFieldEntry struct {
	observed       bool
	level          IslandLevel
	litMask        LampMask
	legacyLitMask  LampMask
	yieldMask      LampMask
	activeGrammars uint32
	elapsedNs      int64
	hits           []IslandLampHit
	yieldFamily    string
	yieldSpan      [2]int
	recover        bool
	atoms          []IslandAtomSummary
	stackStall     string
}

type islandDiagSlot struct {
	loc    ParamLocation
	name   string
	length int
}

// Preserve the actual admitted fields. Re-dissecting with an empty budget
// can renumber slots or invent fields the detector never processed.
func (s *islandDiagSession) bindFields(slots []httpParamRef, values [][]byte) {
	s.slots = make([]islandDiagSlot, len(slots))
	s.values = make([][]byte, len(values))
	for i, f := range slots {
		s.slots[i] = islandDiagSlot{loc: f.loc, name: f.name, length: len(values[i])}
		s.values[i] = values[i]
	}
}

func (s *islandDiagSession) rawAt(index int) []byte {
	if s == nil || uint(index) >= uint(len(s.values)) {
		return nil
	}
	return s.values[index]
}

// islandDiagSession is attached to HTTPRegionWorkspace ONLY during DiagnoseHTTPIslands
// or ProfileHTTPIslandCorpus calls. In production w.islandDiag is nil (0 overhead).
type islandDiagSession struct {
	slots         []islandDiagSlot
	values        [][]byte
	collectHits   bool
	compareLegacy bool
	fields        []islandDiagFieldEntry

	// Corpus accumulators
	funnel       IslandFunnelStats
	litCounts    [NumIslandLamps]int64
	legacyCounts [NumIslandLamps]int64
	yieldCounts  [NumIslandLamps]int64
	impactCounts [NumIslandLamps]int64
	lampNs       [NumIslandLamps]int64
}

func (s *islandDiagSession) beginRequest(numSlots int) {
	if cap(s.fields) < numSlots {
		s.fields = make([]islandDiagFieldEntry, numSlots)
	} else {
		s.fields = s.fields[:numSlots]
		clear(s.fields)
	}
}

func (s *islandDiagSession) recordField(index int, entry islandDiagFieldEntry) {
	if uint(index) < uint(len(s.fields)) {
		s.fields[index] = entry
	}
}

// L0 candidate structural delimiter mask on raw|norm byte sets:
// '{', '}', '[', ']', '(', ')', '<', '>', '\”, '"', '`', ';', '|', '&', '$',
// '=', '/', '\\', ':', '.', ',', '*', '-', '#', '%', '\n', '\r', '\x00'
const (
	l0StructMask0 uint64 = (1 << 0) | (1 << '\n') | (1 << '\r') |
		(1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') | (1 << '&') | (1 << '\'') |
		(1 << '(') | (1 << ')') | (1 << '*') | (1 << ',') | (1 << '-') | (1 << '.') |
		(1 << '/') | (1 << ':') | (1 << ';') | (1 << '<') | (1 << '=') | (1 << '>')
	l0StructMask1 uint64 = (1 << ('[' - 64)) | (1 << ('\\' - 64)) | (1 << (']' - 64)) |
		(1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('|' - 64)) | (1 << ('}' - 64))
)

func isL0PhysicallySilent(st *ragel.StreamStats, v *PVec2x, observeSettings, needExplain bool) bool {
	if observeSettings || st.NullBytes != 0 ||
		st.CommentHits != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 || st.LatinFoldHits != 0 {
		return false
	}
	hasHigh := st.HighBytes != 0 || st.NormHighBytes != 0
	if hasHigh {
		if !st.ValidUTF8 || (st.HasDecoded && !st.NormValidUTF8) ||
			maskHas(&st.RawByteMask, 0xc2) || maskHas(&st.RawByteMask, 0xe2) || maskHas(&st.RawByteMask, 0xef) ||
			maskHas(&st.NormByteMask, 0xc2) || maskHas(&st.NormByteMask, 0xe2) || maskHas(&st.NormByteMask, 0xef) {
			return false
		}
	} else if (st.RawByteMask[2] | st.RawByteMask[3] | st.NormByteMask[2] | st.NormByteMask[3]) != 0 {
		return false
	}
	m0 := st.RawByteMask[0] | st.NormByteMask[0]
	m1 := st.RawByteMask[1] | st.NormByteMask[1]
	if (m0&l0StructMask0) != 0 || (m1&l0StructMask1) != 0 {
		return false
	}
	if v != nil && (v[DimPrimSSRFNetScheme] > 0 || (needExplain && hasIslandDomain(v))) {
		return false
	}
	if transferShape(st) {
		return false
	}
	return true
}

// isL0CleanUTF8NaturalLanguage short-circuits non-evasion UTF-8 multilingual natural-language
// fields (HighBytes > 0 or NormHighBytes > 0) before morpheme.Workspace falls back to slow
// rune-by-rune feedLaneRune decoding, provided C99 byte masks prove zero code-injection delimiters.
func isL0CleanUTF8NaturalLanguageOutput(out ragel.RegionOutput, width int, f httpParamRef, m *httpFieldMeta, acts ragel.ActionFacts, regs *payloadRegIDs, st *ragel.StreamStats, v *PVec2x, canShortCircuit, needExplain bool) bool {
	if !canShortCircuit || (st.HighBytes == 0 && st.NormHighBytes == 0) ||
		st.BytesTotal != width || width > 262144 || m.layers > 1 ||
		st.NullBytes != 0 || !st.ValidUTF8 || (st.HasDecoded && !st.NormValidUTF8) ||
		st.CommentHits != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 ||
		st.EvasionUnicodeHits != 0 || st.LatinFoldHits != 0 || st.HasFences {
		return false
	}
	if maskHas(&st.RawByteMask, 0xc2) || maskHas(&st.RawByteMask, 0xe2) || maskHas(&st.RawByteMask, 0xef) ||
		maskHas(&st.NormByteMask, 0xc2) || maskHas(&st.NormByteMask, 0xe2) || maskHas(&st.NormByteMask, 0xef) {
		return false
	}
	if v != nil && (maxParamSlotAttack(v) > 0 || v[DimPrimSSRFNetScheme] > 0 || (needExplain && hasIslandDomain(v))) {
		return false
	}
	const codeInj0 = ((uint64(1)<<32 - 1) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')) |
		(1 << '"') | (1 << '#') | (1 << '$') | (1 << '&') | (1 << '\'') |
		(1 << '(') | (1 << ')') | (1 << '*') | (1 << '/') | (1 << ':') |
		(1 << ';') | (1 << '<') | (1 << '=') | (1 << '>')
	const codeInj1 = (1 << ('[' - 64)) | (1 << ('\\' - 64)) | (1 << (']' - 64)) |
		(1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('|' - 64)) | (1 << ('}' - 64)) | (uint64(1) << 63)
	m0 := st.RawByteMask[0] | st.NormByteMask[0]
	m1 := st.RawByteMask[1] | st.NormByteMask[1]
	if (m0&codeInj0) != 0 || (m1&codeInj1) != 0 {
		return false
	}
	if maskHas(&st.RawByteMask, '%') {
		if !((f.loc == LocQuery || m.container == httpForm) && st.SingleLayerURL && st.HasDecoded &&
			st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3) && !maskHas(&st.NormByteMask, '%')) {
			return false
		}
	}
	lexRaw := outLexBits(out, ragel.TrackRaw)
	if (m0&(1<<'.')) != 0 && (lexRaw&(1<<lexDotDot) != 0 ||
		mappingTrack(st.RawTrim, st.RawByteMask, false) ||
		(st.HasDecoded && mappingTrack(st.NormTrim, st.NormByteMask, false)) ||
		qualifiedTrack(st.RawTrim, m0) || (st.HasDecoded && qualifiedTrack(st.NormTrim, m0))) {
		return false
	}
	if (m0&(1<<'-')) != 0 && lexRaw&(1<<lexDoubleDash) != 0 {
		return false
	}
	if countedShape(st.RawTrim, st.RawByteMask) || (st.HasDecoded && countedShape(st.NormTrim, st.NormByteMask)) || transferShape(st) {
		return false
	}
	return true
}

//go:noinline
func (w *HTTPRegionWorkspace) observeIslandWithDiag(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, v *PVec2x, x *morpheme.Workspace) {
	diag := w.islandDiag
	c := &w.context
	prevRelIdx := -1
	if c.relationAlert.Source == HTTPAlertMorpheme {
		prevRelIdx = c.relationAlert.Index
	}
	entry := islandDiagFieldEntry{observed: true}
	t0 := time.Now()
	observedWS := w.observeIslandCore(index, f, m, out, st, v, x, &entry)
	entry.elapsedNs = time.Since(t0).Nanoseconds()
	if m.island.label != 0 || m.island.end > m.island.start {
		fam := m.island.family()
		yd := islandDecision{family: fam, start: m.island.start, end: m.island.end, recover: c.islandAlert.Source == HTTPAlertMorpheme && c.islandAlert.Index == index}
		entry.yieldMask |= decisionToYieldLamp(yd, entry.litMask)
		entry.yieldFamily = fam
		entry.yieldSpan = [2]int{int(m.island.start), int(m.island.end)}
		entry.recover = yd.recover
	} else if c.relationAlert.Source == HTTPAlertMorpheme && c.relationAlert.Index == index && prevRelIdx != index {
		rd := c.relationDecision
		entry.yieldMask |= decisionToYieldLamp(rd, entry.litMask)
		entry.yieldFamily = rd.family
		entry.yieldSpan = [2]int{int(rd.start), int(rd.end)}
		entry.recover = rd.recover
	}
	if w.forceAllLamps && observedWS != nil {
		if raw := diag.rawAt(index); len(raw) > 0 {
			entry.atoms = summarizeWorkspaceAtoms(observedWS, raw)
		}
		entry.stackStall = summarizeWorkspaceStall(observedWS)
	}
	diag.recordField(index, entry)
}

func domainLampMaskFromVec(v *PVec2x) LampMask {
	if v == nil {
		return 0
	}
	var m LampMask
	if v[DimPrimSQLDML] > 0 || v[DimPrimSQLFunc] > 0 || v[DimPrimTautology] > 0 ||
		v[Dim2xSubSQLiUnionStack] > 0 || v[Dim2xSubSQLiTimeError] > 0 {
		m |= LampBit(LampSQLPredicate) | LampBit(LampSQLProjection)
	}
	if v[DimPrimXSSTagDOM] > 0 || v[DimPrimXSSEventProto] > 0 {
		m |= LampBit(LampHTMLMarkup) | LampBit(LampJSMemberCall)
	}
	if v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0 {
		m |= LampBit(LampShellDispatch)
	}
	if v[DimPrimPathTraversal] > 0 {
		m |= LampBit(LampRelativePath)
	}
	if v[DimPrimTemplateExpr] > 0 {
		m |= LampBit(LampTemplateExpr) | LampBit(LampTemplateTag)
	}
	if v[DimPrimWebShellCode] > 0 {
		m |= LampBit(LampJSMemberCall) | LampBit(LampShellDispatch)
	}
	if v[DimPrimXXEEntity] > 0 {
		m |= LampBit(LampHTMLMarkup) | LampBit(LampStylesheetXML)
	}
	if v[DimPrimNoSQLLDAP] > 0 {
		m |= LampBit(LampNoSQLOp)
	}
	return m
}

// computeLegacyGateLampMask maps the pre-v0.4.2 scattered single-byte islandGate
// booleans to the 24 LampIDs for direct Before vs After DryFireRate auditing.
func computeLegacyGateLampMask(
	gate *islandGate,
	counted, layout, service, memberWrite, linePair, transfer, members, message,
	escaped, compact, mapping, binding, interpolation, application,
	networkFile, relative, markup, tagged, relay, pattern, hypothesis bool,
) LampMask {
	var m LampMask
	if members {
		m |= LampBit(LampJSONMembers)
	}
	if counted || mapping {
		m |= LampBit(LampCountedMap)
	}
	if layout {
		m |= LampBit(LampConfigLayout)
	}
	if gate.clause || gate.filter || gate.invocation ||
		(gate.edge && (gate.numeric || gate.wide) && (gate.comparison || gate.wide)) ||
		((gate.wide || gate.interruption) && gate.numeric && gate.comparison) {
		m |= LampBit(LampSQLPredicate)
	}
	if gate.projection {
		m |= LampBit(LampSQLProjection)
	}
	if gate.indexed {
		m |= LampBit(LampNoSQLOp)
	}
	if gate.sequence {
		m |= LampBit(LampQuotedSeq)
	}
	if interpolation {
		m |= LampBit(LampTemplateTag) | LampBit(LampTemplateExpr)
	}
	if application {
		m |= LampBit(LampTemplateExpr)
	}
	if markup {
		m |= LampBit(LampStylesheetXML) | LampBit(LampHTMLMarkup)
	}
	if relay || gate.method {
		m |= LampBit(LampJSMemberCall)
	}
	if tagged {
		m |= LampBit(LampTaggedCall)
	}
	if gate.dispatch || gate.qualified {
		m |= LampBit(LampShellDispatch)
	}
	if memberWrite {
		m |= LampBit(LampMemberWrite)
	}
	if relative || networkFile {
		m |= LampBit(LampRelativePath)
	}
	if service || binding {
		m |= LampBit(LampServiceURL)
	}
	if linePair || message {
		m |= LampBit(LampEscapedLinePair)
	}
	if pattern {
		m |= LampBit(LampLiteralPctCall)
	}
	if transfer {
		m |= LampBit(LampTextTransfer)
	}
	if hypothesis || escaped || compact {
		m |= LampBit(LampHypothesis2x)
	}
	if gate.deep {
		m |= LampBit(LampBracketOverflow)
	}
	return m
}

// igniteIslandView selects exactly one activation view. Only an intact
// RegionOutput belonging to the original field supplies normalized or raw views.
func (w *HTTPRegionWorkspace) igniteIslandView(out ragel.RegionOutput, foldedRaw []byte, mode morpheme.InputMode, hits *[]IslandLampHit, words *morpheme.IdentifierField, wireBase int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, hypothesis bool) LampMask {
	o := &w.embed.islands
	useRegion := wireBase == 0
	mayJSONKeys := (st.RawByteMask[1]|st.NormByteMask[1])&(1<<('{'-64)|1<<('['-64)) != 0 &&
		(st.RawTrim.FirstByte == '{' || st.RawTrim.FirstByte == '[' ||
			(st.HasDecoded && (st.NormTrim.FirstByte == '{' || st.NormTrim.FirstByte == '[')) ||
			(f.loc == LocBody && m.container == httpJSON && st.Backslashes > 0))
	if useRegion && hits == nil && st.HighBytes == 0 && st.NormHighBytes == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 {
		if st.Backslashes == 0 && st.URLEncBytes == 0 && !st.QueryPlusDecoded {
			if words == nil {
				if mask, ok := islandIdentifiers.ActivateOutput(out, false, nil, false, islandActivation, nil, nil); ok {
					return LampMask(mask)
				}
				return AllLampsMask
			}
			if projected, ok := islandIdentifiers.BeginOutput(out, false, o.wordBuffer(), o.lexemeWork); ok {
				*words = projected
				if mayJSONKeys {
					words.RequestJSONKeys(islandJSONKeys, false)
				}
				mask, ok := words.Activate(islandActivation, nil, nil)
				if !ok {
					return AllLampsMask
				}
				return LampMask(mask)
			}
			return AllLampsMask
		}
		form := st.Backslashes == 0 && (f.loc == LocQuery || m.container == httpForm) &&
			(st.SingleLayerURL || (st.URLEncBytes == 0 && st.QueryPlusDecoded))
		record := f.loc == LocBody && m.container == httpJSON && m.quotedRecord && !hypothesis &&
			st.URLEncBytes == 0 && st.Backslashes > 0 && !maskHas(&st.NormByteMask, '\\')
		if (form || record) && st.HasDecoded && st.NormLen > 0 && out.Meta().Length(ragel.TrackDecoded) == st.NormLen {
			if words != nil {
				if projected, ok := islandIdentifiers.BeginOutput(out, true, o.wordBuffer(), o.lexemeWork); ok {
					*words = projected
					if mayJSONKeys {
						words.RequestJSONKeys(islandJSONKeys, false)
					}
					mask, ok := words.Activate(islandActivation, nil, nil)
					if !ok {
						return AllLampsMask
					}
					return LampMask(mask)
				}
			} else if mask, ok := islandIdentifiers.ActivateOutput(out, true, nil, false, islandActivation, nil, nil); ok {
				return LampMask(mask)
			}
		}
	}
	if !useRegion {
		if hits == nil && st.HighBytes == 0 && st.NormHighBytes == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 &&
			st.Backslashes == 0 && st.URLEncBytes == 0 && !st.QueryPlusDecoded {
			if words == nil {
				return IgniteL1PureASCIIFast(foldedRaw)
			}
			*words = o.beginWords(foldedRaw, ragel.RunIndex{})
			if mayJSONKeys {
				words.RequestJSONKeys(islandJSONKeys, false)
			}
			return igniteL1ASCII(foldedRaw, words)
		}
		if words == nil {
			return IgniteL1MicroDFA(foldedRaw, mode, hits)
		}
		*words = o.beginWords(foldedRaw, ragel.RunIndex{})
		return igniteL1Symbols(foldedRaw, mode, hits, words)
	}
	var events []ragel.ActivationHit
	var sink *[]ragel.ActivationHit
	if hits != nil {
		sink = &events
	}
	var jsonKeys *ragel.JSONKeyPlan
	quoted := false
	if mayJSONKeys && st.HexUniEsc == 0 && st.HTMLEntCount == 0 &&
		(st.URLEncBytes == 0 && !st.QueryPlusDecoded || f.loc == LocBody && m.container == httpJSON && !hypothesis) {
		jsonKeys = islandJSONKeys
		quoted = f.loc == LocBody && m.container == httpJSON && !hypothesis &&
			st.URLEncBytes == 0 && st.Backslashes > 0 && out.Width() >= 4 &&
			!(st.RawTrim.LeadWS == 0 && (st.RawTrim.FirstByte == '{' || st.RawTrim.FirstByte == '['))
	}
	var mask uint32
	var ok bool
	if words == nil {
		mask, ok = islandIdentifiers.ActivateOutput(out, false, jsonKeys, quoted, islandActivation, islandSymbolPlan(mode), sink)
	} else {
		var projected morpheme.IdentifierField
		projected, ok = islandIdentifiers.BeginOutput(out, false, o.wordBuffer(), o.lexemeWork)
		if ok {
			*words = projected
			if jsonKeys != nil {
				words.RequestJSONKeys(jsonKeys, quoted)
			}
			mask, ok = words.Activate(islandActivation, islandSymbolPlan(mode), sink)
		}
	}
	if !ok {
		return AllLampsMask
	}
	if hits != nil {
		var diagRaw []byte
		if w.islandDiag != nil {
			diagRaw = w.islandDiag.rawAt(out.Index())
		}
		for _, event := range events {
			excerpt := event.Logical
			if len(diagRaw) >= event.Start && event.Start >= 0 {
				excerpt = string(diagRaw[event.Start:min(len(diagRaw), max(event.End, event.Start+16))])
			}
			for id := LampID(0); id < NumIslandLamps; id++ {
				if event.Bits&(1<<id) != 0 {
					*hits = append(*hits, IslandLampHit{
						Lamp: id.String(), LampID: id, WireSpan: [2]int{event.Start, event.End},
						RawExcerpt: excerpt, LogicalExcerpt: event.Logical,
					})
				}
			}
		}
	}
	return LampMask(mask)
}

// igniteFieldLampsL1 executes the L1 dynamic 1..X logical-byte Micro-DFA and
// intersects (`&`) the ignited lamps with the field's exact protocol/container
// admission mask (`allowedMask`), eliminating single-byte union backdoors while
// preserving 100% recall against ForceAllLampsLit.
func (w *HTTPRegionWorkspace) igniteFieldLampsL1(
	out ragel.RegionOutput,
	foldedRaw []byte,
	f httpParamRef,
	m *httpFieldMeta,
	st *ragel.StreamStats,
	v *PVec2x,
	gate *islandGate,
	wireBase int,
	needExplain bool,
	counted, layout, service, memberWrite, linePair, transfer, members, message,
	escaped, compact, mapping, binding, interpolation, application,
	networkFile, relative, markup, tagged, relay, pattern, hypothesis bool,
	hitsOut *[]IslandLampHit,
	words *morpheme.IdentifierField,
) (LampMask, bool) {
	if w.forceAllLamps {
		return AllLampsMask, false
	}
	c := &w.context
	if (m.markdown && !gate.sequence && !gate.deep) ||
		(m.plainText && gate.fenced && !message && !binding && !service && !linePair && !counted && !layout) {
		return 0, false
	}
	const ctrlNoWS = (uint64(1)<<32 - 1) &^ (1<<'\n' | 1<<'\r' | 1<<'\t' | 1)
	m0 := st.RawByteMask[0] | st.NormByteMask[0]

	activeAttrPossible := !m.markdown && !m.plainText && wireBase == 0 && w.engine != nil
	if activeAttrPossible {
		acts := out.Actions()
		activeAttrPossible = acts.Register(ragel.TrackRaw, w.engine.regs.attributeEnd) != 0 ||
			(st.HasDecoded && acts.Register(ragel.TrackDecoded, w.engine.regs.attributeEnd) != 0)
	}

	// Build strict per-field protocol & container capability mask (`allowedMask`).
	// A lamp can ONLY survive if the field's protocol context has a live consumer for it.
	var allowedMask LampMask
	if members {
		allowedMask |= LampBit(LampJSONMembers)
	}
	if counted || mapping {
		allowedMask |= LampBit(LampCountedMap)
	}
	if layout {
		allowedMask |= LampBit(LampConfigLayout)
	}
	hasSQLDom := needExplain && v != nil && (v[DimPrimSQLDML] > 0 || v[DimPrimSQLFunc] > 0 || v[DimPrimTautology] > 0 ||
		v[Dim2xSubSQLiUnionStack] > 0 || v[Dim2xSubSQLiTimeError] > 0)
	if (!m.markdown && (gate.predicate() || hypothesis || (m.plainText && !gate.fenced))) || gate.sequence || hasSQLDom {
		allowedMask |= LampBit(LampSQLPredicate)
	}
	if !m.markdown && !m.plainText && (gate.projection || (needExplain && (c.evidence.Kind.family() == ClassSQLi || (v != nil && v[DimPrimSQLDML] > 0)))) {
		allowedMask |= LampBit(LampSQLProjection)
	}
	if (!m.markdown && !m.plainText && !m.conflict && m.layers <= 1 && wireBase == 0 && gate.indexed) ||
		(needExplain && v != nil && v[DimPrimNoSQLLDAP] > 0) {
		allowedMask |= LampBit(LampNoSQLOp)
	}
	if gate.sequence {
		allowedMask |= LampBit(LampQuotedSeq)
	}
	if interpolation || (needExplain && v != nil && v[DimPrimTemplateExpr] > 0) {
		allowedMask |= LampBit(LampTemplateTag) | LampBit(LampTemplateExpr)
	}
	if application {
		allowedMask |= LampBit(LampTemplateExpr)
	}
	if markup || activeAttrPossible ||
		(needExplain && (c.evidence.Kind == HTTPBehaviorActiveMarkup ||
			(v != nil && (v[DimPrimXSSTagDOM] > 0 || v[DimPrimXSSEventProto] > 0 || v[DimPrimXXEEntity] > 0)))) {
		allowedMask |= LampBit(LampHTMLMarkup)
	}
	if markup || (needExplain && v != nil && v[DimPrimXXEEntity] > 0) {
		allowedMask |= LampBit(LampStylesheetXML)
	}
	if relay || (!m.markdown && !m.plainText && gate.method) ||
		(needExplain && v != nil && (v[DimPrimXSSTagDOM] > 0 || v[DimPrimXSSEventProto] > 0 || v[DimPrimWebShellCode] > 0)) {
		allowedMask |= LampBit(LampJSMemberCall)
	}
	if tagged {
		allowedMask |= LampBit(LampTaggedCall)
	}
	if (!m.markdown && (gate.dispatch || gate.qualified || gate.invocation || m.plainText)) ||
		(needExplain && v != nil && (v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0 || v[DimPrimWebShellCode] > 0)) {
		allowedMask |= LampBit(LampShellDispatch)
	}
	if memberWrite {
		allowedMask |= LampBit(LampMemberWrite)
	}
	if relative || networkFile || (needExplain && v != nil && v[DimPrimPathTraversal] > 0) {
		allowedMask |= LampBit(LampRelativePath)
	}
	if service || binding {
		allowedMask |= LampBit(LampServiceURL)
	}
	if message || linePair {
		allowedMask |= LampBit(LampEscapedLinePair)
	}
	if wireBase == 0 && m.layers == 1 && (f.loc == LocQuery || m.container == httpForm || hypothesis) &&
		gate.comparison && gate.numeric && (!st.NormValidUTF8 || st.HighBytes > 0 || m0&ctrlNoWS != 0) {
		allowedMask |= LampBit(LampCtrlDelimPred)
	}
	if pattern {
		allowedMask |= LampBit(LampLiteralPctCall)
	}
	if transfer {
		allowedMask |= LampBit(LampTextTransfer)
	}
	if hypothesis || escaped || compact {
		allowedMask |= LampBit(LampHypothesis2x)
	}
	if gate.deep {
		allowedMask |= LampBit(LampBracketOverflow)
	}
	if allowedMask == 0 {
		return 0, false
	}

	effLen := out.Width()
	if foldedRaw != nil {
		effLen = len(foldedRaw)
	}
	mode := fieldMode(f.loc, m.container)
	if allowedMask == LampBit(LampBracketOverflow) && hitsOut == nil {
		if effLen < 16 || fieldCannotOverflowStats(effLen, f.loc, m, st, wireBase) || w.fieldCannotOverflowFast(out, foldedRaw, mode, wireBase, words) {
			return 0, false
		}
		return LampBit(LampBracketOverflow), false
	}

	// Precompute all context/stats-forced lamps before invoking the L1 DFA so
	// fields whose remaining allowed lamps are provably unreachable skip igniteIslandView.
	var forcedLit LampMask
	if m0&(1<<'\'') != 0 && m0&(1<<'='|1<<'<'|1<<'>'|1<<';'|1<<')'|1<<'-'|1<<'*') != 0 {
		forcedLit |= LampBit(LampSQLPredicate)
	}
	const riskyUTF8Lead3 = uint64(1)<<(0xc2-192) | uint64(1)<<(0xc5-192) |
		uint64(1)<<(0xce-192) | uint64(1)<<(0xcf-192) | uint64(1)<<(0xd0-192) | uint64(1)<<(0xd1-192) |
		uint64(1)<<(0xe2-192) | uint64(1)<<(0xe3-192) | uint64(1)<<(0xef-192) | uint64(1)<<(0xf3-192)
	cleanHighUTF8 := st.ValidUTF8 && (!st.HasDecoded || st.NormValidUTF8) &&
		st.EvasionUnicodeHits == 0 && st.LatinFoldHits == 0 &&
		(st.RawByteMask[3]|st.NormByteMask[3])&riskyUTF8Lead3 == 0
	hasEvasionOrNonASCII := st.CommentHits != 0 || st.EvasionUnicodeHits != 0 ||
		((st.HighBytes != 0 || st.NormHighBytes != 0) && !cleanHighUTF8) || st.HexUniEsc != 0 || st.HTMLEntCount != 0
	if st.CommentHits != 0 || st.EvasionUnicodeHits != 0 {
		if gate.comparison || gate.numeric || gate.clause || gate.filter {
			forcedLit |= LampBit(LampSQLPredicate)
		}
	}
	if gate.projection && (hasEvasionOrNonASCII || m0&(1<<'*'|1<<',') != 0 && m0&ctrlNoWS != 0) {
		forcedLit |= LampBit(LampSQLProjection)
	}
	if m0&ctrlNoWS != 0 {
		forcedLit |= LampBit(LampCtrlDelimPred) | LampBit(LampSQLPredicate)
	}
	if hasEvasionOrNonASCII {
		if gate.dispatch || gate.qualified {
			forcedLit |= LampBit(LampShellDispatch)
		}
		if relative {
			forcedLit |= LampBit(LampRelativePath)
		}
		if markup {
			forcedLit |= LampBit(LampStylesheetXML) | LampBit(LampHTMLMarkup)
		}
		if message || linePair {
			forcedLit |= LampBit(LampEscapedLinePair)
		}
	}
	// Container/context-owned productions already guarded by their exact input predicates.
	if message || linePair {
		forcedLit |= LampBit(LampEscapedLinePair)
	}
	if tagged {
		forcedLit |= LampBit(LampTaggedCall)
	}
	if counted || mapping {
		forcedLit |= LampBit(LampCountedMap)
	}
	if layout {
		forcedLit |= LampBit(LampConfigLayout)
	}
	if application {
		forcedLit |= LampBit(LampTemplateExpr)
	}
	if networkFile {
		forcedLit |= LampBit(LampRelativePath)
	}
	if service {
		forcedLit |= LampBit(LampServiceURL)
	}
	if binding && (st.NestedLayers >= 2 || hasEvasionOrNonASCII) {
		forcedLit |= LampBit(LampServiceURL)
	}
	if pattern {
		forcedLit |= LampBit(LampLiteralPctCall)
	}
	if transfer {
		forcedLit |= LampBit(LampTextTransfer)
	}
	if hypothesis || escaped || compact {
		forcedLit |= LampBit(LampHypothesis2x)
	}
	if activeAttrPossible {
		forcedLit |= LampBit(LampHTMLMarkup)
	}
	if needExplain || (hitsOut != nil) {
		if c.evidence.Kind == HTTPBehaviorActiveMarkup {
			forcedLit |= LampBit(LampHTMLMarkup)
		}
		forcedLit |= domainLampMaskFromVec(v)
	}

	pending := allowedMask &^ forcedLit
	if pending != 0 && hitsOut == nil && wireBase == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 {
		var vm0, vm1 uint64
		var vtrim *ragel.TrackTrimStats
		var vlen int
		var forceWord bool
		directView := false
		if st.HighBytes == 0 && st.NormHighBytes == 0 {
			if st.Backslashes == 0 && st.URLEncBytes == 0 && !st.QueryPlusDecoded {
				vm0, vm1, vtrim, vlen, directView = st.RawByteMask[0], st.RawByteMask[1], &st.RawTrim, st.BytesTotal, true
			} else {
				form := st.Backslashes == 0 && (f.loc == LocQuery || m.container == httpForm) &&
					(st.SingleLayerURL || (st.URLEncBytes == 0 && st.QueryPlusDecoded))
				record := f.loc == LocBody && m.container == httpJSON && m.quotedRecord && !hypothesis &&
					st.URLEncBytes == 0 && st.Backslashes > 0 && !maskHas(&st.NormByteMask, '\\')
				if (form || record) && st.HasDecoded && st.NormLen > 0 && out.Meta().Length(ragel.TrackDecoded) == st.NormLen {
					vm0, vm1, vtrim, vlen, directView = st.NormByteMask[0], st.NormByteMask[1], &st.NormTrim, st.NormLen, true
				}
			}
		} else if st.ValidUTF8 && st.Backslashes == 0 && st.URLEncBytes == 0 && !st.QueryPlusDecoded &&
			!maskHas(&st.RawByteMask, '%') && !maskHas(&st.RawByteMask, '&') &&
			(!(mode == morpheme.ModeQuery || mode == morpheme.ModeForm) || !maskHas(&st.RawByteMask, '+')) {
			// Exact set of UTF-8 lead bytes that map to non-Natural classes in islandSymbolMap().
			const symbolSpecialLead3 = uint64(1)<<(0xc2-192) |
				uint64(1)<<(0xcd-192) | uint64(1)<<(0xce-192) | uint64(1)<<(0xcf-192) |
				uint64(1)<<(0xd0-192) | uint64(1)<<(0xd1-192) | uint64(1)<<(0xd2-192) |
				uint64(1)<<(0xd3-192) | uint64(1)<<(0xd4-192) |
				uint64(1)<<(0xe1-192) | uint64(1)<<(0xe2-192) | uint64(1)<<(0xe3-192) |
				uint64(1)<<(0xef-192) | uint64(1)<<(0xf0-192)
			if st.RawByteMask[3]&symbolSpecialLead3 == 0 {
				vm0, vm1, vtrim, vlen, forceWord, directView = st.RawByteMask[0], st.RawByteMask[1], &st.RawTrim, st.BytesTotal, true, true
			}
		}
		if directView {
			// Exact sound upper bound of lamps islandActivation can emit on a pure-ASCII
			// or clean-natural-UTF-8 track with no active escape transforms.
			const wordMask1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
			const ctrlMask0 = (uint64(1)<<32 - 1) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
			hasWord := forceWord || vm1&wordMask1 != 0
			hasSpace := vm0&(1<<' '|1<<'\t') != 0
			hasCtrl := vm0&ctrlMask0 != 0 || vm1>>63 != 0
			var canEmit LampMask
			if vtrim.FirstByte == '{' && vtrim.LastByte == '}' && vm0&(1<<'"'|1<<':'|1<<',') == (1<<'"'|1<<':'|1<<',') {
				canEmit |= LampBit(LampJSONMembers)
			}
			if hasWord && (vm0 != 0 || vm1&^wordMask1 != 0) {
				canEmit |= LampBit(LampSQLPredicate) | LampBit(LampSQLProjection)
			} else if hasCtrl || vm0&(1<<'='|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'('|1<<'-'|1<<';'|1<<'#'|1<<'*'|1<<'&') != 0 || vm1&(1<<('|'-64)) != 0 {
				canEmit |= LampBit(LampSQLPredicate)
			}
			if (vm0&(1<<'$') != 0 && hasWord) || (vm0&(1<<'=') != 0 && (vm1&(1<<(']'-64)) != 0 || (hasWord && vm0&(1<<'&'|1<<';') != 0))) {
				canEmit |= LampBit(LampNoSQLOp)
			}
			if vm0&(1<<'\''|1<<'"') != 0 && (vm0&(1<<';'|1<<'-'|1<<'#'|1<<'&') != 0 || vm1&(1<<('|'-64)) != 0) {
				canEmit |= LampBit(LampQuotedSeq)
			}
			if (vm1&(1<<('{'-64)) != 0 && vm0&(1<<'%') != 0) || (vm0&(1<<'<') != 0 && vm0&(1<<'%'|1<<'#') != 0) {
				canEmit |= LampBit(LampTemplateTag) | LampBit(LampTemplateExpr)
			} else if vm1&(1<<('{'-64)) != 0 {
				canEmit |= LampBit(LampTemplateExpr)
			}
			if vm0&(1<<'<') != 0 {
				canEmit |= LampBit(LampHTMLMarkup)
				if hasWord {
					canEmit |= LampBit(LampStylesheetXML)
				}
			} else if hasWord && vm0&(1<<'='|1<<' '|1<<'\t') != 0 {
				canEmit |= LampBit(LampHTMLMarkup)
			}
			if vm0&(1<<'(') != 0 && hasWord {
				canEmit |= LampBit(LampJSMemberCall)
			}
			if vm1&(1<<('`'-64)) != 0 || vm0&(1<<'!') != 0 {
				canEmit |= LampBit(LampTaggedCall)
			}
			if vm1&(1<<('`'-64)|1<<('|'-64)) != 0 || vm0&(1<<';'|1<<'&') != 0 ||
				(vm0&(1<<'$') != 0 && vm0&(1<<'('|1<<'\'') != 0) ||
				(hasWord && hasSpace && vm0&(1<<'-'|1<<'#'|1<<'/'|1<<'.'|1<<':') != 0) {
				canEmit |= LampBit(LampShellDispatch)
			}
			if hasWord {
				canEmit |= LampBit(LampMemberWrite)
			}
			if vm0&(1<<'.') != 0 && (vm0&(1<<'/') != 0 || vm1&(1<<('\\'-64)) != 0) {
				canEmit |= LampBit(LampRelativePath)
			}
			if vm0&(1<<'?'|1<<'=') == (1<<'?'|1<<'=') && (vm0&(1<<'/') != 0 || vm1&(1<<('\\'-64)) != 0) {
				canEmit |= LampBit(LampServiceURL)
			}
			if hasCtrl {
				canEmit |= LampBit(LampCtrlDelimPred)
			}
			if vlen >= 16 && (vm0&(1<<'(') != 0 || vm1&(1<<('['-64)|1<<('{'-64)) != 0) &&
				!fieldCannotOverflowStats(effLen, f.loc, m, st, wireBase) {
				canEmit |= LampBit(LampBracketOverflow)
			}
			pending &= canEmit
		}
	}

	lit := forcedLit
	if hitsOut != nil || pending != 0 {
		lit |= w.igniteIslandView(out, foldedRaw, mode, hitsOut, words, wireBase, f, m, st, hypothesis)
	}
	// A selected predicate already schedules the stack reducer, and adding
	// the depth hint cannot change its grammar set. Markdown filtering and
	// diagnostics still need the exact activation mask. An early JSON exit
	// must discharge the deferred limit check before bypassing reduction.
	deferLimit := gate.deep && !lit.Has(LampBracketOverflow) && !m.markdown &&
		w.islandDiag == nil && hitsOut == nil && (lit & allowedMask).HasAny(PredicateLampsMask)
	if gate.deep && !deferLimit && !lit.Has(LampBracketOverflow) {
		if effLen >= 16 && !fieldCannotOverflowStats(effLen, f.loc, m, st, wireBase) && !w.fieldCannotOverflowFast(out, foldedRaw, mode, wireBase, words) {
			lit |= LampBit(LampBracketOverflow)
		}
	}

	// Enforce strict intersection (`&`) with per-field protocol admission mask.
	lit &= allowedMask
	if hitsOut != nil && len(*hitsOut) > 0 {
		kept := (*hitsOut)[:0]
		for _, h := range *hitsOut {
			if allowedMask.Has(h.LampID) {
				kept = append(kept, h)
			}
		}
		*hitsOut = kept
	}
	return lit, deferLimit
}

func decisionToYieldLamp(d islandDecision, lit LampMask) LampMask {
	if d.family == "" && d.end <= d.start {
		return 0
	}
	switch d.family {
	case ClassSQLi:
		if lit.Has(LampQuotedSeq) {
			return LampBit(LampSQLPredicate) | LampBit(LampQuotedSeq)
		}
		if lit.Has(LampCtrlDelimPred) {
			return LampBit(LampCtrlDelimPred)
		}
		if lit.Has(LampLiteralPctCall) && d.percentLiteral {
			return LampBit(LampLiteralPctCall)
		}
		if lit.Has(LampSQLProjection) && !lit.Has(LampSQLPredicate) {
			return LampBit(LampSQLProjection)
		}
		return LampBit(LampSQLPredicate)
	case ClassXSS:
		if lit.Has(LampTaggedCall) && !lit.Has(LampHTMLMarkup) {
			return LampBit(LampTaggedCall)
		}
		if lit.Has(LampJSMemberCall) && !lit.Has(LampHTMLMarkup) {
			return LampBit(LampJSMemberCall)
		}
		return LampBit(LampHTMLMarkup)
	case ClassSSTI:
		if lit.Has(LampTemplateTag) && !lit.Has(LampTemplateExpr) {
			return LampBit(LampTemplateTag)
		}
		return LampBit(LampTemplateExpr)
	case ClassCMDi:
		return LampBit(LampShellDispatch)
	case ClassNoSQLiLDAPi, ClassHPP:
		return LampBit(LampNoSQLOp)
	case ClassProtoPollution:
		return LampBit(LampMemberWrite)
	case ClassPathTraversal:
		return LampBit(LampRelativePath)
	case ClassOpenRedirect, ClassSSRF:
		return LampBit(LampServiceURL)
	case ClassJSONParser:
		return LampBit(LampJSONMembers)
	case ClassHTTPSmuggling, ClassCRLF:
		return LampBit(LampEscapedLinePair)
	case ClassXXE:
		return LampBit(LampStylesheetXML)
	case ClassDeserialization, ClassFileUpload:
		if lit.Has(LampMemberWrite) {
			return LampBit(LampMemberWrite)
		}
		return LampBit(LampCountedMap)
	case ClassCodeWebShell:
		if lit.Has(LampTaggedCall) {
			return LampBit(LampTaggedCall)
		}
		return LampBit(LampJSMemberCall)
	default:
		if lit != 0 {
			for id := LampID(0); id < NumIslandLamps; id++ {
				if lit.Has(id) {
					return LampBit(id)
				}
			}
		}
		return 0
	}
}

var diagHTTPDetOnce = sync.OnceValues(func() (*HTTPDetector, error) {
	return DefaultHTTPDetector()
})

// DiagnoseHTTPIslands runs a side-by-side Reactive (L0–L4) vs ForceAllLampsLit
// diagnosis on a single raw HTTP/1.x request, returning per-field lamp ignition
// witnesses, L0–L4 tiers, yielded spans, and automatic [FN-L1/L2/L3] or [FP-L1/L3] triage.
func DiagnoseHTTPIslands(rawHTTP []byte, expected string) (IslandSingleDiagReport, error) {
	return DiagnoseHTTPIslandsWithFraming(rawHTTP, expected, HTTPFramingOptions{})
}

// DiagnoseHTTPIslandsWithFraming applies the same input contract to both detector passes.
func DiagnoseHTTPIslandsWithFraming(rawHTTP []byte, expected string, framing HTTPFramingOptions) (IslandSingleDiagReport, error) {
	det, err := diagHTTPDetOnce()
	if err != nil {
		return IslandSingleDiagReport{}, err
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		return IslandSingleDiagReport{}, err
	}

	// Pass 1: Reactive L0–L4 with diagnostic capture
	var wReactive HTTPRegionWorkspace
	defer wReactive.Close()
	wReactive.SetFramingOptions(framing)
	wReactive.execution = []FieldExecution{}
	sessR := &islandDiagSession{collectHits: true}
	wReactive.islandDiag = sessR
	resR, _, verdictR, err := det.ShadowResultInto(rawHTTP, cfg, nil, &wReactive, HTTPInputComplete)
	if err != nil {
		return IslandSingleDiagReport{}, err
	}

	// Pass 2: ForceAllLampsLit Oracle
	var wForced HTTPRegionWorkspace
	defer wForced.Close()
	wForced.SetFramingOptions(framing)
	sessF := &islandDiagSession{collectHits: false}
	wForced.islandDiag = sessF
	wForced.forceAllLamps = true
	_, _, verdictF, err := det.ShadowResultInto(rawHTTP, cfg, nil, &wForced, HTTPInputComplete)
	if err != nil {
		return IslandSingleDiagReport{}, err
	}

	var litUnion, yieldUnion, forcedYieldUnion LampMask
	nFields := max(len(sessR.fields), len(sessF.fields))
	fieldReports := make([]IslandFieldDiag, 0, nFields)
	for i := 0; i < nFields; i++ {
		var field islandDiagSlot
		if i < len(sessR.slots) {
			field = sessR.slots[i]
		}
		var execution *FieldExecution
		if i < len(wReactive.execution) {
			execution = &wReactive.execution[i]
		}
		var er, ef islandDiagFieldEntry
		if i < len(sessR.fields) {
			er = sessR.fields[i]
		}
		if i < len(sessF.fields) {
			ef = sessF.fields[i]
		}
		litUnion |= er.litMask
		yieldUnion |= er.yieldMask
		forcedYieldUnion |= ef.yieldMask
		dark := ef.yieldMask &^ er.litMask

		fr := IslandFieldDiag{
			Index:    i,
			Location: string(field.loc), Name: field.name, RawLen: field.length, Execution: execution,
			ZeroSignalSkip:    execution != nil && execution.ZeroSignal,
			Level:             er.level.String(),
			LevelID:           er.level,
			LitMask:           uint32(er.litMask),
			LitLamps:          er.litMask.Names(),
			YieldMask:         uint32(er.yieldMask),
			YieldLamps:        er.yieldMask.Names(),
			ForcedYield:       uint32(ef.yieldMask),
			ForcedLamps:       ef.yieldMask.Names(),
			DarkLamps:         dark.Names(),
			ActiveGrammars:    er.activeGrammars,
			Hits:              er.hits,
			YieldFamily:       er.yieldFamily,
			ForcedYieldFamily: ef.yieldFamily, ForcedYieldSpan: ef.yieldSpan,
			YieldSpan:  er.yieldSpan,
			Recover:    er.recover,
			Atoms:      ef.atoms,
			StackStall: ef.stackStall,
		}
		fieldReports = append(fieldReports, fr)
	}

	var actDims, supDims []IslandDimScore
	for _, reg := range resR.Regions.Fields {
		var pv PVec2x
		copy(pv[:88], reg.Vector[:88])
		a, s := summarizeDiagVector(&pv)
		actDims = append(actDims, a...)
		supDims = append(supDims, s...)
	}

	darkUnion := forcedDifferences(sessR.fields, sessF.fields)
	rep := IslandSingleDiagReport{
		Surface:                "http",
		Mode:                   "http_detector",
		Expected:               expected,
		ReactiveAlert:          verdictR.Alert,
		ReactiveReview:         verdictR.Review,
		ReactiveFamily:         verdictR.Family,
		ReactiveSource:         verdictR.Attribution,
		ReactiveRisk:           float32(verdictR.RiskScore),
		ForcedVerdictAvailable: true, ForcedAlert: verdictF.Alert,
		ForcedReview:    verdictF.Review,
		ForcedFamily:    verdictF.Family,
		ForcedRisk:      float32(verdictF.RiskScore),
		LitMaskUnion:    uint32(litUnion),
		LitLamps:        litUnion.Names(),
		YieldMaskUnion:  uint32(yieldUnion),
		YieldLamps:      yieldUnion.Names(),
		ForcedYieldMask: uint32(forcedYieldUnion),
		DarkLampMask:    uint32(darkUnion),
		DarkLamps:       darkUnion.Names(),
		ActivatedDims:   actDims,
		SuppressedDims:  supDims,
		Fields:          fieldReports,
	}
	classifySingleDiagVerdict(&rep)
	return rep, nil
}

func readNextCorpusHTTPRequest(br *bufio.Reader, sc *bufio.Scanner, format string, reuse []byte) (raw []byte, label string, eof bool, err error) {
	if format == "framed" || format == "frame" {
		var h [9]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, "", true, nil
			}
			return nil, "", false, err
		}
		if h[4] > 1 {
			return nil, "", false, errors.New("secvec: invalid framed label byte")
		}
		n := int(binary.BigEndian.Uint32(h[5:]))
		if n < 0 || n > 16<<20 {
			return nil, "", false, errors.New("secvec: framed record exceeds 16 MiB limit")
		}
		if cap(reuse) < n {
			reuse = make([]byte, n)
		}
		b := reuse[:n]
		if _, err := io.ReadFull(br, b); err != nil {
			return nil, "", false, err
		}
		lbl := "benign"
		if h[4] == 1 {
			lbl = "attack"
		}
		return b, lbl, false, nil
	}

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var row struct {
			Request []byte `json:"request"`
			RawReq  string `json:"raw_http"`
			Label   string `json:"label"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, "", false, err
		}
		req := row.Request
		if len(req) == 0 {
			req = []byte(row.RawReq)
		}
		return req, row.Label, false, nil
	}
	if err := sc.Err(); err != nil {
		return nil, "", false, err
	}
	return nil, "", true, nil
}

// ProfileHTTPIslandCorpus profiles an entire .frame or .jsonl HTTP dataset, computing
// per-lamp LitCount, YieldCount, DryFireRate, ImpactCount, TotalMs, the L0–L4 funnel,
// optional Before-vs-After legacy islandGate DryFire comparison, and the ForceAllLampsLit
// zero-miss differential oracle (DarkLampBugs == 0).
func ProfileHTTPIslandCorpus(r io.Reader, format string, verifyOracle bool, compareLegacy bool) (IslandCorpusProfileReport, error) {
	return ProfileHTTPIslandCorpusWithFraming(r, format, verifyOracle, compareLegacy, HTTPFramingOptions{})
}

// ProfileHTTPIslandCorpusWithFraming applies the same input contract to both detector passes.
func ProfileHTTPIslandCorpusWithFraming(r io.Reader, format string, verifyOracle bool, compareLegacy bool, framing HTTPFramingOptions) (IslandCorpusProfileReport, error) {
	det, err := diagHTTPDetOnce()
	if err != nil {
		return IslandCorpusProfileReport{}, err
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		return IslandCorpusProfileReport{}, err
	}

	var wReactive, wForced HTTPRegionWorkspace
	defer wReactive.Close()
	wReactive.SetFramingOptions(framing)
	defer wForced.Close()
	wForced.SetFramingOptions(framing)
	sessR := &islandDiagSession{compareLegacy: compareLegacy}
	wReactive.islandDiag = sessR

	var sessF *islandDiagSession
	if verifyOracle {
		sessF = &islandDiagSession{}
		wForced.islandDiag = sessF
		wForced.forceAllLamps = true
	}

	t0 := time.Now()
	var br *bufio.Reader
	var sc *bufio.Scanner
	if format == "framed" || format == "frame" {
		br = bufio.NewReaderSize(r, 256<<10)
	} else {
		sc = bufio.NewScanner(r)
		sc.Buffer(make([]byte, 256<<10), 16<<20)
	}

	var reuse []byte
	var diffs []IslandOracleDiff
	darkBugs := 0
	alertDrifts := 0
	reqIdx := 0

	for {
		raw, lbl, eof, rerr := readNextCorpusHTTPRequest(br, sc, format, reuse)
		if rerr != nil {
			return IslandCorpusProfileReport{}, fmt.Errorf("request %d: %w", reqIdx, rerr)
		}
		if eof {
			break
		}
		reuse = raw[:0]
		reqIdx++

		resR, _, verdictR, derr := det.ShadowResultInto(raw, cfg, nil, &wReactive, HTTPInputComplete)
		if derr != nil {
			return IslandCorpusProfileReport{}, fmt.Errorf("request %d reactive: %w", reqIdx, derr)
		}
		sessR.funnel.TotalRequests++
		inFields := int64(resR.Regions.Stats.InputFields)
		sessR.funnel.TotalFields += inFields
		sessR.funnel.ZeroSignalSkipped += int64(wReactive.ZeroSignalSkippedFields())

		observedQB := int64(0)

		for idx := range sessR.fields {
			fe := &sessR.fields[idx]
			if !fe.observed {
				continue
			}
			observedQB++

			switch fe.level {
			case IslandLevelL0Silent:
				sessR.funnel.L0SilentCount++
			case IslandLevelL1Filtered:
				sessR.funnel.L1FilteredCount++
			case IslandLevelL2MicroScan:
				sessR.funnel.L2MicroScanCount++
			case IslandLevelL3Workspace:
				sessR.funnel.L3WorkspaceCount++
			case IslandLevelL4ColdPath:
				sessR.funnel.L4ColdPathCount++
			}
			for id := LampID(0); id < NumIslandLamps; id++ {
				if fe.litMask.Has(id) {
					sessR.litCounts[id]++
					sessR.lampNs[id] += fe.elapsedNs
				}
				if compareLegacy && fe.legacyLitMask.Has(id) {
					sessR.legacyCounts[id]++
				}
				if fe.yieldMask.Has(id) {
					sessR.yieldCounts[id]++
					if verdictR.Alert && resR.Attribution.Source == HTTPAlertMorpheme && resR.Attribution.Index == idx {
						sessR.impactCounts[id]++
					}
				}
			}
		}
		sessR.funnel.EligibleQueryBody += observedQB
		if rem := inFields - int64(wReactive.ZeroSignalSkippedFields()) - observedQB; rem > 0 {
			sessR.funnel.IneligibleFields += rem
		}

		if verifyOracle {
			_, _, verdictF, ferr := det.ShadowResultInto(raw, cfg, nil, &wForced, HTTPInputComplete)
			if ferr != nil {
				return IslandCorpusProfileReport{}, fmt.Errorf("request %d oracle: %w", reqIdx, ferr)
			}
			dark := forcedDifferences(sessR.fields, sessF.fields)
			missedAttackAlert := verdictF.Alert && !verdictR.Alert
			if verdictF.Alert != verdictR.Alert {
				alertDrifts++
			}
			if missedAttackAlert || (dark != 0 && lbl == "attack" && !verdictR.Alert) {
				darkBugs++
				if len(diffs) < 32 {
					diffs = append(diffs, IslandOracleDiff{
						RequestIndex:   reqIdx,
						Label:          lbl,
						ReactiveAlert:  verdictR.Alert,
						ForcedAlert:    verdictF.Alert,
						ReactiveFamily: verdictR.Family,
						ForcedFamily:   verdictF.Family,
						DarkLamps:      dark.Names(),
					})
				}
			}
		}
	}

	bypassed := sessR.funnel.L0SilentCount + sessR.funnel.L1FilteredCount + sessR.funnel.L2MicroScanCount
	if sessR.funnel.EligibleQueryBody > 0 {
		sessR.funnel.WorkspaceBypassPct = 100.0 * float64(bypassed) / float64(sessR.funnel.EligibleQueryBody)
	}

	lampStats := make([]IslandLampStats, NumIslandLamps)
	for id := LampID(0); id < NumIslandLamps; id++ {
		litC := sessR.litCounts[id]
		yldC := sessR.yieldCounts[id]
		legC := sessR.legacyCounts[id]
		dry := 0.0
		if litC > 0 {
			dry = max(0, 1.0-float64(yldC)/float64(litC))
		}
		legDry := 0.0
		if legC > 0 {
			legDry = max(0, 1.0-float64(yldC)/float64(legC))
		}
		redPct := 0.0
		if legC > 0 && legC >= litC {
			redPct = 100.0 * float64(legC-litC) / float64(legC)
		}
		lampStats[id] = IslandLampStats{
			LampID:            id,
			Lamp:              id.String(),
			Group:             id.Group(),
			LitCount:          litC,
			YieldCount:        yldC,
			DryFireRate:       dry,
			ImpactCount:       sessR.impactCounts[id],
			TotalMs:           float64(sessR.lampNs[id]) / 1e6,
			LegacyLitCount:    legC,
			LegacyDryFireRate: legDry,
			LitReductionPct:   redPct,
		}
	}

	return IslandCorpusProfileReport{
		Format:            format,
		CompareLegacy:     compareLegacy,
		OracleVerified:    verifyOracle,
		DarkLampBugs:      darkBugs,
		AlertDriftCount:   alertDrifts,
		ElapsedMs:         float64(time.Since(t0).Microseconds()) / 1000.0,
		Funnel:            sessR.funnel,
		Lamps:             lampStats,
		OracleDiffSamples: diffs,
	}, nil
}
