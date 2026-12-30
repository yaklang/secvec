//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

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

func clickEnvelope(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine) bool {
	return m.component == httpValueOnly && !m.filename && !m.noTrack && st.BytesTotal == len(f.value) && st.BytesTotal <= clickLimit &&
		acts.Flag(ragel.TrackRaw, e.flags.inertLinkRecord) && st.HasDecoded && st.ValidUTF8 && st.NormValidUTF8 &&
		st.B64Len == 0 && st.NestedLayers == 3 && !m.residual && m.invalidEscapes == 0 && !st.QueryPlusDecoded && st.NullBytes == 0 &&
		st.Ctrls == 0 && st.CommentHits == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 && st.EvasionUnicodeHits == 0 && !acts.AnyFlag(e.flags.hardXSS)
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
