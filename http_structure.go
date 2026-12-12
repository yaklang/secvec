//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Resolve only a complete set of individually accounted-for cues. Slots
// are reused, including when a low-risk field evicts a previous winner.
func (w *HTTPRegionWorkspace) verifiedResolution(report *HTTPRegionReport, required int) HTTPResolution {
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
		if proof == 0 {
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

func (w *HTTPRegionWorkspace) verifyStructure(index int, m *httpFieldMeta, sc *ragel.Scratch, v *PVec2x) HTTPResolution {
	f := w.frame.batch.slots[index]
	e := w.engine
	if m.truncated || m.broken || m.conflict || m.overflow || m.identifier {
		return 0
	}
	if v[DimPrimSQLDML] >= minHTTPValueRisk && reportQueryField(f, m, sc, e, v) {
		return HTTPResolvedReportQuery
	}
	st := &sc.Stats
	if !simpleHTTPText(st) {
		return 0
	}
	const (
		typeHints  = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserJavaJSON-24)
		arrayHints = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserPHPPy-24)
		eventHints = 1 << (DimPrimXSSEventProto - 24)
	)
	const templateHints = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24)
	if v[DimPrimTemplateExpr] >= minHTTPValueRisk && singleFamily(v[:], templateHints) &&
		displayField(e, sc, m.container == httpJSON) {
		return HTTPResolvedTemplate
	}
	if m.component == httpNameOnly && m.container == httpJSON && f.name == "@type" && singleFamily(v[:], typeHints) && w.frame.batch.localTypeLabel(index, m) {
		return HTTPResolvedMetadata
	}
	if m.component != httpValueOnly || m.filename || st.BytesTotal != len(f.value) {
		return 0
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

func httpVersionKey(k string) bool {
	n := len(k) - len("version")
	if n < 0 || !httpEqualFold([]byte(k[n:]), "version") {
		return false
	}
	return n == 0 || k[n] == 'V' && k[n-1] >= 'a' && k[n-1] <= 'z' || k[n-1] == '_' || k[n-1] == '-'
}
