package secvec

import "github.com/yaklang/minirehs/ragel"

// A connector can start the timer chain without ever reaching a timer.
// Prefer the complete scalar that supported the SQL decision to a nearby
// partial match. The original input remains the span even after decoding.
func (s *payloadStream) locateNumericSQL(r *PayloadDetection) {
	sc, f := s.ws.sc, &s.engine.flags
	if r.Prediction.AllowlistVetoed || s.sum.benignSerialized || s.sum.inCodeFence || sc.Stats.HasFences ||
		len(s.bytes) != len(s.raw) || !behaviorScalar(&s.vector) {
		return
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !sc.Stats.HasDecoded {
			break
		}
		var role string
		switch {
		case sc.TrackHasFlag(tr, f.scalarSubquery):
			role = "scalar_subquery"
		case sc.TrackHasFlag(tr, f.numericPredicate):
			role = "numeric_predicate"
		case sc.TrackHasFlag(tr, f.numericOrdinals):
			role = "numeric_ordinals"
		case sc.TrackHasFlag(tr, f.sqlFragment):
			role = "sql_fragment"
		case sc.TrackHasFlag(tr, f.interruptedClause):
			role = "interrupted_clause"
		default:
			continue
		}
		// A complete predicate takes precedence over an unlocalized
		// model label. Keep the classifier prediction for diagnostics.
		if !r.Alert || r.Family != ClassSQLi {
			r.Alert, r.Review, r.Family = true, false, ClassSQLi
			r.Risk, r.Source = 1, PayloadFromBehavior
		}
		r.Evidence = PayloadMatch{ByteEnd: len(s.raw), Localized: true, DominantChain: role,
			Decoded: s.ws.mathFoldCount != 0 || tr == ragel.TrackDecoded || sc.TrackHasFlag(tr, f.encodedPredicate)}
		return
	}
}

// Keep existing precedence. Only the attribute witness can localize an
// existing alert. Once a witness is accepted, never merge its evidence
// with that of a competing family.
func (s *payloadStream) resolveWitness(r *PayloadDetection) {
	if s.boundScalar(r) || s.linkWitness(r) || s.argumentWitness(r) || s.attributeWitness(r) ||
		s.ghostBitsWitness(r) || s.deserAndClassicalWitness(r) || r.Alert {
		return
	}
	if s.launchWitness(r) || s.scalarWitness(r) || s.binaryWitness(r) || s.resultWitness(r) || s.lineWitness(r) || s.callbackWitness(r) {
		return
	}
	s.directiveWitness(r)
}

func (s *payloadStream) ghostBitsWitness(r *PayloadDetection) bool {
	if r.Prediction.AllowlistVetoed || s.sum.inCodeFence || s.sum.minJSSignal >= .45 ||
		s.sum.sourceCodeSignal >= .45 || s.sum.docArticleSignal >= .45 {
		return false
	}
	w := &s.ws.witness
	gm, ok := w.ghost, w.ghostOK
	if !w.ready {
		st := &s.ws.sc.Stats
		if st.Narrowing.Count == 0 || st.Narrowing.HasText {
			gm, ok = evaluateGhostNarrowing(st.Narrowing, false, true)
		} else {
			gm, ok = inspectGhostBitsWithStats(s.bytes, false, true, st)
		}
	}
	r.SerializedContent |= gm.serialized
	if !ok || gm.end <= gm.start || gm.end > len(s.bytes) {
		return false
	}
	r.Alert, r.Review = true, false
	r.Family, r.Source, r.Risk = gm.family, PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{
		Index:         r.Evidence.Index,
		DominantChain: gm.chain,
		ByteStart:     s.sum.span.Start + gm.start,
		ByteEnd:       s.sum.span.Start + gm.end,
		Localized:     true,
		Decoded:       true,
	}
	return true
}

func (s *payloadStream) deserAndClassicalWitness(r *PayloadDetection) bool {
	if r.Prediction.AllowlistVetoed || s.sum.inCodeFence || s.sum.minJSSignal >= .45 ||
		s.sum.sourceCodeSignal >= .45 || s.sum.docArticleSignal >= .45 {
		return false
	}
	w := &s.ws.witness
	st := &s.ws.sc.Stats
	cm, ok := w.raw, w.rawOK
	if !w.ready {
		cm, ok = inspectMaskedClassical(s.bytes, st.RawByteMask, st.BytesTotal, true)
	}
	r.SerializedContent |= cm.serialized
	normPureCaseFold := st.BytesTotal == len(s.bytes) && st.NormLen == st.BytesTotal &&
		!st.QueryPlusDecoded && st.RawByteMask[0]&((1<<'%')|(1<<'&')|(1<<'+')) == 0 && st.RawByteMask[1]&(1<<('\\'-64)) == 0
	if !ok && st.HasDecoded && st.NormLen > 0 && !normPureCaseFold {
		cmDec, okDec := w.decoded, w.decodedOK
		if !w.ready || !w.decodedReady {
			cmDec, okDec = inspectMaskedClassical(s.ws.sc.NormBytes(), st.NormByteMask, st.NormLen, true)
		}
		r.SerializedContent |= cmDec.serialized
		if okDec {
			cm, ok = cmDec, true
		}
	}
	if !ok || !cm.isThreat {
		return false
	}
	r.Alert, r.Review = true, false
	r.Family, r.Source, r.Risk = cm.family, PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{
		Index:         r.Evidence.Index,
		DominantChain: cm.chain,
		ByteStart:     s.sum.span.Start,
		ByteEnd:       s.sum.span.End,
		Localized:     true,
		Decoded:       true,
	}
	return true
}

// Unlike the pooled classifier this witness has an exact interval even
// when the syntax is split by normalization. Both ends were captured by
// the same attribute automaton on the same track.
func (s *payloadStream) attributeWitness(r *PayloadDetection) bool {
	if r.Prediction.AllowlistVetoed || s.sum.inCodeFence || !behaviorScalar(&s.vector) {
		return false
	}
	sc := s.ws.sc
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !sc.Stats.HasDecoded {
			break
		}
		start, end := activeAttribute(sc, s.engine, tr)
		chain := "active_attribute"
		if end == 0 && tr == ragel.TrackRaw && len(s.bytes) >= 12 && len(s.bytes) <= 256 &&
			s.bytes[0] == '<' && sc.Stats.QuotesDouble+sc.Stats.QuotesSingle >= 2 &&
			sc.Stats.Freq['>'] >= 1 && sc.Stats.Freq['='] >= 2 {
			start, end = quotedBracketEventTag(s.bytes)
			chain = "quoted_tag_event_attribute"
		}
		if end == 0 || end > len(s.bytes) {
			continue
		}
		r.Alert, r.Review = true, false
		r.Family, r.Source, r.Risk = ClassXSS, PayloadFromBehavior, 1
		r.Evidence = PayloadMatch{
			Index: r.Evidence.Index, DominantChain: chain,
			ByteStart: s.sum.span.Start + start, ByteEnd: s.sum.span.Start + end,
			Localized: true, Decoded: tr == ragel.TrackDecoded,
		}
		return true
	}
	return false
}

// quotedBracketEventTag recognizes an HTML start tag whose quoted attribute
// value embeds '>' (bypassing naive [^>]* tag scanners) followed on the same
// tag by an inline on<event>=<value> handler attribute.
func quotedBracketEventTag(b []byte) (int, int) {
	n := len(b)
	if n < 12 || n > 256 || b[0] != '<' || !isASCIIAlphaByte(b[1]) {
		return 0, 0
	}
	i := 2
	for i < n && (isASCIIAlphaByte(b[i]) || jsonDigit(b[i]) || b[i] == '-' || b[i] == ':') {
		i++
	}
	if i >= n || b[i] != ' ' && b[i] != '\t' {
		return 0, 0
	}
	sawQuotedGT, eventEnd := false, 0
	for i < n {
		for i < n && (b[i] == ' ' || b[i] == '\t') {
			i++
		}
		if i >= n || b[i] == '>' || b[i] == '/' && i+1 < n && b[i+1] == '>' {
			break
		}
		nameStart := i
		for i < n && (isASCIIAlphaByte(b[i]) || jsonDigit(b[i]) || b[i] == '_' || b[i] == '-' || b[i] == ':') {
			i++
		}
		if i == nameStart {
			return 0, 0
		}
		attrName := b[nameStart:i]
		isEvent := len(attrName) >= 5 && len(attrName) <= 22 && httpHasPrefixFold(attrName, "on")
		if isEvent {
			for _, c := range attrName[2:] {
				if !isASCIIAlphaByte(c) {
					isEvent = false
					break
				}
			}
		}
		for i < n && (b[i] == ' ' || b[i] == '\t') {
			i++
		}
		if i >= n || b[i] != '=' {
			if isEvent {
				return 0, 0
			}
			continue
		}
		i++
		for i < n && (b[i] == ' ' || b[i] == '\t') {
			i++
		}
		if i >= n {
			return 0, 0
		}
		valStart := i
		if q := b[i]; q == '"' || q == '\'' {
			i++
			innerStart := i
			hasGT := false
			for i < n && b[i] != q {
				if b[i] < 0x20 && b[i] != '\t' {
					return 0, 0
				}
				if b[i] == '>' {
					hasGT = true
				}
				i++
			}
			if i >= n || isEvent && i == innerStart {
				return 0, 0
			}
			i++
			if hasGT {
				sawQuotedGT = true
			}
		} else {
			for i < n && b[i] != ' ' && b[i] != '\t' && b[i] != '>' && b[i] >= 0x21 {
				i++
			}
			if i == valStart {
				return 0, 0
			}
		}
		if isEvent {
			eventEnd = i
		}
	}
	if sawQuotedGT && eventEnd > 0 {
		return 0, eventEnd
	}
	return 0, 0
}

// A segment can contain several records. Genre attenuation is appropriate
// for a reference in an article, but can also hide an independent piece
// of evidence in a different record. Consult only bounded offsets already
// found by the scanner. Never search the winning segment a second time.
type payloadSpan struct {
	id       ragel.ChainID
	from, to int
}

func unfencedSpan(sc *ragel.Scratch, tr ragel.TrackKind, id ragel.ChainID) (payloadSpan, bool) {
	n := sc.Stats.BytesTotal
	if tr == ragel.TrackDecoded {
		n = sc.Stats.NormLen
	}
	return (trackRelations{sc.Actions(), tr, n}).span(id)
}

func (a payloadSpan) joins(b payloadSpan, gap int) bool {
	return max(a.from, b.from)-min(a.to, b.to) <= gap
}

// Link the target to a relative prefix in the same track. The most
// recent traversal hit in a long segment may belong to another record.
func (s *payloadStream) relativeTarget(tr ragel.TrackKind, file payloadSpan) bool {
	b := s.bytes
	if tr == ragel.TrackDecoded {
		b = s.ws.sc.NormBytes()
	}
	if b[file.from] == '/' || b[file.from] == '\\' {
		file.from++
	}
	j := file.from
	return j >= 3 && b[j-3] == '.' && b[j-2] == '.' && (b[j-1] == '/' || b[j-1] == '\\')
}

// A decoded timer alone can be a programming example. The function
// name must have changed during decoding. Require either an overlapping
// statement or a newly active call bound to an expression, in addition
// to independent SQL syntax on the decoded track.
func (s *payloadStream) encodedTimer() (payloadSpan, bool) {
	const dec = ragel.TrackDecoded
	sc, f, id := s.ws.sc, &s.engine.flags, &s.engine.ids
	if !sc.Stats.HasDecoded || sc.Stats.URLEncBytes == 0 || !sc.TrackHasFlag(dec, f.hardSQLCore) || !sc.TrackHasFlag(dec, f.doubleDash) {
		return payloadSpan{}, false
	}
	call, ok := unfencedSpan(sc, dec, id.sqlTimeDirect)
	if !ok {
		return payloadSpan{}, false
	}
	a, b := sc.NormRawRange(call.from, call.to)
	if b-a <= call.to-call.from {
		return payloadSpan{}, false
	}
	statement, stacked := unfencedSpan(sc, dec, id.sqlStackedDML)
	if stacked && statement.joins(call, 0) && sc.TrackHasFlag(dec, f.sqlDDLOrWaitfor) {
		return call, true
	}
	return call, call.from > 0 && sc.NormBytes()[call.from-1] == '=' && !sc.TrackHasFlag(dec, f.dotSleep) &&
		sc.TrackUnfencedHits(ragel.TrackRaw, id.sqlTimeDirect) == 0
}

// Keep the public classifier and embedding untouched. Only the independent
// content detector can change the evidence after it has scored a segment.
func (s *payloadStream) documentWitness(r *PayloadDetection) bool {
	m, e, sc := &s.sum, s.engine, s.ws.sc
	if m.inCodeFence || r.Prediction.AllowlistVetoed {
		return false
	}
	id, f := &e.ids, &e.flags
	var witness payloadSpan
	tr := ragel.TrackRaw
	strong := false
	if m.needleFromDecoded {
		tr = ragel.TrackDecoded
	}
	if m.unfencedAtkScore >= .8 && (sc.TrackHasFlag(tr, f.highRiskFile) || sc.TrackHasFlag(tr, f.maskedSystemPath)) &&
		(m.dominantChainID == int(id.pathDotDotMulti) || sc.TrackUnfencedHits(tr, id.pathDotDotMulti) > 0 &&
			s.documentReference(&r.Prediction, 1<<id.pathDotDotMulti|1<<id.pathDotDotSingle|1<<id.pathSensitiveFile)) {
		// A sensitive filename is more specific than a repeated
		// relative separator. Never expand the evidence to cover both.
		if file, ok := unfencedSpan(sc, tr, id.pathSensitiveFile); ok && s.relativeTarget(tr, file) {
			witness = file
		}
	}
	if call, ok := s.encodedTimer(); ok && (m.unfencedAtkScore < .8 || payloadChainClass(id, m.dominantChainID) == ClassSQLi) {
		witness, tr, strong = call, ragel.TrackDecoded, true
	}
	if r.Alert && r.Prediction.Label == ClassXSS && !strong && m.unfencedAtkScore < .8 {
		event, eok := unfencedSpan(sc, tr, id.xssEventAttr)
		call, cok := unfencedSpan(sc, tr, id.xssDirectCall)
		if eok && cok && event.joins(call, 16) && m.dominantChainID == int(id.xssDangerTagSink) {
			witness = event
			witness.from = min(event.from, call.from)
			witness.to = max(event.to, call.to)
			strong = true
		}
	}
	if witness.to <= witness.from {
		return false
	}
	if tr == ragel.TrackDecoded {
		witness.from, witness.to = sc.NormRawRange(witness.from, witness.to)
	}
	if witness.from < 0 || witness.to <= witness.from || witness.to > len(s.bytes) {
		return false
	}
	m.dominantChainID = int(witness.id)
	m.needleRelFrom, m.needleRelTo = int32(witness.from), int32(witness.to)
	m.needleFromDecoded = tr == ragel.TrackDecoded
	if strong {
		m.unfencedAtkScore = 1
	}
	ev := &r.Evidence
	ev.ByteStart = m.span.Start + witness.from
	ev.ByteEnd = m.span.Start + witness.to
	ev.Localized, ev.Decoded = true, m.needleFromDecoded
	ev.DominantChain = e.prog.ChainName(witness.id)
	return strong
}

func (s *payloadStream) locateScalarOperation(r *PayloadDetection) {
	tr, role := templateOperationTrack(s.ws.sc, &s.engine.flags)
	family := ClassSSTI
	if role == "" {
		tr, role = assemblyTrack(s.ws.sc, &s.engine.flags)
		family = ClassCMDi
	}
	if role == "" {
		var ok bool
		if tr, ok = headerTransitionTrack(s.ws.sc, &s.engine.flags); !ok {
			return
		}
		family, role = ClassCRLF, "scalar_header_transition"
	}
	if r.Prediction.AllowlistVetoed || s.sum.benignSerialized || s.sum.inCodeFence || s.ws.sc.Stats.HasFences || s.ws.sc.Stats.NullBytes != 0 ||
		len(s.bytes) != len(s.raw) || s.ws.sc.Stats.BytesTotal != len(s.lexicalBytes()) {
		return
	}
	if !r.Alert || r.Family != family {
		r.Alert, r.Review, r.Family, r.Risk, r.Source = true, false, family, 1, PayloadFromBehavior
	}
	r.Evidence = PayloadMatch{ByteEnd: len(s.raw), Localized: true, DominantChain: role, Decoded: tr == ragel.TrackDecoded || s.ws.mathFoldCount != 0}
}
