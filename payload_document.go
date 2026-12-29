package secvec

import "github.com/yaklang/minirehs/ragel"

// A document can become recognizable as source code only after its best
// evidence was scanned. Keep the winner under each interpretation. Both
// paths use the same observations and retain no segment buffers.
type payloadDocument struct {
	checkedInterruption   bool
	nonCRLFSignal         bool
	markupFrom, markupEnd int
	bytes, segments       int
	js, code, article     int
	serialized            SerializedContentFlags
	plain, source         payloadCandidate
}

type payloadCandidate struct {
	result PayloadDetection
	rank   float32
}

func (d *payloadDocument) incomplete() PayloadDetection {
	return PayloadDetection{Segments: d.segments, ScannedBytes: d.bytes, Incomplete: true, Review: true}
}

func (d *payloadDocument) finish(gate *islandGate) PayloadDetection {
	r := d.plain.result
	if float64(d.code) >= .18*float64(d.segments) || (d.js >= 2 && d.js > 2*d.article) ||
		(r.Family == ClassReconScanner && float64(d.article) >= .25*float64(max(1, d.segments))) {
		gate.sourceDocument = true
		r = d.source.result
	}
	r.Segments, r.ScannedBytes = d.segments, d.bytes
	r.SerializedContent |= d.serialized
	return r
}

func (d *payloadDocument) finishRaw(raw []byte, gate *islandGate) PayloadDetection {
	r := d.finish(gate)
	if (r.Alert || r.Review) && r.Family == ClassCRLF && !d.nonCRLFSignal && len(raw) <= 1024 {
		if kind := plainHTTPMessageKind(raw); kind != "" && kind != "redirect" && kind != "html_response" && requestRecordProof(raw).family == "" {
			r.Alert, r.Review, r.Source = false, false, PayloadFromContext
			r.Risk, r.Family = 0, ""
			r.Evidence = PayloadMatch{ByteEnd: len(raw)}
		}
	}
	return r
}

func (d *payloadDocument) add(s *payloadStream, r *PayloadDetection, confirmed bool) {
	if !d.nonCRLFSignal && s.hasNonCRLFSegmentSignal(false, false) {
		d.nonCRLFSignal = true
	}
	s.applyTwoTierSerializationDecision(r)
	e, sc, m := s.engine, s.ws.sc, &s.sum
	d.serialized |= m.serializedContent | r.SerializedContent
	if m.benignSerialized && !r.Alert && !r.Review && !s.hasNonDeserHardPrimitive() {
		if d.segments == 0 {
			clean := *r
			clean.finalize(e, m)
			d.plain.result, d.source.result = clean, clean
		}
		d.segments++
		return
	}
	js := m.minJSSignal >= .45 && !m.inCodeFence
	code := js || (m.sourceCodeSignal >= .45 && !m.inCodeFence)
	if js {
		d.js++
	}
	if code {
		d.code++
	}
	if m.docArticleSignal >= .40 || m.inCodeFence {
		d.article++
	}
	tr := ragel.TrackRaw
	if m.needleFromDecoded {
		tr = ragel.TrackDecoded
	}
	family := documentChainFamily(e, sc, m, &r.Prediction, tr)
	if family == ClassReconScanner && (code || m.docArticleSignal >= .40 || (!s.ws.docOuterJSON && m.proseSignal >= .45) || s.vector[DimBenignConfigSysSignal] >= .75) {
		family = ""
	}
	f := &e.flags
	sensitive := family == ClassPathTraversal && (sc.TrackHasFlag(tr, f.highRiskFile) || sc.TrackHasFlag(tr, f.sensFileAnyHit) || sc.TrackHasFlag(tr, f.maskedSystemPath))
	whole := r.Alert && !m.inCodeFence && (r.Prediction.Label == ClassPromptInjection && sc.TrackHasFlag(tr, f.promptImperativeTok) || r.Prediction.Label == ClassCodeWebShell && (m.webshellInSignal >= .55 || m.hardExploit))
	// A citation accounts for this segment's evidence only. Retain its
	// classifier output as a fallback and let any independent candidate
	// win. Do not turn a proven reference into a review.
	if !confirmed && !whole && !sensitive && r.Evidence.Localized && s.documentReference(&r.Prediction, 0) {
		if d.segments == 0 {
			ref := *r
			ref.Alert, ref.Review, ref.Source = false, false, PayloadFromContext
			ref.finalize(e, m)
			d.plain.result, d.source.result = ref, ref
		}
		d.segments++
		return
	}
	d.plain.consider(e, r, m, family, sensitive || confirmed, whole, code, d.segments == 0)
	d.source.consider(e, r, m, family, sensitive || confirmed, whole, true, d.segments == 0)
	d.segments++
}

// A weak match in a large document should not grow more important just
// because the document has many segments. Require a localized, unfenced
// chain. A verified sensitive path can survive source-code classification
// even if the surrounding code has very little attack probability.
func (w *payloadCandidate) consider(e *payloadRulesEngine, r *PayloadDetection, m *segmentSummary, family string, sensitive, whole, code, first bool) {
	p := &r.Prediction
	local := family != "" && !m.inCodeFence && r.Evidence.Localized && m.unfencedAtkScore >= .8
	sourceProof := m.hardExploit || sensitive
	proof := !p.AllowlistVetoed && local && (!code || sourceProof)
	rank := m.unfencedAtkScore + .03*m.maxChainDepth + .03*p.Credibility
	if m.hardExploit {
		rank += .10
	}
	if m.needleFromDecoded {
		rank += .06
	}
	if p.IsAttack {
		rank += .06
	}
	if proof {
		rank += .30
	}
	alert := proof || whole
	review := !alert && !p.AllowlistVetoed && !m.inCodeFence && p.IsAttack && (!code || m.hardExploit) && m.unfencedAtkScore >= .45
	if !first {
		next := r.WindowRank(rank)
		next.Alert, next.Review = alert, review
		if !next.Supersedes(w.result.WindowRank(w.rank)) {
			return
		}
	}
	w.result, w.rank = *r, rank
	if proof {
		w.result.Alert, w.result.Review = true, false
		w.result.Source, w.result.Family, w.result.Risk = PayloadFromChain, family, min(float32(1), m.unfencedAtkScore)
	} else if !whole {
		w.result.Source = PayloadFromContext
		w.result.Alert = false
		w.result.Review = review
	}
	w.result.finalize(e, m)
}

// PayloadWindowRank contains only the comparison keys of a document
// candidate. Rank is the existing model score, not a probability.
type PayloadWindowRank struct {
	Label                    string
	Rank                     float32
	Alert, Review, Localized bool
}

// WindowRank detaches the coordinates needed for document selection.
func (r *PayloadDetection) WindowRank(rank float32) PayloadWindowRank {
	return PayloadWindowRank{Label: r.Prediction.Label, Rank: rank, Alert: r.Alert, Review: r.Review, Localized: r.Evidence.Localized}
}

// Supersedes reports whether the next candidate wins. Disposition takes
// priority over strength, with stable ties only for plain passes.
func (next PayloadWindowRank) Supersedes(prior PayloadWindowRank) bool {
	alert, review := next.Alert, next.Review

	if alert != prior.Alert {
		return alert
	}
	if review != prior.Review {
		return review
	}
	// The model allows 1e-5 numerical variation in either head (nearHeadTie).
	// For two unlocalized passes with the same label, keep the first window
	// when only the weighted credibility term can distinguish them. Never
	// change the ordering of proofs, alerts or reviews.
	if !alert && !review && !prior.Localized && !next.Localized &&
		prior.Label == next.Label {
		const credibilityRoundoff = .03 * 2e-5
		return next.Rank-prior.Rank > credibilityRoundoff
	}
	return next.Rank > prior.Rank
}

func documentChainFamily(e *payloadRulesEngine, sc *ragel.Scratch, m *segmentSummary, p *Prediction, tr ragel.TrackKind) string {
	id := &e.ids
	c := ragel.ChainID(m.dominantChainID)
	if m.dominantChainID < 0 {
		return ""
	}
	switch c {
	case id.cmdUnixDirect:
		if !p.IsAttack || p.Label != ClassCMDi {
			return ""
		}
	case id.ssrfInternal:
		if !sc.TrackHasFlag(tr, e.flags.highRiskSSRF) && !sc.TrackHasFlag(tr, e.flags.oastCanaryHost) {
			return ""
		}
	case id.reconScanner:
		if !sc.TrackHasUnfencedFlag(tr, e.flags.vulnAssessProbe) ||
			m.docArticleSignal >= .40 || m.sourceCodeSignal >= .40 || m.minJSSignal >= .40 {
			return ""
		}
	case id.sqlSelectFrom, id.sqlBareTaut, id.sqlMutateTarget, id.sqlStackedDML, id.sqlOrderBy,
		id.xssDOMSink, id.xssDirectCall, id.webshellPHP, id.webshellExecBare, id.deserPHPPy, id.nosqlOp,
		id.pathDotDotSingle, id.ssrfDangerScheme, id.openRedirect, id.promptDirect, id.promptVerbNoun, id.promptNounVerb, id.packerObfusc:
		if !m.hardExploit || !p.IsAttack || p.Label != payloadChainClass(id, m.dominantChainID) {
			return ""
		}
	}
	return payloadChainClass(id, m.dominantChainID)
}

func payloadChainClass(id *payloadChainIDs, index int) string {
	if index < 0 {
		return ""
	}
	switch ragel.ChainID(index) {
	case id.sqlUnionCore, id.sqlUnionFrom, id.sqlTimeBlind, id.sqlTimeDirect, id.sqlErrorSys, id.sqlQuoteTaut,
		id.sqlSelectFrom, id.sqlBareTaut, id.sqlMutateTarget, id.sqlStackedDML, id.sqlOrderBy:
		return ClassSQLi
	case id.xssBreakoutTag, id.xssScriptOpen, id.xssDangerTagSink, id.xssEventAttr, id.xssPseudoProto, id.xssDOMSink, id.xssDirectCall:
		return ClassXSS
	case id.cmdShellExec, id.cmdSubshell, id.cmdWinPS, id.cmdUnixDirect:
		return ClassCMDi
	case id.pathDotDotMulti, id.pathSensitiveFile, id.pathDotDotSingle:
		return ClassPathTraversal
	case id.ssrfInternal, id.ssrfDangerScheme:
		return ClassSSRF
	case id.openRedirect:
		return ClassOpenRedirect
	case id.jndiLookup:
		return ClassJNDI
	case id.sstiExprGadget, id.sstiReflect:
		return ClassSSTI
	case id.deserJavaJSON, id.deserPHPPy:
		return ClassDeserialization
	case id.xxeEntitySys, id.xxePHPFilter:
		return ClassXXE
	case id.nosqlOp, id.nosqlSSJS:
		return ClassNoSQLiLDAPi
	case id.webshellExecIn, id.webshellPHP, id.webshellExecBare:
		return ClassCodeWebShell
	case id.crlfSplit:
		return ClassCRLF
	case id.authJWTTamper:
		return ClassAuthTamper
	case id.promptDirect, id.promptVerbNoun, id.promptNounVerb:
		return ClassPromptInjection
	case id.packerObfusc:
		return ClassSuspiciousObfusc
	case id.reconScanner:
		return ClassReconScanner
	}
	return ""
}
