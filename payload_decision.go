package secvec

import "github.com/yaklang/minirehs/ragel"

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

// Evidence positions are offsets in the action's physical interval. A
// partial or invalid mapping leaves the segment span unlocalized.
func locatePayload(ev ragel.IntervalDelivery, c int, lo, hi int32, decoded, fenced bool) PayloadMatch {
	e := PayloadMatch{Index: ev.Index, ByteStart: ev.Span.Start, ByteEnd: ev.Span.End, InCodeFence: fenced}
	if c < 0 || lo < 0 || hi <= lo || int(hi) > e.ByteEnd-e.ByteStart {
		return e
	}
	program, _ := declaredPayload()
	e.ByteStart, e.ByteEnd = e.ByteStart+int(lo), e.ByteStart+int(hi)
	e.DominantChain, e.Decoded, e.Localized = program.ChainName(ragel.ChainID(c)), decoded, true
	return e
}

// Two unfenced witnesses must overlap on the same view. A destination
// elsewhere in a document cannot complete a traversal in a code example.
func traversalEvidence(ev ragel.IntervalDelivery, id *payloadChainIDs) (PayloadMatch, bool) {
	a := ev.Parent.Results()
	for _, t := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if !a.Available(t) || a.Chain(t, id.pathDotDotMulti).Unfenced == 0 || a.Chain(t, id.pathSensitiveFile).Unfenced == 0 {
			continue
		}
		lo, hi := a.UnfencedSpan(t, id.pathDotDotMulti)
		x, y := a.UnfencedSpan(t, id.pathSensitiveFile)
		if lo < 0 || x < lo || x >= hi || y <= x {
			continue
		}
		hi = max(hi, y)
		if t == ragel.TrackDecoded {
			coords := ev.Parent.Coordinates()
			from, to := coords.Original(int(lo), int(hi))
			lo, hi = int32(from), int32(to)
		}
		hit := locatePayload(ev, int(id.pathDotDotMulti), lo, hi, t == ragel.TrackDecoded, false)
		if hit.Localized {
			return hit, true
		}
	}
	return PayloadMatch{}, false
}

func (z *payloadIntervals) intervalDecision(ev ragel.IntervalDelivery, p Prediction, v *PVec2x) (PayloadDetection, float32) {
	sum := &z.seed.sum
	hit := locatePayload(ev, -1, 0, 0, false, sum.inCodeFence)
	d := PayloadDetection{Source: PayloadFromModel, Prediction: p, Evidence: hit}
	if h, ok := traversalEvidence(ev, &z.plan.ids); ok {
		d.Alert, d.Family, d.Risk, d.Source, d.Evidence = true, ClassPathTraversal, 1, PayloadFromChain, h
		return d, 4
	}
	if p.AllowlistVetoed {
		return d, 0
	}
	if h, ok := z.documentWitness(ev); ok {
		d.Alert, d.Source, d.Risk = true, PayloadFromChain, 1
		d.Family, d.Evidence = h.family, h.match
		return d, 4
	}
	if proof := z.localProof(ev, v); proof.match.Localized {
		d.Alert, d.Source, d.Risk = true, PayloadFromBehavior, 1
		d.Family, d.Evidence = proof.family, proof.match
		return d, 4
	}
	if !p.IsAttack {
		return d, 0
	}
	// A closed document explains only a model cue in its own family.
	// Independently localized actions above always retain precedence.
	if ev.Span.Start == 0 && ev.Span.End == z.width && z.document.Explains(p.Label) {
		d.Source = PayloadFromContext
		return d, 0
	}
	ref := classifyCitation(z.plan, ev.Parent.Results(), &z.stats)
	if ref.reference(sum, &p) {
		d.Source = PayloadFromContext
		return d, 0
	}
	d.Family, d.Risk = p.Label, p.Credibility
	d.Alert = p.Tier == TierHigh || p.Tier == TierCritical
	// A weak model-only guess cannot turn a standalone name into a
	// command, or transport spelling alone into an execution witness.
	// Never use this observation to skip actions, demote a localized
	// claim or override an alert. A consuming role can change the result.
	if !d.Alert && !sum.hardExploit && sum.dominantChainID < 0 &&
		(p.Label == ClassCMDi || p.Label == ClassSuspiciousObfusc) &&
		payloadSignals(v).active == 0 && literalName(&z.stats, ev.Parent.Results()) {
		d.Family, d.Risk, d.Source = "", 0, PayloadFromContext
		d.ContextRequired = true
		return d, 0
	}
	d.Review = !d.Alert
	if p.Label == payloadChainClass(&z.plan.ids, sum.dominantChainID) {
		d.Evidence = locatePayload(ev, sum.dominantChainID, sum.needleRelFrom, sum.needleRelTo, sum.needleFromDecoded, sum.inCodeFence)
	}
	rank := float32(1)
	if d.Alert {
		rank = 2
	}
	if d.Evidence.Localized {
		rank += .25
	}
	return d, rank + .5*d.Risk
}

func literalName(st *ragel.StreamStats, a ragel.ActionFacts) bool {
	if st.Alphas == 0 || st.BytesTotal > 255 || !st.ValidUTF8 || st.HasFences || st.NullBytes != 0 || st.B64Len > 0 ||
		a.ActiveChains(ragel.TrackRaw) != 0 || a.ActiveChains(ragel.TrackDecoded) != 0 {
		return false
	}
	n := st.Digits + st.Alphas + int(st.Freq['_']+st.Freq['-']+st.Freq['.'])
	if !st.HasDecoded {
		return n == st.BytesTotal && st.Freq['.'] <= 1
	}
	return a.Available(ragel.TrackDecoded) && st.URLEncBytes > 0 && n+int(st.Freq['%']) == st.BytesTotal &&
		st.NormAlphas > 0 && st.NormLen == st.NormAlphas+st.NormDigits+st.NormSpaces
}
