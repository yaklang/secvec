//go:build minirehs_regions

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

func httpBehaviorTier(kind HTTPBehavior, basis HTTPBehaviorBasis) uint8 {
	if kind == 0 {
		return 0
	}
	if kind == HTTPBehaviorSmuggling {
		return 5
	}
	if basis != HTTPBasisUnknown {
		return 4
	}
	switch kind {
	case HTTPBehaviorCallback, HTTPBehaviorJSONParser, HTTPBehaviorFileUpload, HTTPBehaviorHPP, HTTPBehaviorEmbeddedSmuggling:
		return 1
	case HTTPBehaviorSQL, HTTPBehaviorTemplateProbe, HTTPBehaviorTrustHeaderPoison, HTTPBehaviorPromptDirective:
		return 2
	default:
		return 3
	}
}

func (w *HTTPRegionWorkspace) recordFieldProofFacts(index int, loc ParamLocation, beh HTTPBehavior, tr ragel.TrackKind) {
	if beh == 0 {
		return
	}
	switch beh {
	case HTTPBehaviorServerScript, HTTPBehaviorSystemPath:
		if loc != LocQuery && loc != LocBody {
			break
		}
		fallthrough
	case HTTPBehaviorEmbeddedSmuggling, HTTPBehaviorJSONParser, HTTPBehaviorFileUpload, HTTPBehaviorHPP:
		if w.context.fieldHint.Kind == 0 || httpBehaviorTier(beh, HTTPBasisUnknown) > httpBehaviorTier(w.context.fieldHint.Kind, HTTPBasisUnknown) {
			w.context.fieldHint = HTTPBehaviorEvidence{Kind: beh, Track: tr, Index: index, Location: loc}
		}
		return
	}
	tier := httpBehaviorTier(beh, HTTPBasisUnknown)
	if tier > w.context.evidenceTier {
		w.context.evidence = HTTPBehaviorEvidence{Kind: beh, Track: tr, Index: index, Location: loc}
		w.context.evidenceTier = tier
		if w.values.shadowing {
			w.values.basis = HTTPBasisUnknown
		}
	}
}

func (w *HTTPRegionWorkspace) recordDirectBehavior(index int, loc ParamLocation, kind HTTPBehavior, tr ragel.TrackKind) {
	if kind == 0 {
		return
	}
	tier := httpBehaviorTier(kind, HTTPBasisUnknown)
	if tier > w.context.evidenceTier {
		w.context.evidence = HTTPBehaviorEvidence{Kind: kind, Track: tr, Index: index, Location: loc}
		w.context.evidenceTier = tier
		if w.values.shadowing {
			w.values.basis = HTTPBasisUnknown
		}
	}
}

func behaviorScalarVec(v *PVec2x) bool {
	return v[Dim2xSuppressSourceCode] == 0 && v[Dim2xSuppressArticleHTML] == 0 && v[Dim2xSuppressMinifiedJS] == 0
}

func activeAttributeFacts(act *ragel.ActionFacts, regs *payloadRegIDs, tr ragel.TrackKind, rawLen int, fences uint16) (int, int) {
	end := int(act.Register(tr, regs.attributeEnd))
	if end == 0 || fences != 0 {
		return 0, 0
	}
	start := int(act.Register(tr, regs.attributeStart))
	if start < 0 || start >= end || end > rawLen {
		return 0, 0
	}
	return start, end
}

func boundPathTargetFacts(act *ragel.ActionFacts, id *payloadChainIDs, tr ragel.TrackKind, n int) bool {
	if act.Chain(tr, id.pathSensitiveFile).Unfenced == 0 {
		return false
	}
	fileFrom, fileTo := act.UnfencedSpan(tr, id.pathSensitiveFile)
	if fileFrom < 0 || int(fileTo) != n {
		return false
	}
	if act.Chain(tr, id.pathDotDotMulti).Unfenced == 0 {
		return false
	}
	spanFrom, spanTo := act.UnfencedSpan(tr, id.pathDotDotMulti)
	if spanFrom < 0 || spanFrom >= fileFrom || spanTo != fileTo {
		return false
	}
	if act.Chain(tr, id.pathDotDotSingle).Unfenced == 0 {
		return false
	}
	hopFrom, hopTo := act.UnfencedSpan(tr, id.pathDotDotSingle)
	return hopFrom == spanFrom && (hopTo == fileFrom || hopTo == fileFrom+1)
}

func templateOperationTrackFacts(act *ragel.ActionFacts, hasDec bool, f *payloadFlagIDs) (ragel.TrackKind, bool) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if !act.Flag(tr, f.templateProduct) && !act.Flag(tr, f.templateRuntime) {
			continue
		}
		if act.Flag(tr, f.templateFolded) {
			return ragel.TrackDecoded, true
		}
		return tr, true
	}
	return 0, false
}

func assemblyTrackFacts(act *ragel.ActionFacts, hasDec bool, f *payloadFlagIDs) (ragel.TrackKind, bool) {
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if act.Flag(tr, f.nativeWord) || act.Flag(tr, f.nativeBinding) || act.Flag(tr, f.sliceProgram) {
			return tr, true
		}
	}
	return 0, false
}

func commandViewFacts(loc ParamLocation, container uint8, st *ragel.StreamStats) bool {
	if !st.HasDecoded || st.NormLen == 0 {
		return false
	}
	return loc == LocQuery || loc == LocPath || loc == LocCookie ||
		container == httpForm || container == httpJSON ||
		(loc == LocBody && st.URLEncBytes > 0)
}

// observeActionBehavior extracts O(1) behavioral evidence from already-committed
// single-pass ActionFacts and StreamStats without re-scanning raw bytes.
func (w *HTTPRegionWorkspace) observeActionBehavior(index int, loc ParamLocation, container uint8, isIdent, truncated bool, st *ragel.StreamStats, act *ragel.ActionFacts, v *PVec2x) {
	if !w.context.screen || w.context.securityReport.active || w.context.telemetry.active || st == nil || act == nil || v == nil {
		return
	}
	pl := w.emitPayloadPlan
	if pl == nil {
		return
	}
	hasDec := st.HasDecoded && !truncated && st.NormLen > 0 && act.Available(ragel.TrackDecoded)
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		mask, n := &st.RawByteMask, st.BytesTotal
		if tr == ragel.TrackDecoded {
			mask, n = &st.NormByteMask, st.NormLen
		}
		if n <= 0 {
			continue
		}
		kind := fieldBehaviorFacts(act, st, pl, v, tr, mask, n, loc, container, isIdent, truncated, hasDec)
		if kind != 0 {
			w.recordDirectBehavior(index, loc, kind, tr)
			return
		}
	}
	// Single-pass declarative argument proofs (compiled into StreamProgram)
	// apply to bounded non-identifier scalar values without code fences.
	if isIdent || truncated || st.HasFences {
		return
	}
	f := &pl.flags
	if st.NullBytes == 0 {
		if tr, ok := templateOperationTrackFacts(act, hasDec, f); ok {
			w.recordFieldProofFacts(index, loc, HTTPBehaviorTemplateProbe, tr)
			return
		}
		if tr, ok := assemblyTrackFacts(act, hasDec, f); ok && (tr == ragel.TrackRaw || commandViewFacts(loc, container, st)) {
			w.recordFieldProofFacts(index, loc, HTTPBehaviorCommand, tr)
			return
		}
		if act.Flag(ragel.TrackRaw, f.headerTransition) {
			w.recordFieldProofFacts(index, loc, HTTPBehaviorHeaderBoundary, ragel.TrackRaw)
			return
		}
		if hasDec && act.Flag(ragel.TrackDecoded, f.headerTransition) {
			w.recordFieldProofFacts(index, loc, HTTPBehaviorHeaderBoundary, ragel.TrackDecoded)
			return
		}
	}
	if act.Register(ragel.TrackRaw, pl.regs.scalarLaunch) != 0 {
		w.recordFieldProofFacts(index, loc, HTTPBehaviorCommand, ragel.TrackRaw)
		return
	}
	if hasDec && act.Register(ragel.TrackDecoded, pl.regs.scalarLaunch) != 0 && commandViewFacts(loc, container, st) {
		w.recordFieldProofFacts(index, loc, HTTPBehaviorCommand, ragel.TrackDecoded)
		return
	}
	if st.NullBytes == 0 {
		if act.Flag(ragel.TrackRaw, f.interruptedClause) {
			tr := ragel.TrackRaw
			if act.Flag(ragel.TrackRaw, f.encodedPredicate) {
				tr = ragel.TrackDecoded
			}
			w.recordFieldProofFacts(index, loc, HTTPBehaviorSQL, tr)
			return
		}
		if hasDec && act.Flag(ragel.TrackDecoded, f.interruptedClause) {
			w.recordFieldProofFacts(index, loc, HTTPBehaviorSQL, ragel.TrackDecoded)
			return
		}
	}
}

func fieldBehaviorFacts(act *ragel.ActionFacts, st *ragel.StreamStats, pl *payloadActions, v *PVec2x, tr ragel.TrackKind, mask *[4]uint64, n int, loc ParamLocation, container uint8, isIdent, truncated, hasDec bool) HTTPBehavior {
	flag := func(id ragel.FlagID) bool { return act.Flag(tr, id) }
	hit := func(id ragel.ChainID) bool { return act.Chain(tr, id).Unfenced > 0 }
	has := func(b byte) bool { return mask[b>>6]&(uint64(1)<<(b&63)) != 0 }
	f, id, regs := &pl.flags, &pl.ids, &pl.regs
	scalar := loc != LocBody || container == httpJSON || container == httpForm || container == httpMultipart ||
		(container == httpRPC && mask[0]&0xffffffff == 0)
	if scalar && flag(f.maskedSystemPath) {
		return HTTPBehaviorSystemPath
	}
	if has('.') && flag(f.callbackEndpoint) && (loc != LocBody || n <= 2048) {
		return HTTPBehaviorCallback
	}
	fences := act.FenceTransitions(tr)
	behScalar := behaviorScalarVec(v)
	if scalar && tr == ragel.TrackRaw && st.RawTrim.LeadWS == 0 && st.RawTrim.FirstByte == '<' && !truncated &&
		v[DimPrimXSSTagDOM] >= .8 && behScalar && act.Register(tr, regs.scriptEnd) > 0 && fences == 0 {
		return HTTPBehaviorActiveMarkup
	}
	if loc == LocPath && has('+') && flag(f.pathProjection) {
		return HTTPBehaviorSQL
	}
	if scalar && (flag(f.sqlFragment) || flag(f.encodedPredicate) && (flag(f.numericPredicate) || flag(f.numericOrdinals))) &&
		(n > 2048 || loc == LocHeader || container == httpMultipart) &&
		loc != LocPath && !isIdent && !truncated && fences == 0 && behScalar && !flag(f.leadingComment) {
		return HTTPBehaviorSQL
	}
	if n > 2048 || !scalar {
		return 0
	}
	if (loc == LocQuery || loc == LocCookie || container == httpForm || container == httpJSON) &&
		!isIdent && !truncated && fences == 0 {
		if (flag(f.boundComparison) || flag(f.numericPredicate) || flag(f.numericOrdinals) || flag(f.scalarSubquery) || flag(f.sqlFragment) ||
			flag(f.pathProjection) && has('+')) && behScalar && !flag(f.leadingComment) {
			return HTTPBehaviorSQL
		}
		if flag(f.boundListing) {
			return HTTPBehaviorCommand
		}
		if has('<') && has('>') && n <= 256 && tr == ragel.TrackRaw && hit(id.xssDirectCall) {
			if a, z := activeAttributeFacts(act, regs, tr, st.BytesTotal, fences); z != 0 {
				i, j := act.UnfencedSpan(tr, id.xssDirectCall)
				if int(i) > a && int(i) < z && z <= int(j) {
					return HTTPBehaviorActiveMarkup
				}
			}
		}
		if flag(f.highRiskFile) && boundPathTargetFacts(act, id, tr, n) {
			return HTTPBehaviorSystemPath
		}
	}
	if loc == LocPath && (flag(f.pathDelay) || flag(f.pathPredicate)) && !has('/') && fences == 0 && behScalar {
		if flag(f.pathDelay) {
			return HTTPBehaviorCommand
		}
		if !flag(f.standaloneSQL) && !flag(f.leadingComment) && !hit(id.sqlSelectFrom) && !has('\n') && !has('\r') {
			return HTTPBehaviorSQL
		}
	}
	if has('=') && has(':') && (has('(') || has('.')) && behScalar {
		if _, end := activeAttributeFacts(act, regs, tr, st.BytesTotal, fences); end != 0 {
			return HTTPBehaviorActiveMarkup
		}
	}
	quote := has('\'') || has('"')
	if flag(f.computedOutput) && behScalar {
		return HTTPBehaviorCommand
	}
	if (has('|') || has('&') || has(';')) && hit(id.cmdShellExec) {
		repeated := act.Chain(tr, id.cmdShellExec).Unfenced >= 2
		explicit := tr == ragel.TrackDecoded && loc == LocPath && !st.QueryPlusDecoded
		if has('`') && hit(id.cmdSubshell) ||
			repeated && flag(f.pipeCommand) && has('|') && has('\'') && has('"') ||
			flag(f.shellDelay) && (repeated || explicit) ||
			loc == LocHeader && has('{') && has('}') && has('(') && has(')') && hit(id.cmdUnixDirect) {
			return HTTPBehaviorCommand
		}
	}
	if n <= 512 && !has(0) && (container != httpMultipart || mask[0]&0xffffffff == 0) &&
		has('`') && has('\'') && has('"') && has('$') && (has('%') || has('\\')) && has('{') && !has('}') && flag(f.unclosedDoubleBrace) {
		return HTTPBehaviorTemplateProbe
	}
	if has('<') && has('>') && quote && flag(f.xxeActive) && flag(f.urlAuthCue) && (has('!') || has(':')) {
		return HTTPBehaviorExternalEntity
	}
	if quote && flag(f.quotedComparison) && !flag(f.standaloneSQL) && !flag(f.leadingComment) &&
		!hit(id.sqlSelectFrom) && !has('\n') && !has('\r') && fences == 0 && behScalar {
		return HTTPBehaviorSQL
	}
	if max(v[DimPrimSQLDML], v[DimPrimSQLFunc], v[DimPrimTautology]) < minHTTPValueRisk || !behScalar || v[Dim2xSuppressProse] >= 0.5 {
		return 0
	}
	standaloneORM := (flag(f.standaloneSQL) || (hasDec && act.Flag(ragel.TrackDecoded, f.standaloneSQL))) &&
		!flag(f.hardSQLUnionNull) && !flag(f.doubleDash) && !hit(id.sqlTimeBlind)
	if hit(id.sqlUnionCore) && (hit(id.sqlUnionFrom) || flag(f.hardSQLUnionNull) || flag(f.doubleDash) || quote && has(',')) {
		if !standaloneORM {
			return HTTPBehaviorSQL
		}
	}
	compact := has(' ') && !has('\n') && !has('\r') && !has(';') && !has('<') && !has('>') && fences == 0
	if quote && has('=') && (hit(id.sqlQuoteTaut) || act.Chain(tr, id.sqlBareTaut).Unfenced >= 2 ||
		compact && !flag(f.leadingComment) && flag(f.sqlCommentDash) && flag(f.sqlBoolOrSelectSpace)) {
		return HTTPBehaviorSQL
	}
	if (flag(f.hardSQLCore) || flag(f.hardSQLUnionNull)) &&
		(hit(id.sqlErrorSys) || hit(id.sqlTimeBlind) || hit(id.sqlSelectFrom)) &&
		(has(',') || has('=') || flag(f.doubleDash)) {
		if !standaloneORM {
			return HTTPBehaviorSQL
		}
	}
	return 0
}

func hasCompletedAttackChainFacts(act *ragel.ActionFacts, id *payloadChainIDs, tr ragel.TrackKind) bool {
	limit := int(id.numAttackChains)
	words := act.ChainWords(tr)
	for wi := 0; wi < len(words) && wi*64 < limit; wi++ {
		for m := words[wi]; m != 0; m &= m - 1 {
			cid := wi*64 + bits.TrailingZeros64(m)
			if cid >= limit {
				break
			}
			if act.Chain(tr, ragel.ChainID(cid)).Hits > 0 {
				return true
			}
		}
	}
	return false
}

// populateValueSlotWitnesses fills O(1) lexical/structural witnesses on a
// retained risk-bearing httpValueSlot directly from single-pass ActionFacts.
func populateValueSlotWitnesses(dst *httpValueSlot, pl *payloadActions, st *ragel.StreamStats, act *ragel.ActionFacts, v *PVec2x, screen bool) {
	if dst == nil || pl == nil || st == nil || act == nil || v == nil {
		return
	}
	hasDec := dst.vector.decoded() && act.Available(ragel.TrackDecoded)
	id, fl, regs, sl := &pl.ids, &pl.flags, &pl.regs, &pl.slots

	if v[Dim2xSubOpenRedirect] > 0 {
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			if tr == ragel.TrackDecoded && !hasDec {
				break
			}
			dst.bare = dst.bare || act.Register(tr, regs.bareOpenRedirScore) > 0
			dst.obfuscated = dst.obfuscated || act.Register(tr, regs.obfRedirRisk) > 0
			dst.redirect = dst.redirect || act.Chain(tr, id.openRedirect).Hits > 0
			dst.canary = dst.canary || act.Flag(tr, fl.oastCanaryHost)
			dst.tripleSlash = dst.tripleSlash || act.Flag(tr, fl.httpTripleSlash)
		}
	}
	if v[DimPrimXSSEventProto] > 0 || v[DimPrimXSSTagDOM] > 0 {
		dst.eventAttr = act.Chain(ragel.TrackRaw, id.xssEventAttr).Hits > 0 ||
			hasDec && act.Chain(ragel.TrackDecoded, id.xssEventAttr).Hits > 0
		if !st.HasFences {
			for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				if tr == ragel.TrackDecoded && !hasDec {
					break
				}
				if act.Flag(tr, fl.hardXSS) ||
					act.Chain(tr, id.xssScriptOpen).Unfenced > 0 ||
					(v[DimPrimXSSTagDOM] > 0 && act.Chain(tr, id.xssPseudoProto).Unfenced > 0) {
					dst.activeTagSink = true
				}
			}
		}
	}
	if v[DimPrimTemplateExpr] > 0 || v[Dim2xSubSSTIEngine] > 0 {
		dst.template = act.Chain(ragel.TrackRaw, id.sstiExprGadget).Hits > 0 ||
			act.Chain(ragel.TrackRaw, id.sstiReflect).Hits > 0 ||
			hasDec && (act.Chain(ragel.TrackDecoded, id.sstiExprGadget).Hits > 0 ||
				act.Chain(ragel.TrackDecoded, id.sstiReflect).Hits > 0)
		if !st.HasFences && (act.Slot(ragel.TrackRaw, sl.arithProbeScore) >= 90 ||
			(hasDec && act.Slot(ragel.TrackDecoded, sl.arithProbeScore) >= 90)) {
			dst.arithProbe = true
		}
	}
	if !st.HasFences && (v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0 || v[Dim2xSubCMDiUnix] > 0) {
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			if tr == ragel.TrackDecoded && !hasDec {
				break
			}
			if act.Chain(tr, id.cmdSubshell).Unfenced > 0 || act.Flag(tr, fl.hardCmdUnix) {
				dst.hardSubshell = true
				dst.subshellCmd = true
			} else if act.Flag(tr, fl.shellDelay) {
				dst.subshellCmd = true
			}
		}
	}
	if screen && !st.HasFences {
		if v[Dim2xSubCMDiUnix] >= minHTTPValueRisk && dst.vector[DimValueMixed] == 0 {
			if act.Register(ragel.TrackRaw, regs.scalarLaunch) != 0 ||
				(hasDec && act.Register(ragel.TrackDecoded, regs.scalarLaunch) != 0) {
				dst.launch = true
			}
		}
		dst.evidenceTier = computeSlotEvidenceTierFacts(dst, pl, st, act, v, hasDec)
	}
}

func computeSlotEvidenceTierFacts(dst *httpValueSlot, pl *payloadActions, st *ragel.StreamStats, act *ragel.ActionFacts, v *PVec2x, hasDec bool) uint8 {
	if st.HasFences || dst.verifiedTemplate || dst.verifiedORM || dst.verifiedStructuredDoc || dst.proseOrSearchSuppressed ||
		(dst.codeOrDocSuppressed && dst.verifiedCodeDoc) {
		return 0
	}
	id, fl, sl := &pl.ids, &pl.flags, &pl.slots
	var tier uint8
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if act.Slot(tr, sl.arithProbeScore) >= 90 ||
			act.Flag(tr, fl.sstiDoubleBraceGadget) ||
			act.Flag(tr, fl.hardSSTIStandalone) ||
			act.Chain(tr, id.sstiReflect).Unfenced > 0 ||
			(act.Chain(tr, id.sstiExprGadget).Unfenced > 0 && !act.Flag(tr, fl.templateOperand)) ||
			act.Flag(tr, fl.hardSQLUnionNull) ||
			act.Flag(tr, fl.sqlSleepCall) ||
			act.Flag(tr, fl.quotedMutation) ||
			act.Chain(tr, id.sqlTimeBlind).Unfenced > 0 ||
			act.Chain(tr, id.sqlTimeDirect).Unfenced > 0 ||
			act.Chain(tr, id.sqlErrorSys).Unfenced > 0 ||
			act.Chain(tr, id.sqlQuoteTaut).Unfenced > 0 ||
			act.Chain(tr, id.sqlBareTaut).Unfenced > 0 ||
			(act.Chain(tr, id.sqlUnionCore).Unfenced > 0 && (!act.Flag(tr, fl.standaloneSQL) || act.Flag(tr, fl.doubleDash))) ||
			(act.Flag(tr, fl.hardSQLCore) && (!act.Flag(tr, fl.standaloneSQL) || act.Flag(tr, fl.doubleDash))) ||
			act.Flag(tr, fl.hardXSS) ||
			act.Flag(tr, fl.inlineTagOnEvent) ||
			act.Flag(tr, fl.xmlNsScriptSink) ||
			act.Chain(tr, id.xssScriptOpen).Unfenced > 0 ||
			act.Chain(tr, id.xssPseudoProto).Unfenced > 0 ||
			(act.Chain(tr, id.xssEventAttr).Unfenced > 0 && (act.Chain(tr, id.xssDangerTagSink).Unfenced > 0 || act.Chain(tr, id.xssDirectCall).Unfenced > 0)) ||
			dst.launch ||
			act.Flag(tr, fl.hardCmdUnix) ||
			act.Flag(tr, fl.hardCmdWin) ||
			act.Chain(tr, id.cmdShellExec).Unfenced > 0 ||
			act.Chain(tr, id.cmdSubshell).Unfenced > 0 ||
			act.Chain(tr, id.cmdWinPS).Unfenced > 0 ||
			act.Chain(tr, id.webshellExecIn).Unfenced > 0 ||
			act.Chain(tr, id.webshellPHP).Unfenced > 0 ||
			act.Flag(tr, fl.xxeActive) ||
			act.Flag(tr, fl.hardXXE) ||
			act.Chain(tr, id.xxePHPFilter).Unfenced > 0 ||
			act.Chain(tr, id.jndiLookup).Unfenced > 0 ||
			act.Flag(tr, fl.oastCanaryHost) ||
			act.Flag(tr, fl.highRiskSSRF) ||
			act.Flag(tr, fl.hardDeserPHPPy) ||
			act.Flag(tr, fl.hardJavaSorted) ||
			(act.Flag(tr, fl.hardFastjsonType) && act.Flag(tr, fl.hardFastjsonPkg)) ||
			(act.Chain(tr, id.pathSensitiveFile).Unfenced > 0 && (act.Chain(tr, id.pathDotDotMulti).Unfenced > 0 || act.Flag(tr, fl.highRiskFile))) {
			return 4
		}
		if hasCompletedAttackChainFacts(act, id, tr) &&
			v[Dim2xSuppressSourceCode] < .5 && v[Dim2xSuppressProse] < .5 && v[Dim2xSuppressArticleHTML] < .5 {
			tier = 3
		}
	}
	return tier
}
