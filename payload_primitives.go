package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// These can initiate a primitive or a document interpretation even when
// no chain progressed. Include all alternatives of the trailing command
// recognizer. The active track of a decoded segment can differ from raw.
func primitiveFlagMask(f *payloadFlagIDs) [ragel.FlagWords]uint64 {
	return ragel.BuildFlagMask(
		f.numericPredicate, f.numericOrdinals, f.scalarSubquery, f.sqlFragment, f.templateRuntime, f.sliceProgram, f.nativeWord, f.nativeBinding,
		f.openAPIRef, f.systemdUnit, f.xmlNsScriptSink, f.inlineTagOnEvent,
		f.schemeRelJS, f.urlAuthCue, f.openRedirHint, f.hasEncNewline, f.headerTransition, f.morphTrailingDotJWT,
		f.midSlashDotDot, f.trailingDotDot,
		f.trailingBareShellCmd, f.trailingBareShellSuf, f.trailingNewlineShellSuf,
		f.exactBareIDCmd, f.trailingAmpID, f.trailingEscShellSuf, f.winNetstatLit,
	)
}

// corroboratedFlagMask identifies non-chain syntax or magic witnesses that
// corroborate an HTTP scalar primitive even when no attack chain completed.
func corroboratedFlagMask(f *payloadFlagIDs) [ragel.FlagWords]uint64 {
	return ragel.BuildFlagMask(
		f.numericPredicate, f.numericOrdinals, f.scalarSubquery, f.sqlFragment, f.templateRuntime, f.sliceProgram, f.nativeWord, f.nativeBinding,
		f.xmlNsScriptSink, f.inlineTagOnEvent, f.hardXSS, f.vbsOrDataHTML,
		f.schemeRelJS, f.hasEncNewline, f.crlfSynthHeader, f.headerTransition, f.morphTrailingDotJWT,
		f.midSlashDotDot, f.trailingDotDot, f.dotDotSlash, f.hasDotDotSlash, f.tripleDotDot,
		f.maskedSystemPath, f.highRiskFile, f.sensFileAnyHit, f.encDotOrFileScheme,
		f.highRiskSSRF, f.internalSSRFHost, f.oastCanaryHost, f.uriSchemeGopher, f.nonFileDangerScheme,
		f.trailingBareShellCmd, f.trailingBareShellSuf, f.trailingNewlineShellSuf,
		f.exactBareIDCmd, f.trailingAmpID, f.trailingEscShellSuf, f.winNetstatLit,
		f.hardCmdUnix, f.hardCmdWin, f.hardUnixShellTok, f.boundListing, f.computedOutput, f.pathDelay, f.shellDelay, f.pipeCommand,
		f.hardSQLUnionNull, f.hardSQLCore, f.hardSQLConfirm, f.quotedMutation, f.sqlSleepCall, f.numericSleepCall,
		f.sqlDDLOrWaitfor, f.sqlSemiUpdateTick, f.quotedComparison, f.boundComparison, f.pathProjection, f.pathPredicate,
		f.javaSerMagic, f.ro0abLit, f.hardJavaSorted, f.hardFastjsonType, f.hardFastjsonPkg, f.escapedFastjsonType, f.hardDeserPHPPy,
		f.xxeActive, f.hardXXE, f.phpOpenTag, f.erbOpenTag, f.sstiDoubleBraceGadget, f.htmlEscJNDILit, f.nosqlActivePunct,
	)
}

// segmentWitness is valid only for the current, unfocused scan lane.
// Stores decisions, not borrowed input buffers or HTTP field metadata.
type segmentWitness struct {
	morphologyOnly                                 bool
	ready, ghostOK, rawOK, decodedOK, decodedReady bool
	ghost                                          ghostBitsMatch
	raw, decoded                                   classicalInspectMatch
}

// Only a positive witness needs to check for an existing primitive.
func hasStrongPrimitive(v2 *PVec2x) bool {
	for _, bounds := range [...][2]int{{24, 39}, {64, 75}, {Dim2xSubOpenRedirect, Dim2xSubURLAuthorityRisk}} {
		for i := bounds[0]; i <= bounds[1]; i++ {
			if v2[i] >= 0.55 {
				return true
			}
		}
	}
	return false
}

// Only after nonFieldWord and the effects test have both passed. Of the
// binary checks in mayHaveClassicalMask, a deflate header, an archive
// suffix and the long compiler marker can still be spelled with these
// bytes. Both the token header and a qualified factory require a dot.
func (eng *payloadRulesEngine) wordNeedsClassical(raw []byte, sc *ragel.Scratch) bool {
	n := len(raw)
	if n < 6 {
		return false
	}
	if n > 32768 || hasRFC1950ZlibHeader(raw) || n >= 28 && hasPharFooterMarker(raw) {
		return true
	}
	m := &sc.Stats.RawByteMask
	return m[0]&(1<<'.') != 0 && (sc.TrackHasFlag(ragel.TrackRaw, eng.flags.classicalMarkup) || mayHaveRuntimeFactory(*m, n))
}

// Only these checks have a required literal on the input track. A
// normalized view must use its own flags, even when lengths agree.
func absentClassical(sc *ragel.Scratch, tr ragel.TrackKind, e *payloadRulesEngine) (absent classicalPlan) {
	if !sc.TrackHasFlag(tr, e.flags.classicalEncoded) {
		absent |= checkEncoded
	}
	if !sc.TrackHasFlag(tr, e.flags.classicalAuthority) {
		absent |= checkAuthority
	}
	if !sc.TrackHasFlag(tr, e.flags.classicalExpr) {
		absent |= checkExpression
	}
	if !sc.TrackHasFlag(tr, e.flags.classicalObject) {
		absent |= checkStructure
	}
	if !sc.TrackHasFlag(tr, e.flags.classicalMarkup) {
		absent |= checkMarkupAuth
	}
	return absent
}

// projectGhostBitsAndClassicalVector projects zero-prim GhostBits narrowing witnesses and
// compressed/differential classical CWE witnesses into PVec2x [0..127] when Ragel has not already
// activated an attack primitive, preserving bit-exact legacy embeddings while closing blind spots.
func (eng *payloadRulesEngine) projectGhostBitsAndClassicalVector(
	v2 *PVec2x, act *primitiveFacts, outSum *segmentSummary,
	morphSrc, normView []byte, decViewActive bool, ws *embedWorkspace, wire *fieldProjections,
) (activated bool) {
	outSum.serializedContent = 0
	outSum.benignSerialized = false

	raise := func(dim int, val float32) {
		if v2[dim] < val {
			v2[dim] = val
		}
	}

	w := &ws.witness
	st := &ws.sc.Stats
	m := st.RawByteMask
	gm, ghostOK := inspectGhostBitsWithStats(morphSrc, false, true, st)
	w.ghost, w.ghostOK = gm, ghostOK
	outSum.serializedContent |= gm.serialized
	strong := ghostOK && hasStrongPrimitive(v2)
	if ghostOK && !strong {
		activated = true
		raise(DimEvasionUnicodeSplit, 0.94)
		raise(Dim2xEvasionPackerObfusc, 0.94)
		raise(DimNestedEncodeDepth, 0.68)
		act.packerScore = maxF32(act.packerScore, 0.94)
		switch gm.family {
		case ClassSQLi:
			raise(DimPrimSQLDML, 0.90)
			raise(Dim2xSubSQLiUnionStack, 0.88)
			act.unionScore = maxF32(act.unionScore, 0.88)
		case ClassXSS:
			raise(DimPrimXSSTagDOM, 0.90)
			raise(DimPrimXSSEventProto, 0.88)
			raise(Dim2xSubXSSBreakout, 0.86)
		case ClassCMDi:
			raise(DimPrimCmdShellMeta, 0.92)
			raise(DimPrimCmdBinOS, 0.88)
			raise(Dim2xSubCMDiUnix, 0.88)
		case ClassPathTraversal:
			raise(DimPrimPathTraversal, 0.92)
			raise(DimPrimSensitivePath, 0.86)
		case ClassCodeWebShell:
			raise(DimPrimWebShellCode, 0.92)
			act.wsExecIn = maxF32(act.wsExecIn, 0.90)
		case ClassDeserialization:
			raise(DimPrimDeserMagic, 0.94)
			raise(Dim2xSubDeserJavaJSON, 0.92)
			act.dJava = maxF32(act.dJava, 0.92)
		case ClassJNDI:
			raise(DimPrimTemplateExpr, 0.94)
			raise(Dim2xSubJNDILookup, 0.94)
			act.jndiScore = maxF32(act.jndiScore, 0.94)
		case ClassSSTI:
			raise(DimPrimTemplateExpr, 0.92)
			raise(Dim2xSubSSTIEngine, 0.92)
		case ClassXXE:
			raise(DimPrimXXEEntity, 0.92)
		case ClassSSRF:
			raise(DimPrimSSRFNetScheme, 0.90)
			raise(Dim2xSubURLAuthorityRisk, 0.95)
			act.obfSSRF = maxF32(act.obfSSRF, 0.95)
		case ClassCRLF:
			raise(Dim2xSubCRLFHeaderSplit, 0.92)
			raise(DimWeirdWhitespace, 0.98)
			act.crlfScore = maxF32(act.crlfScore, 0.92)
		}
	}

	cm, clsOK := wire.literals(ws.sc, ragel.TrackRaw, len(morphSrc)).classicalView(morphSrc, 0, m, st.BytesTotal, true, absentClassical(ws.sc, ragel.TrackRaw, eng), wire)
	w.raw, w.rawOK = cm, clsOK
	outSum.serializedContent |= cm.serialized
	serState := mergeSerializationState(gm.serialState, cm.serialState)
	// When NormBytes differs from morphSrc solely by ASCII uppercase->lowercase folding
	// (no '%', '\\', '&', '+', or length change), inspectMaskedClassical on normView cannot
	// produce any new serialization or classical threat witness.
	normPureCaseFold := st.BytesTotal == len(morphSrc) && st.NormLen == st.BytesTotal &&
		!st.QueryPlusDecoded && m[0]&((1<<'%')|(1<<'&')|(1<<'+')) == 0 && m[1]&(1<<('\\'-64)) == 0
	if normPureCaseFold {
		w.decoded, w.decodedOK, w.decodedReady = classicalInspectMatch{}, false, true
	} else {
		w.decodedReady = false
		if !clsOK && decViewActive && len(normView) > 0 {
			cmDec, okDec := wire.literals(ws.sc, ragel.TrackDecoded, len(normView)).classicalView(normView, 0, st.NormByteMask, st.NormLen, true, absentClassical(ws.sc, ragel.TrackDecoded, eng), nil)
			w.decoded, w.decodedOK, w.decodedReady = cmDec, okDec, true
			outSum.serializedContent |= cmDec.serialized
			if cmDec.serialized != 0 || cmDec.serialState != serialStateNone {
				serState = mergeSerializationState(serState, cmDec.serialState)
			}
			if okDec {
				cm, clsOK = cmDec, true
			}
		}
	}

	if !ghostOK && clsOK && cm.isThreat {
		strong = hasStrongPrimitive(v2)
	}
	if clsOK && cm.isThreat && !strong {
		activated = true
		switch cm.family {
		case ClassDeserialization:
			raise(DimPrimDeserMagic, 0.95)
			if cm.serialized&(SerializedPHPObject|SerializedPharArchive|SerializedPythonPickle|SerializedRubyMarshal) != 0 {
				raise(Dim2xSubDeserPHPPy, 0.94)
				act.dPHPPy = maxF32(act.dPHPPy, 0.94)
			} else {
				raise(Dim2xSubDeserJavaJSON, 0.94)
				act.dJava = maxF32(act.dJava, 0.94)
			}
		case ClassSSRF:
			raise(DimPrimSSRFNetScheme, 0.90)
			raise(Dim2xSubURLAuthorityRisk, 0.95)
			act.obfSSRF = maxF32(act.obfSSRF, 0.95)
		case ClassSSTI:
			raise(DimPrimTemplateExpr, 0.92)
			raise(Dim2xSubSSTIEngine, 0.92)
		case ClassXXE:
			raise(DimPrimXXEEntity, 0.94)
		case ClassCMDi:
			raise(DimPrimCmdShellMeta, 0.92)
			raise(DimPrimCmdBinOS, 0.88)
			raise(Dim2xSubCMDiUnix, 0.88)
		case ClassAuthTamper:
			raise(Dim2xSubAuthJWTTamper, 0.94)
			raise(DimB64JWTLike, 0.88)
			act.jwtTamper = maxF32(act.jwtTamper, 0.94)
		case ClassNoSQLiLDAPi:
			raise(DimPrimNoSQLLDAP, 0.92)
		}
	} else if outSum.serializedContent != 0 && serState == serialStateVerifiedBenign && !ghostOK && !(clsOK && cm.isThreat) &&
		st.URLEncBytes == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 &&
		!(outSum.serializedContent == SerializedPHPObject && len(morphSrc) > 0 && morphSrc[0] == '{') {
		outSum.benignSerialized = true
	}
	return activated
}

var javaTypeDiscriminatorsTerms = compileTerms(
	"@type", "@class", "$type", "ro0ab", "h4si", "$$bcel$$", "aced0005", "cafebabe",
	"hexasciiserializedmap", "<java", "<dynamic-proxy", "<event-handler", "<sorted-set",
	"__proto__", "_$$nd_func$$_", "!!", "!ruby/",
)

func isUnframedJavaClassMention(raw, norm []byte) bool {
	check := func(b []byte) bool {
		if len(b) == 0 {
			return false
		}
		if len(b) >= 4 && b[0] == 0xac && b[1] == 0xed {
			return true
		}
		return javaTypeDiscriminatorsTerms.ContainsAny(b)
	}
	if check(raw) || check(norm) {
		return false
	}
	// Also keep Jackson 2-tuple ["pkg.Class", { and XStream <pkg.Class> intact
	if _, ok := extractJacksonPolymorphicArrayFQCN(raw); ok {
		return false
	}
	if len(norm) > 0 {
		if _, ok := extractJacksonPolymorphicArrayFQCN(norm); ok {
			return false
		}
	}
	if ser, _, _ := classifyXMLAndYAMLDeserialization(raw); ser != 0 {
		return false
	}
	return true
}

// This bridge binds scan outputs while their lane is current. The
// projection itself cannot recover a recognizer, spelling or workspace.
func (eng *payloadRulesEngine) primitiveInput(ws *embedWorkspace) primitiveInput {
	return primitiveInput{
		stats: &ws.sc.Stats, cv: &ws.cv, actions: ws.sc.Actions(), rawTerms: ws.sc.ProjectLiterals(ragel.TrackRaw, ws.sc.Stats.BytesTotal),
		flags: &eng.flags, ids: &eng.ids, regs: &eng.regs, independent: &eng.primitiveFlags, keepTypeEvidence: ws.keepTypeEvidence,
	}
}
