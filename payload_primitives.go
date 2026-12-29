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

func collectSegmentWitness(w *segmentWitness, raw []byte, sc *ragel.Scratch, flags *payloadFlagIDs, wire *fieldProjections) {
	collectSelectedWitness(w, raw, sc, flags, wire, true, true, true)
}

// Each requested answer belongs only to its own lane. The caller can
// discharge the three obligations independently with complete term facts.
func collectSelectedWitness(w *segmentWitness, raw []byte, sc *ragel.Scratch, flags *payloadFlagIDs, wire *fieldProjections, ghost, original, derived bool) {
	*w = segmentWitness{}
	st := &sc.Stats
	a := sc.Actions()
	if ghost {
		if st.Narrowing.Count == 0 || st.Narrowing.HasText {
			w.ghost, w.ghostOK = evaluateGhostNarrowing(st.Narrowing, false, true)
		} else {
			w.ghost, w.ghostOK = inspectGhostBitsWithStats(raw, false, true, st)
		}
	}
	if original {
		w.raw, w.rawOK = wire.literals(sc, ragel.TrackRaw, len(raw)).classicalView(raw, 0, st.RawByteMask, st.BytesTotal, true, classicalExclusions(a, ragel.TrackRaw, flags), wire)
	}
	w.decodedReady = equivalentCaseFold(st, len(raw))
	if !w.decodedReady && !w.rawOK && st.HasDecoded && st.NormLen > 0 {
		if derived {
			norm := sc.NormBytes()
			w.decoded, w.decodedOK = wire.literals(sc, ragel.TrackDecoded, len(norm)).classicalView(norm, 0, st.NormByteMask, st.NormLen, true, classicalExclusions(a, ragel.TrackDecoded, flags), nil)
		}
		w.decodedReady = true
	}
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
		stats: &ws.sc.Stats, cv: &ws.cv, actions: ws.sc.Actions().Scalars(), docTerms: documentOperandsFrom(ws.sc.ProjectLiterals(ragel.TrackRaw, ws.sc.Stats.BytesTotal)),
		flags: &eng.flags, ids: &eng.ids, regs: &eng.regs, independent: &eng.primitiveFlags, keepTypeEvidence: ws.keepTypeEvidence,
	}
}
