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
