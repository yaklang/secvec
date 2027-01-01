package secvec

import "github.com/yaklang/minirehs/ragel"

// Only these checks have a required literal on the input track. A
// normalized view must use its own flags, even when lengths agree.
func classicalExclusions(a ragel.ActionFacts, tr ragel.TrackKind, flags *payloadFlagIDs) (absent classicalPlan) {
	if !a.Flag(tr, flags.classicalEncoded) {
		absent |= checkEncoded
	}
	if !a.Flag(tr, flags.classicalAuthority) {
		absent |= checkAuthority
	}
	if !a.Flag(tr, flags.classicalExpr) {
		absent |= checkExpression
	}
	if !a.Flag(tr, flags.classicalObject) {
		absent |= checkStructure
	}
	if !a.Flag(tr, flags.classicalMarkup) {
		absent |= checkMarkupAuth
	}
	return absent
}

// An absent normalized witness is complete only for the declared
// one-to-one ASCII fold or after checking the actual normalized track.
func equivalentCaseFold(st *ragel.StreamStats, width int) bool {
	m := st.RawByteMask
	return st.BytesTotal == width && st.NormLen == st.BytesTotal &&
		!st.QueryPlusDecoded && m[0]&((1<<'%')|(1<<'&')|(1<<'+')) == 0 && m[1]&(1<<('\\'-64)) == 0
}

func (m classicalInspectMatch) jwtObservation() JWTObservations {
	switch m.chain {
	case "jwt_alg_none_bypass":
		return JWTUnsigned
	case "jwt_remote_key_url_injection":
		return JWTRemoteKey
	case "jwt_kid_header_injection":
		return JWTUnsafeKey
	}
	return 0
}

// Project already adjudicated evidence, keeping the original precedence
// between a strong primitive, narrowing and classical evidence.
func (w *segmentWitness) apply(v2 *PVec2x, act *primitiveFacts, outSum *segmentSummary, st *ragel.StreamStats) (activated bool) {
	outSum.serializedContent = 0
	outSum.serialState = serialStateNone
	outSum.jwtObs = 0
	outSum.witnessThreat = false
	outSum.benignSerialized = false
	outSum.witnessBehavior = 0
	outSum.witnessTrack = 0
	outSum.witnessFamily = ""

	raise := func(dim int, val float32) {
		if v2[dim] < val {
			v2[dim] = val
		}
	}

	gm, ghostOK := w.ghost, w.ghostOK
	outSum.serializedContent |= gm.serialized
	if ghostOK && gm.behavior != 0 {
		outSum.witnessBehavior = gm.behavior
		outSum.witnessTrack = ragel.TrackDecoded
		outSum.witnessFamily = gm.family
	}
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

	cm, clsOK := w.raw, w.rawOK
	clsTrack := ragel.TrackRaw
	outSum.serializedContent |= cm.serialized
	serState := mergeSerializationState(gm.serialState, cm.serialState)
	if w.decodedReady && !clsOK {
		child := w.decoded
		outSum.serializedContent |= child.serialized
		if child.serialized != 0 || child.serialState != serialStateNone {
			serState = mergeSerializationState(serState, child.serialState)
		}
		if w.decodedOK {
			cm, clsOK = child, true
			clsTrack = ragel.TrackDecoded
		}
	}
	if !ghostOK && clsOK && cm.isThreat {
		strong = hasStrongPrimitive(v2)
	}
	outSum.serialState = serState
	if cm.chain != "" {
		outSum.jwtObs = cm.jwtObservation()
	}
	outSum.witnessThreat = ghostOK || (clsOK && cm.isThreat)
	if outSum.witnessBehavior == 0 && clsOK && cm.isThreat && cm.behavior != 0 {
		outSum.witnessBehavior = cm.behavior
		outSum.witnessTrack = clsTrack
		outSum.witnessFamily = cm.family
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
		!(outSum.serializedContent == SerializedPHPObject && st.BytesTotal > 0 && st.RawTrim.LeadWS == 0 && st.RawTrim.FirstByte == '{') {
		outSum.benignSerialized = true
	}
	return activated
}

// Both views share the same action layout. Raw-only morphology is masked
// out of the text operand on either track.
const textShapeMask = morphologyApostropheProse | morphologyStructJSONRich | morphologyStructJSONBare | morphologyFormKV | morphologySingleCleanKV | morphologyCleanEmail | morphologyCleanTimestamp | morphologySchemeHTTP | morphologyCleanPath | morphologyDoubleSlash | morphologySchemeStd6 | morphologyPathLead

func compileFormProjection(f *payloadFlagIDs) (*ragel.FlagProjection, error) {
	return ragel.CompileFlagProjection([]ragel.FlagOutput{
		{Flag: f.morphApostropheProse, Bits: morphologyApostropheProse},
		{Flag: f.morphStructJSONRich, Bits: morphologyStructJSONRich},
		{Flag: f.morphStructJSONBare, Bits: morphologyStructJSONBare},
		{Flag: f.morphFormKV, Bits: morphologyFormKV},
		{Flag: f.morphSingleCleanKV, Bits: morphologySingleCleanKV},
		{Flag: f.morphCleanEmail, Bits: morphologyCleanEmail},
		{Flag: f.morphCleanTimestamp, Bits: morphologyCleanTimestamp},
		{Flag: f.uriSchemeHTTP, Bits: morphologySchemeHTTP},
		{Flag: f.cleanSingleSlashPath, Bits: morphologyCleanPath},
		{Flag: f.trimPfxDoubleSlash, Bits: morphologyDoubleSlash},
		{Flag: f.uriSchemeStd6, Bits: morphologySchemeStd6},
		{Flag: f.uriPathLead, Bits: morphologyPathLead},
		{Flag: f.morphBoolLit, Bits: morphologyBoolLit},
		{Flag: f.morphPureInt, Bits: morphologyPureInt},
		{Flag: f.morphPureFloat, Bits: morphologyPureFloat},
		{Flag: f.morphPureAlpha, Bits: morphologyPureAlpha},
		{Flag: f.morphCleanIdent, Bits: morphologyCleanIdent},
		{Flag: f.morphStandardUUID, Bits: morphologyStandardUUID},
		{Flag: f.morphPureHex, Bits: morphologyPureHex},
		{Flag: f.morphTrailingDotJWT, Bits: morphologyTrailingDotJWT},
		{Flag: f.morphJWTBody, Bits: morphologyJWTBody},
	})
}
