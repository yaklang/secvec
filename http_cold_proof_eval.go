//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// wireFormatToClassical applies SecVec security classification over purely
// generic ragel.WireFormatFacts.
func wireFormatToClassical(f ragel.WireFormatFacts, key bindingRole, allowSSRF bool) (m classicalInspectMatch, ok bool, reinforced bool) {
	if key&bindingPrototype != 0 {
		return classicalInspectMatch{
			family: ClassDeserialization, behavior: clsBehDeser,
			chain: "prototype_pollution_path", isThreat: true,
		}, true, false
	}
	hit := func(slot int) bool { return (f.MaskHits[slot][0] | f.MaskHits[slot][1]) != 0 }
	var accSer SerializedContentFlags
	var accState serializationState
	isDanger := false
	isBenign := false
	if key&bindingType != 0 {
		if key&bindingDollar != 0 {
			if hit(wfSlotDotNetDanger) {
				return classicalInspectMatch{
					family: ClassDeserialization, behavior: clsBehDeser,
					chain: "dotnet_json_net_type_gadget", serialized: SerializedDotNet,
					serialState: serialStateConfirmedThreat, isThreat: true,
				}, true, false
			}
			if hit(wfSlotDotNetBenign) {
				accSer |= SerializedDotNet
				isBenign = true
			}
		}
		if hit(wfSlotJavaDanger) {
			return classicalInspectMatch{
				family: ClassDeserialization, behavior: clsBehDeser,
				chain: "java_json_polymorphic_key_gadget", serialized: SerializedJavaJSONPoly,
				serialState: serialStateConfirmedThreat, isThreat: true,
			}, true, false
		}
		if hit(wfSlotJavaBenign) {
			accSer |= SerializedJavaJSONPoly
			isBenign = true
		}
	}
	if f.Formats&ragel.WireFmtJava != 0 {
		accSer |= SerializedJavaNative
		if hit(wfSlotJavaDanger) {
			isDanger = true
		} else if hit(wfSlotJavaBenign) {
			isBenign = true
		}
	}
	if f.Formats&ragel.WireFmtDotNet != 0 {
		accSer |= SerializedDotNet
		if hit(wfSlotDotNetDanger) {
			isDanger = true
		} else if hit(wfSlotDotNetBenign) {
			isBenign = true
		}
	}
	if f.Formats&ragel.WireFmtPHP != 0 {
		accSer |= SerializedPHPObject
		if hit(wfSlotPHPDanger) {
			isDanger = true
		} else if hit(wfSlotPHPBenign) {
			isBenign = true
		}
	}
	if f.Formats&ragel.WireFmtPHPArray != 0 {
		accSer |= SerializedPHPObject
		if hit(wfSlotPHPDanger) {
			isDanger = true
		}
	}
	if f.Formats&ragel.WireFmtXML != 0 && hit(wfSlotXMLBenign) && !hit(wfSlotXMLDanger) {
		accSer |= SerializedJavaXML
		isBenign = true
	}
	if f.Formats&ragel.WireFmtPickle != 0 {
		accSer |= SerializedPythonPickle
		if hit(wfSlotPickleDanger) {
			isDanger = true
		} else if hit(wfSlotPickleBenign) {
			isBenign = true
		}
	}
	if f.Formats&ragel.WireFmtRuby != 0 {
		accSer |= SerializedRubyMarshal
		if hit(wfSlotRubyDanger) {
			isDanger = true
		}
	}
	if f.Formats&ragel.WireFmtHessian != 0 && (hit(wfSlotJavaDanger) || f.Formats&ragel.WireFmtBase64Wrapped == 0) {
		accSer |= SerializedJavaHessian
		isDanger = true
	}
	if f.Formats&ragel.WireFmtYAML != 0 && f.MaskHits[wfSlotYAMLExpr][0]&1 != 0 {
		accSer |= SerializedJavaXML
		isDanger = true
	}
	if isDanger {
		accState = mergeSerializationState(accState, serialStateConfirmedThreat)
		return classicalInspectMatch{
			family: ClassDeserialization, behavior: clsBehDeser,
			chain: "wire_serialized_gadget", serialized: accSer,
			serialState: serialStateConfirmedThreat, isThreat: true,
		}, true, false
	}
	if isBenign {
		accState = mergeSerializationState(accState, serialStateVerifiedBenign)
	} else if accSer != 0 {
		accState = mergeSerializationState(accState, serialStateUnknown)
	}
	if f.MaskHits[wfSlotProtoFactory][0]&1 != 0 {
		return classicalInspectMatch{
			family: ClassDeserialization, behavior: clsBehDeser,
			chain: "js_prototype_pollution", serialized: accSer,
			serialState: accState, isThreat: true,
		}, true, false
	}
	if f.MaskHits[wfSlotProtoFactory][0]&2 != 0 {
		return classicalInspectMatch{
			family: ClassDeserialization, behavior: clsBehDeser,
			chain: "runtime_factory_reference", serialized: accSer,
			serialState: accState, isThreat: true,
		}, true, false
	}
	if hit(wfSlotXMLDanger) && !hit(wfSlotXMLBenign) {
		return classicalInspectMatch{
			family: ClassXXE, behavior: clsBehXXE,
			chain: "xxe_external_entity", serialized: accSer,
			serialState: accState, isThreat: true,
		}, true, false
	}
	if f.MaskHits[wfSlotYAMLExpr][0]&2 != 0 {
		return classicalInspectMatch{
			family: ClassSSTI, behavior: clsBehTemplate,
			chain: "escaped_expression_gadget", serialized: accSer,
			serialState: accState, isThreat: true,
		}, true, false
	}
	if f.JWS.ValidStructure {
		reinf := f.JWS.SampleMaskBits != 0
		if f.JWS.KeyIDMaskBits != 0 {
			return classicalInspectMatch{
				family: ClassAuthTamper, behavior: clsBehAuthTamper,
				chain: "jwt_kid_header_injection", isThreat: true,
			}, true, reinf
		}
		if f.JWS.URLMaskBits != 0 {
			return classicalInspectMatch{
				family: ClassAuthTamper, behavior: clsBehAuthTamper,
				chain: "jwt_remote_key_url_injection", isThreat: true,
			}, true, reinf
		}
		if f.JWS.AlgIsNone {
			return classicalInspectMatch{
				family: ClassAuthTamper, behavior: clsBehAuthTamper,
				chain: "jwt_alg_none_bypass", isThreat: true,
			}, true, reinf
		}
		if f.JWS.EmptySignature && reinf {
			return classicalInspectMatch{
				family: ClassAuthTamper, behavior: clsBehAuthTamper,
				chain: "jwt_alg_none_bypass", isThreat: false,
			}, true, reinf
		}
		if f.JWS.HasKeyID || f.JWS.HasRemoteKeyURL {
			return classicalInspectMatch{
				family: ClassAuthTamper, behavior: 0,
				chain: "jwt_key_reference", isThreat: false,
			}, false, reinf
		}
	}
	if allowSSRF && (f.Authority.HasMultiAuthority ||
		f.Authority.HostIPScope == ragel.IPScopeMetadata ||
		f.Authority.HostIPScope == ragel.IPScopeCGNAT ||
		f.Authority.HostObfuscated) {
		chain := "ssrf_userinfo_authority_differential"
		if f.Authority.HostIPScope == ragel.IPScopeMetadata {
			chain = "ssrf_cloud_metadata_target"
		} else if f.Authority.HostObfuscated {
			chain = "ssrf_obfuscated_ip_authority"
		}
		return classicalInspectMatch{
			family: ClassSSRF, behavior: clsBehSSRF,
			chain: chain, serialized: accSer,
			serialState: accState, isThreat: true,
		}, true, false
	}
	return classicalInspectMatch{
		serialized: accSer, serialState: accState,
	}, false, false
}

// evalClassicalOutput replaces unpackClassicalTrack (rules_classical_eof.go)
// using on-demand memoized ragel.WireFormatPlan evaluation on RegionOutput.
func evalClassicalOutput(out ragel.RegionOutput, acts ragel.ActionFacts, tr ragel.TrackKind, flags *payloadFlagIDs, key bindingRole, allowSSRF bool) (m classicalInspectMatch, ok bool, reinforced bool, available bool) {
	if !acts.Available(tr) {
		return classicalInspectMatch{}, false, false, false
	}
	if key&bindingPrototype != 0 {
		return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: "prototype_pollution_path", isThreat: true}, true, false, true
	}
	st := out.BorrowStats()
	if st == nil {
		return classicalInspectMatch{}, false, false, true
	}
	n, mask, trim := st.BytesTotal, &st.RawByteMask, &st.RawTrim
	if tr == ragel.TrackDecoded {
		if !st.HasDecoded || st.NormLen == 0 {
			return classicalInspectMatch{}, false, false, true
		}
		n, mask, trim = st.NormLen, &st.NormByteMask, &st.NormTrim
	}
	if n < 5 {
		return classicalInspectMatch{}, false, false, true
	}
	keyCand := key&bindingType != 0 && mask[0]&(1<<'.') != 0 && mask[0]&(1<<'\n'|1<<'<') == 0
	bareClassCand := !keyCand && n >= 14 && n <= 128 && maskHas(mask, '.') &&
		(tr == ragel.TrackDecoded || st.Freq['.'] >= 2) &&
		mask[0]&(1<<' '|1<<'/'|1<<'<'|1<<'\n'|1<<'\r'|1<<':'|1<<'?'|1<<'='|1<<'&'|1<<';') == 0 && (mask[2]|mask[3]) == 0
	embedPolyCand := !keyCand && n >= 20 && maskHas(mask, '.') && maskHas(mask, ':') &&
		(outLexBits(out, tr)&(1<<lexAtTypeClass) != 0 || (maskHas(mask, '$') && maskHas(mask, '"')))
	abs := classicalExclusions(acts, tr, flags)
	obs := observedTerms(out.Literals(tr))
	phpTop := trim.FirstByte == 'a' || trim.FirstByte == 'O' || trim.FirstByte == 'o' || trim.FirstByte == 'C' || trim.FirstByte == 'c'
	phpEmb := !phpTop && maskHas(mask, '"') && (maskLetter(mask, 'o') || maskLetter(mask, 'c'))
	phpCand := n >= 8 && mask[0]&(0x3ff<<'0') != 0 && maskHas(mask, ':') && maskHas(mask, '{') && maskHas(mask, '}') && (phpTop || phpEmb)
	pickleTextCand := n >= 10 && maskHas(mask, '\n') && (trim.FirstByte == 'c' || trim.FirstByte == '(')
	viewStateCand := n >= 16 && maskHas(mask, '/') && ((tr == ragel.TrackRaw && mask[1]&(1<<('w'-64)) != 0 && mask[1]&(1<<('E'-64)) != 0 && mask[1]&(1<<('P'-64)|1<<('Y'-64)) != 0) || (tr == ragel.TrackDecoded && maskLetter(mask, 'w') && maskLetter(mask, 'e') && (maskLetter(mask, 'p') || maskLetter(mask, 'y')) && mask[0]&(1<<' '|1<<'<'|1<<'>') == 0))
	vk := ragel.ViewRaw
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
	}
	vs := ragel.ViewSpec{Kind: vk, MaxBytes: 16384}
	cg, cgOK := outColdGateBits(out, tr)
	// PHP O:/C: (top-level or embedded) always requires an ObserveMasks cgBitPHPObj prefix;
	// only lowercase top-level `a:<n>:{...}` arrays bypass cgBitPHPObj.
	if phpCand && (phpEmb || trim.FirstByte != 'a') {
		phpCand = (cgOK && cg&(1<<cgBitPHPObj) != 0) || (!cgOK && n <= 16384 && func() bool { m, ok := out.MatchViewMask(vs, httpWirePHPObjMask); return ok && m[0] != 0 }())
	}
	if viewStateCand {
		viewStateCand = (cgOK && cg&(1<<cgBitViewState) != 0) || (!cgOK && n <= 16384 && func() bool { m, ok := out.MatchViewMask(vs, httpWireViewStateMask); return ok && m[0] != 0 }())
	}
	nonAuthObs := obs.classical(n, trim, mask, abs|checkAuthority)
	runtimeCand := mayHaveRuntimeFactory(*mask, n)
	factCand := runtimeCand && obs.possible(projectionRuntime)
	wg, wgOK := outWireGateBits(out, tr)
	wgFull := wgOK && n <= 16384
	if !(keyCand || embedPolyCand || phpCand || pickleTextCand || viewStateCand || nonAuthObs || factCand) {
		if bareClassCand {
			if wgFull {
				if wg&(1<<wfGateJavaDanger) != 0 {
					return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: "java_json_polymorphic_tuple_gadget", serialized: SerializedJavaJSONPoly, serialState: serialStateConfirmedThreat, isThreat: true}, true, false, true
				}
			} else if m1, ok1 := out.MatchViewMask(vs, httpWireKeyJavaDanger); ok1 && (m1[0]|m1[1]) != 0 {
				return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: "java_json_polymorphic_tuple_gadget", serialized: SerializedJavaJSONPoly, serialState: serialStateConfirmedThreat, isThreat: true}, true, false, true
			}
		}
		if allowSSRF && abs&checkAuthority == 0 && obs.classical(n, trim, mask, abs) {
			if auth, okA := out.EvalAuthorityDiff(tr, httpWireFormatPlan); okA && (auth.HasMultiAuthority || auth.HostIPScope != ragel.IPScopeNone) {
				cm, hit, reinf := wireFormatToClassical(ragel.WireFormatFacts{Authority: auth}, key, true)
				return cm, hit, reinf, true
			}
		}
		return classicalInspectMatch{}, false, false, true
	}
	var wf ragel.WireFormatFacts
	checkAuth := allowSSRF && abs&checkAuthority == 0
	if needWireContainer(n, trim, mask, tr, st, phpCand, pickleTextCand, cg, cgOK, wg) {
		var wOK bool
		if tr == ragel.TrackRaw && phpCand && maskHas(mask, '\\') {
			wf, wOK = out.EvalWireFormatView(ragel.ViewSpec{Kind: ragel.ViewJSON, MaxBytes: 16384}, httpWireFormatPlan, checkAuth)
		} else {
			wf, wOK = out.EvalWireFormat(tr, httpWireFormatPlan, checkAuth)
		}
		if !wOK {
			return classicalInspectMatch{}, false, false, true
		}
	} else if checkAuth && maskHas(mask, ':') && (!wgFull || obs.classical(n, trim, mask, abs)) {
		if auth, okA := out.EvalAuthorityDiff(tr, httpWireFormatPlan); okA {
			wf.Authority = auth
		}
	}
	// Polymorphic fields otherwise read the same complete view for several
	// independent dictionaries. Evaluate the unified fieldWireGateMask at most
	// once per view and reuse all 8 bits (Java/DotNet danger+benign, YAML/Expr,
	// Proto/Factory) without redundant per-family MatchViewMask fallbacks.
	keyBits, keyKnown := wg, wgFull
	if !keyKnown && n <= 16384 && (keyCand || embedPolyCand) {
		if bits, ok := out.MatchViewMask(vs, fieldWireGateMask); ok {
			keyBits, keyKnown = bits[0], true
		}
	}
	if keyCand {
		if keyKnown {
			if key&bindingDollar != 0 {
				if keyBits&(1<<wfGateDotNetDanger) != 0 {
					wf.MaskHits[wfSlotDotNetDanger][0] = 1
				} else if keyBits&(1<<wfGateDotNetBenign) != 0 {
					wf.MaskHits[wfSlotDotNetBenign][0] = 1
				}
			}
			if keyBits&(1<<wfGateJavaDanger) != 0 {
				wf.MaskHits[wfSlotJavaDanger][0] = 1
			} else if keyBits&(1<<wfGateJavaBenign) != 0 {
				wf.MaskHits[wfSlotJavaBenign][0] = 1
			}
		}
	} else if bareClassCand || embedPolyCand {
		if keyKnown {
			if keyBits&(1<<wfGateJavaDanger) != 0 {
				return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: "java_json_polymorphic_tuple_gadget", serialized: SerializedJavaJSONPoly, serialState: serialStateConfirmedThreat, isThreat: true}, true, false, true
			}
			if embedPolyCand && maskHas(mask, '$') && keyBits&(1<<wfGateDotNetDanger) != 0 {
				return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: "dotnet_json_net_type_gadget", serialized: SerializedDotNet, serialState: serialStateConfirmedThreat, isThreat: true}, true, false, true
			}
		} else if n <= 16384 {
			if m1, ok1 := out.MatchViewMask(vs, httpWireKeyJavaDanger); ok1 && (m1[0]|m1[1]) != 0 {
				return classicalInspectMatch{family: ClassDeserialization, behavior: clsBehDeser, chain: "java_json_polymorphic_tuple_gadget", serialized: SerializedJavaJSONPoly, serialState: serialStateConfirmedThreat, isThreat: true}, true, false, true
			}
		}
	}
	if maskHas(mask, '{') && (mask[0]&(1<<'$'|1<<'#') != 0 || mask[1]&(1<<('\\'-64)) != 0) {
		if keyKnown {
			if keyBits&(1<<wfGateYAMLExpr1) != 0 {
				wf.MaskHits[wfSlotYAMLExpr][0] |= 2
			}
		} else if n <= 16384 && possibleWireExpression(out, tr, n, mask) {
			if m1, ok1 := out.MatchViewMask(vs, httpWireExprMask); ok1 && m1[0]&2 != 0 {
				wf.MaskHits[wfSlotYAMLExpr][0] |= 2
			}
		}
	}
	if (mask[1]&(1<<('_'-64)) != 0 && maskLetter(mask, 'p') && maskLetter(mask, 'r') && maskLetter(mask, 'o') && maskLetter(mask, 't') && (mask[0]&(1<<'"'|1<<'\''|1<<'.') != 0 || mask[1]&(1<<('['-64)) != 0)) || runtimeCand {
		if keyKnown {
			if keyBits&(1<<wfGateProto0) != 0 {
				wf.MaskHits[wfSlotProtoFactory][0] |= 1
			}
			if keyBits&(1<<wfGateProto1) != 0 {
				wf.MaskHits[wfSlotProtoFactory][0] |= 2
			}
		} else if n <= 16384 && possibleWireFactory(out, tr, n) {
			if m1, ok1 := out.MatchViewMask(vs, httpWireProtoFactoryMask); ok1 && (m1[0]|m1[1]) != 0 {
				wf.MaskHits[wfSlotProtoFactory][0] |= m1[0]
				wf.MaskHits[wfSlotProtoFactory][1] |= m1[1]
			}
		}
	}
	cm, hit, reinf := wireFormatToClassical(wf, key, allowSSRF)
	return cm, hit, reinf, true
}

func isUploadFilenameAttack(ff ragel.PathNameFacts, fromMultipart bool) bool {
	return isUploadFilenameAttackLoc(ff, fromMultipart, false)
}

func isUploadFilenameAttackLoc(ff ragel.PathNameFacts, fromMultipart, fromHeader bool) bool {
	const (
		extExec    = fieldplan.ExtExec
		extAlt     = fieldplan.ExtAlternate
		extPrimary = fieldplan.ExtPrimary
		extTail    = fieldplan.ExtTail
		extMedia   = fieldplan.ExtMedia
		extConfig  = uint64(1 << 8)
	)
	if ff.HasControlUnicode ||
		ff.AltDotExtBits&extExec != 0 ||
		ff.AttrExtBits&extExec != 0 || ff.HasAttrDotDot ||
		ff.QuotedExtBits&extExec != 0 ||
		(ff.MultibyteQuoteExtBits&extExec != 0 && ff.MultibyteTailExtBits&extTail != 0) ||
		(ff.PaddedDotExtBits&extExec != 0 && ff.PaddedTailExtBits&extTail != 0) ||
		ff.NulPrefixExtBits&extExec != 0 ||
		ff.StreamExtBits&extExec != 0 ||
		ff.HasColonDataStream ||
		(ff.HasTrailingDotOrWS && (ff.TrailingExtBits&extExec != 0 || ff.SuffixMaskBits != 0)) {
		return true
	}
	if fromMultipart {
		if ff.HasDotDot || ff.PrefixMaskBits != 0 || (ff.SafeStemChars && ff.LastExtBits&(extPrimary|extAlt) != 0) {
			return true
		}
	} else if !fromHeader && ff.SafeStemChars && !ff.HasSchemeSep && ff.LastExtBits&extExec != 0 && ff.LastExtBits&extAlt != 0 {
		return true
	}
	if ff.SafeStemChars && !ff.HasSchemeSep && ff.LastExtBits&(extTail|extMedia|svFileExtArchive) != 0 {
		if ff.PrevExtBits&(extPrimary|extExec|extConfig) != 0 {
			return true
		}
		if ff.PrevExtBits&svFileExtTar != 0 && ff.Prev2ExtBits&(extPrimary|extExec|extConfig) != 0 {
			return true
		}
	}
	return false
}

func evalStructuredColdProof(out ragel.RegionOutput, tr ragel.TrackKind, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, isForm, isJSON bool) (HTTPBehavior, ragel.TrackKind) {
	if isJSON && maskHas(&st.RawByteMask, '\\') {
		if beh, outTr := evalStructuredColdProofView(out, ragel.ViewSpec{Kind: ragel.ViewJSON, MaxBytes: maxProofBytes}, ragel.TrackDecoded, &st.RawByteMask, f, m, st, false, true, true); beh != 0 {
			return beh, outTr
		}
	}
	vk := ragel.ViewRaw
	mask := &st.RawByteMask
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
		mask = &st.NormByteMask
	}
	return evalStructuredColdProofView(out, ragel.ViewSpec{Kind: vk, MaxBytes: maxProofBytes}, tr, mask, f, m, st, isForm, isJSON, false)
}

func evalStructuredColdProofView(out ragel.RegionOutput, vs ragel.ViewSpec, tr ragel.TrackKind, mask *[4]uint64, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, isForm, isJSON, isJSONUnesc bool) (HTTPBehavior, ragel.TrackKind) {
	var cg uint64
	var cgOK bool
	if !isJSONUnesc {
		cg, cgOK = outColdGateBits(out, tr)
	}
	// 1. JSON structural differential check (gated by leading `{`, `[`, or fullwidth `｛`)
	trim := &st.RawTrim
	if tr == ragel.TrackDecoded {
		trim = &st.NormTrim
	}
	if possibleStructuredJSON(out, tr, mask, st, trim, isJSONUnesc) {
		if jf, ok := out.EvalJSONStructure(vs, httpJSONStructureSpec); ok {
			outTr := tr
			if jf.RuleEscapedHits != 0 {
				outTr = ragel.TrackDecoded
			}
			msgDescriptor := jf.Valid && jf.TupleKeyIntDiff && !jf.TupleNegInt &&
				jf.RuleHits&(1<<0) == 0 && jf.NegIntRoleMask&svKeyContentLength == 0 && jf.DupIntDiffRoleMask&svKeyContentLength == 0 &&
				maskLetter(mask, 'h') && maskLetter(mask, 'b')
			switch {
			case jf.RuleHits&(1<<0) != 0 || jf.TupleNegInt || (jf.TupleKeyIntDiff && !msgDescriptor) || jf.NegIntRoleMask&svKeyContentLength != 0 || jf.DupIntDiffRoleMask&svKeyContentLength != 0:
				return HTTPBehaviorEmbeddedSmuggling, outTr
			case (jf.RuleHits&(1<<1) != 0 && jf.RuleHits&(1<<2) != 0) || jf.RuleHits&(1<<3|1<<4) != 0 || jf.DupValClassDiffRoleMask&(svKeyRole|svKeyAdmin|svKeyAction|svKeyScope) != 0:
				return HTTPBehaviorAuthTamper, outTr
			case jf.DepthExceeded || jf.DupValClassDiffRoleMask&svKeyPerm != 0 || jf.RuleHits&(1<<7|1<<9|1<<17) != 0:
				return HTTPBehaviorJSONParser, outTr
			case jf.RuleHits&(1<<5|1<<6|1<<16) != 0:
				return HTTPBehaviorQueryOperator, outTr
			case jf.RuleHits&(1<<8|1<<15) != 0:
				return HTTPBehaviorCommand, outTr
			case (jf.RuleHits&(1<<10) != 0 && jf.RuleHits&(1<<11) != 0) || (jf.RuleHits&(1<<12) != 0 && jf.RuleHits&(1<<13) != 0):
				return HTTPBehaviorSystemPath, outTr
			case jf.RuleHits&(1<<14) != 0:
				return HTTPBehaviorSSRF, outTr
			case jf.RuleHits&(1<<18) != 0:
				return HTTPBehaviorHeaderBoundary, outTr
			}
		}
	}

	// 2. Key-value assignment list (HPP / embedded smuggling)
	kvCand := maskHas(mask, '=') && mask[0]&(1<<'\n'|1<<'\r'|1<<'<') == 0 &&
		(maskHas(mask, '&') || maskHas(mask, ';') || maskHas(mask, ',') || (maskHas(mask, '%') && (!cgOK || cg&(1<<cgBitPctAmp) != 0))) &&
		(isJSONUnesc || outAnchorBits(out.Actions(), tr)&(ancHTTPPlain|ancHTTPSPlain|ancDataPharHTTP) == 0)
	if kvCand && tr == ragel.TrackRaw && !isJSONUnesc && st.Freq['='] < 2 && !maskHas(mask, '%') {
		if maskHas(mask, '&') || maskHas(mask, ';') {
			kvCand = (maskHas(mask, '-') && maskLetter(mask, 'c') && maskLetter(mask, 'l')) ||
				(maskLetter(mask, 'm') && maskLetter(mask, 'd') && maskLetter(mask, 'e') && maskLetter(mask, 't'))
		} else {
			kvCand = st.Freq[','] == 1
		}
	}
	evalKV := func(kvs ragel.ViewSpec) (HTTPBehavior, ragel.TrackKind) {
		if kv, ok := httpKVListSpec.EvalOn(out, kvs); ok {
			outTr := tr
			if kv.FromEscaped {
				outTr = ragel.TrackDecoded
			}
			if kv.RuleHits&(1<<0) != 0 || kv.DupIntDiffRoleMask&svKeyContentLength != 0 || kv.NegIntRoleMask&svKeyContentLength != 0 {
				return HTTPBehaviorEmbeddedSmuggling, outTr
			}
			if kv.RuleHits&(1<<1|1<<2|1<<3) != 0 || kv.HasMixedSubscript || kv.HasNormalizedKeyCollision || kv.HasNestedSepInValue {
				return HTTPBehaviorHPP, outTr
			}
		}
		return 0, 0
	}
	if kvCand {
		if beh, outTr := evalKV(vs); beh != 0 {
			return beh, outTr
		}
	}
	if vs.Kind == ragel.ViewDecoded && st.URLEncBytes > 0 && maskHas(mask, '=') &&
		st.RawByteMask[0]&(1<<'\n'|1<<'\r'|1<<'<') == 0 &&
		outAnchorBits(out.Actions(), ragel.TrackRaw)&(ancHTTPPlain|ancHTTPSPlain|ancDataPharHTTP) == 0 {
		cgRaw, cgRawOK := outColdGateBits(out, ragel.TrackRaw)
		if outLexBits(out, ragel.TrackRaw)&(1<<lexPct25) != 0 ||
			(maskHas(&st.RawByteMask, '=') && (!cgRawOK || cgRaw&(1<<cgBitPctAmp) != 0)) {
			if beh, outTr := evalKV(ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxProofBytes}); beh != 0 {
				return beh, outTr
			}
		}
	}

	// 3. Filename / archive structure (gated strictly by `.` or high-byte/PK/ustar)
	allowPathName := m.filename || (mask[0]&(1<<' '|1<<'&'|1<<'?') == 0)
	maySubExpr := mask[0]&(1<<'('|1<<'$') != 0 || mask[1]&(1<<('`'-64)|1<<('{'-64)) != 0
	if (allowPathName || maySubExpr) && (m.filename || (out.Width() <= 512 && mask[0]&(1<<'\n'|1<<'\r'|1<<'<'|1<<'>') == 0)) &&
		(maskHas(mask, '.') || maskHas(mask, 0xef) || maskHas(mask, 0xe3) || maskHas(mask, 0xe2) || maskHas(mask, 0xf3) || isJSONUnesc) {
		pathSus := m.filename || maySubExpr || isJSONUnesc || mask[2]|mask[3] != 0 ||
			mask[0]&(0xffffffff|(1<<':')|(1<<';')|(1<<'"')|(1<<'\'')|(1<<'%')) != 0 ||
			maskHas(mask, '\\') || maskHas(mask, '|') || trim.LastByte == '.' || trim.TrailWS != 0
		if !pathSus {
			tb := outTailEdgeBits(out, tr)
			multiDot := (tr == ragel.TrackRaw && st.Freq['.'] >= 2) || (tr == ragel.TrackDecoded && st.NormSymbols >= 2)
			pathSus = tb&tailEdgeExec != 0 || (multiDot && tb&tailEdgeUploadTail != 0)
		} else if !m.filename && !isJSONUnesc && allowPathName {
			pathSus = possibleColdPath(out, tr, st, mask, trim)
		}
		if pathSus && (allowPathName || isJSONUnesc || possiblePathSubExpr(mask, trim)) {
			if ff, ok := coldPathSpec(mask, m.filename, isJSONUnesc).EvalOn(out, vs); ok {
				if ff.HasSubExpr && ff.SubExprWordBits != 0 {
					return HTTPBehaviorCommand, tr
				}
				if allowPathName && (isUploadFilenameAttackLoc(ff, m.filename, f.loc == LocHeader) ||
					(f.loc != LocHeader && out.Width() >= 200 && ff.SafeStemChars && !ff.HasSchemeSep && ff.LastExtBits&fieldplan.ExtExec != 0)) {
					outTr := tr
					if ff.HasPercent && m.filename {
						outTr = ragel.TrackDecoded
					}
					return HTTPBehaviorFileUpload, outTr
				}
			}
		}
	}
	if (!cgOK || cg&(1<<cgBitArchive) != 0) && possibleArchive(out.Width(), mask, isJSONUnesc) {
		if af, ok := httpArchiveContainerSpec.EvalOn(out, vs); ok && ((af.IsTarUstar && (af.TarTypeFlag == '1' || af.TarTypeFlag == '2') && af.TarLinkNonEmpty) || af.ZipOverlap || af.ZipCDHMismatch || af.ZipHasDotDotEntry || (af.MaskBits[0] != 0 && (af.MaskBits[1] != 0 || af.MaskBits[2] != 0))) {
			return HTTPBehaviorFileUpload, tr
		}
	}

	// 4. Config directives (Apache/.htaccess/.user.ini, IIS web.config, multipart excerpts)
	cfgCand := (!cgOK || cg&(1<<cgBitConfigDir) != 0) && (((maskHas(mask, ' ') || maskHas(mask, '\t')) && (maskHas(mask, '/') || maskHas(mask, '+') || maskHas(mask, '_') || maskHas(mask, '='))) ||
		(maskHas(mask, '=') && maskHas(mask, '_') && out.Width() >= 10 && ((maskLetter(mask, 'a') && maskLetter(mask, 'l')) || (maskLetter(mask, 'p') && maskLetter(mask, 'h')))))
	if cfgCand {
		if df, ok := httpConfigDirectiveSpec.EvalOn(out, vs); ok && df.MatchedPairBits != 0 {
			if excl, okE := out.MatchViewMask(vs, httpRuleDocExcludeMask); !okE || (excl[0]|excl[1]) == 0 {
				return HTTPBehaviorFileUpload, tr
			}
		}
	}
	if !cgOK || cg&(1<<cgBitWebConfig|1<<cgBitUploadExcerpt) != 0 {
		if b := outEvalWebConfigOrUploadExcerpt(out, vs, mask); b != 0 {
			if excl, okE := out.MatchViewMask(vs, httpRuleDocExcludeMask); !okE || (excl[0]|excl[1]) == 0 {
				return b, tr
			}
		}
	}

	// 5. CSS overlay (`position:fixed|absolute` + `opacity:0` without `pointer-events:none`)
	//    Works both on bare CSS strings and inline `<iframe style='...'>` attributes.
	if (!cgOK || cg&(1<<cgBitCSSOverlay) != 0) && maskHas(mask, ':') && maskHas(mask, ';') && maskLetter(mask, 'p') && maskLetter(mask, 'o') {
		if maskHas(mask, '<') {
			if isJSONUnesc || maskHas(mask, '>') && maskHas(mask, '=') {
				if mf, ok := httpMarkupDocPlan.EvalOn(out, vs); ok &&
					mf.InlineStyleBits&(1<<0|1<<1) == (1<<0|1<<1) && mf.InlineStyleBits&(1<<2) == 0 {
					return HTTPBehaviorActiveMarkup, tr
				}
			}
		} else if cf, ok := httpCSSDeclSpec.EvalOn(out, vs); ok &&
			cf.MatchedPairBits&(1<<0|1<<1) == (1<<0|1<<1) && cf.MatchedPairBits&(1<<2) == 0 {
			return HTTPBehaviorActiveMarkup, tr
		}
	}

	// 6. Header line boundary & duplicate conflicting Authorization block
	if (!cgOK || cg&(1<<cgBitHeaderDecl) != 0) && maskHas(mask, ':') && (maskHas(mask, '\n') || maskHas(mask, '\r') || maskHas(mask, 0xe2) || isJSONUnesc) {
		if hf, ok := httpHeaderDeclSpec.EvalOn(out, vs); ok {
			if hf.DupConflictKeyBits&(1<<2) != 0 {
				return HTTPBehaviorAuthTamper, tr
			}
			if !hf.Line1HasColon && !hf.Line1HasEq && !hf.Line1StartsDashDash && hf.Line1PrefixBits == 0 {
				strongBreak := hf.HasCRLF || hf.HasUnicodeLineSep
				if hf.MatchedPairBits&(1<<0) != 0 || (strongBreak && (!isJSONUnesc || hf.HasUnicodeLineSep || hf.AfterStrongXPrefix) && (hf.MatchedPairBits&(1<<1) != 0 || hf.AfterStrongXPrefix)) {
					if tr == ragel.TrackRaw || isJSONUnesc || (st.NestedLayers <= 1 && (isForm || f.loc == LocCookie)) {
						if strongBreak || st.URLEncBytes > 0 {
							return HTTPBehaviorHeaderBoundary, tr
						}
					}
				}
			}
		}
	}

	// 7. Obfuscated JS `[...]` subscript / JSFuck (use comment-preserving percent view when URL-encoded)
	if maskHas(mask, '[') && maskHas(mask, ']') {
		mayBracket := (maskHas(mask, '/') && maskHas(mask, '*')) || maskHas(mask, '+') || maskHas(mask, '\\') || maskHas(mask, '%') ||
			maskHas(mask, '!') || (maskHas(mask, '(') && maskHas(mask, ')'))
		if mayBracket {
			bvs := vs
			if bvs.Kind == ragel.ViewDecoded && isForm && st.URLEncBytes > 0 {
				bvs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormUTF8, MaxBytes: maxProofBytes}
			}
			if bf, ok := ragel.EvalBracketExprOn(out, bvs, httpJSSinkWords); ok {
				if (bf.HasEmptyPair && bf.PunctDensityPct >= 80) || (bf.WordClassBits != 0 && (bf.HadComment || bf.HadConcat || bf.HadEscape)) {
					return HTTPBehaviorActiveMarkup, tr
				}
			}
		}
	}

	// 8. Arrow-function runtime binding (`exposeInMainWorld` / `ipcMain.on` exact-case param flow)
	//    MUST evaluate on a case-preserving view (never case-folded ViewDecoded).
	if (!cgOK || cg&(1<<cgBitArrow) != 0) && maskHas(mask, '(') && maskHas(mask, '.') && (maskHas(mask, '=') || maskHas(mask, '\'')) {
		avs := vs
		if avs.Kind == ragel.ViewDecoded {
			if isForm && st.URLEncBytes > 0 {
				avs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormUTF8, MaxBytes: maxProofBytes}
			} else if isJSON && maskHas(&st.RawByteMask, '\\') {
				avs = ragel.ViewSpec{Kind: ragel.ViewJSON, MaxBytes: maxProofBytes}
			} else {
				avs = ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxProofBytes}
			}
		}
		if af, ok := ragel.EvalArrowBindingOn(out, avs, httpArrowOuterMask, nil, []byte("require(")); ok && af.OuterMaskBits&1 != 0 && (af.HasStringLitArg || af.BoundParamToSink) {
			return HTTPBehaviorActiveMarkup, tr
		}
		if af, ok := ragel.EvalArrowBindingOn(out, avs, httpArrowOuterMask, nil, []byte(".exec(")); ok && af.OuterMaskBits&2 != 0 && af.BoundParamToSink {
			return HTTPBehaviorCommand, tr
		}
	}

	// 9. Control-delimited command (`\u2028`, `\u2029`, `\b`, `\v`, `\f` + cmd word)
	if mask[0]&(1<<'\b'|1<<'\v'|1<<'\f') != 0 || maskHas(mask, 0xe2) || isJSONUnesc {
		idx := 0
		if isForm {
			idx |= 1
		}
		if isJSON {
			idx |= 2
		}
		if sf, ok := httpSplitTailSpecs[idx].EvalOn(out, vs); ok && sf.HasControlSep && sf.ControlWordBits != 0 {
			return HTTPBehaviorCommand, tr
		}
	}

	// 10. Numeric SQL predicate (fullwidth folded, inline `/*...*/`, or quote + `--`/`#`)
	if out.Length(tr) >= 7 && out.Length(tr) <= 2048 {
		wantFolded := isJSONUnesc || (mask[2]|mask[3] != 0 &&
			(maskHas(mask, 0xef) || mask[0]&(1<<'='|1<<'<'|1<<'>') != 0) &&
			(maskHas(mask, 0xef) || maskHas(mask, 0xf0) || mask[0]&(0x3ff<<'0') != 0))
		wantInline := maskHas(mask, '/') && maskHas(mask, '*')
		wantQuoteTrail := f.loc != LocHeader && (mask[0]&(1<<'\''|1<<'"') != 0 || maskHas(mask, '`')) &&
			(maskHas(mask, '#') || outLexBits(out, tr)&(1<<lexDoubleDash) != 0)
		hasBoolDigit := wantFolded || (mask[0]&(0x3ff<<'0') != 0 && (maskLetter(mask, 'o') || maskLetter(mask, 'a') || maskLetter(mask, 'x')))
		if hasBoolDigit && (wantFolded || wantInline || wantQuoteTrail) && (mask[0]&(1<<'='|1<<'<'|1<<'>') != 0 || wantFolded) && (isJSONUnesc || possibleBoolWord(mask)) {
			if nf, ok := ragel.EvalNumericRelationOn(out, vs, httpSQLBoolWords, scalarFoldPlan); ok && nf.Matched {
				if nf.WasFolded || nf.HadInlineComment || (f.loc != LocHeader && nf.HadQuote && nf.HadTrailComment) {
					return HTTPBehaviorSQL, tr
				}
			}
		}
	}
	return 0, 0
}

func evalPaddedTailColdProof(out ragel.RegionOutput, isForm, isJSON bool) (HTTPBehavior, ragel.TrackKind) {
	idx := 0
	if isForm {
		idx |= 1
	}
	if isJSON {
		idx |= 2
	}
	sf, ok := httpSplitTailSpecs[idx].EvalOn(out, ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 24576})
	if !ok || sf.PrefixLen < 256 || sf.HasNUL {
		return 0, 0
	}
	if sf.HasShellSep {
		if !sf.HasLeadingNewline && sf.TailWordExact && sf.TailWordBits != 0 {
			return HTTPBehaviorCommand, ragel.TrackDecoded
		}
		if sf.PipeRightWordBits != 0 && (sf.PipeLeftWordBits&(1<<2) != 0 || (sf.PipeLeftWordBits&(1<<1) != 0 && sf.PipeHasUpperDashO)) {
			return HTTPBehaviorCommand, ragel.TrackDecoded
		}
		return 0, 0
	}
	if sf.TailMaskBits != 0 {
		return HTTPBehaviorTemplateProbe, ragel.TrackDecoded
	}
	return 0, 0
}
