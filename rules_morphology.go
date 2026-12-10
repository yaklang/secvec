package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

const morphWS = " \t\n\v\f\r"

type morphologyModule struct {
	spec *embedRulesSpec
}

func newMorphologyModule(spec *embedRulesSpec) ragel.Module {
	return &morphologyModule{spec: spec}
}

func (m *morphologyModule) Name() string { return "morphology" }

func (m *morphologyModule) Register(b *ragel.Builder) {
	f := &m.spec.flags

	f.morphBoolLit = b.Flag("morph_bool_lit")
	f.morphPureInt = b.Flag("morph_pure_int")
	f.morphPureFloat = b.Flag("morph_pure_float")
	f.morphPureAlpha = b.Flag("morph_pure_alpha")
	f.morphCleanIdent = b.Flag("morph_clean_ident")
	f.morphPureHex = b.Flag("morph_pure_hex")
	f.morphStandardUUID = b.Flag("morph_standard_uuid")
	f.morphOuterJSON = b.Flag("morph_outer_json")
	f.morphStructJSONRich = b.Flag("morph_struct_json_rich")
	f.morphStructJSONBare = b.Flag("morph_struct_json_bare")
	f.morphSingleCleanKV = b.Flag("morph_single_clean_kv")
	f.morphFormKV = b.Flag("morph_form_kv")
	f.morphTrailingDotJWT = b.Flag("morph_trailing_dot_jwt")
	f.morphJWTBody = b.Flag("morph_jwt_body")
	f.morphPostBearerLen12 = b.Flag("morph_post_bearer_len12")
	f.morphCleanEmail = b.Flag("morph_clean_email")
	f.morphCleanTimestamp = b.Flag("morph_clean_timestamp")
	f.morphApostropheProse = b.Flag("morph_apostrophe_prose")

	f.trimPfxHash = b.Flag("trim_pfx_hash")
	f.trimPfxDoubleSlash = b.Flag("trim_pfx_double_slash")
	f.uriSchemeHTTP = b.Flag("uri_scheme_http")
	f.uriSchemeStd6 = b.Flag("uri_scheme_std6")
	f.uriPathLead = b.Flag("uri_path_lead")
	f.cleanSingleSlashPath = b.Flag("clean_single_slash_path")
	f.trimSufDoubleDash = b.Flag("trim_suf_double_dash")

	// Declarative exact-trim, TrimSOI prefix-tree, and trailing-whitespace-tolerant suffix rules.
	b.ExactTrimFlag(true, f.morphBoolLit, "true", "false")
	b.PrefixFlag(ragel.PrefixTrimSOI, false, f.trimPfxHash, "#")
	b.PrefixFlag(ragel.PrefixTrimSOI, false, f.trimPfxDoubleSlash, "//")
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.uriSchemeHTTP, "http://", "https://")
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.uriSchemeStd6, "http://", "https://", "ws://", "wss://", "ftp://", "file://")
	b.PrefixFlag(ragel.PrefixTrimSOI, false, f.uriPathLead, "/", "./", "../")
	b.TrimSuffixFlag(false, f.trimSufDoubleDash, "--")

	// 1. numeric_purity: pure [+-]?[0-9]+ (1.0) or single-dot float (0.90) after whitespace trim.
	b.DefineParallelDFA("morph_numeric_purity", true, func(d *ragel.ParallelDFABuilder) {
		sLead := d.Start()
		sSign := d.NewState("sign")
		sDotOnly := d.NewState("dot_only")
		sInt := d.NewState("int")
		sIntTrail := d.NewState("int_trail")
		sFloat := d.NewState("float")
		sFloatTrail := d.NewState("float_trail")

		d.OnSet(sLead, morphWS, sLead)
		d.OnSet(sLead, "+-", sSign)
		d.OnByte(sLead, '.', sDotOnly)
		d.OnRange(sLead, '0', '9', sInt)

		d.OnRange(sSign, '0', '9', sInt)
		d.OnByte(sSign, '.', sFloat)

		d.OnRange(sDotOnly, '0', '9', sFloat)

		d.OnRange(sInt, '0', '9', sInt)
		d.OnByte(sInt, '.', sFloat)
		d.OnSet(sInt, morphWS, sIntTrail)
		d.OnSet(sIntTrail, morphWS, sIntTrail)

		d.OnRange(sFloat, '0', '9', sFloat)
		d.OnSet(sFloat, morphWS, sFloatTrail)
		d.OnSet(sFloatTrail, morphWS, sFloatTrail)

		d.OnEOFState(sInt, ragel.EffectSetFlag(f.morphPureInt))
		d.OnEOFState(sIntTrail, ragel.EffectSetFlag(f.morphPureInt))
		d.OnEOFState(sFloat, ragel.EffectSetFlag(f.morphPureFloat))
		d.OnEOFState(sFloatTrail, ragel.EffectSetFlag(f.morphPureFloat))
	})

	// 2. clean_alpha_ident: pure alpha or [A-Za-z0-9_-] containing >=1 ASCII letter.
	b.DefineParallelDFA("morph_clean_alpha_ident", true, func(d *ragel.ParallelDFABuilder) {
		sLead := d.Start()
		sAlpha := d.NewState("alpha")
		sAlphaTrail := d.NewState("alpha_trail")
		sIdentNoAlpha := d.NewState("ident_no_alpha")
		sIdentAlpha := d.NewState("ident_alpha")
		sIdentTrail := d.NewState("ident_trail")

		d.OnSet(sLead, morphWS, sLead)
		d.OnRange(sLead, 'A', 'Z', sAlpha)
		d.OnRange(sLead, 'a', 'z', sAlpha)
		d.OnRange(sLead, '0', '9', sIdentNoAlpha)
		d.OnSet(sLead, "_-", sIdentNoAlpha)

		d.OnRange(sAlpha, 'A', 'Z', sAlpha)
		d.OnRange(sAlpha, 'a', 'z', sAlpha)
		d.OnRange(sAlpha, '0', '9', sIdentAlpha)
		d.OnSet(sAlpha, "_-", sIdentAlpha)
		d.OnSet(sAlpha, morphWS, sAlphaTrail)
		d.OnSet(sAlphaTrail, morphWS, sAlphaTrail)

		d.OnRange(sIdentNoAlpha, 'A', 'Z', sIdentAlpha)
		d.OnRange(sIdentNoAlpha, 'a', 'z', sIdentAlpha)
		d.OnRange(sIdentNoAlpha, '0', '9', sIdentNoAlpha)
		d.OnSet(sIdentNoAlpha, "_-", sIdentNoAlpha)

		d.OnRange(sIdentAlpha, 'A', 'Z', sIdentAlpha)
		d.OnRange(sIdentAlpha, 'a', 'z', sIdentAlpha)
		d.OnRange(sIdentAlpha, '0', '9', sIdentAlpha)
		d.OnSet(sIdentAlpha, "_-", sIdentAlpha)
		d.OnSet(sIdentAlpha, morphWS, sIdentTrail)
		d.OnSet(sIdentTrail, morphWS, sIdentTrail)

		d.OnEOFState(sAlpha, ragel.EffectSetFlag(f.morphPureAlpha), ragel.EffectSetFlag(f.morphCleanIdent))
		d.OnEOFState(sAlphaTrail, ragel.EffectSetFlag(f.morphPureAlpha), ragel.EffectSetFlag(f.morphCleanIdent))
		d.OnEOFState(sIdentAlpha, ragel.EffectSetFlag(f.morphCleanIdent))
		d.OnEOFState(sIdentTrail, ragel.EffectSetFlag(f.morphCleanIdent))
	})

	// 3. pure_hex_hash: trimmed pure [0-9a-fA-F]+ (used for hash detection without TrimSpace rescan).
	b.DefineParallelDFA("morph_pure_hex", true, func(d *ragel.ParallelDFABuilder) {
		sLead := d.Start()
		sHex := d.NewState("hex")
		sTrail := d.NewState("trail")

		mapHex := func(from, to ragel.DFAState) {
			d.OnRange(from, '0', '9', to)
			d.OnRange(from, 'a', 'f', to)
			d.OnRange(from, 'A', 'F', to)
		}

		d.OnSet(sLead, morphWS, sLead)
		mapHex(sLead, sHex)
		mapHex(sHex, sHex)
		d.OnSet(sHex, morphWS, sTrail)
		d.OnSet(sTrail, morphWS, sTrail)
		d.OnEOFState(sHex, ragel.EffectSetFlag(f.morphPureHex))
		d.OnEOFState(sTrail, ragel.EffectSetFlag(f.morphPureHex))
	})

	// 4. standard_uuid: exact 8-4-4-4-12 canonical UUID after whitespace trim.
	b.DefineParallelDFA("morph_standard_uuid", true, func(d *ragel.ParallelDFABuilder) {
		sLead := d.Start()
		d.OnSet(sLead, morphWS, sLead)
		mapHex := func(from, to ragel.DFAState) {
			d.OnRange(from, '0', '9', to)
			d.OnRange(from, 'a', 'f', to)
			d.OnRange(from, 'A', 'F', to)
		}
		var states [37]ragel.DFAState
		states[0] = sLead
		for i := 1; i <= 36; i++ {
			states[i] = d.NewState("u")
		}
		for i := 0; i < 36; i++ {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				d.OnByte(states[i], '-', states[i+1])
			} else {
				mapHex(states[i], states[i+1])
			}
		}
		sTrail := d.NewState("trail")
		d.OnSet(states[36], morphWS, sTrail)
		d.OnSet(sTrail, morphWS, sTrail)
		d.OnEOFState(states[36], ragel.EffectSetFlag(f.morphStandardUUID))
		d.OnEOFState(sTrail, ragel.EffectSetFlag(f.morphStandardUUID))
	})

	// 5. outer_json_struct: exact parity for isCleanOuterJSON AND JSON structured_like detection.
	b.DefineParallelDFA("morph_outer_json_struct", true, func(d *ragel.ParallelDFABuilder) {
		sLead := d.Start()
		sObjOpen := d.NewState("obj_open")
		sArrOpen := d.NewState("arr_open")

		d.OnSet(sLead, morphWS, sLead)
		d.OnByte(sLead, '{', sObjOpen)
		d.OnByte(sLead, '[', sArrOpen)

		// 4 combinations of (outerOK 0/1, rich 0/1) x (in/close)
		var objIn [2][2]ragel.DFAState
		var objCl [2][2]ragel.DFAState
		var arrIn [2][2]ragel.DFAState
		var arrCl [2][2]ragel.DFAState
		for o := 0; o < 2; o++ {
			for r := 0; r < 2; r++ {
				objIn[o][r] = d.NewState("obj_in")
				objCl[o][r] = d.NewState("obj_cl")
				arrIn[o][r] = d.NewState("arr_in")
				arrCl[o][r] = d.NewState("arr_cl")
			}
		}

		// Object opening transitions (skip " \t\r\n" right after '{' matching isCleanOuterJSON)
		d.OnSet(sObjOpen, " \t\r\n", sObjOpen)
		d.OnByte(sObjOpen, '"', objIn[1][1])
		d.OnByte(sObjOpen, '}', objCl[1][0])
		d.OnSet(sObjOpen, ":,", objIn[0][1])
		d.OnDefault(sObjOpen, objIn[0][0])

		for o := 0; o < 2; o++ {
			for r := 0; r < 2; r++ {
				d.OnDefault(objIn[o][r], objIn[o][r])
				d.OnByte(objIn[o][r], '}', objCl[o][r])
				d.OnSet(objIn[o][r], ":,\"", objIn[o][1])

				// Close state stays closed across trailing whitespace and repeated '}'
				d.OnDefault(objCl[o][r], objIn[o][r])
				d.OnSet(objCl[o][r], morphWS, objCl[o][r])
				d.OnByte(objCl[o][r], '}', objCl[o][r])
				d.OnSet(objCl[o][r], ":,\"", objIn[o][1])

				var effs [2]ragel.DFAEffect
				nEff := 0
				if r == 1 {
					effs[nEff] = ragel.EffectSetFlag(f.morphStructJSONRich)
				} else {
					effs[nEff] = ragel.EffectSetFlag(f.morphStructJSONBare)
				}
				nEff++
				if o == 1 {
					effs[nEff] = ragel.EffectSetFlag(f.morphOuterJSON)
					nEff++
				}
				d.OnEOFState(objCl[o][r], effs[:nEff]...)
			}
		}

		// Array opening transitions (skip " \t\r\n" right after '[' matching isCleanOuterJSON)
		d.OnSet(sArrOpen, " \t\r\n", sArrOpen)
		d.OnByte(sArrOpen, '{', arrIn[1][0])
		d.OnByte(sArrOpen, '"', arrIn[1][1])
		d.OnByte(sArrOpen, ']', arrCl[1][0])
		d.OnSet(sArrOpen, ":,", arrIn[0][1])
		d.OnDefault(sArrOpen, arrIn[0][0])

		for o := 0; o < 2; o++ {
			for r := 0; r < 2; r++ {
				d.OnDefault(arrIn[o][r], arrIn[o][r])
				d.OnByte(arrIn[o][r], ']', arrCl[o][r])
				d.OnSet(arrIn[o][r], ":,\"", arrIn[o][1])
				if o == 1 {
					d.OnByte(arrIn[o][r], ';', arrIn[0][r])
				}

				d.OnDefault(arrCl[o][r], arrIn[o][r])
				d.OnSet(arrCl[o][r], morphWS, arrCl[o][r])
				d.OnByte(arrCl[o][r], ']', arrCl[o][r])
				d.OnSet(arrCl[o][r], ":,\"", arrIn[o][1])
				if o == 1 {
					d.OnByte(arrCl[o][r], ';', arrIn[0][r])
				}

				var effs [2]ragel.DFAEffect
				nEff := 0
				if r == 1 {
					effs[nEff] = ragel.EffectSetFlag(f.morphStructJSONRich)
				} else {
					effs[nEff] = ragel.EffectSetFlag(f.morphStructJSONBare)
				}
				nEff++
				if o == 1 {
					effs[nEff] = ragel.EffectSetFlag(f.morphOuterJSON)
					nEff++
				}
				d.OnEOFState(arrCl[o][r], effs[:nEff]...)
			}
		}
	})

	// 6. single_clean_kv: [A-Za-z][A-Za-z0-9_.-]+=[A-Za-z0-9_.-]+ (4..96B checked by caller).
	b.DefineParallelDFA("morph_single_clean_kv", true, func(d *ragel.ParallelDFABuilder) {
		sLead := d.Start()
		sK1 := d.NewState("k1")
		sK2 := d.NewState("k2")
		sEq := d.NewState("eq")
		sVal := d.NewState("val")
		sTrail := d.NewState("trail")

		mapIdentDot := func(from, to ragel.DFAState) {
			d.OnRange(from, 'A', 'Z', to)
			d.OnRange(from, 'a', 'z', to)
			d.OnRange(from, '0', '9', to)
			d.OnSet(from, "_-.", to)
		}
		d.OnSet(sLead, morphWS, sLead)
		d.OnRange(sLead, 'A', 'Z', sK1)
		d.OnRange(sLead, 'a', 'z', sK1)
		mapIdentDot(sK1, sK2)
		mapIdentDot(sK2, sK2)
		d.OnByte(sK2, '=', sEq)
		mapIdentDot(sEq, sVal)
		mapIdentDot(sVal, sVal)
		d.OnSet(sVal, morphWS, sTrail)
		d.OnSet(sTrail, morphWS, sTrail)

		d.OnEOFState(sVal, ragel.EffectSetFlag(f.morphSingleCleanKV))
		d.OnEOFState(sTrail, ragel.EffectSetFlag(f.morphSingleCleanKV))
	})

	// 7. trim_form_kv: eq >= 2 && amp >= 1 without " \n\r\t<>'\"" inside trimmed span.
	b.DefineParallelDFA("morph_trim_form_kv", true, func(d *ragel.ParallelDFABuilder) {
		sLead := d.Start()
		var st [3][2]ragel.DFAState
		for eq := 0; eq < 3; eq++ {
			for amp := 0; amp < 2; amp++ {
				st[eq][amp] = d.NewState("fk")
			}
		}
		sTrail := d.NewState("trail")

		d.OnSet(sLead, morphWS, sLead)
		d.OnSet(sLead, "<>'\"", ragel.DeadDFAState)
		d.OnByte(sLead, '=', st[1][0])
		d.OnByte(sLead, '&', st[0][1])
		d.OnDefault(sLead, st[0][0])

		for eq := 0; eq < 3; eq++ {
			for amp := 0; amp < 2; amp++ {
				cur := st[eq][amp]
				d.OnDefault(cur, cur)
				d.OnSet(cur, "<>'\"", ragel.DeadDFAState)
				if eq < 2 {
					d.OnByte(cur, '=', st[eq+1][amp])
				}
				if amp == 0 {
					d.OnByte(cur, '&', st[eq][1])
				}
				if eq == 2 && amp == 1 {
					d.OnSet(cur, morphWS, sTrail)
				} else {
					// Interior ' ', '\n', '\r', '\t' invalidates maskFormKVInvalid, and remaining \v/\f only matter if trailing WS
					d.OnSet(cur, " \n\r\t", ragel.DeadDFAState)
					d.OnSet(cur, "\v\f", ragel.DeadDFAState)
				}
			}
		}
		d.OnSet(sTrail, morphWS, sTrail)
		d.OnEOFState(st[2][1], ragel.EffectSetFlag(f.morphFormKV))
		d.OnEOFState(sTrail, ragel.EffectSetFlag(f.morphFormKV))
	})

	// 8. clean_single_slash_path: trimmed begins with '/', followed by non-WS non-'/' non-'\\' byte.
	b.DefineParallelDFA("morph_clean_single_slash_path", true, func(d *ragel.ParallelDFABuilder) {
		sLead := d.Start()
		sSlash := d.NewState("slash")
		sOK := d.NewState("ok")
		sTrail := d.NewState("trail")

		d.OnSet(sLead, morphWS, sLead)
		d.OnByte(sLead, '/', sSlash)
		d.OnDefault(sSlash, sOK)
		d.OnSet(sSlash, "/\\"+morphWS, ragel.DeadDFAState)
		d.OnDefault(sOK, sOK)
		d.OnSet(sOK, morphWS, sTrail)
		d.OnSet(sTrail, morphWS, sTrail)

		d.OnEOFState(sOK, ragel.EffectSetFlag(f.cleanSingleSlashPath))
		d.OnEOFState(sTrail, ragel.EffectSetFlag(f.cleanSingleSlashPath))
	})

	// 9. bearer_and_jwt + post-bearer length >= 12 recognizer.
	b.DefineParallelDFA("morph_bearer_and_jwt", true, func(d *ragel.ParallelDFABuilder) {
		sLead := d.Start()
		b1 := d.NewState("b1")
		b2 := d.NewState("b2")
		b3 := d.NewState("b3")
		b4 := d.NewState("b4")
		b5 := d.NewState("b5")
		b6 := d.NewState("b6")
		sPostBearer := d.NewState("post_bearer")

		sE := d.NewState("e")
		sEY := d.NewState("ey")
		sSeg0 := d.NewState("seg0")
		sDot1 := d.NewState("dot1")
		sDot2 := d.NewState("dot2")
		sDot2Trail := d.NewState("dot2_trail")
		sSeg2 := d.NewState("seg2")
		sSeg2Trail := d.NewState("seg2_trail")

		mapB64 := func(from, to ragel.DFAState) {
			d.OnRange(from, 'A', 'Z', to)
			d.OnRange(from, 'a', 'z', to)
			d.OnRange(from, '0', '9', to)
			d.OnSet(from, "+/-_=", to)
		}

		d.OnSet(sLead, morphWS, sLead)
		d.OnCaseless(sLead, 'b', b1)
		d.OnByte(sLead, 'e', sE)

		d.OnCaseless(b1, 'e', b2)
		d.OnCaseless(b2, 'a', b3)
		d.OnCaseless(b3, 'r', b4)
		d.OnCaseless(b4, 'e', b5)
		d.OnCaseless(b5, 'r', b6)
		d.OnByte(b6, ' ', sPostBearer)

		d.OnSet(sPostBearer, morphWS, sPostBearer)
		d.OnByte(sPostBearer, 'e', sE)

		d.OnByte(sE, 'y', sEY)
		d.OnByte(sEY, 'J', sSeg0)

		mapB64(sSeg0, sSeg0)
		d.OnByte(sSeg0, '.', sDot1)

		mapB64(sDot1, sDot1)
		d.OnByte(sDot1, '.', sDot2)

		mapB64(sDot2, sSeg2)
		d.OnSet(sDot2, morphWS, sDot2Trail)
		d.OnSet(sDot2Trail, morphWS, sDot2Trail)

		mapB64(sSeg2, sSeg2)
		d.OnSet(sSeg2, morphWS, sSeg2Trail)
		d.OnSet(sSeg2Trail, morphWS, sSeg2Trail)

		d.OnEOFState(sDot2, ragel.EffectSetFlag(f.morphTrailingDotJWT))
		d.OnEOFState(sDot2Trail, ragel.EffectSetFlag(f.morphTrailingDotJWT))
		d.OnEOFState(sSeg2, ragel.EffectSetFlag(f.morphJWTBody))
		d.OnEOFState(sSeg2Trail, ragel.EffectSetFlag(f.morphJWTBody))
	})

	b.DefineParallelDFA("morph_post_bearer_len12", true, func(d *ragel.ParallelDFABuilder) {
		sLead := d.Start()
		b1 := d.NewState("b1")
		b2 := d.NewState("b2")
		b3 := d.NewState("b3")
		b4 := d.NewState("b4")
		b5 := d.NewState("b5")
		b6 := d.NewState("b6")
		sPostBearer := d.NewState("post_bearer")

		var lenStates [13]ragel.DFAState
		for i := 1; i <= 12; i++ {
			lenStates[i] = d.NewState("len")
		}
		// Non-'b' starting token immediately counts byte 1; 'b' counts along bearer prefix or falls back into lenStates!
		d.OnSet(sLead, morphWS, sLead)
		d.OnDefault(sLead, lenStates[1])
		d.OnCaseless(sLead, 'b', b1)

		// Any mismatch on "bearer " falls into the corresponding length counter (whitespace terminates <12-byte tokens)!
		d.OnDefault(b1, lenStates[2])
		d.OnSet(b1, morphWS, ragel.DeadDFAState)
		d.OnCaseless(b1, 'e', b2)

		d.OnDefault(b2, lenStates[3])
		d.OnSet(b2, morphWS, ragel.DeadDFAState)
		d.OnCaseless(b2, 'a', b3)

		d.OnDefault(b3, lenStates[4])
		d.OnSet(b3, morphWS, ragel.DeadDFAState)
		d.OnCaseless(b3, 'r', b4)

		d.OnDefault(b4, lenStates[5])
		d.OnSet(b4, morphWS, ragel.DeadDFAState)
		d.OnCaseless(b4, 'e', b5)

		d.OnDefault(b5, lenStates[6])
		d.OnSet(b5, morphWS, ragel.DeadDFAState)
		d.OnCaseless(b5, 'r', b6)

		d.OnDefault(b6, lenStates[7])
		d.OnSet(b6, morphWS, ragel.DeadDFAState)
		d.OnByte(b6, ' ', sPostBearer)

		d.OnSet(sPostBearer, morphWS, sPostBearer)
		d.OnDefault(sPostBearer, lenStates[1])

		for k := 1; k < 12; k++ {
			d.OnDefault(lenStates[k], lenStates[k+1])
			d.OnSet(lenStates[k], morphWS, ragel.DeadDFAState)
		}
		// Once trailing whitespace begins after >=12 bytes, keep track cleanly
		sTrail12 := d.NewState("trail12")
		d.OnDefault(lenStates[12], lenStates[12])
		d.OnSet(lenStates[12], morphWS, sTrail12)
		d.OnDefault(sTrail12, ragel.DeadDFAState)
		d.OnSet(sTrail12, morphWS, sTrail12)

		d.OnEOFState(lenStates[12], ragel.EffectSetFlag(f.morphPostBearerLen12))
		d.OnEOFState(sTrail12, ragel.EffectSetFlag(f.morphPostBearerLen12))
	})

	// 10. clean_email: single '@', domain length >= 4, '.' at dom pos >= 1, zero maskEmailTSInvalid/' '.
	b.DefineParallelDFA("morph_clean_email", true, func(d *ragel.ParallelDFABuilder) {
		const emailInvalid = "'\"<>()[]{};|\\ "
		sLead := d.Start()
		sLocal := d.NewState("local")
		sDom0 := d.NewState("dom0")
		var dNoDot [4]ragel.DFAState
		var dDot [4]ragel.DFAState
		for l := 1; l <= 3; l++ {
			dNoDot[l] = d.NewState("nd")
			dDot[l] = d.NewState("dt")
		}
		// index 0 unused; wait: use l=0..3 representing len=1..4+ -> easier to read!
		dDot4NoTrail := d.NewState("dot4")
		sTrail := d.NewState("trail")

		d.OnSet(sLead, morphWS, sLead)
		d.OnDefault(sLead, sLocal)
		d.OnSet(sLead, emailInvalid+"@", ragel.DeadDFAState)

		d.OnDefault(sLocal, sLocal)
		d.OnSet(sLocal, emailInvalid, ragel.DeadDFAState)
		d.OnByte(sLocal, '@', sDom0)

		d.OnDefault(sDom0, dNoDot[1])
		d.OnSet(sDom0, emailInvalid+"@.", ragel.DeadDFAState)

		for l := 1; l <= 3; l++ {
			nextNoDot := ragel.DFAState(ragel.DeadDFAState)
			nextDot := dDot4NoTrail
			if l < 3 {
				nextNoDot = dNoDot[l+1]
				nextDot = dDot[l+1]
			}
			// No dot yet -> '.' goes to dot[l+1]; other valid goes to noDot[l+1] (if l==3 without dot, allow stay dNoDot[3])
			if l == 3 {
				nextNoDot = dNoDot[3]
			}
			d.OnDefault(dNoDot[l], nextNoDot)
			d.OnSet(dNoDot[l], emailInvalid+"@", ragel.DeadDFAState)
			d.OnByte(dNoDot[l], '.', nextDot)

			// Already saw dot -> wait: '.' can appear again
			d.OnDefault(dDot[l], nextDot)
			d.OnSet(dDot[l], emailInvalid+"@", ragel.DeadDFAState)
		}

		d.OnDefault(dDot4NoTrail, dDot4NoTrail)
		d.OnSet(dDot4NoTrail, emailInvalid+"@", ragel.DeadDFAState)
		d.OnSet(dDot4NoTrail, morphWS, sTrail)
		d.OnSet(sTrail, morphWS, sTrail)

		d.OnEOFState(dDot4NoTrail, ragel.EffectSetFlag(f.morphCleanEmail))
		d.OnEOFState(sTrail, ragel.EffectSetFlag(f.morphCleanEmail))
	})

	// 11. clean_timestamp: YYYY-MM-DD[Tt ]HH:... with 19..35 trimmed bytes (checked by caller).
	b.DefineParallelDFA("morph_clean_timestamp", true, func(d *ragel.ParallelDFABuilder) {
		const tsInvalid = "'\"<>()[]{};|\\ "
		var s [20]ragel.DFAState
		s[0] = d.Start()
		for i := 1; i < 20; i++ {
			s[i] = d.NewState("ts")
		}
		sTrail := d.NewState("trail")
		d.OnSet(s[0], morphWS, s[0])
		for pos := 0; pos < 19; pos++ {
			switch pos {
			case 4, 7:
				d.OnByte(s[pos], '-', s[pos+1])
			case 10:
				d.OnSet(s[pos], "Tt ", s[pos+1])
			case 13:
				d.OnByte(s[pos], ':', s[pos+1])
			default:
				d.OnDefault(s[pos], s[pos+1])
				d.OnSet(s[pos], tsInvalid, ragel.DeadDFAState)
			}
		}
		d.OnDefault(s[19], s[19])
		d.OnSet(s[19], tsInvalid, ragel.DeadDFAState)
		d.OnSet(s[19], morphWS, sTrail)
		d.OnSet(sTrail, morphWS, sTrail)

		d.OnEOFState(s[19], ragel.EffectSetFlag(f.morphCleanTimestamp))
		d.OnEOFState(sTrail, ragel.EffectSetFlag(f.morphCleanTimestamp))
	})

	// 12. apostrophe_contraction: exact single-pass recognizer matching isLikelyApostropheProse.
	b.DefineParallelDFA("morph_apostrophe_contraction", true, func(d *ragel.ParallelDFABuilder) {
		const aposInvalid = "=;|`$<>'`"
		sStart := d.Start()
		sPy := d.NewState("py")
		sWord := d.NewState("word")
		sQuote := d.NewState("q")
		sDone := d.NewState("done")

		setAlpha := func(from, pyTo, otherTo ragel.DFAState) {
			d.OnRange(from, 'A', 'Z', otherTo)
			d.OnRange(from, 'a', 'z', otherTo)
			for _, ch := range []byte{'r', 'R', 'b', 'B', 'f', 'F', 'u', 'U'} {
				d.OnByte(from, ch, pyTo)
			}
		}
		setAnyAlpha := func(from, to ragel.DFAState) {
			d.OnRange(from, 'A', 'Z', to)
			d.OnRange(from, 'a', 'z', to)
		}

		d.OnDefault(sStart, sStart)
		d.OnSet(sStart, aposInvalid, ragel.DeadDFAState)
		setAlpha(sStart, sPy, sWord)

		d.OnDefault(sPy, sStart)
		d.OnSet(sPy, aposInvalid, ragel.DeadDFAState)
		setAnyAlpha(sPy, sWord)

		d.OnDefault(sWord, sStart)
		d.OnSet(sWord, aposInvalid, ragel.DeadDFAState)
		setAnyAlpha(sWord, sWord)
		d.OnByte(sWord, '\'', sQuote)

		setAnyAlpha(sQuote, sDone)

		d.OnDefault(sDone, sDone)
		d.OnSet(sDone, aposInvalid, ragel.DeadDFAState)

		d.OnEOFState(sDone, ragel.EffectSetFlag(f.morphApostropheProse))
	})
}

func isCleanOuterJSONTrack(sc *ragel.Scratch, tr ragel.TrackKind, eng *payloadRulesEngine) bool {
	isDec := tr == ragel.TrackDecoded
	trim := trackTrimStats(&sc.Stats, isDec)
	return trim.TrimLen >= 4 && sc.TrackHasFlag(tr, eng.flags.morphOuterJSON)
}

func isCleanEmailOrTimestampTrack(sc *ragel.Scratch, tr ragel.TrackKind, eng *payloadRulesEngine) bool {
	isDec := tr == ragel.TrackDecoded
	trim := trackTrimStats(&sc.Stats, isDec)
	if trim.TrimLen >= 6 && trim.TrimLen <= 96 && sc.TrackHasFlag(tr, eng.flags.morphCleanEmail) {
		return true
	}
	return trim.TrimLen >= 19 && trim.TrimLen <= 35 && sc.TrackHasFlag(tr, eng.flags.morphCleanTimestamp)
}

func isUnsignedTrailingDotJWTTrack(sc *ragel.Scratch, tr ragel.TrackKind, eng *payloadRulesEngine) bool {
	return sc.TrackHasFlag(tr, eng.flags.morphTrailingDotJWT)
}

func computeNumericPurityTrack(sc *ragel.Scratch, eng *payloadRulesEngine, origLen, digits, symbols, alphas int) float32 {
	if sc.Stats.RawTrim.TrimLen == 0 {
		return 0
	}
	if sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphBoolLit) {
		return 0.80
	}
	if sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphPureInt) {
		return 1.0
	}
	if sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphPureFloat) {
		return 0.90
	}
	if digits == 0 || alphas > 0 || symbols > 1 {
		return clamp01(0.25 * float64(digits) / float64(origLen))
	}
	return clamp01(0.42 * float64(digits) / float64(origLen))
}

func computeAlphaIdentPurityTrack(sc *ragel.Scratch, eng *payloadRulesEngine, origLen, alphas, digits, symbols, spaces int) float32 {
	trimLen := sc.Stats.RawTrim.TrimLen
	if trimLen == 0 || alphas == 0 {
		return 0
	}
	if sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphPureAlpha) {
		return 1.0
	}
	if sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphCleanIdent) {
		if trimLen >= 16 && digits*2 >= trimLen {
			return 0.35
		}
		return 0.85
	}
	if trimLen <= 4 && symbols == 1 && sc.Stats.Freq['.'] == 1 && alphas >= 1 && alphas+digits+1 == trimLen {
		return 0.85
	}
	if symbols == 0 && digits == 0 && spaces > 0 && alphas+spaces == origLen {
		return 0.65
	}
	return clamp01(0.35 * float64(alphas) / float64(origLen))
}

func computeHashUUIDLikeTrack(sc *ragel.Scratch, eng *payloadRulesEngine, digits, alphas int) float32 {
	if sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphStandardUUID) {
		return 1.0
	}
	trimLen := sc.Stats.RawTrim.TrimLen
	if trimLen >= 16 && sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphPureHex) && digits > 0 && alphas > 0 {
		switch trimLen {
		case 16, 24, 32, 40, 48, 56, 64, 96, 128:
			return 0.98
		default:
			if trimLen%2 == 0 {
				return 0.80
			}
		}
	}
	return 0
}

func computeB64JWTLikeTrack(sc *ragel.Scratch, eng *payloadRulesEngine, origLen, b64Chars, uppers, lowers, digits, caseFlips, decodedB64Len int) float32 {
	trim := &sc.Stats.RawTrim
	if !sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphPostBearerLen12) {
		return 0
	}
	if sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphTrailingDotJWT) || sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphJWTBody) {
		return 1.0
	}
	n := trim.TrimLen
	if n < 12 {
		return 0
	}
	if b64Chars == origLen && uppers > 0 && lowers > 0 {
		hasEqSuf := trim.LastByte == '='
		if digits > 0 || hasEqSuf {
			score := 0.72
			if n%4 == 0 {
				score += 0.18
			}
			if hasEqSuf {
				score += 0.10
			}
			return clamp01(score)
		}
		if n >= 24 && n%4 == 0 && uppers >= 4 && lowers >= 8 && (decodedB64Len >= 12 || caseFlips >= 6) {
			return 0.90
		}
	}
	return 0
}

func computeStructuredLikeTrack(sc *ragel.Scratch, tr ragel.TrackKind, eng *payloadRulesEngine, hasXMLClose, hasHTMLDoc bool) float32 {
	isDec := tr == ragel.TrackDecoded
	trim := trackTrimStats(&sc.Stats, isDec)
	if trim.TrimLen < 2 {
		return 0
	}
	f := &eng.flags
	if sc.TrackHasFlag(tr, f.morphStructJSONRich) {
		return 0.95
	}
	if sc.TrackHasFlag(tr, f.morphStructJSONBare) {
		return 0.65
	}
	if trim.FirstByte == '<' && trim.LastByte == '>' && hasXMLClose {
		if hasHTMLDoc {
			return 0
		}
		return 0.85
	}
	if sc.TrackHasFlag(tr, f.morphFormKV) {
		return 0.92
	}
	if trim.TrimLen >= 4 && trim.TrimLen <= 96 && sc.TrackHasFlag(tr, f.morphSingleCleanKV) {
		return 0.88
	}
	return 0
}

func computeURIPathLikeTrack(sc *ragel.Scratch, eng *payloadRulesEngine, slashes, backslashes, spaces, highBytes int) float32 {
	if sc.Stats.RawTrim.TrimLen < 2 {
		return 0
	}
	st := &sc.Stats
	f := &eng.flags
	if sc.TrackHasFlag(ragel.TrackRaw, f.uriSchemeStd6) && spaces == 0 {
		return 0.96
	}
	if sc.TrackHasFlag(ragel.TrackRaw, f.uriPathLead) && spaces == 0 && !st.HasAnyActiveByte(false, &maskAngleBrackets) {
		return 0.88
	}
	if slashes >= 2 && spaces == 0 && !st.HasAnyActiveByte(false, &maskURISlashInvalid) && highBytes < 18 {
		return 0.72
	}
	if backslashes >= 2 && spaces == 0 && !st.HasAnyActiveByte(false, &maskNewlines) && highBytes < 18 {
		return 0.68
	}
	return 0
}
