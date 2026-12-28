//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Pure single-pass C99 passive cold-proof gate bits (packed into the same
// 64-bit passive flag word as fieldLexMask & httpScalarProofMask via ObserveMasks).
// Never alters ZeroDecisionEffects and eliminates Go-side rescans on benign fields.
const (
	cgBitConfigDir = iota
	cgBitWebConfig
	cgBitUploadExcerpt
	cgBitArchive
	cgBitArrow
	cgBitCSSOverlay
	cgBitFilterScalar
	cgBitReqRecord
	cgBitViewState
	cgBitHeaderDecl
	cgBitPctAmp
	cgBitPHPObj
)

var fieldColdGateMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(cgBitConfigDir,
		"php_value", "php_admin_value", "php_flag", "php_admin_flag",
		"sethandler", "forcetype", "addhandler", "addtype",
		"options", "errordocument",
		"setenv", "setenvif", "setenvifnocase",
		"rewritemap", "rewriterule",
		"auto_prepend_file", "auto_append_file", "allow_url_include",
	)
	add(cgBitWebConfig, "<configuration>", "web.config")
	add(cgBitUploadExcerpt,
		"content-disposition:", "filename*=", "filename*0", "boundary=",
		"filename=", "filename:",
		"mkcol /", "move /", "copy /", "proppatch /",
		"x-upload-path:", "x-target-path:", "x-file-name:", `"upload_dir"`, `"target_dir"`,
	)
	add(cgBitArchive, "pk\x03\x04", "pk\x01\x02", "ustar", "linkname=")
	add(cgBitArrow, "exposeinmainworld(", ".on(", ".handle(")
	add(cgBitCSSOverlay, "opacity")
	add(cgBitFilterScalar,
		`eval "return `, `eval 'return `, "redis.call(", "evalsha ",
		"script load ", "'; return ", "' || '1'=='1", "' || 1==1",
	)
	add(cgBitReqRecord,
		"get ", "head ", "post ", "put ", "delete ", "patch ", "options ",
		"move ", "copy ", "propfind ", "mkcol ", "trace ", "connect ",
		":method",
		"transfer-encoding:", "content-length:", "authorization:", "destination:",
		"content-disposition:",
		"x-original-url:", "x-rewrite-url:", "x-forwarded-user:",
		"x-custom-ip-authorization:", "x-remote-user:", "x-authenticated-user:",
		"x-http-method-override:", "x-method-override:", "x-original-method:",
		"x-forwarded-host:",
	)
	add(cgBitViewState, "/wep", "/wey")
	add(cgBitHeaderDecl,
		"set-cookie", "location", "content-length", "transfer-encoding",
		"x-injected", "x-xss-protection", "access-control-allow-origin",
		"content-security-policy", "strict-transport-security", "www-authenticate",
		"content-type", "host", "x-forwarded-for", "x-forwarded-host", "x-real-ip",
		"cache-control", "refresh", "content-disposition", "authorization",
		"\nx-", "\rx-", "\xe2\x80\xa8x-", "\xe2\x80\xa9x-",
	)
	add(cgBitPctAmp, "%26")
	add(cgBitPHPObj,
		"o:0", "o:1", "o:2", "o:3", "o:4", "o:5", "o:6", "o:7", "o:8", "o:9", "o:+",
		"c:0", "c:1", "c:2", "c:3", "c:4", "c:5", "c:6", "c:7", "c:8", "c:9", "c:+",
	)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

func outColdGateBits(out ragel.RegionOutput, tr ragel.TrackKind) (uint64, bool) {
	m, ok := out.ObservedMask(tr, fieldColdGateMask)
	if !ok {
		return 0, false
	}
	return m[0], true
}

func outScalarProofBits(out ragel.RegionOutput, tr ragel.TrackKind) (uint64, bool) {
	m, ok := out.ObservedMask(tr, httpScalarProofMask)
	if !ok {
		return 0, false
	}
	return m[0], true
}

// Pure single-pass C99 passive wire-format key/expr/proto gate bits (8 bits,
// packed into the same 64-bit passive word as fieldLexMask/fieldColdGateMask/httpScalarProofMask).
const (
	wfGateJavaDanger = iota
	wfGateJavaBenign
	wfGateDotNetDanger
	wfGateDotNetBenign
	wfGateYAMLExpr0
	wfGateYAMLExpr1
	wfGateProto0
	wfGateProto1
)

var fieldWireGateMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(wfGateJavaDanger,
		"invokertransformer", "chainedtransformer", "constanttransformer", "annotationinvocationhandler",
		"badattributevalueexpexception", "templatesimpl", "jdbcrosetimpl", "jdbcrowsetimpl",
		"com.sun.rowset.", "org.apache.commons.collections", "org.apache.commons.beanutils",
		"beancomparator", "org.apache.xalan.", "javax.management.",
		"java.lang.runtime", "java.lang.processbuilder", "javax.script.scriptengine",
		"org.springframework.beans.", "org.springframework.context.", "com.mchange.v2.",
		"com.caucho.", "com.zaxxer.hikari.", "ysoserial", "bcel.util.classloader", "jndidatasourcefactory", "rmi.server.",
		"remoteobjectinvocationhandler", "dgcimpl_stub", "unicastref", "priorityqueue",
	)
	add(wfGateJavaBenign,
		"java.lang.string", "java.lang.integer", "java.lang.long", "java.lang.boolean",
		"java.lang.double", "java.lang.object", "java.util.arraylist", "java.util.hashmap",
		"java.util.linkedhashmap", "java.util.linkedlist", "java.util.date", "java.util.uuid",
		"java.util.locale", "java.math.bigdecimal", "java.time.", "com.example.", "org.example.",
		"org.apache.commons.pool2.", "com.acme.", "poolconfig",
	)
	add(wfGateDotNetDanger,
		"objectdataprovider", "typeconfusedelegate", "windowsidentity", "activitysurrogateselector",
		"textformattingrunproperties", "expandedwrapper", "system.diagnostics.process",
		"system.web.ui.losformatter", "system.management.automation", "psobject",
		"assemblyinstaller", "xamlreader", "dataset", "datatable",
	)
	add(wfGateDotNetBenign,
		"system.string", "system.int32", "system.int64", "system.boolean", "system.guid",
		"system.datetime", "system.decimal", "system.collections.generic.list",
	)
	add(wfGateYAMLExpr0,
		"!!javax.", "!!java.", "!ruby/object:",
		"!!python/object", "!!python/name:",
		"!!com.sun.", "!!org.springframework.", "!!org.apache.",
	)
	add(wfGateYAMLExpr1,
		"${jndi:", "${java:", "${env:",
		"${sys:", "#{t(java.", "${t(java.",
		`\u0024{`, `\x24{`,
	)
	add(wfGateProto0,
		`"__proto__"`, `'__proto__'`, `.__proto__`,
		`__proto__[`, `__proto__.`,
		"constructor.prototype", "prototype.pollut", "class.module.classloader",
	)
	add(wfGateProto1,
		"javax.naming.initialcontext", "java.lang.runtime",
		"scriptenginemanager", "javax.el.elprocessor",
	)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

func outWireGateBits(out ragel.RegionOutput, tr ragel.TrackKind) (uint64, bool) {
	m, ok := out.ObservedMask(tr, fieldWireGateMask)
	if !ok {
		return 0, false
	}
	return m[0], true
}

func pubHTTPStateFromRef(rv ragel.ReferenceViewFacts) uint8 {
	if rv.Facts.Status != 0 || rv.Facts.Dirty || rv.Facts.Relative || rv.Facts.Scheme&referenceWeb == 0 ||
		rv.Facts.Count != 2 || rv.Facts.At >= 0 || rv.Facts.Gapped || rv.Facts.Changed {
		return 1 // not public HTTP
	}
	if rv.HostIP.Valid && rv.HostIP.Scope != ragel.IPScopePublic {
		return 1 // not public HTTP
	}
	state := uint8(2) // public HTTP base
	if rv.Facts.PathSpace {
		state |= 4
	}
	if rv.Facts.Encoded {
		state |= 8
	}
	return state
}

func pubHTTPStateAllows(state uint8, allowQuerySpaces, allowQueryEscapes bool) bool {
	if state&2 == 0 {
		return false
	}
	if !allowQuerySpaces && state&4 != 0 {
		return false
	}
	if !allowQueryEscapes && state&8 != 0 {
		return false
	}
	return true
}

func (w *HTTPRegionWorkspace) isPublicHTTPOutput(index int, out ragel.RegionOutput, tr ragel.TrackKind, st *ragel.StreamStats, acts ragel.ActionFacts, allowQuerySpaces, allowQueryEscapes bool) bool {
	if st == nil || st.NullBytes != 0 {
		return false
	}
	if w.postCache.index == index && tr <= ragel.TrackDecoded {
		if state := w.postCache.pubHTTP[tr]; state != 0 {
			return pubHTTPStateAllows(state, allowQuerySpaces, allowQueryEscapes)
		}
	}
	anc := outAnchorBits(acts, tr)
	if anc&(ancHTTPPlain|ancHTTPSPlain) == 0 {
		if w.postCache.index == index && tr <= ragel.TrackDecoded {
			w.postCache.pubHTTP[tr] = 1
		}
		return false
	}
	vk := ragel.ViewRaw
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
	}
	rv, ok := out.EvalReferenceView(ragel.ViewSpec{Kind: vk}, destinationSyntax, httpReferenceViewOpts)
	var state uint8 = 1
	if ok {
		state = pubHTTPStateFromRef(rv)
	}
	if w.postCache.index == index && tr <= ragel.TrackDecoded {
		w.postCache.pubHTTP[tr] = state
	}
	return pubHTTPStateAllows(state, allowQuerySpaces, allowQueryEscapes)
}

func (w *HTTPRegionWorkspace) cachedEvalClassicalOutput(index int, out ragel.RegionOutput, acts ragel.ActionFacts, tr ragel.TrackKind, flags *payloadFlagIDs, key bindingRole, allowSSRF bool) (m classicalInspectMatch, ok bool, reinforced bool, available bool) {
	if w != nil && key == 0 && allowSSRF && w.postCache.index == index && tr <= ragel.TrackDecoded {
		if w.postCache.classicalDone[tr] {
			return w.postCache.classical[tr], w.postCache.classicalOK[tr], w.postCache.classicalReinf[tr], w.postCache.classicalAvail[tr]
		}
		m, ok, reinforced, available = evalClassicalOutput(out, acts, tr, flags, 0, true)
		w.postCache.classicalDone[tr] = true
		w.postCache.classical[tr] = m
		w.postCache.classicalOK[tr] = ok
		w.postCache.classicalReinf[tr] = reinforced
		w.postCache.classicalAvail[tr] = available
		return m, ok, reinforced, available
	}
	return evalClassicalOutput(out, acts, tr, flags, key, allowSSRF)
}

func corroborateMorphologyOutput(out ragel.RegionOutput, acts ragel.ActionFacts, nf ragel.NarrowingFacts, flags *payloadFlagIDs, regs *payloadRegIDs, subs *payloadSubIDs, wordOnly, rawDoc, decDoc, narrow, rawCls, decCls bool) (settled bool, avail bool) {
	return (*HTTPRegionWorkspace)(nil).corroborateMorphologyOutput(-1, out, acts, nf, flags, regs, subs, wordOnly, rawDoc, decDoc, narrow, rawCls, decCls)
}

func (w *HTTPRegionWorkspace) cachedColdScalarProof(index int, out ragel.RegionOutput, tr ragel.TrackKind, isForm, isJSON, isPath bool, mask *[4]uint64, hasNUL bool) (HTTPBehavior, ragel.TrackKind) {
	if !hasNUL && w.postCache.index == index && tr <= ragel.TrackDecoded {
		if c := w.postCache.coldScalar[tr]; c != 0 {
			if c == 0xff {
				return 0, 0
			}
			return HTTPBehavior(c), w.postCache.coldScalarTr[tr]
		}
		beh, outTr := evalColdScalarProof(out, tr, isForm, isJSON, isPath, mask, false)
		if beh == 0 {
			w.postCache.coldScalar[tr] = 0xff
		} else {
			w.postCache.coldScalar[tr] = uint8(beh)
			w.postCache.coldScalarTr[tr] = outTr
		}
		return beh, outTr
	}
	return evalColdScalarProof(out, tr, isForm, isJSON, isPath, mask, hasNUL)
}

func (w *HTTPRegionWorkspace) corroborateMorphologyOutput(index int, out ragel.RegionOutput, acts ragel.ActionFacts, nf ragel.NarrowingFacts, flags *payloadFlagIDs, regs *payloadRegIDs, subs *payloadSubIDs, wordOnly, rawDoc, decDoc, narrow, rawCls, decCls bool) (settled bool, avail bool) {
	if wordOnly {
		if !rawCls {
			return true, true
		}
		cm, ok, _, av := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackRaw, flags, 0, true)
		if !av {
			return false, false
		}
		return !ok && cm == (classicalInspectMatch{}), true
	}
	if rawDoc && (lazySubReg(out, acts, ragel.TrackRaw, subs.regexDef, regs.regexRuleScore) != 0 || lazySubReg(out, acts, ragel.TrackRaw, subs.configLog, regs.cfgLogScore) != 0) {
		return false, true
	}
	if decDoc && (lazySubReg(out, acts, ragel.TrackDecoded, subs.regexDef, regs.regexRuleScore) != 0 || lazySubReg(out, acts, ragel.TrackDecoded, subs.configLog, regs.cfgLogScore) != 0) {
		return false, true
	}
	if narrow {
		if gm, ok := evaluateGhostNarrowing(nf, false, true); ok || gm != (ghostBitsMatch{}) {
			return false, true
		}
	}
	if rawCls {
		cm, ok, _, av := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackRaw, flags, 0, true)
		if !av {
			return false, false
		}
		if ok || cm != (classicalInspectMatch{}) {
			return false, true
		}
	}
	if decCls {
		cm, ok, _, av := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackDecoded, flags, 0, true)
		if !av {
			return false, false
		}
		if ok || cm != (classicalInspectMatch{}) {
			return false, true
		}
	}
	return true, true
}

// evalColdScalarProof runs bounded peeling & compiled dictionary matching
// strictly on cold fields that survived sparse admission & benign skip gates.
func evalColdScalarProof(out ragel.RegionOutput, tr ragel.TrackKind, isForm, isJSON, isPath bool, mask *[4]uint64, hasNUL bool) (HTTPBehavior, ragel.TrackKind) {
	baseHits, baseOK := outScalarProofBits(out, tr)
	viewLen := out.Length(tr)
	st := out.BorrowStats()
	pureB64 := isPureBase64Mask(mask)
	if pureB64 {
		hasStd := maskHas(mask, '+') || maskHas(mask, '/')
		hasURL := maskHas(mask, '-') || maskHas(mask, '_')
		if ((!isPath && hasStd || maskHas(mask, '+')) && hasURL) || mask[1] == 0 || (!isPath && viewLen&3 == 1 && !maskHas(mask, '=')) {
			pureB64 = false
		} else if !isPath && st != nil {
			trim := &st.RawTrim
			if tr == ragel.TrackDecoded {
				trim = &st.NormTrim
			}
			c0 := trim.FirstByte
			if c0 == 'A' || c0 == 'B' || (c0 >= 'E' && c0 <= 'H') {
				pureB64 = false
			}
		}
	}
	allowB64 := isPath || pureB64 || (maskHas(mask, '{') && maskHas(mask, '"')) || (maskHas(mask, '%') && maskLetter(mask, 'd'))
	b64JSON := maskHas(mask, '{') && maskHas(mask, '"') && viewLen >= 16 && (tr != ragel.TrackRaw || st == nil || st.QuotesDouble >= 2)
	needB64 := allowB64 && viewLen >= 8 && viewLen <= 6144 && (pureB64 || b64JSON || (isPath && maskHas(mask, '"')))
	needPaddedTail := false
	if viewLen >= 256 && baseOK && viewLen <= 24576 {
		const identM0 = (uint64(0x3ff) << '0') | (1 << '-')
		const identM1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		// AllowPaddedTail requires >=64 leading [A-Za-z0-9_-] bytes followed by a non-ident byte.
		if (mask[0]&^identM0|mask[1]&^identM1|mask[2]|mask[3]) != 0 {
			if env, ok := out.Envelope(tr); ok {
				needPaddedTail = env.LeadIdent64
			} else {
				needPaddedTail = true
			}
		}
	}
	needPct := maskHas(mask, '%')
	if needPct && st != nil {
		if tr == ragel.TrackDecoded {
			needPct = st.NormDecodeFlags&ragel.DecodeFlagPercentHex != 0
		} else {
			needPct = st.RawDecodeFlags&ragel.DecodeFlagPercentHex != 0
		}
	}
	var singleLayerDecHits uint64
	if needPct && tr == ragel.TrackRaw && baseOK && viewLen <= 24576 && !hasNUL &&
		st != nil && st.SingleLayerURL && st.HasDecoded && st.NormLen > 0 && st.NormLen <= 24576 &&
		st.NullBytes == 0 && st.Backslashes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
		(!isForm || st.QueryPlusDecoded || !maskHas(&st.RawByteMask, '+')) &&
		!(isPath && maskHas(&st.NormByteMask, ';') && !maskHas(&st.RawByteMask, ';')) {
		if decHits, decOK := outScalarProofBits(out, ragel.TrackDecoded); decOK {
			decNeedsFold := st.NormByteMask[0]&(1<<'\r'|1<<'\b') != 0
			decNeedsB64 := allowB64 && st.NormLen >= 8 && st.NormLen <= 6144 &&
				(isPureBase64Mask(&st.NormByteMask) || (maskHas(&st.NormByteMask, '"') && (maskHas(&st.NormByteMask, '{') || isPath)))
			if !decNeedsFold && !decNeedsB64 {
				needPct = false
				singleLayerDecHits = decHits
			}
		}
	}
	needPeel := !baseOK || viewLen > 24576 || needPaddedTail || hasNUL || (mask[2]|mask[3]) != 0 || (mask[0]&(1<<'\r'|1<<'\b') != 0) ||
		needPct || maskHas(mask, '\\') || needB64
	var sf ragel.ScalarViewFacts
	if needPeel {
		vk := ragel.ViewRaw
		if tr == ragel.TrackDecoded {
			vk = ragel.ViewDecoded
		}
		pct := viewPctLitKeepNul
		if isForm {
			pct = viewPctFormKeepNul
		}
		var ok bool
		sf, ok = out.EvalScalarView(ragel.ViewSpec{Kind: vk}, ragel.ScalarViewSpec{
			MaxBytes: 24576, AllowPercentPeel: 4, AllowPlusSpace: isForm,
			AllowHexEscape: isJSON || maskHas(mask, '\\'), AllowBase64Peel: allowB64,
			AllowPaddedTail: true, StripNUL: hasNUL, Percent: pct, Escape: requestHexPlan,
			Fold: scalarFoldPlan, Literals: httpScalarProofMask, PeeledLiterals: httpScalarPeeledMask,
			BoolWords: httpSQLBoolWords, StripLeadingSlash: isPath, SkipBaseLiterals: baseOK && viewLen <= 24576,
		})
		if !ok {
			return 0, 0
		}
	}
	hitsLo := sf.LiteralHitsLo | singleLayerDecHits
	if baseOK && viewLen <= 24576 {
		hitsLo |= baseHits
	}
	if out.Width() > 576 {
		hitsLo &^= 1 << scBitPath
	}
	if isPath && maskHas(mask, ';') && hitsLo&(1<<scBitXSS) != 0 {
		if (sf.PeeledLayers > 0 || singleLayerDecHits != 0 || tr == ragel.TrackDecoded) && hitsLo&(1<<scBitCMD|1<<scBitSQL) == 0 {
			if st != nil && !maskHas(&st.RawByteMask, '<') && st.NestedLayers <= 2 {
				hitsLo &^= 1 << scBitXSS
			}
		}
	}
	if isForm && sf.PeeledLayers >= 2 && hitsLo&(1<<scBitSQL) != 0 {
		hitsLo &^= 1 << scBitSQL
	}
	if tr == ragel.TrackDecoded && hitsLo&(1<<scBitXSS) != 0 {
		if st != nil && st.HTMLEntCount > 0 && !maskHas(&st.RawByteMask, '<') && st.URLEncBytes == 0 && st.Backslashes == 0 {
			hitsLo &^= 1 << scBitXSS
		}
	}
	if beh := scalarMaskToBehavior(hitsLo); beh != 0 {
		if sf.PeeledLayers > 0 || sf.Base64Decoded || sf.PaddedTail || (singleLayerDecHits != 0 && baseHits == 0) {
			return beh, ragel.TrackDecoded
		}
		return beh, tr
	}
	if sf.HasPeeledNumRelation {
		return HTTPBehaviorSQL, ragel.TrackDecoded
	}
	if sf.HasPeeledBracedArith {
		return HTTPBehaviorTemplateProbe, ragel.TrackDecoded
	}
	return 0, 0
}

// admitCleanPublicHTTPDestOutput proves in one EvalReferenceView pass that a
// LocQuery/LocBody public http(s):// URL carries zero destination SSRF/redirect
// or path evidence, matching captureDestination + isPostDestVerifiedCleanPublicHTTPURLOutput
// while allowing admitSparseLayoutOutput to settle the field before ranking/observeOutput.
func (w *HTTPRegionWorkspace) admitCleanPublicHTTPDestOutput(index int, f httpParamRef, meta *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, hasNorm bool, cueTrack ragel.TrackKind, vm *[4]uint64, ancRaw, ancView uint64) bool {
	if (f.loc != LocQuery && f.loc != LocBody) || meta.component != httpValueOnly ||
		meta.identifier || meta.filename || meta.fileContent || meta.literal ||
		meta.invalidEscapes != 0 || meta.truncated || meta.broken || meta.conflict || meta.overflow ||
		meta.hasNameUse(f.name, useDirective|useRoute|useTarget|useFetch) || eqFoldASCII(unsafeStrBytes(f.name), "file") {
		return false
	}
	if ancView&(ancHTTPPlain|ancHTTPSPlain) == 0 || ancView&ancProtoVer != 0 || ancRaw&ancProtoVer != 0 {
		return false
	}
	n := out.Width()
	if n < 11 || n > 4096 || st.BytesTotal != n ||
		st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		st.Backslashes != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 ||
		st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HasFences {
		return false
	}
	if st.RawByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') != 0 ||
		st.RawByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<('}'&63)|1<<(0x60&63)) != 0 ||
		(st.RawByteMask[2]|st.RawByteMask[3]) != 0 {
		return false
	}
	if hasNorm {
		if !st.SingleLayerURL || st.NormLen <= 0 || maskHas(&st.NormByteMask, '%') || maskHas(&st.RawByteMask, '+') ||
			(st.NormByteMask[2]|st.NormByteMask[3]) != 0 ||
			outTailEdgeBits(out, ragel.TrackDecoded)&tailEdgeExec != 0 {
			return false
		}
	} else if st.URLEncBytes != 0 {
		return false
	}
	if outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec != 0 {
		return false
	}
	reqPath := w.frame.batch.wireIntegrity.reqPath
	hasOrigin := w.originHostHash != 0
	use := incidentalDestination
	if meta.hasNameUse(f.name, useTarget) {
		if dispatchRequestPath(reqPath) {
			return false
		}
		use = fetchDestination
	} else if meta.hasNameUse(f.name, useFetch) || (hasOrigin && fetchRequestPath(reqPath) && !meta.hasNameUse(f.name, useMetadata)) {
		use = fetchDestination
	}
	urlCarrier := f.loc == LocQuery || meta.container == httpForm && !meta.textPair
	protoRel := (ancRaw&ancSlashSlash != 0 && ancRaw&ancSlashSlashSlash == 0) ||
		((urlCarrier || meta.container == httpJSON) && ancRaw&ancPct2F2F != 0 && ancRaw&ancPct2F2F2F == 0)
	if hasOrigin && meta.depth <= 1 && !meta.historyURL && !meta.hasNameUse(f.name, usePassive) && protoRel {
		return false
	}
	opts := httpReferenceViewOpts
	opts.OriginHostHash = w.originHostHash
	opts.OriginDomainHash = w.originDomainHash
	opts.IsURLCarrier = urlCarrier
	vk := ragel.ViewRaw
	if hasNorm {
		vk = ragel.ViewDecoded
	}
	rv, ok := out.EvalReferenceView(ragel.ViewSpec{Kind: vk, MaxBytes: 3 * maxProofBytes}, destinationSyntax, opts)
	if !ok {
		return false
	}
	state := pubHTTPStateFromRef(rv)
	if w.postCache.index == index && cueTrack <= ragel.TrackDecoded {
		w.postCache.pubHTTP[cueTrack] = state
	}
	if !pubHTTPStateAllows(state, true, false) {
		return false
	}
	if evalReferenceDestination(rv, use, hasOrigin, w.originHostHash, w.originDomainHash) != 0 {
		return false
	}
	if hasNorm && ancRaw&(ancSlashSlash|ancHTTPPlain|ancHTTPSPlain|ancPct2F2F) != 0 {
		if rvRaw, okRaw := out.EvalReferenceView(ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 3 * maxProofBytes}, destinationSyntax, opts); okRaw {
			if evalReferenceDestination(rvRaw, use, hasOrigin, w.originHostHash, w.originDomainHash) != 0 {
				return false
			}
		}
	}
	pasKey := passiveResourceKey(f.name)
	return !outHasResourcePath(out, cueTrack, vm, pasKey) && (!hasNorm || !outHasResourcePath(out, ragel.TrackRaw, &st.RawByteMask, pasKey))
}
