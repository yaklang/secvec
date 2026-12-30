//go:build minirehs_regions

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

const (
	candMarkupRegion uint32 = 1 << iota
	candLocationProof
	candRequestRecord
	candQuerySyntax
	candDestination
	candDirective
	candObfuscation
	candFullInspect
	candIsland

	candScreenPreMask = candMarkupRegion | candLocationProof | candRequestRecord | candQuerySyntax | candDestination
	candBehaviorAny   = candScreenPreMask | candDirective | candObfuscation | candFullInspect
	candIslandAny     = candIsland
)

func isStrictCleanStandardHeader(name string, raw []byte, rm *[4]uint64) bool {
	if len(raw) == 0 || len(raw) > 256 || (rm[2]|rm[3]) != 0 || (rm[0]&0xffffffff) != 0 || (rm[1]>>63) != 0 {
		return false
	}
	if raw[0] == ' ' || raw[len(raw)-1] == ' ' || raw[len(raw)-1] == '.' {
		return false
	}
	switch name {
	case "accept-encoding", "cache-control", "pragma", "connection", "te":
		return isStrictCleanAcceptHeader(raw, rm)
	case "content-type":
		if maskHas(rm, ';') {
			return eqFoldASCII(raw, "application/json; charset=utf-8") ||
				eqFoldASCII(raw, "application/json;charset=utf-8") ||
				eqFoldASCII(raw, "text/html; charset=utf-8") ||
				eqFoldASCII(raw, "text/plain; charset=utf-8") ||
				eqFoldASCII(raw, "application/x-www-form-urlencoded; charset=utf-8")
		}
		return isStrictCleanAcceptHeader(raw, rm)
	case "host", "x-forwarded-host":
		const hostBad0 = ^uint64(1<<'-' | 1<<'.' | 1<<':' | (uint64(0x3ff) << '0'))
		const hostBad1 = ^uint64((uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)))
		if (rm[0]&hostBad0)|(rm[1]&hostBad1) != 0 || raw[0] == '.' || raw[0] == ':' || raw[0] == '-' {
			return false
		}
		return !(maskHas(rm, '.') && (hasToken(raw, "..") || hasTailExecExt(raw)))
	case "x-forwarded-for", "x-real-ip", "cf-connecting-ip", "true-client-ip":
		const ipBad0 = ^uint64(1<<' ' | 1<<',' | 1<<'.' | 1<<':' | (uint64(0x3ff) << '0'))
		const ipBad1 = ^uint64((uint64(0x3f) << ('A' - 64)) | (uint64(0x3f) << ('a' - 64)))
		if (rm[0]&ipBad0)|(rm[1]&ipBad1) != 0 {
			return false
		}
		return !(maskHas(rm, '.') && hasToken(raw, ".."))
	case "date", "if-modified-since", "expires", "last-modified":
		const dateBad0 = ^uint64(1<<' ' | 1<<',' | 1<<':' | 1<<'-' | 1<<'+' | (uint64(0x3ff) << '0'))
		const dateBad1 = ^uint64((uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)))
		return len(raw) >= 16 && len(raw) <= 40 && (rm[0]&dateBad0)|(rm[1]&dateBad1) == 0
	case "etag", "if-none-match":
		if len(raw) >= 4 && len(raw) <= 96 && raw[len(raw)-1] == '"' {
			inner := raw
			if len(inner) >= 4 && inner[0] == 'W' && inner[1] == '/' && inner[2] == '"' {
				inner = inner[3 : len(inner)-1]
			} else if inner[0] == '"' {
				inner = inner[1 : len(inner)-1]
			} else {
				return false
			}
			for _, c := range inner {
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-' || c == '_') {
					return false
				}
			}
			return len(inner) >= 2
		}
	}
	return false
}

// The low bits select consumers. The high half carries only read-only
// machine facts for this visit, never the result of checking a spelling.
// In particular a Cookie '+' override applies only to the skip proof.
const behaviorExecShift = 16

type behaviorExec uint16

// Compile the overlapping rejection predicates into masks. The global
// groups are nested: a header transition also vetoes the native-only
// shortcut, and either vetoes the full program shortcut. HasFlag includes
// Base64, even when neither scalar consumer can use a decoded view.
const (
	execZeroEffects      = behaviorExec(fielddecision.ExecZero)
	execChecked          = behaviorExec(fielddecision.ExecChecked)
	execHeader           = behaviorExec(fielddecision.ExecHeader)
	execNative           = behaviorExec(fielddecision.ExecNative)
	execProgram          = behaviorExec(fielddecision.ExecProgram)
	execRawHTTP          = behaviorExec(fielddecision.ExecRawHTTP)
	execDecodedHTTP      = behaviorExec(fielddecision.ExecDecodedHTTP)
	execRawOperation     = behaviorExec(fielddecision.ExecRawOperation)
	execDecodedOperation = behaviorExec(fielddecision.ExecDecodedOperation)

	execGlobal = execHeader | execNative | execProgram
	execHTTP   = execRawHTTP | execDecodedHTTP
	execRaw    = execGlobal | execRawHTTP | execRawOperation
	execBoth   = execRaw | execDecodedHTTP | execDecodedOperation
)

func isStrictCleanStandardHeaderMeta(preCleanFlags uint32) bool {
	return preCleanFlags&preCleanStdHdr != 0
}

func (w *HTTPRegionWorkspace) canSkipZeroSignalObfuscationOutput(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, meta *httpFieldMeta, zeroEff bool) bool {
	width := out.Width()
	if !zeroEff || width < 1 || width > 4096 {
		return false
	}
	allowURLSchemeSlashes := f.loc == LocHeader && (f.name == "referer" || f.name == "origin") &&
		!st.HasDecoded && width >= 11 && st.RawTrim.LeadWS == 0 && (st.RawTrim.FirstByte|0x20) == 'h'
	if st.Backslashes != 0 || st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		(st.CommentHits != 0 && !allowURLSchemeSlashes) || st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 ||
		st.BytesTotal != width {
		return false
	}
	if meta.filename || meta.truncated || meta.broken || meta.conflict || meta.invalidEscapes != 0 || meta.literal {
		return false
	}
	rm := &st.RawByteMask
	if (rm[2] | rm[3]) != 0 {
		return false
	}
	hasNorm := st.HasDecoded && st.NormLen > 0
	if hasNorm || st.URLEncBytes != 0 {
		formLike := f.loc == LocQuery || meta.container == httpForm || f.loc == LocCookie
		if !st.SingleLayerURL || st.NormLen < 5 || st.NormLen > 4096 ||
			st.BytesTotal-st.NormLen != 2*(st.URLEncBytes/3) ||
			maskHas(&st.NormByteMask, '%') ||
			(maskHas(rm, '+') && formLike != st.QueryPlusDecoded) ||
			(st.NormByteMask[2]|st.NormByteMask[3]) != 0 {
			return false
		}
	} else if width < 5 {
		if width >= 3 && ((st.RawTrim.LeadWS == 0 && st.RawTrim.FirstByte >= 'A' && st.RawTrim.FirstByte <= 'Z') ||
			(rm[0]&(1<<'.'|1<<':'|1<<'/'|1<<';'|1<<'%')) != 0) {
			return false
		}
		if f.loc != LocQuery && f.loc != LocBody && f.loc != LocHeader && f.loc != LocCookie {
			return false
		}
	}
	vm := rm
	if hasNorm {
		vm = &st.NormByteMask
	}
	ancRaw := outAnchorBits(acts, ragel.TrackRaw)
	switch f.loc {
	case LocQuery, LocBody:
		if meta.component != httpValueOnly || (meta.container == httpJSON && maskHas(rm, '\\')) ||
			(maskHas(vm, ':') && meta.hasNameUse(f.name, useRoute|useTarget)) {
			return false
		}
		if (vm[0]&nonCleanCookiePipeMask0) != 0 || (vm[1]&(nonCleanCookiePipeMask1|(1<<('|'-64))|(1<<('~'-64)))) != 0 ||
			(maskHas(vm, ' ') && ((hasNorm && st.NormTrim.LeadWS == 0 && st.NormTrim.FirstByte >= '0' && st.NormTrim.FirstByte <= '9') ||
				(!hasNorm && st.RawTrim.LeadWS == 0 && st.RawTrim.FirstByte >= '0' && st.RawTrim.FirstByte <= '9'))) {
			return false
		}
		if ancRaw&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) != 0 ||
			mayInspectObfuscatedParamOutput(width, rm, vm, &f, meta, false) ||
			(encodedScalarShape(width, rm) && isPureBase64Mask(rm)) ||
			(hasNorm && isPureBase64Mask(vm)) {
			return false
		}
		if maskHas(vm, '.') && maskLetter(vm, 'e') && maskLetter(vm, 'y') && maskLetter(vm, 'j') {
			return false
		}
		if !hasNorm && width <= 64 && meta.preCleanFlags&preCleanSlashOrHTTP != 0 {
			return false
		}
		if (vm[0]|rm[0])&(1<<'.'|1<<':'|1<<'/'|1<<';') != 0 {
			if hasNorm || st.URLEncBytes != 0 || width <= 4 || (rm[0]&(1<<':'|1<<';')) != 0 {
				return false
			}
			if maskHas(rm, '.') && (st.Freq['.'] >= 2 || st.RawTrim.LastByte == '.') {
				return false
			}
			if outHasUploadFilename(out, ragel.TrackRaw, rm) {
				return false
			}
			if maskHas(rm, '/') && outHasResourcePath(out, ragel.TrackRaw, rm, meta.keyFacts.has(usePassive)) {
				return false
			}
		}
		return true
	case LocHeader:
		if hasNorm {
			return false
		}
		if f.name == "user-agent" {
			return meta.preCleanFlags&preCleanHeaderUserAgent != 0
		}
		if isSecCHUAHeaderName(f.name) && meta.preCleanFlags&preCleanHeaderClientHint != 0 {
			return true
		}
		if f.name == "accept" && meta.preCleanFlags&preCleanHeaderAccept != 0 {
			return true
		}
		if f.name == "accept-language" && meta.preCleanFlags&preCleanHeaderAcceptLang != 0 {
			return true
		}
		if (f.name == "referer" || f.name == "origin") && w.isPublicHTTPOutput(index, out, ragel.TrackRaw, st, acts, false, false) {
			return true
		}
		if isStrictCleanStandardHeaderMeta(meta.preCleanFlags) {
			return true
		}
		const hdrSyntax0 = 1<<' ' | 1<<'\t' | 1<<'<' | 1<<'>' | 1<<'(' | 1<<'=' | 1<<':' | 1<<'+' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'\n' | 1<<'*' | 1<<'%' | 1<<'$' | 1<<'\'' | 1<<'"' | 1<<8 | 1<<'\f' | 1<<'\v' | 1<<'.' | 1<<'/'
		const hdrSyntax1 = 1<<('|'&63) | 1<<(0x60&63) | 1<<('{'&63) | 1<<('['&63) | 1<<('@'&63) | 1<<('\\'&63) | 1<<('~'&63)
		if (rm[0]&hdrSyntax0) != 0 || (rm[1]&hdrSyntax1) != 0 {
			return false
		}
		return ancRaw&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 && !encodedScalarShape(width, rm)
	case LocCookie:
		if meta.component != httpValueOnly {
			return false
		}
		rawEncOK := ancRaw&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
			(!encodedScalarShape(width, rm) || (!meta.truncated && meta.cookieHead.transferExcluded(width, rm)))
		if !rawEncOK {
			return false
		}
		if !hasNorm {
			if isPureCleanCookiePipeMask(rm) || meta.dollarCookieMeta(width, rm) ||
				simpleCookieOutput(out, ragel.TrackRaw, width, rm) || meta.cookieWireTokenMeta(width, rm, false) {
				return true
			}
			return false
		}
		return isPureCleanCookiePipeMask(vm)
	}
	return false
}

func canSkipZeroSignalIslandOutput(w *HTTPRegionWorkspace, index int, out ragel.RegionOutput, width int, f httpParamRef, meta *httpFieldMeta, st *ragel.StreamStats, zeroEff, morphClean bool) bool {
	c := &w.context
	if (f.loc != LocQuery && f.loc != LocBody) || c.securityReport.active || c.telemetry.active ||
		meta.literal || !st.ValidUTF8 {
		return true
	}
	if w.forceAllLamps || !zeroEff || !morphClean || w.budget.fold.original != nil || c.settings.observe(index) {
		return false
	}
	if meta.textPair || meta.fileContent || c.xml || meta.residual || meta.invalidEscapes != 0 {
		return false
	}
	q := islandRequests(meta, st, width)
	if q&islandRequired != 0 {
		return false
	}
	if q&islandTransfer != 0 {
		if candidate, ok := ragel.ReadPrintable(out.Facts(), ragel.RawView); !ok || candidate.Candidate {
			return false
		}
	}
	if q&(islandCommand|islandQualified) != 0 {
		h := w.islandHeadOutput(index, ragel.TrackRaw, out)
		if q&islandCommand != 0 && h&headCmd != 0 || q&islandQualified != 0 && h&headQualified != 0 {
			return false
		}
	}
	return true
}

func (w *HTTPRegionWorkspace) readBehaviorExecOutput(index int, out ragel.RegionOutput, needOperations bool) behaviorExec {
	return behaviorExec(w.fieldEffectsOutput(index, out).Execution(needOperations))
}

func (x behaviorExec) quiet(hasNorm bool) bool {
	if hasNorm {
		return x != 0 && x&execBoth == 0
	}
	return x != 0 && x&execRaw == 0
}

func (x behaviorExec) selected(hasNorm bool) behaviorExec {
	if hasNorm {
		return x &^ execRawHTTP
	}
	return x &^ (execDecodedHTTP | execDecodedOperation)
}

func (w *HTTPRegionWorkspace) skipBehaviorObfuscationOutput(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, meta *httpFieldMeta, hasNorm bool) bool {
	if hasNorm && f.loc == LocCookie && cookiePlusOnlyOutput(out.Width(), st, outAnchorBits(acts, ragel.TrackRaw)) {
		hasNorm = false
	}
	return w.cachedCanSkipObfuscationOutput(index, out, st, acts, hasNorm, f, meta)
}

func cookiePlusOnlyOutput(width int, st *ragel.StreamStats, ancRaw uint64) bool {
	return st.URLEncBytes == 0 && st.QueryPlusDecoded && st.Backslashes == 0 &&
		st.HexUniEsc == 0 && st.HTMLEntCount == 0 && st.CommentHits == 0 && st.EvasionUnicodeHits == 0 &&
		st.NormLen == width && ancRaw&ancPlusA == 0
}

func (w *HTTPRegionWorkspace) computeCandidateBehaviorMaskOutput(
	index int,
	out ragel.RegionOutput,
	f httpParamRef,
	meta *httpFieldMeta,
	st *ragel.StreamStats,
	acts ragel.ActionFacts,
	v *PVec2x,
	zeroEff, morphClean bool,
) uint32 {
	_ = v
	width := out.Width()
	var mask uint32

	screenOnly := w.context.screen && !w.context.securityReport.active && !w.context.telemetry.active
	if screenOnly {
		if st.BytesTotal >= 16 && st.NullBytes == 0 &&
			(st.URLEncBytes != 0 || st.Backslashes != 0 || (!zeroEff && acts.Register(ragel.TrackRaw, w.engine.regs.activeMarkup) != 0)) {
			mask |= candMarkupRegion
		}
		if !st.HasFences {
			if meta.filename || f.loc == LocPath {
				mask |= candLocationProof
			} else if f.loc == LocQuery || f.loc == LocBody {
				mask0 := st.RawByteMask[0] | st.NormByteMask[0]
				if st.BytesTotal >= 14 && !meta.literal &&
					(mask0&(1<<'\n') != 0 || meta.container == httpJSON && (st.Backslashes != 0 || maskHas(&st.RawByteMask, '\\'))) {
					mask |= candRequestRecord
				}
				mask1 := st.RawByteMask[1] | st.NormByteMask[1]
				cgRaw, cgRawOK := outColdGateBits(out, ragel.TrackRaw)
				var cgDec uint64
				if st.HasDecoded {
					cgDec, _ = outColdGateBits(out, ragel.TrackDecoded)
				}
				if mask0&(1<<'('|1<<')') != 0 ||
					(mask0&(1<<'$'|1<<':') == 1<<'$'|1<<':' && mask1&(1<<('{'-64)) != 0) ||
					maskHas(&st.RawByteMask, 0xef) || maskHas(&st.NormByteMask, 0xef) ||
					(meta.container == httpJSON && maskHas(&st.RawByteMask, '\\')) ||
					!cgRawOK || (cgRaw|cgDec)&(1<<cgBitFilterScalar) != 0 {
					mask |= candQuerySyntax
				}
				requested := w.postCache.destinationRequested
				if w.postCache.index != index || !w.postCache.destinationChecked {
					requested = mayCaptureDestination(meta, width, st, acts)
				}
				if requested {
					mask |= candDestination
				}
			}
		}
	}

	witnessMorphOnly := w.embed.witness.ready && w.embed.witness.morphologyOnly
	fullInspect := !witnessMorphOnly || meta.argument != 0 || meta.filename ||
		(!zeroEff && (acts.Register(ragel.TrackRaw, w.engine.regs.attributeEnd) != 0 ||
			(st.HasDecoded && acts.Register(ragel.TrackDecoded, w.engine.regs.attributeEnd) != 0))) ||
		meta.binding(f.name).affectsValue()
	if fullInspect {
		mask |= candFullInspect
	} else {
		if st.BytesTotal >= 16 && (f.loc == LocQuery || f.loc == LocBody) &&
			meta.component == httpValueOnly && !meta.identifier &&
			(f.name == "prompt" || f.name == "user_prompt" || f.name == "user_message" ||
				((f.name == "content" || f.name == "text") && meta.inputRole == userInput && w.context.jsonBody && !w.budget.ambiguousPrompt)) {
			mask |= candDirective
		}
	}

	obfuscation := !fullInspect && screenOnly && !st.HasFences
	island := f.loc == LocQuery || f.loc == LocBody
	var exec behaviorExec
	if zeroEff {
		exec = execZeroEffects
	} else if obfuscation || island && morphClean {
		exec = w.readBehaviorExecOutput(index, out, true)
	}
	noExecFlags := exec.quiet(st.HasDecoded)
	if obfuscation && (!noExecFlags || !w.skipBehaviorObfuscationOutput(index, out, st, acts, f, meta, st.HasDecoded && st.NormLen > 0 && !meta.truncated)) {
		mask |= candObfuscation
	}
	if island && !w.cachedCanSkipZeroSignalIslandOutput(index, out, width, f, meta, st, noExecFlags, morphClean) {
		mask |= candIsland
	}
	if mask&(candFullInspect|candObfuscation) != 0 {
		mask |= uint32(exec) << behaviorExecShift
	}
	return mask
}

func (w *HTTPRegionWorkspace) captureBehaviorMasked(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, v *PVec2x, labels bool, candMask uint32) {
	if pre := candMask & candScreenPreMask; pre != 0 {
		m, f := &w.views.fields[index], w.frame.batch.slots[index]
		for pre != 0 {
			bit := uint32(1) << bits.TrailingZeros32(pre)
			pre &^= bit
			switch bit {
			case candMarkupRegion:
				w.captureMarkupRegion(index, out, st, acts)
			case candLocationProof:
				w.captureLocationProof(index, f, m, out, st, acts)
			case candRequestRecord:
				w.captureRequestRecord(index, f, m, out, st, acts)
			case candQuerySyntax:
				if w.captureQuerySyntax(index, f, m, out, st, acts) {
					return
				}
			case candDestination:
				w.captureDestination(index, f, m, out, st, acts)
			}
		}
		if w.context.evidenceTier >= 4 && !w.values.shadowing {
			return
		}
	}
	if (candMask&(candFullInspect|candObfuscation)) != 0 && !labels && w.context.evidence.Kind == 0 &&
		w.isPostDestVerifiedCleanPublicHTTPURLOutput(index, w.frame.batch.slots[index], &w.views.fields[index], out, st, acts, v) {
		if w.postCache.index != index {
			w.resetPostC99Cache(index)
		}
		w.postCache.postDestCleanURL = true
		return
	}
	if (candMask & candFullInspect) != 0 {
		w.inspectFieldBehavior(index, out, st, acts, v, labels, behaviorExec(candMask>>behaviorExecShift))
		return
	}
	if (candMask & candDirective) != 0 {
		w.captureDirective(index, w.frame.batch.slots[index], &w.views.fields[index], out, st)
	}
	if (candMask & candObfuscation) != 0 {
		w.captureObfuscation(index, out, st, acts, v, true, behaviorExec(candMask>>behaviorExecShift))
	}
}
