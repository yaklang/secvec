//go:build minirehs_regions

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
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

func (w *HTTPRegionWorkspace) canSkipZeroSignalObfuscation(index int, sc *ragel.Scratch, raw []byte, f httpParamRef, meta *httpFieldMeta, st *ragel.StreamStats, zeroEff bool) bool {
	if !zeroEff || len(raw) < 1 || len(raw) > 4096 {
		return false
	}
	allowURLSchemeSlashes := f.loc == LocHeader && (f.name == "referer" || f.name == "origin") &&
		!st.HasDecoded && len(raw) >= 11 && (raw[0]|0x20) == 'h'
	if st.Backslashes != 0 || st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		(st.CommentHits != 0 && !allowURLSchemeSlashes) || st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 ||
		st.BytesTotal != len(raw) {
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
	} else if len(raw) < 5 {
		if len(raw) >= 3 && (raw[0] >= 'A' && raw[0] <= 'Z' || (rm[0]&(1<<'.'|1<<':'|1<<'/'|1<<';'|1<<'%')) != 0) {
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
	switch f.loc {
	case LocQuery, LocBody:
		if meta.component != httpValueOnly || (meta.container == httpJSON && maskHas(rm, '\\')) ||
			(maskHas(vm, ':') && meta.hasNameUse(f.name, useRoute|useTarget)) {
			return false
		}
		if (vm[0]&nonCleanCookiePipeMask0) != 0 || (vm[1]&(nonCleanCookiePipeMask1|(1<<('|'-64))|(1<<('~'-64)))) != 0 ||
			(maskHas(vm, ' ') && ((hasNorm && st.NormTrim.FirstByte >= '0' && st.NormTrim.FirstByte <= '9') || (!hasNorm && st.RawTrim.FirstByte >= '0' && st.RawTrim.FirstByte <= '9'))) {
			return false
		}
		if hasMagicB64OrSerLead(raw) || hasCaseSensitiveB64Magic(raw) ||
			mayInspectObfuscatedParam(raw, rm, vm, &f, meta, false) ||
			(mayBeEncodedScalarMask(raw, rm) && w.fieldViews(meta).encodedMasked(raw, rm).family != "") ||
			(hasNorm && isPureBase64Mask(vm)) {
			return false
		}
		if maskHas(vm, '.') && maskLetter(vm, 'e') && maskLetter(vm, 'y') && maskLetter(vm, 'j') {
			return false
		}
		if !hasNorm && len(raw) <= 64 && (raw[0] == '/' || sliceHasPrefixASCII(raw, "http/")) {
			return false
		}
		if (vm[0]|rm[0])&(1<<'.'|1<<':'|1<<'/'|1<<';') != 0 {
			if hasNorm || st.URLEncBytes != 0 || len(raw) <= 4 || (rm[0]&(1<<':'|1<<';')) != 0 {
				return false
			}
			if uploadFilenameMasked(raw, false, rm).family != "" {
				return false
			}
			if maskHas(rm, '/') && fieldResourcePathProofMasked(raw, f.name, rm).family != "" {
				return false
			}
		}
		return true
	case LocHeader:
		if hasNorm {
			return false
		}
		if f.name == "user-agent" {
			return meta.userAgent(raw)
		}
		if isSecCHUAHeaderName(f.name) && meta.clientHint(raw, false) {
			return true
		}
		if (f.name == "accept" || f.name == "accept-language") && meta.acceptsNegotiation(f.name, raw, rm, nil) {
			return true
		}
		if (f.name == "referer" || f.name == "origin") && w.fieldViews(meta).reference(false).publicHTTP(raw, rm, urlLiteral) {
			return true
		}
		if isStrictCleanStandardHeader(f.name, raw, rm) {
			return true
		}
		const hdrSyntax0 = 1<<' ' | 1<<'\t' | 1<<'<' | 1<<'>' | 1<<'(' | 1<<'=' | 1<<':' | 1<<'+' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'\n' | 1<<'*' | 1<<'%' | 1<<'$' | 1<<'\'' | 1<<'"' | 1<<8 | 1<<'\f' | 1<<'\v' | 1<<'.' | 1<<'/'
		const hdrSyntax1 = 1<<('|'&63) | 1<<(0x60&63) | 1<<('{'&63) | 1<<('['&63) | 1<<('@'&63) | 1<<('\\'&63) | 1<<('~'&63)
		if (rm[0]&hdrSyntax0) != 0 || (rm[1]&hdrSyntax1) != 0 {
			return false
		}
		return !hasMagicB64OrSerLead(raw) && (!mayBeEncodedScalarMask(raw, rm) || w.fieldViews(meta).encodedMasked(raw, rm).family == "")
	case LocCookie:
		if meta.component != httpValueOnly {
			return false
		}
		rawEncOK := !hasMagicB64OrSerLead(raw) && (!mayBeEncodedScalarMask(raw, rm) || w.fieldViews(meta).encodedMasked(raw, rm).family == "")
		if !rawEncOK {
			return false
		}
		if !hasNorm {
			if isPureCleanCookiePipeMask(rm) || meta.dollarCookie(raw, rm) ||
				w.simpleCookie(index, sc, raw, rm, false) || meta.cookieToken(raw, rm, false, false) {
				return true
			}
			return false
		}
		return isPureCleanCookiePipeMask(vm)
	}
	return false
}

func canSkipZeroSignalIsland(w *HTTPRegionWorkspace, index int, raw []byte, f httpParamRef, meta *httpFieldMeta, st *ragel.StreamStats, zeroEff, morphClean bool) bool {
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
	if st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		st.Backslashes != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 ||
		st.EvasionUnicodeHits != 0 || st.CommentHits != 0 || st.HasFences ||
		st.RawMaxBracketNest >= morpheme.MaxExprStackDepth || st.BytesTotal != len(raw) {
		return false
	}
	singleURL := st.HasDecoded || st.URLEncBytes != 0
	if singleURL {
		if !st.SingleLayerURL || !st.NormValidUTF8 || meta.layers > 1 ||
			st.BytesTotal-st.NormLen != 2*(st.URLEncBytes/3) ||
			maskHas(&st.NormByteMask, '%') ||
			(st.NormByteMask[2]|st.NormByteMask[3]) != 0 {
			return false
		}
	}
	const forbidden0Base = 1<<';' | 1<<'>' | 1<<'<' | 1<<'=' | 1<<'\'' | 1<<'"' | 1<<'(' | 1<<')' |
		1<<'$' | 1<<'#' | 1<<'&' | 1<<'*' | 1<<'?' | 1<<'\r' | 1<<'\n' |
		((uint64(1)<<32 - 1) &^ (1 << '\t'))
	const forbidden1 = 1<<('\\'-64) | 1<<('|'-64) | 1<<('`'-64) | 1<<('{'-64) | 1<<('}'-64) |
		1<<('['-64) | 1<<(']'-64)
	m0 := st.RawByteMask[0] | st.NormByteMask[0]
	m1 := st.RawByteMask[1] | st.NormByteMask[1]
	forbidden0 := uint64(forbidden0Base)
	if !singleURL {
		forbidden0 |= 1 << '%'
	}
	if (m0&forbidden0) != 0 || (m1&forbidden1) != 0 || (st.RawByteMask[2]|st.RawByteMask[3]) != 0 {
		return false
	}
	if transferShape(st) {
		if singleURL || !st.ValidUTF8 || st.HighBytes != 0 || st.Backslashes != 0 ||
			st.RawByteMask[0]&(1<<'%'|1<<'+') != 0 ||
			morpheme.MayHaveTextTransferASCII(raw) {
			return false
		}
	}
	if (m0&(1<<'.')) != 0 && (mappingTrack(st.RawTrim, st.RawByteMask, false) || (singleURL && mappingTrack(st.NormTrim, st.NormByteMask, false))) {
		return false
	}
	totalSpaces := st.Spaces + st.NormSpaces
	if totalSpaces > 0 && ((st.RawTrim.FirstByte >= '0' && st.RawTrim.FirstByte <= '9') ||
		(singleURL && st.NormTrim.FirstByte >= '0' && st.NormTrim.FirstByte <= '9')) {
		return false
	}
	if totalSpaces > 0 && (m0&(1<<'/')) != 0 {
		if singleURL || (cmdSlashTrack(st.RawTrim, st.RawByteMask) && w.islandHead(index, st, raw, false)&headCmd != 0) {
			return false
		}
	}
	if (m0&(1<<'.')) != 0 && (totalSpaces > 0 || (m0&(1<<'+'|1<<'\t')) != 0) &&
		(m0&(1<<',')) == 0 {
		if singleURL || (qualifiedTrack(st.RawTrim, m0) && w.islandHead(index, st, raw, false)&headQualified != 0) {
			return false
		}
	}
	return true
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
	execZeroEffects behaviorExec = 1 << iota
	execChecked
	execHeader
	execNative
	execProgram
	execRawHTTP
	execDecodedHTTP
	execRawOperation
	execDecodedOperation

	execGlobal = execHeader | execNative | execProgram
	execHTTP   = execRawHTTP | execDecodedHTTP
	execRaw    = execGlobal | execRawHTTP | execRawOperation
	execBoth   = execRaw | execDecodedHTTP | execDecodedOperation
)

// Read each signal at most once. An operation on the raw track vetoes
// both launch checks; only the selected track supplies HTTP execution
// in captureObfuscation. A zero value means demand was deferred.
func (w *HTTPRegionWorkspace) readBehaviorExec(index int, sc *ragel.Scratch, needOperations bool) behaviorExec {
	x := execChecked
	e := w.engine
	f := &e.flags
	decoded := sc.Stats.HasDecoded
	// Only isPostC99MorphCleanCore(false) certifies the five global flags,
	// both launch registers and HTTP on the active track. A morphology
	// witness alone does not. The cache is reset on every field visit.
	proven := w.postCache.index == index && w.postCache.morphChecked && w.postCache.morphOK && sc == w.embed.sc
	if (decoded || !proven) && sc.TrackHasFlag(ragel.TrackRaw, f.httpExecutable) {
		x |= execRawHTTP
	}
	if !proven {
		if decoded && sc.TrackHasFlag(ragel.TrackDecoded, f.httpExecutable) {
			x |= execDecodedHTTP
		}
		if sc.HasFlag(f.headerTransition) {
			return x | execHeader
		}
		if sc.HasFlag(f.nativeWord) || sc.HasFlag(f.nativeBinding) {
			return x | execNative
		}
		if sc.HasFlag(f.templateRuntime) || sc.HasFlag(f.sliceProgram) {
			return x | execProgram
		}
	}
	if !needOperations || (x&execRawHTTP != 0 && (!decoded || x&execDecodedHTTP != 0)) {
		return x
	}
	if (!proven && sc.TrackReg(ragel.TrackRaw, e.regs.scalarLaunch) != 0) || sc.TrackHasFlag(ragel.TrackRaw, f.interruptedClause) {
		return x | execRawOperation
	}
	if decoded && ((!proven && sc.TrackReg(ragel.TrackDecoded, e.regs.scalarLaunch) != 0) || sc.TrackHasFlag(ragel.TrackDecoded, f.interruptedClause)) {
		x |= execDecodedOperation
	}
	return x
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

func cookiePlusOnly(st *ragel.StreamStats, raw []byte) bool {
	return st.URLEncBytes == 0 && st.QueryPlusDecoded && st.Backslashes == 0 &&
		st.HexUniEsc == 0 && st.HTMLEntCount == 0 && st.CommentHits == 0 && st.EvasionUnicodeHits == 0 &&
		st.NormLen == len(raw) && !(maskHas(&st.RawByteMask, '+') && operandStarts(raw, "+A"))
}

func (w *HTTPRegionWorkspace) skipBehaviorObfuscation(index int, sc *ragel.Scratch, raw []byte, f httpParamRef, meta *httpFieldMeta, hasNorm bool) bool {
	st := &sc.Stats
	var norm []byte
	if hasNorm {
		if f.loc == LocCookie && cookiePlusOnly(st, raw) {
			hasNorm = false
		} else {
			norm = sc.NormBytes()
		}
	}
	return w.cachedCanSkipPostC99Obfuscation(index, sc, raw, norm, hasNorm, f, meta, st)
}

func (w *HTTPRegionWorkspace) computeCandidateBehaviorMask(
	index int,
	f httpParamRef,
	meta *httpFieldMeta,
	st *ragel.StreamStats,
	v *PVec2x,
	zeroEff, morphClean bool,
) uint32 {
	_ = v
	sc := w.embed.sc
	raw := w.frame.batch.rawSlices[index]
	var mask uint32

	screenOnly := w.context.screen && !w.context.securityReport.active && !w.context.telemetry.active
	if screenOnly {
		if st.BytesTotal >= 16 && st.NullBytes == 0 &&
			(st.URLEncBytes != 0 || st.Backslashes != 0 || (!zeroEff && sc.TrackReg(ragel.TrackRaw, w.engine.regs.activeMarkup) != 0)) {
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
				if mask0&(1<<'='|1<<':'|1<<'*') != 0 || st.HighBytes != 0 {
					mask |= candQuerySyntax
				}
				requested := w.postCache.destinationRequested
				if w.postCache.index != index || !w.postCache.destinationChecked {
					requested = mayCaptureDestination(f, meta, raw, st)
				}
				if requested {
					mask |= candDestination
				}
			}
		}
	}

	witnessMorphOnly := w.embed.witness.ready && w.embed.witness.morphologyOnly
	fullInspect := !witnessMorphOnly || meta.argument != 0 || meta.filename ||
		(!zeroEff && (sc.TrackReg(ragel.TrackRaw, w.engine.regs.attributeEnd) != 0 ||
			(st.HasDecoded && sc.TrackReg(ragel.TrackDecoded, w.engine.regs.attributeEnd) != 0))) ||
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

	// Island exclusion cannot depend on execution flags when morphology
	// already requires inspection. Defer the full-inspection demand until
	// the earlier evidence, argument and serialization checks have run.
	obfuscation := !fullInspect && screenOnly && !st.HasFences
	island := f.loc == LocQuery || f.loc == LocBody
	var exec behaviorExec
	if zeroEff {
		exec = execZeroEffects
	} else if obfuscation || island && morphClean {
		exec = w.readBehaviorExec(index, sc, true)
	}
	// Admission considers every decoded track, even an empty or capped
	// one. Only the spelling proof below needs a complete nonempty view.
	noExecFlags := exec.quiet(st.HasDecoded)
	if obfuscation && (!noExecFlags || !w.skipBehaviorObfuscation(index, sc, raw, f, meta, st.HasDecoded && st.NormLen > 0 && !meta.truncated)) {
		mask |= candObfuscation
	}
	if island && !w.cachedCanSkipZeroSignalIsland(index, raw, f, meta, st, noExecFlags, morphClean) {
		mask |= candIsland
	}
	if mask&(candFullInspect|candObfuscation) != 0 {
		mask |= uint32(exec) << behaviorExecShift
	}
	return mask
}

func (w *HTTPRegionWorkspace) captureBehaviorMasked(index int, sc *ragel.Scratch, v *PVec2x, labels bool, candMask uint32) {
	if pre := candMask & candScreenPreMask; pre != 0 {
		m, f := &w.views.fields[index], w.frame.batch.slots[index]
		for pre != 0 {
			bit := uint32(1) << bits.TrailingZeros32(pre)
			pre &^= bit
			switch bit {
			case candMarkupRegion:
				w.captureMarkupRegion(index, sc)
			case candLocationProof:
				w.captureLocationProof(index, f, m, sc)
			case candRequestRecord:
				w.captureRequestRecord(index, f, m, sc)
			case candQuerySyntax:
				if w.captureQuerySyntax(index, f, m, sc) {
					return
				}
			case candDestination:
				w.captureDestination(index, f, m, sc)
			}
		}
		if w.context.evidenceTier >= 4 && !w.values.shadowing {
			return
		}
	}
	if (candMask&(candFullInspect|candObfuscation)) != 0 && !labels && w.context.evidence.Kind == 0 &&
		w.isPostDestVerifiedCleanPublicHTTPURL(index, w.frame.batch.slots[index], &w.views.fields[index], sc, v) {
		if w.postCache.index != index {
			w.resetPostC99Cache(index)
		}
		w.postCache.postDestCleanURL = true
		return
	}
	if (candMask & candFullInspect) != 0 {
		w.inspectFieldBehavior(index, sc, v, labels, behaviorExec(candMask>>behaviorExecShift))
		return
	}
	if (candMask & candDirective) != 0 {
		w.captureDirective(index, w.frame.batch.slots[index], &w.views.fields[index], sc)
	}
	if (candMask & candObfuscation) != 0 {
		w.captureObfuscation(index, sc, v, true, behaviorExec(candMask>>behaviorExecShift))
	}
}
