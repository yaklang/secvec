//go:build minirehs_regions

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/morpheme"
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

func isDirectiveFieldName(name string) bool {
	switch len(name) {
	case 4:
		return name == "text"
	case 6:
		return name == "prompt"
	case 7:
		return name == "content"
	case 11:
		return name == "user_prompt"
	case 12:
		return name == "user_message"
	}
	return false
}

func canSkipZeroSignalObfuscation(raw []byte, f httpParamRef, meta *httpFieldMeta, st *ragel.StreamStats, zeroEff bool) bool {
	if !zeroEff || len(raw) < 5 || len(raw) > 1024 {
		return false
	}
	if st.HasDecoded || st.URLEncBytes != 0 || st.Backslashes != 0 || st.NullBytes != 0 ||
		st.HighBytes != 0 || st.NormHighBytes != 0 || st.BytesTotal != len(raw) {
		return false
	}
	if meta.filename || meta.truncated || meta.broken || meta.conflict || meta.invalidEscapes != 0 || meta.literal {
		return false
	}
	rm := &st.RawByteMask
	if (rm[2] | rm[3]) != 0 {
		return false
	}
	switch f.loc {
	case LocQuery, LocBody:
		if meta.component != httpValueOnly {
			return false
		}
		if (rm[0]&nonCleanCookiePipeMask0) != 0 || (rm[1]&(nonCleanCookiePipeMask1|(1<<('|'-64))|(1<<('~'-64)))) != 0 {
			return false
		}
		c0 := raw[0] | 32
		if c0 == 'g' || c0 == 'y' || c0 == 'r' || c0 == 'b' {
			return false
		}
		if isPureBase64Mask(rm) || mayBeEncodedScalarMask(raw, rm) {
			return false
		}
		if maskHas(rm, '.') && maskLetter(rm, 'e') && maskLetter(rm, 'y') && maskLetter(rm, 'j') {
			return false
		}
		if len(raw) <= 64 && (raw[0] == '/' || sliceHasPrefixASCII(raw, "http/")) {
			return false
		}
		if rm[0]&(1<<'.'|1<<':'|1<<'/'|1<<';') != 0 {
			return false
		}
		return true
	case LocHeader:
		if f.name == "user-agent" {
			return false
		}
		const hdrSyntax0 = 1<<' ' | 1<<'\t' | 1<<'<' | 1<<'>' | 1<<'(' | 1<<'=' | 1<<':' | 1<<'+' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'\n' | 1<<'*' | 1<<'%' | 1<<'$' | 1<<'\'' | 1<<'"' | 1<<8 | 1<<'\f' | 1<<'\v' | 1<<'.' | 1<<'/'
		const hdrSyntax1 = 1<<('|'&63) | 1<<(0x60&63) | 1<<('{'&63) | 1<<('['&63) | 1<<('@'&63) | 1<<('\\'&63) | 1<<('~'&63)
		if (rm[0]&hdrSyntax0) != 0 || (rm[1]&hdrSyntax1) != 0 {
			return false
		}
		return !mayBeEncodedScalarMask(raw, rm)
	}
	return false
}

func canSkipZeroSignalIsland(w *HTTPRegionWorkspace, index int, raw []byte, f httpParamRef, meta *httpFieldMeta, st *ragel.StreamStats, zeroEff, morphClean bool) bool {
	c := &w.context
	if (f.loc != LocQuery && f.loc != LocBody) || c.securityReport.active || c.telemetry.active ||
		meta.literal || !st.ValidUTF8 {
		return true
	}
	if !zeroEff || !morphClean || w.budget.fold.original != nil || c.settings.observe(index) {
		return false
	}
	if meta.textPair || meta.fileContent || c.xml || meta.residual || meta.invalidEscapes != 0 {
		return false
	}
	if st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 || st.URLEncBytes != 0 ||
		st.HasDecoded || st.Backslashes != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 ||
		st.EvasionUnicodeHits != 0 || st.CommentHits != 0 || st.HasFences ||
		st.RawMaxBracketNest >= morpheme.MaxExprStackDepth || st.BytesTotal != len(raw) {
		return false
	}
	const forbidden0 = 1<<';' | 1<<'>' | 1<<'<' | 1<<'=' | 1<<'\'' | 1<<'"' | 1<<'(' | 1<<')' |
		1<<'$' | 1<<'#' | 1<<'&' | 1<<'*' | 1<<'?' | 1<<'%' | 1<<'\r' | 1<<'\n' |
		((uint64(1)<<32 - 1) &^ (1 << '\t'))
	const forbidden1 = 1<<('\\'-64) | 1<<('|'-64) | 1<<('`'-64) | 1<<('{'-64) | 1<<('}'-64) |
		1<<('['-64) | 1<<(']'-64)
	m0, m1 := st.RawByteMask[0], st.RawByteMask[1]
	if (m0&forbidden0) != 0 || (m1&forbidden1) != 0 || (st.RawByteMask[2]|st.RawByteMask[3]) != 0 {
		return false
	}
	if transferShape(st) {
		return false
	}
	if (m0&(1<<'.')) != 0 && mappingTrack(st.RawTrim, st.RawByteMask, false) {
		return false
	}
	if st.Spaces > 0 && (m0&(1<<'/')) != 0 && cmdSlashTrack(st.RawTrim, st.RawByteMask) && fastHasGateCmdHead(raw) {
		return false
	}
	if (m0&(1<<'.')) != 0 && (st.Spaces > 0 || (m0&(1<<'+'|1<<'\t')) != 0) &&
		(m0&(1<<',')) == 0 && qualifiedTrack(st.RawTrim, m0) && fastHasGateQualifiedHead(raw) {
		return false
	}
	return true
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
				const qSyntax = 1<<'(' | 1<<')' | 1<<'='
				if st.HighBytes != 0 ||
					mask0&(1<<'$'|1<<':') == (1<<'$'|1<<':') ||
					(st.Backslashes != 0 && mask0&(1<<'*'|1<<'=') != 0) ||
					mask0&((1<<')')|(1<<'*')|(1<<'=')) == ((1<<')')|(1<<'*')|(1<<'=')) ||
					mask0&qSyntax == qSyntax {
					mask |= candQuerySyntax
				}
				if mayCaptureDestination(f, meta, raw, st) {
					mask |= candDestination
				}
			}
		}
	}

	fullInspect := !morphClean || meta.argument != 0 || meta.filename ||
		(!zeroEff && (sc.TrackReg(ragel.TrackRaw, w.engine.regs.attributeEnd) != 0 ||
			(st.HasDecoded && sc.TrackReg(ragel.TrackDecoded, w.engine.regs.attributeEnd) != 0))) ||
		classicalKeyMayChangeView(f.name)
	if fullInspect {
		mask |= candFullInspect
	} else {
		if st.BytesTotal >= 16 && (f.loc == LocQuery || f.loc == LocBody) &&
			meta.component == httpValueOnly && !meta.identifier && isDirectiveFieldName(f.name) {
			mask |= candDirective
		}
		if screenOnly && !st.HasFences && !canSkipZeroSignalObfuscation(raw, f, meta, st, zeroEff) {
			mask |= candObfuscation
		}
	}

	if (f.loc == LocQuery || f.loc == LocBody) && !canSkipZeroSignalIsland(w, index, raw, f, meta, st, zeroEff, morphClean) {
		mask |= candIsland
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
	}
	if (candMask & candFullInspect) != 0 {
		w.inspectFieldBehavior(index, sc, v, labels)
		return
	}
	if (candMask & candDirective) != 0 {
		w.captureDirective(index, w.frame.batch.slots[index], &w.views.fields[index], sc)
	}
	if (candMask & candObfuscation) != 0 {
		w.captureObfuscation(index, sc, v, true)
	}
}
