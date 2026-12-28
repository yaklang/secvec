//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// A request for a transfer, command or identifier proof is distinct
// from both a mandatory reduction and a proven empty island.
type islandDemandSet uint16

const (
	islandRequired islandDemandSet = 1 << iota
	islandTransfer
	islandCommand
	islandQualified
)

func islandRequests(meta *httpFieldMeta, st *ragel.StreamStats, width int) (q islandDemandSet) {
	if st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		st.Backslashes != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 ||
		st.EvasionUnicodeHits != 0 || st.CommentHits != 0 || st.HasFences ||
		st.RawMaxBracketNest >= morpheme.MaxExprStackDepth || st.BytesTotal != width {
		return islandRequired
	}
	singleURL := st.HasDecoded || st.URLEncBytes != 0
	if singleURL {
		if !st.SingleLayerURL || !st.NormValidUTF8 || meta.layers > 1 ||
			st.BytesTotal-st.NormLen != 2*(st.URLEncBytes/3) ||
			maskHas(&st.NormByteMask, '%') ||
			(st.NormByteMask[2]|st.NormByteMask[3]) != 0 {
			return islandRequired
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
		return islandRequired
	}
	if transferShape(st) {
		if singleURL || !st.ValidUTF8 || st.HighBytes != 0 || st.Backslashes != 0 ||
			st.RawByteMask[0]&(1<<'%'|1<<'+') != 0 {
			return islandRequired
		}
		q |= islandTransfer
	}
	if (m0&(1<<'.')) != 0 && (mappingTrack(st.RawTrim, st.RawByteMask, false) || (singleURL && mappingTrack(st.NormTrim, st.NormByteMask, false))) {
		return islandRequired
	}
	totalSpaces := st.Spaces + st.NormSpaces
	if totalSpaces > 0 && ((st.RawTrim.FirstByte >= '0' && st.RawTrim.FirstByte <= '9') ||
		(singleURL && st.NormTrim.FirstByte >= '0' && st.NormTrim.FirstByte <= '9')) {
		return islandRequired
	}
	if totalSpaces > 0 && (m0&(1<<'/')) != 0 {
		if singleURL {
			return islandRequired
		}
		if cmdSlashTrack(st.RawTrim, st.RawByteMask) {
			q |= islandCommand
		}
	}
	if (m0&(1<<'.')) != 0 && (totalSpaces > 0 || (m0&(1<<'+'|1<<'\t')) != 0) &&
		(m0&(1<<',')) == 0 {
		if singleURL {
			return islandRequired
		}
		if qualifiedTrack(st.RawTrim, m0) {
			q |= islandQualified
		}
	}
	return q
}

// Used by both the demand compiler and unsettled positional witnesses.
// Structural validity alone never discharges an encoding obligation.
func spellingPrerequisites(meta *httpFieldMeta, st *ragel.StreamStats, width int, isCookiePair, isAcceptStar bool) bool {
	cleanUTF8 := (st.HighBytes == 0 && st.NormHighBytes == 0) ||
		(st.ValidUTF8 && (!st.HasDecoded || st.NormValidUTF8) && st.EvasionUnicodeHits == 0 && st.LatinFoldHits == 0 &&
			!maskHas(&st.RawByteMask, 0xc2) && !maskHas(&st.RawByteMask, 0xe2) && !maskHas(&st.RawByteMask, 0xef) &&
			!maskHas(&st.NormByteMask, 0xc2) && !maskHas(&st.NormByteMask, 0xe2) && !maskHas(&st.NormByteMask, 0xef))
	if (meta.component != httpValueOnly && !isCookiePair) || meta.filename || meta.fileContent ||
		meta.truncated || meta.broken || meta.conflict || meta.invalidEscapes != 0 ||
		width == 0 || st.BytesTotal != width ||
		st.NullBytes != 0 || !cleanUTF8 ||
		(st.CommentHits != 0 && !isAcceptStar) || st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 {
		return false
	}
	return true
}

func unstructuredSpelling(width int, rm, vm *[4]uint64) bool {
	const syntax0 = 1<<' ' | 1<<'\t' | 1<<'<' | 1<<'>' | 1<<'(' | 1<<'=' | 1<<':' | 1<<'+' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'\n' | 1<<'*' | 1<<'%' | 1<<'$' | 1<<'\'' | 1<<'"' | 1<<8 | 1<<'\f' | 1<<'\v'
	const syntax1 = 1<<('|'&63) | 1<<(0x60&63) | 1<<('{'&63) | 1<<('['&63) | 1<<('@'&63)
	return width <= 4096 && (rm[0]|vm[0])&syntax0 == 0 && (rm[1]|vm[1])&syntax1 == 0 &&
		!maskHas(rm, '\\') && !maskHas(vm, '\\')
}

func singleLayerCookie(n, layers int, st *ragel.StreamStats, literals ragel.LiteralProjection) bool {
	if st.Backslashes != 0 || maskHas(&st.NormByteMask, '%') || st.BytesTotal != n {
		return false
	}
	if (st.SingleLayerURL || plainURLWidth(n, st)) && layers <= 1 &&
		st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3) {
		return true
	}
	pcts := int(st.Freq['%'])
	return st.QueryPlusDecoded && st.NestedLayers <= 2 && layers <= 2 &&
		pcts > 0 && st.URLEncBytes == 3*pcts && st.BytesTotal-st.NormLen == 2*pcts &&
		simpleEscapeSpelling(literals)
}

// A pending encoding or file question cannot be satisfied by a clean
// token alphabet. Use only complete facts from this one spelling.
func plainRoleSpelling(loc ParamLocation, m *httpFieldMeta, st *ragel.StreamStats, raw ragel.LiteralProjection) bool {
	n := st.BytesTotal
	if !spellingPrerequisites(m, st, n, false, false) {
		return false
	}
	rm, vm := &st.RawByteMask, &st.RawByteMask
	derived := st.HasDecoded && st.NormLen > 0
	width := n
	if derived {
		if loc == LocCookie && st.QueryPlusDecoded && st.URLEncBytes == 0 {
			return false
		}
		vm = &st.NormByteMask
		width = st.NormLen
	}
	// Transport prefixes require a separate witness.
	if maskHas(rm, '+') && st.RawTrim.LeadWS == 0 && st.RawTrim.FirstByte == '+' ||
		maskHas(rm, '%') && st.RawTrim.LeadWS == 0 && st.RawTrim.FirstByte == '%' ||
		width != n && maskHas(vm, '+') && st.NormTrim.LeadWS == 0 && st.NormTrim.FirstByte == '+' {
		return false
	}
	if encodedScalarShape(n, rm) && (loc != LocCookie || !m.noEncodedProof && !m.cookieHead.transferExcluded(n, rm)) ||
		width != n && encodedScalarShape(width, vm) {
		return false
	}
	if unstructuredSpelling(n, rm, vm) &&
		!(st.URLEncBytes != 0 && (loc == LocQuery || m.container == httpForm)) &&
		(rm[0]|vm[0])&(1<<'/') == 0 && (rm[1]|vm[1])&(1<<('~'&63)) == 0 &&
		(n < 3 || n > 4) {
		if (rm[0]|vm[0])&(1<<'.') == 0 || loc == LocCookie && !derived && st.URLEncBytes == 0 && n > 4 && m.cookieContext().excludesFilename(st) {
			return true
		}
	}
	if loc != LocCookie || width < 2 {
		return false
	}
	if width < 5 {
		return isPureCleanCookiePipeMask(vm)
	}
	if !derived {
		return isPureCleanCookiePipeMask(rm) || m.wireForm&formChecked != 0 && cookieTokenAlphabet(n, rm) && cookieTokenShape(n, rm, m.wireForm, true)
	}
	return singleLayerCookie(n, int(m.layers), st, raw) &&
		(isPureCleanCookiePipeMask(vm) || decodedCookieToken(width, vm, m.normCookieForm))
}

type rankScreen struct {
	loc                                 ParamLocation
	watchIsland, explain, morphOnly     bool
	directivePrompt                     bool
	fx                                  fielddecision.Effects
	plan                                rankPlan
}

func (s rankScreen) ready(out ragel.RegionOutput, st *ragel.StreamStats, m *httpFieldMeta, v *PVec2x, risk float32) bool {
	if s.directivePrompt || m.component != httpValueOnly || m.nameBinding == 0 || m.nameBinding.affectsValue() || m.filename || m.fileContent ||
		(s.loc != LocCookie && s.loc != LocQuery && s.loc != LocBody) || m.argument != 0 {
		return false
	}
	a := out.Actions()
	if !s.fx.Zero && (a.Register(ragel.TrackRaw, s.plan.regs.attributeEnd) != 0 ||
		st.HasDecoded && a.Register(ragel.TrackDecoded, s.plan.regs.attributeEnd) != 0) {
		return false
	}
	n := st.BytesTotal
	if st.HasDecoded && st.NormLen == 0 {
		return false
	}
	if n >= 16 && st.NullBytes == 0 && (a.Register(ragel.TrackRaw, s.plan.regs.activeMarkup) != 0 ||
		(s.loc == LocQuery || m.container == httpForm) && st.URLEncBytes != 0 || m.container == httpJSON && st.Backslashes != 0 ||
		s.morphOnly && s.loc == LocCookie && (st.URLEncBytes != 0 || st.Backslashes != 0)) {
		return false
	}
	// Preserve the independent role observers. A risk coordinate does
	// not control the activation of the syntax or argument reducers.
	if s.loc != LocCookie {
		if risk != 0 || v[DimPrimSSRFNetScheme] != 0 || v[Dim2xFormatProtoAnomaly] != 0 || v[DimPrimSensitivePath] != 0 || v[Dim2xSubCRLFHeaderSplit] != 0 ||
			n >= 16 && m.nameUses&useDirective != 0 {
			return false
		}
		silent := !m.textPair && !m.residual && isL0PhysicallySilent(st, v, s.watchIsland, s.explain)
		if !m.literal && st.ValidUTF8 && !silent && (s.morphOnly && !s.fx.Zero || s.watchIsland || m.textPair || m.residual ||
			!behaviorExec(s.fx.Execution(true)).quiet(st.HasDecoded) || islandRequests(m, st, out.Width()) != 0) {
			return false
		}
		if !st.HasFences {
			mask0 := st.RawByteMask[0] | st.NormByteMask[0]
			if mask0&(1<<'='|1<<':'|1<<'*'|1<<'\n') != 0 || mayCaptureDestination(m, out.Width(), st, a) ||
				st.RawByteMask[0]&(1<<'%') != 0 || st.HighBytes != 0 || st.Backslashes != 0 ||
				(st.NormByteMask[1]|st.RawByteMask[1])&(1<<('\\'&63)) != 0 {
				return false
			}
		}
	}
	if !st.HasFences && (!behaviorExec(s.fx.Execution(true)).quiet(st.HasDecoded) ||
		!plainRoleSpelling(s.loc, m, st, out.Literals(ragel.TrackRaw))) {
		return false
	}
	in := behaviorTrack{flags: s.plan.flags, regs: s.plan.regs, ids: s.plan.ids, stats: st, coords: out.Coordinates(), loc: s.loc,
		// The extracted-leaf grammar strictly includes the opaque-body
		// relations. Use it only for negative proofs here.
		extracted: s.loc == LocBody, angle: st.RawTrim.LeadWS == 0 && st.RawTrim.FirstByte == '<'}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		if s.fx.Zero && a.Register(tr, s.plan.regs.attributeEnd) == 0 {
			continue
		}
		in.lane = trackRelations{a, tr, n}
		in.mask = &st.RawByteMask
		if tr == ragel.TrackDecoded {
			in.lane.width = st.NormLen
			in.mask = &st.NormByteMask
		}
		if maskHas(in.mask, ':') && a.Chain(tr, s.plan.ids.xssPseudoProto).Unfenced != 0 {
			return false
		}
		if kind, q := in.decide(m, v, relationAnswers{}); q != 0 || kind != 0 {
			return false
		}
	}
	return true
}
