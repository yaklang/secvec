//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// O(1) C99 SubEOFGuard byte mask for structCold: strictly rare structural
// punctuation, controls, and non-ASCII bytes (matching scalarRareM0/M1 sparsity).
// Excludes '{', '}', '[', ']', '|', and all ordinary HTTP characters so clean
// JSON bodies, pipe cookies, headers, paths, and query values never wake Go.
const (
	structColdRareM0 = (1 << 0) | (1 << '\b') | (1 << '\n') | (1 << '\v') | (1 << '\f') | (1 << '\r') |
		(1 << '!') | (1 << '#') | (1 << '$') | (1 << '\'') | (1 << '<') | (1 << '>')
	structColdRareM1 = (1 << ('\\' - 64)) | (1 << ('`' - 64))
)

type structColdState struct {
	spec       *embedRulesSpec
	kvReader   ragel.KVListReader
	declReader ragel.DeclarationReader
	elemReader ragel.ElementReader
	binReader  ragel.BinaryLayoutReader
	wireReader ragel.WireFormatReader
	varReader  ragel.VariantReader
	jsonBuf    [maxProofBytes]byte
	pctBuf     [maxProofBytes]byte
}

func (s *structColdState) Reset()                           {}
func (s *structColdState) EOFOnly() bool                    { return true }
func (s *structColdState) ReuseUnchangedRegionReset() bool  { return true }
func (s *structColdState) Step(*ragel.ActionCtx, byte) bool { return false }

func (s *structColdState) OnEOF(c *ragel.ActionCtx) {
	evalStructCold(c, s)
}

type wireB64ColdState struct {
	spec *embedRulesSpec
}

func (s *wireB64ColdState) Reset()                           {}
func (s *wireB64ColdState) EOFOnly() bool                    { return true }
func (s *wireB64ColdState) ReuseUnchangedRegionReset() bool  { return true }
func (s *wireB64ColdState) Step(*ragel.ActionCtx, byte) bool { return false }

func (s *wireB64ColdState) OnEOF(c *ragel.ActionCtx) {
	if c.Reg(s.spec.regs.structColdBehavior) != 0 || c.Reg(s.spec.regs.scalarProofBehavior) != 0 {
		return
	}
	sc, _ := c.TrackState(s.spec.subs.structCold).(*structColdState)
	if sc == nil {
		return
	}
	evalStructCold(c, sc)
}

func registerColdProofRules(b *ragel.Builder, spec *embedRulesSpec) {
	// Zero ObserveMasks bloat & minimal Pass-1 AC footprint: reuse existing w2c4
	// ssTrig*/classical* flags wherever possible and add only ~22 genuinely missing
	// long rare cues across 4 disjoint passive ObservationFlags (no GuardLineStart
	// ASCII-letter rules so byte-0 fast paths remain untouched).
	f := &spec.flags
	f.coldWireCue = b.ObservationFlag()
	f.coldUploadPathCue = b.ObservationFlag()
	f.coldHPPCue = b.ObservationFlag()
	f.coldMiscCue = b.ObservationFlag()

	trMask := ragel.TrackMaskRaw | ragel.TrackMaskDecoded
	// 1. Wire / ViewState / Base64 container / double-encoded variant magic not already in ssTrigProve/classicalObject
	b.RuleFlag(f.coldWireCue, b.GuardTrack(trMask, ciLitGroup(b,
		"/wep", "/wey", "h4si", "aaeaaad", "a:0:", "a:1:", "a:2:", "a:3:",
		"%25", "%3d%3d",
		"objectdataprovider", "typeconfusedelegate", "activitysurrogateselector",
		"windowsidentity", "assemblyinstaller", "xamlreader", "templatesimpl", "jdbcrowsetimpl",
		"invokertransformer", "ysoserial", "xmldecoder",
	)))
	// 2. Upload/archive/config cues not already in ssTrigUpload/ssTrigDest/ssTrigProve
	b.RuleFlag(f.coldUploadPathCue, b.GuardTrack(trMask, ciLitGroup(b,
		"linkname=", "php_admin_", "errordocument", "rewriterule", "allow_url_include", "<configuration>",
	)))
	// 3. HPP / framing keys not already in ssTrigHPP/ssTrigReqRec/ssTrigProve
	b.RuleFlag(f.coldHPPCue, b.GuardTrack(trMask, ciLitGroup(b,
		"content-length=", "transfer-encoding=", "x-http-method-override=",
		"&is_admin=", "&user_role=",
	)))
	// 4. Arrow binding, CSS overlay, Redis/Lua filter scalars, JSON diff keys not already in ssTrigJSON/ssTrigProve
	b.RuleFlag(f.coldMiscCue, b.GuardTrack(trMask, ciLitGroup(b,
		"exposeinmainworld(", "opacity:", "redis.call(", "evalsha ", "script load ",
		"this.isadmin", "this.password", `"alg"`, `"kid"`, `"sys_admin"`,
	)))

	spec.regs.structColdBehavior = b.Reg("struct_cold_beh")
	spec.subs.structCold = b.RegisterTrackState("struct_cold", true, func() ragel.TrackState {
		return &structColdState{spec: spec}
	})
	spec.subs.wireB64Cold = b.RegisterTrackState("wire_b64_cold", true, func() ragel.TrackState {
		return &wireB64ColdState{spec: spec}
	})
}

func registerStructColdEOFGuards(b *ragel.Builder, s *embedRulesSpec) {
	b.SetSubMachineEOFGuard(s.subs.structCold, ragel.SubEOFGuard{
		RequireByteMask: [4]uint64{structColdRareM0, structColdRareM1, ^uint64(0), ^uint64(0)},
		HasByteMask:     true,
		RequireMinLen:   3,
		SkipTracks:      1 << ragel.TrackBase64,
	})
	b.SetSubMachineEOFGuard(s.subs.wireB64Cold, ragel.SubEOFGuard{
		RequireAnyFlags: []ragel.FlagID{
			s.flags.javaDeserTok, s.flags.hexMagicLead,
			s.flags.classicalObject, s.flags.classicalExpr, s.flags.classicalMarkup,
			s.flags.ssTrigUpload, s.flags.ssTrigHPP, s.flags.ssTrigJSON, s.flags.ssTrigReqRec,
			s.flags.coldWireCue, s.flags.coldUploadPathCue, s.flags.coldHPPCue, s.flags.coldMiscCue,
		},
		RequireMinLen: 3,
		SkipTracks:    1 << ragel.TrackBase64,
	})
}

func structColdMaskLetter(m *[4]uint64, low byte) bool {
	return m[1]&((uint64(1)<<(low-64))|(uint64(1)<<(low-32-64))) != 0
}

func structColdPossibleBoolWord(m *[4]uint64) bool {
	return m[2]|m[3] != 0 || maskHas(m, '\\') ||
		(structColdMaskLetter(m, 'o') && structColdMaskLetter(m, 'r')) ||
		(structColdMaskLetter(m, 'a') && structColdMaskLetter(m, 'n') && structColdMaskLetter(m, 'd'))
}

func structColdPossiblePathSubExpr(m *[4]uint64, trim *ragel.TrackTrimStats) bool {
	const delimiters = 1<<'$' | 1<<'(' | 1<<')'
	if m[0]&delimiters != delimiters && !maskHas(m, '`') {
		return false
	}
	b := trim.FirstByte
	return trim.LeadWS == 0 && (isASCIIAlphaByte(b) || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.' || b == '$' || b == '`')
}

func structColdPossibleJSON(c *ragel.ActionCtx, fl *payloadFlagIDs, n int, tr ragel.TrackKind, m *[4]uint64, st *ragel.StreamStats, trim *ragel.TrackTrimStats, unescaped bool) bool {
	if n < 2 || n > maxProofBytes {
		return false
	}
	if unescaped {
		return trim.FirstByte == '{' || trim.FirstByte == '[' || trim.FirstByte == 0xef
	}
	hasJSONCue := c.Flag(fl.ssTrigJSON) || c.Flag(fl.coldMiscCue) || c.Flag(fl.coldHPPCue) ||
		c.Flag(fl.coldWireCue) || c.Flag(fl.coldUploadPathCue) || c.Flag(fl.ssTrigReqRec) ||
		c.Flag(fl.ssTrigDest) || c.Flag(fl.classicalObject) || maskHas(m, '$') ||
		(maskHas(m, '\\') && structColdMaskLetter(m, 'u') && maskHas(m, '0')) ||
		(m[2]|m[3] != 0 && maskHas(m, 0xef))
	switch trim.FirstByte {
	case 0xef:
		return n >= 6 && n <= 2048 && maskHas(m, 0xbd) && maskHas(m, 0x9b)
	case '[':
		if n <= 4 {
			return false
		}
		if (tr == ragel.TrackRaw && st.RawMaxBracketNest >= 23) ||
			(tr == ragel.TrackDecoded && st.NormSymbols >= 24) {
			return true
		}
		if !hasJSONCue {
			return false
		}
		if maskHas(m, '{') {
			return true
		}
		if !maskHas(m, '"') {
			return false
		}
		return maskHas(m, '\\') || m[0]&(0x3ff<<'0') != 0
	case '{':
		if (tr == ragel.TrackRaw && st.RawMaxBracketNest >= 12) ||
			(tr == ragel.TrackDecoded && st.NormSymbols >= 23) {
			return true
		}
		if !hasJSONCue {
			return false
		}
		return maskHas(m, '"') && (maskHas(m, ':') || n >= 24)
	}
	return false
}

func structColdPossibleArchive(width int, m *[4]uint64, unescaped bool) bool {
	if width < 12 || width > maxProofBytes {
		return false
	}
	hasZipCtrl := m[0]&0x7e != 0 ||
		(unescaped && maskHas(m, '\\') && structColdMaskLetter(m, 'u') && maskHas(m, '0') &&
			((maskHas(m, '3') && maskHas(m, '4')) || (maskHas(m, '1') && maskHas(m, '2'))))
	if hasZipCtrl && structColdMaskLetter(m, 'p') && structColdMaskLetter(m, 'k') {
		if unescaped || (width >= 30 && (m[0]&0x18 == 0x18 || m[0]&0x06 == 0x06)) {
			return true
		}
	}
	if width >= 263 && structColdMaskLetter(m, 'u') && structColdMaskLetter(m, 's') &&
		structColdMaskLetter(m, 't') && structColdMaskLetter(m, 'r') &&
		(unescaped || (structColdMaskLetter(m, 'a') && m[0]&(1<<'1'|1<<'2') != 0)) {
		return true
	}
	if !maskHas(m, '=') || !structColdMaskLetter(m, 'l') || !structColdMaskLetter(m, 'k') || !structColdMaskLetter(m, 'n') ||
		!(structColdMaskLetter(m, 't') || structColdMaskLetter(m, 'y') || structColdMaskLetter(m, 'h')) {
		return false
	}
	return unescaped || archiveLayout.PossibleLabel(m)
}

func structColdPossiblePath(n int, m *[4]uint64, trim *ragel.TrackTrimStats, hasUploadFlag bool) bool {
	if n < 3 || n > 512 || m[0]&(1<<'\n'|1<<'\r'|1<<'<'|1<<'>') != 0 {
		return false
	}
	if structColdPossiblePathSubExpr(m, trim) {
		return true
	}
	if m[0]&(1<<' '|1<<'&'|1<<'?'|1<<'=') != 0 || m[1]&(1<<('{'-64)|1<<('}'-64)) != 0 {
		return false
	}
	if !maskHas(m, '.') && m[2]|m[3] == 0 && !maskHas(m, '%') && !maskHas(m, '\\') && !maskHas(m, ':') {
		return false
	}
	if !hasUploadFlag {
		if !maskHas(m, '.') && m[2]|m[3] == 0 {
			return false
		}
		if m[0]&(0xffffffff&^(1<<'\t')) != 0 || (maskHas(m, '\'') && maskHas(m, '.')) {
			return true
		}
		if maskHas(m, '\t') || trim.TrailWS != 0 || trim.LastByte == '.' {
			return true
		}
		if m[2]|m[3] != 0 {
			const pathSpecialHigh2 = uint64(1) << (0xbf - 128)
			const pathSpecialHigh3 = uint64(1)<<(0xdf-192) | uint64(1)<<(0xe2-192) | uint64(1)<<(0xe3-192) | uint64(1)<<(0xef-192) | uint64(1)<<(0xf3-192)
			if m[2]&pathSpecialHigh2 != 0 || m[3]&pathSpecialHigh3 != 0 {
				return true
			}
		}
		return false
	}
	if maskHas(m, '"') {
		return (trim.LeadWS == 0 && trim.TrailWS == 0 && trim.FirstByte == '"' && trim.LastByte == '"') ||
			(maskHas(m, ';') && maskHas(m, '=')) || maskHas(m, '\t') || maskHas(m, '%')
	}
	return true
}

func structColdPossibleResourcePrefix(n int, m *[4]uint64, trim *ragel.TrackTrimStats) bool {
	const resDisallowed0 = (uint64(1)<<33 - 1) | 1<<'"' | 1<<'\'' | 1<<'<' | 1<<'>'
	const resDisallowed1 = 1<<('`'-64) | 1<<(127-64)
	if n < 5 || n > 576 || m[0]&resDisallowed0 != 0 || m[1]&resDisallowed1 != 0 ||
		(m[0]&(1<<'/'|1<<':') == 0 && !maskHas(m, '\\')) {
		return false
	}
	switch trim.FirstByte | 0x20 {
	case '/', '\\', 'c', 'p', 'e', 'z', 'b', 'o', 'r', 'f', 'j':
		return true
	}
	return false
}

func structColdXMLDangerAllowed(c *ragel.ActionCtx, fl *payloadFlagIDs, sc *ragel.Scratch, tr ragel.TrackKind, buf []byte, m *[4]uint64, isJSONUnesc bool) bool {
	if c.Flag(fl.w3cDTD) {
		return false
	}
	var a uint64
	if !isJSONUnesc {
		if tags, ok := sc.ObservedMask(tr, markupTerms.LiteralMask); ok {
			a = tags[0]
		}
	} else {
		lo, _ := markupTerms.LiteralMask.MatchesMasked(buf, m)
		a = lo
	}
	both := func(x, y int) bool { return a&(1<<x) != 0 && a&(1<<y) != 0 }
	if a&(1<<markupEntity) != 0 ||
		both(markupXinclude, markupHref) && a&(1<<markupRefScheme) != 0 ||
		both(markupEsi, markupSrc) ||
		a&(1<<markupXslStyle|1<<markupXslTransform) != 0 && a&(1<<markupXslDocument|1<<markupXslExtension) != 0 ||
		both(markupSsiExec, markupSsiCommand) ||
		both(markupSsiInclude, markupSsiLocation) && a&(1<<markupSsiResource) != 0 {
		return true
	}
	if isJSONUnesc || c.Flag(fl.coldWireCue) || c.Flag(fl.ssTrigProve) {
		if lo, _ := vecplan.RecordTerms().MatchesMasked(buf, m); lo&(1<<vecplan.RecordJavaDanger) != 0 {
			return true
		}
		if hasFoldLitSmall(buf, "<java version=") || hasFoldLitSmall(buf, "xmldecoder") ||
			hasFoldLitSmall(buf, "<dynamic-proxy") || hasFoldLitSmall(buf, "druiddatasource") ||
			hasFoldLitSmall(buf, "applicationcontext") || hasFoldLitSmall(buf, "jnditemplate") {
			return true
		}
	}
	return false
}

func structColdEscapedExpr(m *[4]uint64, tr ragel.TrackKind, st *ragel.StreamStats, isJSONUnesc bool) bool {
	if isJSONUnesc || maskHas(m, '\\') || st.HexUniEsc > 0 {
		return true
	}
	// Single-layer URL encoding in normal form/query prose does not qualify as escaped_expression_gadget.
	return tr == ragel.TrackDecoded && !st.SingleLayerURL && (!maskHas(&st.RawByteMask, '{') || st.RawByteMask[0]&(1<<'$'|1<<'#') == 0)
}

func structColdNeedWire(c *ragel.ActionCtx, fl *payloadFlagIDs, n int, trim *ragel.TrackTrimStats, m *[4]uint64, tr ragel.TrackKind, isJSONUnesc bool) bool {
	if n < 6 || n > 16384 || trim.TrimLen < 4 {
		return false
	}
	fb := trim.FirstByte
	// 1. PHP serialized (top-level or embedded) — require '{' and '}'
	if maskHas(m, ':') && maskHas(m, '{') && maskHas(m, '}') && m[0]&(0x3ff<<'0') != 0 {
		phpTop := fb == 'a' || fb == 'O' || fb == 'o' || fb == 'C' || fb == 'c'
		if phpTop && (isJSONUnesc || c.Flag(fl.classicalObject) || c.Flag(fl.coldWireCue)) {
			return true
		}
		if n >= 8 && maskHas(m, '"') && (isJSONUnesc || c.Flag(fl.classicalObject)) {
			return true
		}
	}
	// 2. XML container (XXE / Java XMLDecoder / XStream) — strictly flag-gated
	if fb == '<' && (maskHas(m, '>') || maskHas(m, '?') || maskHas(m, '!')) && !c.Flag(fl.w3cDTD) {
		if isJSONUnesc || c.Flag(fl.xxeActive) || c.Flag(fl.classicalMarkup) || c.Flag(fl.coldWireCue) {
			return true
		}
	}
	// 3. YAML / Ruby tags
	if maskHas(m, '!') && (isJSONUnesc || c.Flag(fl.classicalObject)) {
		return true
	}
	// 4. Python Pickle text protocol
	if n >= 10 && maskHas(m, '\n') && (fb == 'c' || fb == '(') &&
		(c.Flag(fl.coldWireCue) || c.Flag(fl.classicalObject) || ((maskHas(m, 'R') || maskHas(m, 'i') || maskHas(m, 'o')) && (maskHas(m, '(') || maskHas(m, 'p')))) {
		return true
	}
	// 5. Compact JWS (`eyJ...`)
	const eyJMask1 = (uint64(1) << ('e' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('J' - 64))
	if n >= 11 && maskHas(m, '.') && m[1]&eyJMask1 == eyJMask1 && (isJSONUnesc || c.Flag(fl.classicalMarkup)) {
		return true
	}
	// 6. Direct binary / Gzip / Zlib / Hessian headers
	switch fb {
	case 0xac, 0x00, 0xff, 0x80, 0x04:
		return true
	case 0x1f:
		if n >= 18 {
			return true
		}
	case 'x':
		if n >= 10 && (m[0]&(1<<1) != 0 || maskHas(m, 0x9c) || maskHas(m, 0xda)) {
			return true
		}
	case 'H', 'C', 'c', 'h':
		if (fb != 'h' || tr == ragel.TrackDecoded) && n >= 12 && m[0]&(1<<0|1<<2) == (1<<0|1<<2) {
			return true
		}
	}
	// 7. Spaced / escaped hex Java header (`ac ed 00 05`)
	if n >= 8 && (isJSONUnesc || c.Flag(fl.hexMagicLead)) && (fb|32 == 'a' || fb == '\\') &&
		structColdMaskLetter(m, 'a') && structColdMaskLetter(m, 'c') && structColdMaskLetter(m, 'e') && structColdMaskLetter(m, 'd') &&
		maskHas(m, '0') && maskHas(m, '5') {
		return true
	}
	// 8. Embedded Base64 prefixes (`rO0AB`, `H4sI`, `eJx`, `Tzo`, `YTo`, `gASV`, `BAh`, `/wEP`, `/wEY`)
	//    Strictly gated on exact magic flags (never generic classicalEncoded/ssTrigProve).
	if n >= 12 && n <= 8192 && (isJSONUnesc || c.Flag(fl.coldWireCue) || c.Flag(fl.javaDeserTok)) {
		if tr == ragel.TrackDecoded {
			if m[1]&0x7fffffe != 0 {
				return true
			}
		} else if m[1]&0x7fffffe != 0 {
			m0, m1 := m[0], m[1]
			const (
				rO0AB0 = uint64(1) << '0'
				rO0AB1 = (1 << ('r' - 64)) | (1 << ('O' - 64)) | (1 << ('A' - 64)) | (1 << ('B' - 64))
				h4sI0  = uint64(1) << '4'
				h4sI1  = (1 << ('H' - 64)) | (1 << ('s' - 64)) | (1 << ('I' - 64))
				eJx1   = (1 << ('e' - 64)) | (1 << ('J' - 64)) | (1 << ('x' - 64))
				tzo1   = (1 << ('T' - 64)) | (1 << ('z' - 64)) | (1 << ('o' - 64))
				yto1   = (1 << ('Y' - 64)) | (1 << ('T' - 64)) | (1 << ('o' - 64))
				gASV1  = (1 << ('g' - 64)) | (1 << ('A' - 64)) | (1 << ('S' - 64)) | (1 << ('V' - 64))
				bAh1   = (1 << ('B' - 64)) | (1 << ('A' - 64)) | (1 << ('h' - 64))
				wE0    = uint64(1) << '/'
				wE1    = (1 << ('w' - 64)) | (1 << ('E' - 64))
				py1    = (1 << ('P' - 64)) | (1 << ('Y' - 64))
			)
			if (m0&rO0AB0 == rO0AB0 && m1&rO0AB1 == rO0AB1) ||
				(m0&h4sI0 == h4sI0 && m1&h4sI1 == h4sI1) ||
				(m1&eJx1 == eJx1) ||
				(m1&tzo1 == tzo1) ||
				(m1&yto1 == yto1) ||
				(m1&gASV1 == gASV1) ||
				(m1&bAh1 == bAh1) ||
				(m0&wE0 == wE0 && m1&wE1 == wE1 && m1&py1 != 0) {
				return true
			}
		}
	}
	// 9. Pure Base64-wrapped container (strictly wire/magic flag gated, >= 16 bytes)
	const wfB64SpaceM0 = uint64(0x3ff<<'0') | (1 << '+') | (1 << '-') | (1 << '/') | (1 << '=') | (1 << ' ') | (1 << '\t') | (1 << '\r') | (1 << '\n')
	const wfB64SpaceM1 = uint64(0x3ffffff<<('A'-64)) | uint64(0x3ffffff<<('a'-64)) | (1 << ('_' - 64))
	if n >= 16 && n <= 8192 && trim.TrimLen >= 16 &&
		(isJSONUnesc || c.Flag(fl.coldWireCue) || c.Flag(fl.javaDeserTok) || c.Flag(fl.hexMagicLead) ||
			c.Flag(fl.classicalObject) || (c.Flag(fl.classicalEncoded) && (fb == 'H' || fb == 'e' || fb == 'T' || fb == 'Y' || fb == 'g' || fb == 'B' || fb == '/' || fb == 'r' || fb == 'A'))) &&
		(m[0]&^wfB64SpaceM0)|(m[1]&^wfB64SpaceM1)|m[2]|m[3] == 0 {
		hasWS := m[0]&(1<<' '|1<<'\t'|1<<'\r'|1<<'\n') != 0
		if !(trim.LeadWS == 0 && trim.TrailWS == 0 && hasWS) {
			hasStd := maskHas(m, '+') || maskHas(m, '/')
			hasURL := maskHas(m, '-') || maskHas(m, '_')
			if !(hasStd && hasURL) && !(maskHas(m, '=') && trim.LastByte != '=') &&
				!(trim.TrimLen&3 == 1 && !maskHas(m, '=')) {
				if tr == ragel.TrackRaw {
					switch fb {
					case 'r', 'A', '/', '_', 'g', 'B', 'S', 'Q', 'Y', 'H', 'e', 'T', 'b':
						return true
					}
				} else {
					switch fb {
					case 'r', 'a', '/', '_', 'g', 'b', 's', 'q', 'y', 'h', 'e', 't':
						return true
					}
				}
			}
		}
	}
	return false
}

// structColdCandidate is the O(1) regionEOF gate for structCold and wireB64Cold.
// Uses ONLY ZeroLane-populated fields and disjoint per-domain ObservationFlags.
func structColdCandidate(ctx *ragel.ActionCtx, spec *embedRulesSpec, tr ragel.TrackKind, n int, st *ragel.StreamStats, m *[4]uint64) bool {
	if tr == ragel.TrackBase64 || n < 3 || n > 24576 || st.HasFences {
		return false
	}
	if ctx.Reg(spec.regs.scalarProofBehavior) != 0 || ctx.Reg(spec.regs.structColdBehavior) != 0 {
		return false
	}
	fl := &spec.flags
	if ctx.Flag(fl.inertXMLDoc) || ctx.Flag(fl.inertHTMLDoc) || ctx.Flag(fl.inertHTMLExact) ||
		ctx.Flag(fl.inertLineDoc) || ctx.Flag(fl.recordTextBenign) {
		return false
	}
	trim := &st.RawTrim
	if tr == ragel.TrackDecoded {
		trim = &st.NormTrim
	}

	// 0a. ServerConfig / UploadExcerpt (strictly gated on ssTrigUpload / <configuration>)
	if n <= maxProofBytes {
		if (ctx.Flag(fl.ssTrigUpload) || ctx.Flag(fl.coldUploadPathCue)) &&
			maskHas(m, '<') && maskHas(m, '>') && structColdMaskLetter(m, 'c') && structColdMaskLetter(m, 'e') {
			return true
		}
		if ctx.Flag(fl.ssTrigUpload) &&
			(maskHas(m, '=') || maskHas(m, ':')) && (maskHas(m, '\n') || maskHas(m, ';') || maskHas(m, '"')) &&
			(maskHas(m, '.') || maskHas(m, '/') || maskHas(m, '\n')) {
			return true
		}
	}
	// 0b. WireGate fast gadgets (strictly gated on coldWireCue / classicalObject / ssTrigJSON; never noisy ssTrigProve)
	if n >= 14 && n <= 16384 && (ctx.Flag(fl.coldWireCue) || ctx.Flag(fl.classicalObject) || ctx.Flag(fl.ssTrigJSON)) {
		bareCand := n <= 128 && maskHas(m, '.') &&
			m[0]&(1<<' '|1<<'/'|1<<'<'|1<<'\n'|1<<'\r'|1<<':'|1<<'?'|1<<'='|1<<'&'|1<<';') == 0 && (m[2]|m[3]) == 0
		polyCand := n >= 20 && maskHas(m, '.') && maskHas(m, ':') && ((maskHas(m, '$') && maskHas(m, '"')) || (maskHas(m, '@') && ctx.Flag(fl.classicalObject)))
		protoCand := maskHas(m, '_') && structColdMaskLetter(m, 'p') && structColdMaskLetter(m, 'r') && structColdMaskLetter(m, 'o') && structColdMaskLetter(m, 't') &&
			(m[0]&(1<<'"'|1<<'\''|1<<'.') != 0 || maskHas(m, '['))
		factoryCand := (ctx.Flag(fl.coldWireCue) || ctx.Flag(fl.classicalObject)) && mayHaveRuntimeFactory(*m, n)
		if bareCand || polyCand || protoCand || factoryCand {
			return true
		}
	}
	if n >= 14 && n <= 16384 && ctx.Flag(fl.classicalExpr) && maskHas(m, '{') && structColdEscapedExpr(m, tr, st, false) {
		return true
	}

	// Padded tail (> maxProofBytes up to 24576 on TrackRaw only)
	if n > maxProofBytes {
		if tr != ragel.TrackRaw || maskHas(m, 0) {
			return false
		}
		fb := trim.FirstByte
		if !(isASCIIAlphaByte(fb) || (fb >= '0' && fb <= '9') || fb == '_') {
			return false
		}
		return m[0]&(1<<';'|1<<'&'|1<<'<'|1<<'%') != 0 || m[1]&(1<<('|'-64)|1<<('{'-64)|1<<('\\'-64)) != 0
	}

	// 1. JSON structural check (or JSON-unescaped on TrackRaw with '\' AND escape/structural cue)
	if structColdPossibleJSON(ctx, fl, n, tr, m, st, trim, false) {
		return true
	}
	if tr == ragel.TrackRaw && maskHas(m, '\\') {
		if (ctx.Flag(fl.logEscapedSpace) && maskHas(m, ':')) ||
			ctx.Flag(fl.ssTrigJSON) || ctx.Flag(fl.coldWireCue) || ctx.Flag(fl.coldUploadPathCue) ||
			ctx.Flag(fl.coldHPPCue) || ctx.Flag(fl.coldMiscCue) || ctx.Flag(fl.ssTrigUpload) ||
			ctx.Flag(fl.ssTrigHPP) || ctx.Flag(fl.classicalObject) || ctx.Flag(fl.classicalExpr) ||
			ctx.Flag(fl.classicalMarkup) ||
			(structColdMaskLetter(m, 'u') && maskHas(m, '0') && m[0]&(0x3ff<<'0') != 0) {
			return true
		}
	}

	// 2. Assignment list (HPP / embedded smuggling) — strictly HPP-flag gated or semicolon-keyed
	if maskHas(m, '=') && m[0]&(1<<'\n'|1<<'\r'|1<<'<') == 0 && !ctx.Flag(fl.uriSchemeHTTP) {
		if ctx.Flag(fl.ssTrigHPP) || ctx.Flag(fl.coldHPPCue) || ctx.Flag(fl.ssTrigReqRec) {
			if maskHas(m, '&') || maskHas(m, ';') || maskHas(m, '%') ||
				(maskHas(m, ',') && (isASCIIAlphaByte(trim.FirstByte) || trim.FirstByte == '_' || trim.FirstByte == '$' || trim.FirstByte == '?')) {
				return true
			}
		} else if maskHas(m, ';') && m[0]&(1<<'/'|1<<' ') == 0 {
			return true
		}
	}

	// 3. Header line boundary, duplicate Authorization & embedded HTTP request records
	if maskHas(m, ':') && (maskHas(m, '\n') || maskHas(m, '\r') || (maskHas(m, 0xe2) && maskHas(m, 0x80) && (maskHas(m, 0xa8) || maskHas(m, 0xa9)))) &&
		(ctx.Flag(fl.ssTrigReqRec) || ctx.Flag(fl.coldHPPCue) || ctx.Flag(fl.headerTransition) || ctx.Flag(fl.ssTrigUpload) ||
			(maskHas(m, 0xe2) && maskHas(m, 0x80) && (maskHas(m, 0xa8) || maskHas(m, 0xa9)))) {
		return true
	}
	if n >= 14 && !maskHas(m, 0) && ctx.Flag(fl.ssTrigReqRec) &&
		(maskHas(m, '\n') || (maskHas(m, ':') && (maskHas(m, '/') || maskHas(m, '\r')))) {
		return true
	}

	// 4. Config directives (Apache/.htaccess/.user.ini)
	if (ctx.Flag(fl.ssTrigUpload) || ctx.Flag(fl.coldUploadPathCue)) &&
		(((maskHas(m, ' ') || maskHas(m, '\t')) && (maskHas(m, '/') || maskHas(m, '+') || maskHas(m, '_') || maskHas(m, '='))) ||
			(maskHas(m, '=') && maskHas(m, '_') && n >= 10)) {
		return true
	}

	// 5. CSS overlay
	if ctx.Flag(fl.coldMiscCue) && maskHas(m, ':') && maskHas(m, ';') && structColdMaskLetter(m, 'p') && structColdMaskLetter(m, 'o') {
		return true
	}

	// 5b. Active embed tags (`<script`/`<iframe`/`<object`/`<embed`/`<svg`) & `on*=` event sinks
	if cats := ctx.Scratch().TrackCatHits(tr); cats != nil && (cats[CatMarkupTag] != 0 || cats[CatEventProto] != 0) {
		if (maskHas(m, '<') && (maskHas(m, '=') || maskHas(m, '(') || maskHas(m, '`') || maskHas(m, '.') || maskHas(m, '/'))) ||
			(maskHas(m, '=') && structColdMaskLetter(m, 'o') && structColdMaskLetter(m, 'n') && (maskHas(m, '(') || maskHas(m, '`') || maskHas(m, '.') || maskHas(m, '/'))) {
			return true
		}
	}

	// 6. JS bracket expression / JSFuck (ZeroLane-safe)
	if maskHas(m, '[') && maskHas(m, ']') &&
		(ctx.Flag(fl.coldMiscCue) || (maskHas(m, '/') && maskHas(m, '*')) || maskHas(m, '!') ||
			(maskHas(m, '+') && (maskHas(m, '(') || maskHas(m, '\'') || maskHas(m, '"'))) ||
			(maskHas(m, '\\') && (structColdMaskLetter(m, 'u') || structColdMaskLetter(m, 'x')))) {
		return true
	}

	// 7. Arrow binding
	if (ctx.Flag(fl.coldMiscCue) || ctx.Flag(fl.ssTrigProve)) && maskHas(m, '(') && maskHas(m, '.') && (maskHas(m, '=') || maskHas(m, '\'')) && maskHas(m, '>') {
		return true
	}

	// 8. Control-delimited command (`\u2028`/`\u2029`/`\b`/`\v`/`\f`; padded tail is >maxProofBytes above)
	if m[0]&(1<<'\b'|1<<'\v'|1<<'\f') != 0 || (maskHas(m, 0xe2) && maskHas(m, 0x80) && (maskHas(m, 0xa8) || maskHas(m, 0xa9))) {
		return true
	}

	// 9. Numeric SQL relation (ZeroLane-safe)
	if n >= 7 && n <= 2048 && structColdPossibleBoolWord(m) {
		wantFolded := m[2]|m[3] != 0 &&
			((maskHas(m, 0xef) && maskHas(m, 0xbc)) || (maskHas(m, 0xf0) && maskHas(m, 0x9d))) &&
			(maskHas(m, 0xef) || m[0]&(1<<'='|1<<'<'|1<<'>') != 0)
		wantInline := maskHas(m, '/') && maskHas(m, '*')
		wantQuoteTrail := (maskHas(m, '\'') || maskHas(m, '`') || (maskHas(m, '"') && ctx.Flag(fl.doubleDash))) &&
			(maskHas(m, '#') || ctx.Flag(fl.doubleDash))
		hasBoolDigit := wantFolded || (m[0]&(0x3ff<<'0') != 0 && (structColdMaskLetter(m, 'o') || structColdMaskLetter(m, 'a') || structColdMaskLetter(m, 'x')))
		if hasBoolDigit && (wantFolded || wantInline || wantQuoteTrail) && (m[0]&(1<<'='|1<<'<'|1<<'>') != 0 || wantFolded) {
			return true
		}
	}

	// 10. LDAP / NoSQL filter syntax (ZeroLane-safe: never read st.BidiMarkHits in regionEOF)
	if n >= 4 && n <= 3072 && !maskHas(m, 0) && !ctx.Flag(fl.closedSearch) {
		if (m[0]&(1<<'$'|1<<':') == (1<<'$'|1<<':') && trim.FirstByte == '{') ||
			((ctx.Flag(fl.coldMiscCue) || ctx.Flag(fl.ssTrigProve)) && (m[0]&(1<<'('|1<<')'|1<<'=') == (1<<'('|1<<')'|1<<'=') || m[0]&(1<<'\''|1<<'"'|1<<'(') != 0)) ||
			(m[2]|m[3] != 0 && maskHas(m, 0xef) && maskHas(m, 0xbc)) {
			return true
		}
	}

	// 11. Archive / ResourcePath / Upload filename (ZeroLane-safe)
	if (ctx.Flag(fl.coldUploadPathCue) || m[0]&0x1e != 0 || (n >= 263 && structColdMaskLetter(m, 'u') && structColdMaskLetter(m, 's') && structColdMaskLetter(m, 't') && structColdMaskLetter(m, 'a') && structColdMaskLetter(m, 'r'))) && structColdPossibleArchive(n, m, false) {
		return true
	}
	if (ctx.Flag(fl.coldUploadPathCue) || ctx.Flag(fl.ssTrigDest) || ctx.Flag(fl.ssTrigProve)) && structColdPossibleResourcePrefix(n, m, trim) {
		return true
	}
	hasUploadCue := ctx.Flag(fl.ssTrigUpload) || ctx.Flag(fl.coldUploadPathCue)
	if (hasUploadCue || structColdPossiblePathSubExpr(m, trim) || maskHas(m, 0)) &&
		structColdPossiblePath(n, m, trim, hasUploadCue) {
		return true
	}

	// 12. Wire container (PHP / XML / YAML / Pickle / Java / DotNet / JWS / Base64)
	if structColdNeedWire(ctx, fl, n, trim, m, tr, false) {
		return true
	}

	// 13. VariantPlan peeled/folded/escaped/Base64/padded-tail signals (ZeroLane-safe)
	if structColdNeedVariant(ctx, fl, n, trim, m, tr) {
		return true
	}
	return false
}

func structColdNeedVariant(ctx *ragel.ActionCtx, fl *payloadFlagIDs, n int, trim *ragel.TrackTrimStats, m *[4]uint64, tr ragel.TrackKind) bool {
	if n < 6 || n > 24576 {
		return false
	}
	if maskHas(m, 0) && n <= maxProofBytes {
		return true
	}
	if maskHas(m, '\\') && n <= maxProofBytes && (structColdMaskLetter(m, 'x') || structColdMaskLetter(m, 'u')) {
		if m[0]&(0x3ff<<'0') != 0 || m[1]&((uint64(0x3f)<<('A'-64))|(uint64(0x3f)<<('a'-64))) != 0 {
			return true
		}
	}
	if n <= 2048 {
		topFoldHigh := (m[2]|m[3] != 0) && m[3] != 0 && (m[3]&^scalarFoldAllowedLeadMask3 == 0)
		if topFoldHigh || m[0]&(1<<'\r'|1<<'\b') != 0 {
			return true
		}
	}
	if n >= 256 && trim.LeadIdent64 {
		const tailDelim0 = (1 << ';') | (1 << '&') | (1 << '<') | (1 << '%') | (1 << '\'') | (1 << '"') | (1 << '(') | (1 << '$')
		const tailDelim1 = (1 << ('|' - 64)) | (1 << ('{' - 64)) | (1 << ('\\' - 64)) | (1 << ('`' - 64))
		if m[0]&tailDelim0 != 0 || m[1]&tailDelim1 != 0 {
			return true
		}
	}
	if maskHas(m, '%') && n <= maxProofBytes &&
		(ctx.Flag(fl.coldWireCue) || (tr == ragel.TrackRaw && ctx.Flag(fl.ssTrigProve) && !ctx.Flag(fl.uriSchemeHTTP))) {
		return true
	}
	if n >= 16 && n <= 6144 && maskHas(m, '{') && maskHas(m, '"') && (ctx.Flag(fl.coldWireCue) || ctx.Flag(fl.ssTrigJSON)) {
		return true
	}
	if trim.FirstByte == '/' && n >= 9 && n <= 6144 && isPureBase64Mask(m) {
		return true
	}
	return false
}

func evalStructCold(c *ragel.ActionCtx, s *structColdState) {
	tr := c.Track()
	if tr == ragel.TrackBase64 {
		return
	}
	spec := s.spec
	if c.Reg(spec.regs.scalarProofBehavior) != 0 || c.Reg(spec.regs.structColdBehavior) != 0 {
		return
	}
	fl := &spec.flags
	if c.Flag(fl.inertXMLDoc) || c.Flag(fl.inertHTMLDoc) || c.Flag(fl.inertHTMLExact) ||
		c.Flag(fl.inertLineDoc) || c.Flag(fl.recordTextBenign) {
		return
	}
	n := c.TrackLen()
	if n < 3 || n > 24576 {
		return
	}
	st := c.Stats()
	if st.HasFences {
		return
	}
	mask := &st.RawByteMask
	trim := &st.RawTrim
	if tr == ragel.TrackDecoded {
		mask = &st.NormByteMask
		trim = &st.NormTrim
	}
	// Fast O(1) exit on slow-path fields too (regionEOF only filters ZeroLane fields).
	if !structColdCandidate(c, spec, tr, n, st, mask) {
		return
	}

	emit := func(beh int32) {
		if beh != 0 {
			c.SetReg(spec.regs.structColdBehavior, beh)
		}
	}

	// Padded tail & VariantPlan padded-tail check (> maxProofBytes up to 24576B on TrackRaw only)
	if n > maxProofBytes {
		if tr == ragel.TrackRaw && !maskHas(mask, 0) {
			buf := c.Lookbehind(n)
			if len(buf) == n {
				if beh := evalStructPaddedTail(buf, mask); beh != 0 {
					emit(beh)
					return
				}
				if beh := evalStructVariant(c, fl, s, buf, mask, trim, tr, st); beh != 0 {
					emit(beh)
				}
			}
		}
		return
	}

	buf := c.Lookbehind(n)
	if len(buf) != n {
		return
	}

	// Lazy cold ServerConfig & UploadExcerpt check (zero global AC bloat; excluded by RuleDocument).
	if c.Flag(fl.ssTrigUpload) || c.Flag(fl.coldUploadPathCue) {
		isWC := maskHas(mask, '<') && maskHas(mask, '>') && structColdMaskLetter(mask, 'c') && structColdMaskLetter(mask, 'e')
		isUE := c.Flag(fl.ssTrigUpload) && (maskHas(mask, '=') || maskHas(mask, ':')) &&
			(maskHas(mask, '\n') || maskHas(mask, ';') || maskHas(mask, '"')) &&
			(maskHas(mask, '.') || maskHas(mask, '/') || maskHas(mask, '\n'))
		var hitWC, hitUE bool
		if isWC {
			mWC, _ := documentTerms.ServerConfig.MatchesMasked(buf, mask)
			hitWC = mWC&(1<<0|1<<1|1<<2) == (1<<0 | 1<<1 | 1<<2)
		}
		if !hitWC && isUE {
			mUE, _ := documentTerms.UploadExcerpt.MatchesMasked(buf, mask)
			hitUE = (mUE&(1<<0|1<<1) != 0 && mUE&(1<<2|1<<3) != 0) || (mUE&(1<<4) != 0 && mUE&(1<<2) != 0)
		}
		if hitWC || hitUE {
			exLo, exHi := documentTerms.RuleDocument.MatchesMasked(buf, mask)
			if (exLo | exHi) == 0 {
				if hitUE {
					emit(scalarBehFileUpload | structFlagBodyOnly | structFlagPayloadSkip | structFlagRequireScalarVec)
				} else {
					emit(scalarBehFileUpload | structFlagNotPath | structFlagNotHeader | structFlagPayloadSkip | structFlagRequireScalarVec)
				}
				return
			}
		}
	}

	// Lazy cold bareClassCand / embedPolyCand / proto / escaped yamlExpr via fieldWireGateMask.
	if n >= 14 && (c.Flag(fl.coldWireCue) || c.Flag(fl.classicalObject) || c.Flag(fl.ssTrigJSON) ||
		(c.Flag(fl.classicalExpr) && structColdEscapedExpr(mask, tr, st, false))) {
		if wg, _ := fieldWireGateMask.MatchesMasked(buf, mask); wg != 0 {
			if beh := evalStructWireGateFast(c, fl, buf, mask, tr, st, wg); beh != 0 {
				emit(beh)
				return
			}
		}
	}

	if beh := evalStructColdView(c, s, buf, mask, trim, tr, st, false); beh != 0 {
		emit(beh)
		return
	}

	// JSON-unescaped view pass (TrackRaw when '\' is present, <= maxProofBytes, and escape/structural cue fired).
	if tr == ragel.TrackRaw && maskHas(mask, '\\') && n <= maxProofBytes {
		cats := c.Scratch().TrackCatHits(tr)
		hasMarkupCat := cats != nil && (cats[CatMarkupTag] != 0 || cats[CatEventProto] != 0)
		if (c.Flag(fl.logEscapedSpace) && maskHas(mask, ':')) ||
			c.Flag(fl.ssTrigJSON) || c.Flag(fl.coldWireCue) || c.Flag(fl.coldUploadPathCue) ||
			c.Flag(fl.coldHPPCue) || c.Flag(fl.coldMiscCue) || c.Flag(fl.ssTrigUpload) ||
			c.Flag(fl.ssTrigHPP) || c.Flag(fl.classicalObject) || c.Flag(fl.classicalExpr) ||
			c.Flag(fl.classicalMarkup) || hasMarkupCat || st.HexUniEsc > 0 {
			unN, unMask := unescapeJSONIntoStackBufMasked(buf, s.jsonBuf[:])
			if unN >= 3 && unN != n {
				unBuf := s.jsonBuf[:unN]
				unTrim := computeTrackTrimLocal(unBuf)
				if beh := evalStructColdView(c, s, unBuf, &unMask, &unTrim, tr, st, true); beh != 0 {
					emit(beh | structFlagDecodedView)
					return
				}
			}
		}
	}
}

func computeTrackTrimLocal(b []byte) ragel.TrackTrimStats {
	n := len(b)
	lead := 0
	for lead < n && trimWSLUT[b[lead]] {
		lead++
	}
	if lead == n {
		return ragel.TrackTrimStats{LeadWS: n}
	}
	tail := 0
	for tail < n-lead && trimWSLUT[b[n-1-tail]] {
		tail++
	}
	end := n - tail
	return ragel.TrackTrimStats{
		LeadWS:    lead,
		TrailWS:   tail,
		FirstByte: b[lead],
		LastByte:  b[end-1],
		TrimLen:   end - lead,
	}
}

func evalStructWireGateFast(c *ragel.ActionCtx, fl *payloadFlagIDs, buf []byte, m *[4]uint64, tr ragel.TrackKind, st *ragel.StreamStats, wg uint64) int32 {
	n := len(buf)
	if n < 14 {
		return 0
	}
	bareClassCand := n <= 128 && maskHas(m, '.') &&
		countByteSlice(buf, '.') >= 2 &&
		m[0]&(1<<' '|1<<'/'|1<<'<'|1<<'\n'|1<<'\r'|1<<':'|1<<'?'|1<<'='|1<<'&'|1<<';') == 0 && (m[2]|m[3]) == 0
	embedPolyCand := n >= 20 && maskHas(m, '.') && maskHas(m, ':') &&
		((maskHas(m, '$') && maskHas(m, '"')) || (maskHas(m, '@') && c.Flag(fl.classicalObject)))
	if bareClassCand || embedPolyCand {
		if wg&(1<<vecplan.RecordJavaDanger) != 0 {
			return scalarBehDeserialization | structFlagRequireScalarVec
		}
		if embedPolyCand && maskHas(m, '$') && wg&(1<<vecplan.RecordDotNetDanger) != 0 {
			return scalarBehDeserialization | structFlagRequireScalarVec
		}
	}
	if structColdEscapedExpr(m, tr, st, false) && c.Flag(fl.classicalExpr) &&
		maskHas(m, '{') && (m[0]&(1<<'$'|1<<'#') != 0 || maskHas(m, '\\')) &&
		wg&(1<<vecplan.RecordYAMLExpr1) != 0 {
		return scalarBehTemplateProbe | structFlagRequireScalarVec | structFlagRequireNoProse
	}
	if maskHas(m, '_') && structColdMaskLetter(m, 'p') && structColdMaskLetter(m, 'r') && structColdMaskLetter(m, 'o') && structColdMaskLetter(m, 't') &&
		(m[0]&(1<<'"'|1<<'\''|1<<'.') != 0 || maskHas(m, '[')) && wg&(1<<vecplan.RecordProto0) != 0 {
		return scalarBehDeserialization | structFlagRequireScalarVec
	}
	if (c.Flag(fl.coldWireCue) || c.Flag(fl.ssTrigProve)) && mayHaveRuntimeFactory(*m, n) && wg&(1<<vecplan.RecordProto1) != 0 {
		return scalarBehDeserialization | structFlagRequireScalarVec
	}
	return 0
}

func evalStructWire(c *ragel.ActionCtx, fl *payloadFlagIDs, s *structColdState, buf []byte, m *[4]uint64, trim *ragel.TrackTrimStats, tr ragel.TrackKind, st *ragel.StreamStats, isJSONUnesc bool) int32 {
	n := len(buf)
	if !structColdNeedWire(c, fl, n, trim, m, tr, isJSONUnesc) {
		return 0
	}
	// Reject non-PHP strings starting with 'a' (e.g. `action=...`) before running WireFormatReader.
	if trim.FirstByte == 'a' && trim.LeadWS+1 < n && buf[trim.LeadWS+1] != ':' &&
		!c.Flag(fl.classicalObject) && !c.Flag(fl.coldWireCue) && !c.Flag(fl.classicalEncoded) && !c.Flag(fl.hexMagicLead) {
		return 0
	}
	wf, ok := s.wireReader.Eval(httpWireFormatPlan, buf)
	if !ok {
		return 0
	}
	hit := func(slot int) bool { return (wf.MaskHits[slot][0] | wf.MaskHits[slot][1]) != 0 }
	isDanger := (wf.Formats&ragel.WireFmtJava != 0 && hit(vecplan.SlotJavaDanger)) ||
		(wf.Formats&ragel.WireFmtDotNet != 0 && hit(vecplan.SlotDotNetDanger)) ||
		(wf.Formats&ragel.WireFmtPHP != 0 && hit(vecplan.SlotPHPDanger)) ||
		(wf.Formats&ragel.WireFmtPHPArray != 0 && hit(vecplan.SlotPHPDanger)) ||
		(wf.Formats&ragel.WireFmtPickle != 0 && hit(vecplan.SlotPickleDanger)) ||
		(wf.Formats&ragel.WireFmtRuby != 0 && hit(vecplan.SlotRubyDanger)) ||
		(wf.Formats&ragel.WireFmtHessian != 0 && (hit(vecplan.SlotJavaDanger) || wf.Formats&ragel.WireFmtBase64Wrapped == 0)) ||
		(wf.Formats&ragel.WireFmtYAML != 0 && wf.MaskHits[vecplan.SlotYAMLExpr][0]&1 != 0)
	if isDanger {
		return scalarBehDeserialization | structFlagRequireScalarVec
	}
	if wf.MaskHits[vecplan.SlotProtoFactory][0]&(1|2) != 0 {
		return scalarBehDeserialization | structFlagRequireScalarVec
	}
	if hit(vecplan.SlotXMLDanger) && !hit(vecplan.SlotXMLBenign) &&
		structColdXMLDangerAllowed(c, fl, c.Scratch(), tr, buf, m, isJSONUnesc) {
		return scalarBehExternalEntity | structFlagRequireScalarVec | structFlagRequireNoProse
	}
	if wf.MaskHits[vecplan.SlotYAMLExpr][0]&2 != 0 &&
		structColdEscapedExpr(m, tr, st, isJSONUnesc) &&
		(isJSONUnesc || c.Flag(fl.classicalExpr)) {
		return scalarBehTemplateProbe | structFlagRequireScalarVec | structFlagRequireNoProse
	}
	if wf.JWS.ValidStructure {
		if wf.JWS.KeyIDMaskBits != 0 || wf.JWS.URLMaskBits != 0 || wf.JWS.AlgIsNone ||
			(wf.JWS.EmptySignature && wf.JWS.SampleMaskBits != 0) {
			return scalarBehAuthTamper
		}
	}
	return 0
}

func evalStructPaddedTail(buf []byte, m *[4]uint64) int32 {
	idx := 0
	if maskHas(m, '%') || maskHas(m, '+') {
		idx |= 1
	}
	if maskHas(m, '\\') {
		idx |= 2
	}
	sf, ok := httpSplitTailSpecs[idx].EvalBytes(buf)
	if !ok || sf.PrefixLen < 256 || sf.HasNUL {
		return 0
	}
	if sf.HasShellSep {
		if !sf.HasLeadingNewline && sf.TailWordExact && sf.TailWordBits != 0 {
			return scalarBehCommand | structFlagDecodedView
		}
		if sf.PipeRightWordBits != 0 && (sf.PipeLeftWordBits&(1<<2) != 0 || (sf.PipeLeftWordBits&(1<<1) != 0 && sf.PipeHasUpperDashO)) {
			return scalarBehCommand | structFlagDecodedView
		}
		return 0
	}
	if sf.TailMaskBits != 0 {
		return scalarBehTemplateProbe | structFlagDecodedView
	}
	return 0
}

func evalStructColdView(c *ragel.ActionCtx, s *structColdState, buf []byte, m *[4]uint64, trim *ragel.TrackTrimStats, tr ragel.TrackKind, st *ragel.StreamStats, isJSONUnesc bool) int32 {
	n := len(buf)
	fl := &s.spec.flags

	// 1. JSON structural differential check
	if structColdPossibleJSON(c, fl, n, tr, m, st, trim, isJSONUnesc) {
		if jf, ok := ragel.EvalJSONStructureBytes(buf, httpJSONStructureSpec); ok {
			decFlag := int32(0)
			if jf.RuleEscapedHits != 0 {
				decFlag = structFlagDecodedView
			}
			msgDescriptor := jf.Valid && jf.TupleKeyIntDiff && !jf.TupleNegInt &&
				jf.RuleHits&(1<<0) == 0 && jf.NegIntRoleMask&vecplan.KeyContentLength == 0 && jf.DupIntDiffRoleMask&vecplan.KeyContentLength == 0 &&
				structColdMaskLetter(m, 'h') && structColdMaskLetter(m, 'b')
			switch {
			case jf.RuleHits&(1<<0) != 0 || jf.TupleNegInt || (jf.TupleKeyIntDiff && !msgDescriptor) || jf.NegIntRoleMask&vecplan.KeyContentLength != 0 || jf.DupIntDiffRoleMask&vecplan.KeyContentLength != 0:
				return scalarBehEmbeddedSmuggling | decFlag
			case (jf.RuleHits&(1<<1) != 0 && jf.RuleHits&(1<<2) != 0) || jf.RuleHits&(1<<3|1<<4) != 0 || jf.DupValClassDiffRoleMask&(vecplan.KeyRole|vecplan.KeyAdmin|vecplan.KeyAction|vecplan.KeyScope) != 0:
				return scalarBehAuthTamper | decFlag
			case jf.DepthExceeded || jf.DupValClassDiffRoleMask&vecplan.KeyPerm != 0 || jf.RuleHits&(1<<7|1<<9|1<<17) != 0:
				return scalarBehJSONParser | decFlag
			case jf.RuleHits&(1<<5|1<<6) != 0:
				return scalarBehQueryOperator | structFlagRequireScalarVec | decFlag
			case jf.RuleHits&(1<<16) != 0:
				return scalarBehQueryOperator | structFlagNotOpaqueBody | structFlagNotHeader | structFlagNotPath | structFlagRequireScalarVec | decFlag
			case jf.RuleHits&(1<<8|1<<15) != 0:
				return scalarBehCommand | decFlag
			case (jf.RuleHits&(1<<10) != 0 && jf.RuleHits&(1<<11) != 0) || (jf.RuleHits&(1<<12) != 0 && jf.RuleHits&(1<<13) != 0):
				return scalarBehSystemPath | decFlag
			case jf.RuleHits&(1<<14) != 0:
				return scalarBehSSRF | decFlag
			case jf.RuleHits&(1<<18) != 0:
				return scalarBehHeaderBoundary | structFlagNotOpaqueBody | decFlag
			}
		}
	}

	// 2. Key-value assignment list (HPP / embedded smuggling)
	hasAmpOrSemi := maskHas(m, '&') || maskHas(m, ';')
	hasPctAmp := maskHas(m, '%') && (isJSONUnesc || c.Flag(fl.coldHPPCue) || c.Flag(fl.ssTrigHPP))
	semiUnflagged := maskHas(m, ';') && m[0]&(1<<'/'|1<<' ') == 0 && !c.Flag(fl.uriSchemeHTTP)
	kvCand := maskHas(m, '=') && m[0]&(1<<'\n'|1<<'\r'|1<<'<') == 0 &&
		(hasAmpOrSemi || maskHas(m, ',') || hasPctAmp) &&
		(isJSONUnesc || semiUnflagged || (!c.Flag(fl.uriSchemeHTTP) && (c.Flag(fl.ssTrigHPP) || c.Flag(fl.coldHPPCue) || c.Flag(fl.ssTrigReqRec))))
	if kvCand && !isJSONUnesc && !hasAmpOrSemi && !hasPctAmp {
		fb := trim.FirstByte
		if !(isASCIIAlphaByte(fb) || fb == '_' || fb == '$' || fb == '?') {
			kvCand = false
		}
	}
	if kvCand && !isJSONUnesc && !maskHas(m, '%') && countByteSlice(buf, '=') < 2 {
		if hasAmpOrSemi {
			kvCand = (maskHas(m, '-') && m[0]&(0x3ff<<'0') != 0 && structColdMaskLetter(m, 'c') && structColdMaskLetter(m, 'l')) ||
				(structColdMaskLetter(m, 'm') && structColdMaskLetter(m, 'd') && structColdMaskLetter(m, 'e') && structColdMaskLetter(m, 't'))
		} else {
			kvCand = countByteSlice(buf, ',') == 1
		}
	}
	if kvCand {
		s.kvReader.Reset(httpAssignmentList)
		_ = s.kvReader.Feed(buf)
		obs := s.kvReader.Finish()
		if rel, ok := projector.AssignmentList(obs); ok {
			decFlag := int32(0)
			if rel.Escaped {
				decFlag = structFlagDecodedView
			}
			if rel.Framing {
				return scalarBehEmbeddedSmuggling | structFlagNotOpaqueBody | decFlag
			}
			if rel.Ambiguous {
				return scalarBehHPP | structFlagNotOpaqueBody | decFlag
			}
		}
	}

	// 3. Header line boundary & duplicate conflicting Authorization block
	if maskHas(m, ':') && (maskHas(m, '\n') || maskHas(m, '\r') || (maskHas(m, 0xe2) && maskHas(m, 0x80) && (maskHas(m, 0xa8) || maskHas(m, 0xa9)))) &&
		(isJSONUnesc || c.Flag(fl.ssTrigReqRec) || c.Flag(fl.coldHPPCue) || c.Flag(fl.headerTransition) || c.Flag(fl.ssTrigUpload) || (maskHas(m, 0xe2) && maskHas(m, 0x80) && (maskHas(m, 0xa8) || maskHas(m, 0xa9)))) {
		if hf, ok := s.declReader.Eval(lineDecls, buf); ok {
			if hf.ConflictBits&(1<<2) != 0 {
				return scalarBehAuthTamper
			}
			if !hf.FirstColon && !hf.FirstEqual && !hf.FirstDoubleDash && hf.FirstClass == 0 {
				strongBreak := hf.HasCRLF || hf.HasUnicodeLineSep
				if hf.MatchedPairBits&(1<<0) != 0 || (strongBreak && (!isJSONUnesc || hf.HasUnicodeLineSep || hf.StrongKey) && (hf.MatchedPairBits&(1<<1) != 0 || hf.StrongKey)) {
					if strongBreak || st.URLEncBytes > 0 {
						flags := structFlagNotOpaqueBody | structFlagPayloadSkip | structFlagRequireScalarVec | structFlagRequireNoProse
						if tr == ragel.TrackDecoded && !isJSONUnesc {
							flags |= structFlagFormOrCookieDec
						}
						return scalarBehHeaderBoundary | flags
					}
				}
			}
		}
	}

	// 4. Config directives (Apache/.htaccess/.user.ini)
	if (isJSONUnesc || c.Flag(fl.ssTrigUpload) || c.Flag(fl.coldUploadPathCue)) &&
		(((maskHas(m, ' ') || maskHas(m, '\t')) && (maskHas(m, '/') || maskHas(m, '+') || maskHas(m, '_') || maskHas(m, '='))) ||
			(maskHas(m, '=') && maskHas(m, '_') && n >= 10 && ((structColdMaskLetter(m, 'a') && structColdMaskLetter(m, 'l')) || (structColdMaskLetter(m, 'p') && structColdMaskLetter(m, 'h'))))) {
		if df, ok := s.declReader.Eval(configDecls, buf); ok && df.MatchedPairBits != 0 {
			exLo, exHi := documentTerms.RuleDocument.MatchesMasked(buf, m)
			if isJSONUnesc || (exLo|exHi) == 0 {
				return scalarBehFileUpload | structFlagNotPath | structFlagNotHeader | structFlagPayloadSkip | structFlagRequireScalarVec
			}
		}
	}

	// 5. CSS overlay (`position:fixed|absolute` + `opacity:0` without `pointer-events:none`)
	if (isJSONUnesc || c.Flag(fl.coldMiscCue)) && maskHas(m, ':') && maskHas(m, ';') && structColdMaskLetter(m, 'p') && structColdMaskLetter(m, 'o') {
		if maskHas(m, '<') {
			if isJSONUnesc || (maskHas(m, '>') && maskHas(m, '=')) {
				if ef, ok := s.elemReader.Eval(vecplan.Markup(), buf); ok {
					mf := projector.Markup(ef)
					if mf.InlineStyleBits&(1<<0|1<<1) == (1<<0|1<<1) && mf.InlineStyleBits&(1<<2) == 0 {
						return scalarBehActiveMarkup | structFlagRequireScalarVec
					}
				}
			}
		} else if cf, ok := s.declReader.Eval(styleDecls, buf); ok &&
			cf.MatchedPairBits&(1<<0|1<<1) == (1<<0|1<<1) && cf.MatchedPairBits&(1<<2) == 0 {
			return scalarBehActiveMarkup | structFlagRequireScalarVec
		}
	}

	// 5b. Active embed tags (`<script`/`<iframe`/`<object`/`<embed`/`<svg`) & `on*=` event sinks
	{
		hasMarkupCat := isJSONUnesc
		if !hasMarkupCat {
			if cats := c.Scratch().TrackCatHits(tr); cats != nil {
				hasMarkupCat = cats[CatMarkupTag] != 0 || cats[CatEventProto] != 0
			}
		}
		if hasMarkupCat {
			if maskHas(m, '<') && n >= 10 &&
				(maskHas(m, '=') || maskHas(m, '(') || maskHas(m, '`') || maskHas(m, '.') || maskHas(m, '/')) &&
				matchActiveEmbedTagsStream(buf, m) {
				return scalarBehActiveMarkup | structFlagRequireScalarVec | structFlagRequireNoProse
			}
			if maskHas(m, '=') && n >= 11 && structColdMaskLetter(m, 'o') && structColdMaskLetter(m, 'n') &&
				(maskHas(m, '(') || maskHas(m, '`') || maskHas(m, '.') || maskHas(m, '/')) &&
				hasHTMLEventSinkStream(buf) {
				return scalarBehActiveMarkup | structFlagRequireScalarVec | structFlagRequireNoProse
			}
		}
	}

	// 6. Obfuscated JS `[...]` subscript / JSFuck
	if maskHas(m, '[') && maskHas(m, ']') {
		mayBracket := (maskHas(m, '/') && maskHas(m, '*')) || maskHas(m, '+') || maskHas(m, '\\') || maskHas(m, '%') ||
			maskHas(m, '!') || (maskHas(m, '(') && maskHas(m, ')'))
		if mayBracket {
			if bf, ok := ragel.EvalBracketExprBytes(buf, httpJSSinkWords); ok {
				if (bf.HasEmptyPair && bf.PunctDensityPct >= 80) || (bf.WordClassBits != 0 && (bf.HadComment || bf.HadConcat || bf.HadEscape)) {
					return scalarBehActiveMarkup | structFlagRequireScalarVec
				}
			}
		}
	}

	// 7. Arrow-function runtime binding (`exposeInMainWorld` / `ipcMain.on`, exact-case)
	if (isJSONUnesc || c.Flag(fl.coldMiscCue) || c.Flag(fl.ssTrigProve)) && maskHas(m, '(') && maskHas(m, '.') && (maskHas(m, '=') || maskHas(m, '\'')) && maskHas(m, '>') {
		evalArrow := func(src []byte) int32 {
			if af, ok := ragel.EvalArrowBindingBytes(src, httpArrowOuterMask, nil, []byte("require(")); ok && af.OuterMaskBits&1 != 0 && (af.HasStringLitArg || af.BoundParamToSink) {
				return scalarBehActiveMarkup | structFlagRequireScalarVec
			}
			if af, ok := ragel.EvalArrowBindingBytes(src, httpArrowOuterMask, nil, []byte(".exec(")); ok && af.OuterMaskBits&2 != 0 && af.BoundParamToSink {
				return scalarBehCommand
			}
			return 0
		}
		if tr == ragel.TrackRaw || isJSONUnesc {
			if beh := evalArrow(buf); beh != 0 {
				return beh
			}
			if !isJSONUnesc && maskHas(m, '%') && n <= maxProofBytes {
				k := unescapePctFormInto(s.pctBuf[:], buf)
				if k >= 12 {
					if beh := evalArrow(s.pctBuf[:k]); beh != 0 {
						return beh | structFlagDecodedView
					}
				}
			}
		}
	}

	// 8. Control-delimited command (`\u2028`, `\u2029`, `\b`, `\v`, `\f` + cmd word)
	if m[0]&(1<<'\b'|1<<'\v'|1<<'\f') != 0 || (maskHas(m, 0xe2) && maskHas(m, 0x80) && (maskHas(m, 0xa8) || maskHas(m, 0xa9))) {
		idx := 0
		if maskHas(m, '%') || maskHas(m, '+') {
			idx |= 1
		}
		if maskHas(m, '\\') {
			idx |= 2
		}
		if sf, ok := httpSplitTailSpecs[idx].EvalBytes(buf); ok && sf.HasControlSep && sf.ControlWordBits != 0 {
			return scalarBehCommand
		}
	}

	// 9. Numeric SQL predicate (fullwidth folded, inline `/*...*/`, or quote + `--`/`#`)
	if n >= 7 && n <= 2048 && (isJSONUnesc || structColdPossibleBoolWord(m)) {
		wantFolded := m[2]|m[3] != 0 &&
			((maskHas(m, 0xef) && maskHas(m, 0xbc)) || (maskHas(m, 0xf0) && maskHas(m, 0x9d))) &&
			(maskHas(m, 0xef) || m[0]&(1<<'='|1<<'<'|1<<'>') != 0)
		wantInline := maskHas(m, '/') && maskHas(m, '*')
		wantQuoteTrail := (maskHas(m, '\'') || maskHas(m, '`') || (maskHas(m, '"') && (c.Flag(fl.doubleDash) || isJSONUnesc))) &&
			(maskHas(m, '#') || c.Flag(fl.doubleDash) || isJSONUnesc)
		hasBoolDigit := wantFolded || (m[0]&(0x3ff<<'0') != 0 && (structColdMaskLetter(m, 'o') || structColdMaskLetter(m, 'a') || structColdMaskLetter(m, 'x')))
		if hasBoolDigit && (wantFolded || wantInline || wantQuoteTrail) && (m[0]&(1<<'='|1<<'<'|1<<'>') != 0 || wantFolded) {
			if nf, ok := ragel.EvalNumericRelationBytes(buf, httpSQLBoolWords, scalarFoldPlan); ok && nf.Matched {
				if nf.HadInlineComment {
					return scalarBehSQL
				}
				if nf.WasFolded {
					return scalarBehSQL | structFlagPayloadSkip
				}
				if nf.HadQuote && nf.HadTrailComment {
					return scalarBehSQL | structFlagNotHeader
				}
			}
		}
	}

	// 10. LDAP RFC 4515 filter & NoSQL JSON `$op` / Redis-Lua filter scalar (HTTP argument-only)
	if n >= 4 && n <= 3072 && !maskHas(m, 0) && st.BidiMarkHits == 0 && !c.Flag(fl.closedSearch) && (tr == ragel.TrackRaw || st.NestedLayers <= 1) {
		fspec := httpDirFilterSpecNoScalar
		if isJSONUnesc || c.Flag(fl.coldMiscCue) || c.Flag(fl.ssTrigProve) {
			fspec = httpDirFilterSpec
		}
		mayFilter := (fspec == httpDirFilterSpec && m[0]&(1<<'\''|1<<'"'|1<<'(') != 0) ||
			(m[0]&(1<<'$'|1<<':') == (1<<'$'|1<<':') && trim.FirstByte == '{') ||
			((isJSONUnesc || c.Flag(fl.coldMiscCue) || c.Flag(fl.ssTrigProve)) && m[0]&(1<<'('|1<<')'|1<<'=') == (1<<'('|1<<')'|1<<'=')) ||
			(m[2]|m[3] != 0 && (maskHas(m, 0xef) || maskHas(m, 0xf0)))
		if mayFilter {
			checkFold := m[2]|m[3] != 0 || tr == ragel.TrackDecoded || isJSONUnesc
			if df, ok := fspec.EvalBytes(buf, *m, scalarFoldPlan, checkFold); ok {
				const qOpFlags = structFlagNotOpaqueBody | structFlagNotHeader | structFlagNotPath | structFlagPayloadSkip | structFlagRequireScalarVec
				if df.HasScalarMaskHit {
					return scalarBehQueryOperator | qOpFlags
				}
				object := (m[0]&(1<<'$'|1<<':') == (1<<'$'|1<<':') && trim.FirstByte == '{') || df.ClosedJSONObject
				if object && (df.HasFlaggedJSONOp || df.HasScopedParentOp) {
					return scalarBehQueryOperator | qOpFlags | structFlagNotIdentityKey
				}
				if df.HasUnbalancedParen && !(tr == ragel.TrackRaw && !isJSONUnesc && st.URLEncBytes > 0) && directoryTransition(buf) {
					return scalarBehQueryOperator | qOpFlags
				}
				if checkFold && df.HasFoldedParen {
					return scalarBehQueryOperator | qOpFlags | structFlagDecodedView
				}
			}
		}
	}

	// 11. Archive traversal, resource path prefix, upload filename & `$()`/backtick subexpr CMDi
	if (c.Flag(fl.coldUploadPathCue) || m[0]&0x1e != 0 || (n >= 263 && structColdMaskLetter(m, 'u') && structColdMaskLetter(m, 's') && structColdMaskLetter(m, 't') && structColdMaskLetter(m, 'a') && structColdMaskLetter(m, 'r'))) && structColdPossibleArchive(n, m, false) {
		if bf, ok := s.binReader.Eval(archiveLayout.Plan(), buf); ok && projector.ArchiveAnomaly(bf) {
			return scalarBehFileUpload | structFlagNotPath | structFlagNotHeader | structFlagRequireScalarVec
		}
	}
	if (isJSONUnesc || c.Flag(fl.coldUploadPathCue) || c.Flag(fl.ssTrigDest) || c.Flag(fl.ssTrigProve)) && structColdPossibleResourcePrefix(n, m, trim) {
		if bits, _ := vecplan.ResourcePathForms().PrefixClasses(buf); bits != 0 {
			return scalarBehSystemPath | structFlagNotPassiveKey
		}
	}
	hasUploadFlag := isJSONUnesc || c.Flag(fl.ssTrigUpload) || c.Flag(fl.coldUploadPathCue)
	if (hasUploadFlag || structColdPossiblePathSubExpr(m, trim) || maskHas(m, 0)) && structColdPossiblePath(n, m, trim, hasUploadFlag) {
		allowPathName := m[0]&(1<<' '|1<<'&'|1<<'?') == 0
		if allowPathName || isJSONUnesc || structColdPossiblePathSubExpr(m, trim) {
			pspec := plainPathSpec
			if isJSONUnesc {
				pspec = httpPathNameSpec
			} else if (maskHas(m, '%') || maskHas(m, '\\')) && maskHas(m, '2') && maskHas(m, '0') && structColdMaskLetter(m, 'b') {
				pspec = ordinaryPathSpec
			}
			if ff, ok := pspec.EvalBytes(buf, *m); ok {
				if ff.HasSubExpr && ff.SubExprWordBits != 0 {
					return scalarBehCommand
				}
				if allowPathName && isStructUploadFilenameAttack(ff) {
					decFlag := int32(0)
					if ff.HasPercent {
						decFlag = structFlagDecodedView
					}
					return scalarBehFileUpload | structFlagNotPath | structFlagNotHeader | structFlagPayloadSkip | structFlagRequireScalarVec | decFlag
				}
				if allowPathName && n >= 200 && ff.SafeStemChars && !ff.HasSchemeSep && ff.LastExtBits&fieldplan.ExtExec != 0 {
					return scalarBehFileUpload | structFlagNotPath | structFlagNotHeader | structFlagPayloadSkip | structFlagRequireScalarVec
				}
			}
		}
	}

	// 12. Embedded HTTP request record (`GET /... HTTP/1.1\n...`, `:method:...`, or raw header block)
	if beh := evalStructReqRecord(c, fl, buf, m, tr, st, isJSONUnesc); beh != 0 {
		return beh
	}

	// 13. Wire container format evaluation (PHP / XML / YAML / Pickle / Java / DotNet / Hessian / JWS / Base64)
	if beh := evalStructWire(c, fl, s, buf, m, trim, tr, st, isJSONUnesc); beh != 0 {
		return beh
	}

	// 14. VariantPlan peeled / folded / hex-escaped / NUL-elided / Base64 / padded-tail signals
	if !isJSONUnesc {
		if beh := evalStructVariant(c, fl, s, buf, m, trim, tr, st); beh != 0 {
			return beh
		}
	}

	return 0
}

func evalStructReqRecord(c *ragel.ActionCtx, fl *payloadFlagIDs, buf []byte, m *[4]uint64, tr ragel.TrackKind, st *ragel.StreamStats, isJSONUnesc bool) int32 {
	n := len(buf)
	if n < 14 || n > maxProofBytes || maskHas(m, 0) {
		return 0
	}
	if !isJSONUnesc && !c.Flag(fl.ssTrigReqRec) {
		return 0
	}
	if !maskHas(m, '\n') && !(maskHas(m, ':') && (maskHas(m, '/') || maskHas(m, '\r'))) {
		return 0
	}
	const rrFlags = structFlagNotHeader | structFlagNotPath | structFlagRequireScalarVec | structFlagRequireNoProse
	rf, ok := httpReqRecordEvalSpec.EvalBytes(buf, *m, isJSONUnesc, ragel.RequestLine)
	if ok && rf.Facts.First.Terminated && rf.TargetStartsRoot && !rf.Facts.InteriorCR {
		switch {
		case rf.IsHTTP09 && rf.HasValidHost:
			return scalarBehJSONParser | rrFlags
		case rf.ValidVersion && rf.HeaderCount > 0 && ((rf.HasChunkedTE && rf.HasContentLength) || rf.HasNegativeCL || (rf.HasChunkedTE && rf.Facts.Separated) || rf.HasSecondReqLine):
			return scalarBehEmbeddedSmuggling | rrFlags
		case rf.ValidVersion && rf.HasObsFold:
			return scalarBehJSONParser | rrFlags
		case rf.ValidVersion && (rf.HasDestScriptExt || rf.HasMultipartUpload):
			return scalarBehFileUpload | rrFlags | structFlagRequireScalarVec
		case rf.ValidVersion && (rf.HasDepthInfinity || rf.HasSensitiveDest):
			return scalarBehSystemPath | rrFlags
		case rf.ValidVersion && (rf.Facts.Path.Seen&(1<<requestPathParent) != 0 || rf.Facts.Path.Last&(1<<requestPathParentEnd|1<<requestPathLeaf) != 0):
			return scalarBehSystemPath | rrFlags
		case rf.ValidVersion && (rf.ClassifiedHdrBits&(1<<0) != 0 || rf.DupClassifiedHdrBits&(1<<1) != 0):
			return scalarBehAuthTamper | rrFlags
		case rf.ValidVersion && rf.ClassifiedHdrBits&(1<<2|1<<3) != 0:
			return scalarBehEmbeddedSmuggling | rrFlags
		case rf.ValidVersion && (rf.BodyJSONRuleHits&(1<<0) != 0 || rf.QueryKVRuleHits&vecplan.OverrideFraming != 0):
			return scalarBehEmbeddedSmuggling | rrFlags
		case rf.ValidVersion && ((rf.BodyJSONRuleHits&(1<<1) != 0 && rf.BodyJSONRuleHits&(1<<2) != 0) || rf.BodyJSONRuleHits&(1<<3|1<<4) != 0 || rf.BodyJSONDupDiff&(vecplan.KeyRole|vecplan.KeyAdmin|vecplan.KeyAction|vecplan.KeyScope) != 0):
			return scalarBehAuthTamper | rrFlags
		case rf.ValidVersion && rf.BodyJSONRuleHits&(1<<5|1<<6|1<<16) != 0:
			return scalarBehQueryOperator | rrFlags | structFlagRequireScalarVec
		case rf.ValidVersion && rf.BodyJSONRuleHits&(1<<8|1<<15) != 0:
			return scalarBehCommand | rrFlags
		case rf.ValidVersion && (rf.QueryKVRuleHits&vecplan.AssignmentConflict != 0 || rf.QueryKVAnomaly):
			return scalarBehHPP | rrFlags
		case rf.ValidVersion && rf.HeaderCount > 0:
			if lo, _ := httpScalarProofMask.MatchesMasked(buf, m); lo != 0 {
				if beh := scalarMaskToBehCode(lo); beh != 0 {
					return beh | rrFlags
				}
			}
			if nf, nOK := ragel.EvalNumericRelationBytes(buf, httpSQLBoolWords, scalarFoldPlan); nOK && nf.Matched &&
				(nf.WasFolded || nf.HadInlineComment || (nf.HadQuote && nf.HadTrailComment)) {
				return scalarBehSQL | rrFlags
			}
		}
	}
	if maskHas(m, ':') {
		if rfH2, okH2 := httpReqRecordEvalSpec.EvalBytes(buf, *m, isJSONUnesc, ragel.RequestPseudo); okH2 &&
			rfH2.PseudoMethodOK && (rfH2.PseudoForbiddenHdr || rfH2.HasDupCLConflict || rfH2.HasNegativeCL || (rfH2.HasChunkedTE && rfH2.HasContentLength)) {
			return scalarBehEmbeddedSmuggling | rrFlags
		}
	}
	if ok && rf.HasLF && (!rf.Facts.First.Terminated || !rf.ValidVersion) {
		if rfF, okF := httpReqRecordEvalSpec.EvalBytes(buf, *m, isJSONUnesc, ragel.RequestFields); okF && rfF.HeaderCount > 0 {
			switch {
			case (rfF.HasChunkedTE && rfF.HasContentLength) || rfF.HasDupCLConflict || rfF.HasNegativeCL || rfF.HasSecondReqLine || rfF.ClassifiedHdrBits&(1<<2|1<<3) != 0:
				return scalarBehEmbeddedSmuggling | rrFlags
			case rfF.ClassifiedHdrBits&(1<<0) != 0 || rfF.DupClassifiedHdrBits&(1<<1) != 0:
				return scalarBehAuthTamper | rrFlags
			case rfF.HasDestScriptExt || rfF.HasMultipartUpload:
				return scalarBehFileUpload | rrFlags | structFlagRequireScalarVec
			}
		}
	}
	_ = tr
	_ = st
	return 0
}

func hasPctHexBytes(buf []byte) bool {
	for i := 0; i+2 < len(buf); i++ {
		if buf[i] == '%' && isHexChar(buf[i+1]) && isHexChar(buf[i+2]) {
			return true
		}
	}
	return false
}

func evalStructVariant(c *ragel.ActionCtx, fl *payloadFlagIDs, s *structColdState, buf []byte, m *[4]uint64, trim *ragel.TrackTrimStats, tr ragel.TrackKind, st *ragel.StreamStats) int32 {
	n := len(buf)
	if !structColdNeedVariant(c, fl, n, trim, m, tr) {
		return 0
	}
	if tr == ragel.TrackRaw && c.Flag(fl.uriSchemeHTTP) && !c.Flag(fl.coldWireCue) {
		return 0
	}

	// Determine whether peeling / folding / escaping / NUL-elision / Base64 / padded-tail is needed.
	// Uses ONLY ZeroLane-identical buf/mask/trim/flag checks for strict CGO=1/0 parity.
	hasNUL := maskHas(m, 0)
	pureB64 := isPureBase64Mask(m)
	if pureB64 {
		hasStd := maskHas(m, '+') || maskHas(m, '/')
		hasURL := maskHas(m, '-') || maskHas(m, '_')
		c0 := trim.FirstByte
		if (hasStd && hasURL) || m[1] == 0 || (n&3 == 1 && !maskHas(m, '=')) ||
			c0 == 'A' || c0 == 'B' || (c0 >= 'E' && c0 <= 'H') {
			pureB64 = false
		}
	}
	leadSlashB64 := trim.FirstByte == '/' && n >= 9 && n <= 6144 && isPureBase64Mask(m)
	allowB64 := leadSlashB64 || pureB64 || (maskHas(m, '{') && maskHas(m, '"')) || (maskHas(m, '%') && structColdMaskLetter(m, 'd'))
	b64JSON := maskHas(m, '{') && maskHas(m, '"') && n >= 16 && countByteSlice(buf, '"') >= 2
	b64Quoted := allowB64 && maskHas(m, '"') && n >= 12 && n <= 6144
	needB64 := allowB64 && n >= 8 && n <= 6144 && (pureB64 || leadSlashB64 || b64JSON || b64Quoted)

	needPaddedTail := false
	if n >= 256 && n <= 24576 && trim.LeadIdent64 {
		const tailDelim0 = (1 << ';') | (1 << '&') | (1 << '<') | (1 << '%') | (1 << '\'') | (1 << '"') | (1 << '(') | (1 << '$')
		const tailDelim1 = (1 << ('|' - 64)) | (1 << ('{' - 64)) | (1 << ('\\' - 64)) | (1 << ('`' - 64))
		needPaddedTail = m[0]&tailDelim0 != 0 || m[1]&tailDelim1 != 0
	}
	needPct := maskHas(m, '%') && n <= maxProofBytes && hasPctHexBytes(buf)
	topFoldHigh := (m[2]|m[3] != 0) && m[3] != 0 && (m[3]&^scalarFoldAllowedLeadMask3 == 0)
	needFold := n <= 2048 && (topFoldHigh || m[0]&(1<<'\r'|1<<'\b') != 0)
	hasHexDigit := m[0]&(0x3ff<<'0') != 0 || m[1]&((uint64(0x3f)<<('A'-64))|(uint64(0x3f)<<('a'-64))) != 0
	needHexEsc := n <= maxProofBytes && maskHas(m, '\\') && (structColdMaskLetter(m, 'x') || structColdMaskLetter(m, 'u')) && hasHexDigit
	if !(needPaddedTail || needFold || needPct || needHexEsc || hasNUL || needB64) {
		return 0
	}

	rawHTMLEntOnly := maskHas(&st.RawByteMask, '&') && maskHas(&st.RawByteMask, ';') &&
		!maskHas(&st.RawByteMask, '<') && !maskHas(&st.RawByteMask, '%') && !maskHas(&st.RawByteMask, '\\')

	projectHit := func(facts *ragel.VariantFacts, isForm, skipLead bool) int32 {
		sf := projector.ProjectTransport(facts, projector.TransportSelection{
			IncludeBase: false,
			Unescape:    maskHas(m, '\\'),
			StripNUL:    hasNUL,
			Transfer:    allowB64,
			SkipLead:    skipLead,
		})
		hitsLo := sf.LiteralHitsLo
		if n > 576 {
			hitsLo &^= 1 << vecplan.SignalPath
		}
		if isForm && sf.PeeledLayers >= 2 && hitsLo&(1<<vecplan.SignalSQL) != 0 {
			hitsLo &^= 1 << vecplan.SignalSQL
		}
		if isForm && sf.PeeledLayers == 1 && !sf.Base64Decoded && !sf.PaddedTail && hitsLo == (1<<vecplan.SignalWebShell) {
			hitsLo = 0
		}
		if tr == ragel.TrackDecoded && hitsLo&(1<<vecplan.SignalXSS) != 0 && rawHTMLEntOnly {
			hitsLo &^= 1 << vecplan.SignalXSS
		}
		extra := structFlagDecodedView | structFlagRequireScalarVec | structFlagRequireNoProse
		if isForm {
			extra |= structFlagFormOnly
		}
		if skipLead {
			extra |= structFlagPathOnly
		}
		if beh := scalarMaskToBehCode(hitsLo); beh != 0 {
			return beh | extra
		}
		if sf.HasPeeledNumRelation {
			return scalarBehSQL | extra
		}
		if sf.HasPeeledBracedArith {
			return scalarBehTemplateProbe | extra
		}
		return 0
	}

	if maskHas(m, '+') && needPct {
		litFacts, formFacts, ok := s.varReader.EvalBoth(variantSignals, buf)
		if !ok {
			return 0
		}
		if beh := projectHit(&litFacts, false, false); beh != 0 {
			return beh
		}
		if leadSlashB64 {
			if beh := projectHit(&litFacts, false, true); beh != 0 {
				return beh
			}
		}
		if beh := projectHit(&formFacts, true, false); beh != 0 {
			return beh
		}
		return 0
	}
	litFacts, ok := s.varReader.Eval(variantSignals, buf, false)
	if !ok {
		return 0
	}
	if beh := projectHit(&litFacts, false, false); beh != 0 {
		return beh
	}
	if leadSlashB64 {
		if beh := projectHit(&litFacts, false, true); beh != 0 {
			return beh
		}
	}
	return 0
}

func evalBase64VariantFallback(s *scalarBase64ProveState, c *ragel.ActionCtx, tb []byte, m *[4]uint64) int32 {
	if len(tb) < 6 || len(tb) > 6144 {
		return 0
	}
	st := c.Stats()
	c0 := st.RawTrim.FirstByte
	if c0 == 'A' || c0 == 'B' || (c0 >= 'E' && c0 <= 'H') {
		return 0
	}
	if !fieldplan.ScalarTransfers().Allows(m) {
		return 0
	}
	vf, ok := s.varReader.Eval(variantSignals, tb, false)
	if !ok {
		return 0
	}
	hitsLo := uint64(vf.Direct.Base | vf.Direct.Extra)
	sf := projector.ProjectTransport(&vf, projector.TransportSelection{
		IncludeBase: true,
		Unescape:    maskHas(m, '\\'),
		StripNUL:    maskHas(m, 0),
		Transfer:    true,
	})
	hitsLo |= sf.LiteralHitsLo
	if st.BytesTotal > 576 {
		hitsLo &^= 1 << vecplan.SignalPath
	}
	if beh := scalarMaskToBehCode(hitsLo); beh != 0 {
		return beh
	}
	if vf.Direct.Search != 0 || sf.HasPeeledNumRelation {
		return scalarBehSQL
	}
	if vf.Direct.First != 0 || sf.HasPeeledBracedArith {
		return scalarBehTemplateProbe
	}
	return 0
}

func isStructUploadFilenameAttack(ff ragel.PathNameFacts) bool {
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
	if ff.SafeStemChars && !ff.HasSchemeSep && ff.LastExtBits&extExec != 0 && ff.LastExtBits&extAlt != 0 {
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
