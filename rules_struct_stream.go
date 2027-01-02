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
	spec        *embedRulesSpec
	kvReader    ragel.KVListReader
	declReader  ragel.DeclarationReader
	elemReader  ragel.ElementReader
	binReader   ragel.BinaryLayoutReader
	wireReader  ragel.WireFormatReader
	varReader   ragel.VariantReader
	jsonScratch ragel.JSONStructureScratch
	jsonBuf     [maxProofBytes]byte
	pctBuf      [maxProofBytes]byte
	pctBuf2     [maxProofBytes]byte
	ranTrack    uint8
}

func (s *structColdState) Reset()                           { s.ranTrack = 0 }
func (s *structColdState) EOFOnly() bool                    { return true }
func (s *structColdState) ReuseUnchangedRegionReset() bool  { return false }
func (s *structColdState) Step(*ragel.ActionCtx, byte) bool { return false }

func (s *structColdState) OnEOF(c *ragel.ActionCtx) {
	if c.Reg(s.spec.regs.structColdBehavior) != 0 || c.Reg(s.spec.regs.scalarProofBehavior) != 0 {
		return
	}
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
	if sc == nil || sc.ranTrack&(uint8(1)<<c.Track()) != 0 {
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
	f.coldB64PadCue = b.ObservationFlag()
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
		"invokertransformer", "ysoserial", "xmldecoder", "_$$nd_func$$_",
	)))
	b.RuleFlag(f.coldB64PadCue, b.GuardTrack(ragel.TrackMaskRaw, b.GuardOffsetBelow(256, b.GuardAtEnd(ciLitGroup(b, "==", "%3d")))))
	b.PrefixFlag(ragel.PrefixSOI, true, f.coldWireCue,
		"ejx", "tzo", "yto", "gasv", "bah", "aced0005", "800495", "0408",
	)
	// 2. Upload/archive/config cues not already in ssTrigUpload/ssTrigDest/ssTrigProve
	b.RuleFlag(f.coldUploadPathCue, b.GuardTrack(trMask, ciLitGroup(b,
		"linkname=", "php_admin_", "errordocument", "rewriterule", "rewritemap", "setenvif", "allow_url_include", "<configuration>",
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
	const (
		rawTrackOnly  = uint8(1 << ragel.TrackRaw)
		decTrackOnly  = uint8(1 << ragel.TrackDecoded)
		scRareM2      = (uint64(1) << (0x80 - 128)) | (uint64(1) << (0xac - 128)) | (uint64(1) << (0x9c - 128))
		scHighLeadM3  = (uint64(1) << (0xe2 - 192)) | (uint64(1) << (0xef - 192)) | (uint64(1) << (0xf0 - 192)) | (uint64(1) << (0xda - 192)) | (uint64(1) << (0xff - 192))
		hexDigitsM0   = uint64(0x3ff) << '0'
		hexLettersM1  = (uint64(0x3f) << ('A' - 64)) | (uint64(0x3f) << ('a' - 64))
		decPrintM0    = uint64(0xffffffff00000000) | (1 << '\t') | (1 << '\r') | (1 << '\n')
		decPrintM1    = (uint64(1) << 63) - 1 // 0x40..0x7e (excludes 0x7f)
		b64SubsetM0   = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '/') | (1 << '-') | (1 << '=')
		b64SubsetM1   = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		b64ReqUpper   = uint64(0x3ffffff) << ('A' - 64)
		b64ReqLower   = uint64(0x3ffffff) << ('a' - 64)
		b64ReqDigEq   = (uint64(0x3ff) << '0') | (1 << '=') | (1 << '+') | (1 << '/')
		b64ASCIIFirst = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3f) << ('a' - 64))
		hexSubsetM0   = uint64(0x3ff) << '0'
		hexSubsetM1   = (uint64(0x3f) << ('A' - 64)) | (uint64(0x3f) << ('a' - 64))
		hexASCIIEven0 = uint64(0xff) << '0' // '0'..'7' (MSB=0 for ASCII bytes)
		bothTracks    = (1 << ragel.TrackRaw) | (1 << ragel.TrackDecoded)
	)
	scRareM3 := scalarFoldAllowedLeadMask3 | scHighLeadM3
	b.SetSubMachineEOFGuard(s.subs.structCold, ragel.SubEOFGuard{
		RequireByteMask: [4]uint64{structColdRareM0, structColdRareM1, scRareM2, scRareM3},
		HasByteMask:     true,
		OrFlags:         []ragel.FlagID{s.flags.doubleDash, s.flags.classicalMarkup, s.flags.xxeActive},
		Clauses: []ragel.SubEOFClause{
			// Unconditional rare controls, backtick, and '<'
			{ReqAny: [3][4]uint64{{(1 << 0) | (1 << '\b') | (1 << '\v') | (1 << '\f') | (1 << '<'), 1 << ('`' - 64), 0, 0}}},
			// '>': SQL/arrow/escaped relation co-occurrence
			{ReqAllASCII: [2]uint64{1 << '>', 0}, ReqAny: [3][4]uint64{{(1 << '\'') | (1 << '"') | (1 << '/') | (1 << '('), (1 << ('`' - 64)) | (1 << ('\\' - 64)), 0, 0}}},
			// Single quote: decoded track, padded tail (>=256), or raw structural co-char
			{Tracks: decTrackOnly, ReqAllASCII: [2]uint64{1 << '\'', 0}},
			{Tracks: rawTrackOnly, MinLen: 256, ReqAllASCII: [2]uint64{1 << '\'', 0}},
			{Tracks: rawTrackOnly, ReqAllASCII: [2]uint64{1 << '\'', 0}, ReqAny: [3][4]uint64{{(1 << '#') | (1 << '-') | (1 << '/') | (1 << '=') | (1 << '<') | (1 << '>') | (1 << ':') | (1 << ';') | (1 << '('), (1 << ('{' - 64)) | (1 << ('[' - 64)) | (1 << ('|' - 64)), 0, 0}}},
			// '!': decoded track or JS bracket expression ([!])
			{Tracks: decTrackOnly, ReqAllASCII: [2]uint64{1 << '!', 0}},
			{ReqAllASCII: [2]uint64{1 << '!', (1 << ('[' - 64)) | (1 << (']' - 64))}},
			// '#': decoded track or raw SQL quote + relation op
			{Tracks: decTrackOnly, ReqAllASCII: [2]uint64{1 << '#', 0}},
			{Tracks: rawTrackOnly, ReqAllASCII: [2]uint64{1 << '#', 0}, ReqAny: [3][4]uint64{
				{(1 << '\'') | (1 << '"'), 1 << ('`' - 64), 0, 0},
				{(1 << '=') | (1 << '<') | (1 << '>'), 0, 0, 0},
			}},
			// '$': decoded track, $(...), {...$...}, or raw padded tail
			{Tracks: decTrackOnly, ReqAllASCII: [2]uint64{1 << '$', 0}},
			{ReqAllASCII: [2]uint64{(1 << '$') | (1 << '(') | (1 << ')'), 0}},
			{ReqAllASCII: [2]uint64{1 << '$', 1 << ('{' - 64)}},
			{Tracks: rawTrackOnly, MinLen: 256, ReqAllASCII: [2]uint64{1 << '$', 0}},
			// '\r' (variant fold <=256B) & '\n' (peel <=2048B or pickle text first byte c/()
			{MaxLen: vecplan.MaxNumericView, ReqAllASCII: [2]uint64{1 << '\r', 0}},
			{MaxLen: maxProofBytes, ReqAllASCII: [2]uint64{1 << '\n', 0}, ReqAny: [3][4]uint64{{1 << ':', (1 << ('q' - 64)) | (1 << ('Q' - 64)) | (1 << ('v' - 64)) | (1 << ('V' - 64)) | (1 << ('e' - 64)) | (1 << ('E' - 64)), 0, 0}}},
			{MinLen: 10, MaxLen: 16384, ReqAllASCII: [2]uint64{1 << '\n', 0}, FirstByteMask: [4]uint64{1 << '(', 1 << ('c' - 64), 0, 0}},
			// '\\': raw padded tail, \x/\u + hex, raw JSON-unescape co-char, or decoded dot/op
			{Tracks: rawTrackOnly, MinLen: 256, ReqAllASCII: [2]uint64{0, 1 << ('\\' - 64)}},
			{MaxLen: maxProofBytes, ReqAllASCII: [2]uint64{0, 1 << ('\\' - 64)}, ReqAny: [3][4]uint64{
				{0, (1 << ('x' - 64)) | (1 << ('X' - 64)) | (1 << ('u' - 64)) | (1 << ('U' - 64)), 0, 0},
				{hexDigitsM0, hexLettersM1, 0, 0},
			}},
			{Tracks: rawTrackOnly, MaxLen: maxProofBytes, ReqAllASCII: [2]uint64{0, 1 << ('\\' - 64)}, ReqAny: [3][4]uint64{
				{(1 << '"') | (1 << '/') | (1 << ':'), (1 << ('n' - 64)) | (1 << ('N' - 64)), 0, 0},
				{(1 << ':') | (1 << '.') | (1 << '(') | (1 << '='), 1 << ('{' - 64), 0, 0},
			}},
			{Tracks: decTrackOnly, MaxLen: maxProofBytes, ReqAllASCII: [2]uint64{0, 1 << ('\\' - 64)}, ReqAny: [3][4]uint64{
				{(1 << '.') | (1 << '=') | (1 << '<') | (1 << '>'), 0, 0, 0},
			}},
			// High bytes: fold <=256B, U+2028/U+2029, 0xef BOM/fullwidth, 0xf0 0x9d math bold, binary/zlib headers
			{MaxLen: vecplan.MaxNumericView, ReqAny: [3][4]uint64{{0, 0, 0, scalarFoldAllowedLeadMask3}}},
			{MaxLen: maxProofBytes, ReqAny: [3][4]uint64{
				{0, 0, 0, 1 << (0xe2 - 192)},
				{0, 0, 1 << (0x80 - 128), 0},
				{0, 0, (1 << (0xa8 - 128)) | (1 << (0xa9 - 128)), 0},
			}},
			{MaxLen: 3072, ReqAny: [3][4]uint64{
				{0, 0, 0, 1 << (0xef - 192)},
				{0, 0, (1 << (0xbb - 128)) | (1 << (0xbc - 128)) | (1 << (0xbd - 128)), 0},
			}},
			{MaxLen: maxProofBytes, ReqAny: [3][4]uint64{
				{0, 0, 0, 1 << (0xf0 - 192)},
				{0, 0, 1 << (0x9d - 128), 0},
				{(1 << '=') | (1 << '<') | (1 << '>'), 0, 0, 0},
			}},
			{MinLen: 6, MaxLen: 16384, FirstByteMask: [4]uint64{0, 0, (1 << (0x80 - 128)) | (1 << (0xac - 128)), 1 << (0xff - 192)}},
			{MinLen: 10, MaxLen: 16384, FirstByteMask: [4]uint64{0, 1 << ('x' - 64), 0, 0}, ReqAny: [3][4]uint64{{0, 0, 1 << (0x9c - 128), 1 << (0xda - 192)}}},
		},
		OrMinNest:     24,
		RequireMinLen: 3,
		RequireMaxLen: 24576,
		SkipTracks:    1 << ragel.TrackBase64,
	})
	magicPfx2 := [16]uint16{
		0xaced, 0x0001, 0x0408, 0x8001, 0x8002, 0x8003, 0x8004, 0x8005,
		0x6300, 0x6301, 0x6302, 0x1f8b, 0xff01,
	}
	allowNulPfx2 := [8]uint16{
		uint16('O')<<8 | ':', uint16('C')<<8 | ':', uint16('a')<<8 | ':',
		uint16('s')<<8 | ':', uint16('c')<<8 | ':',
	}
	b.SetSubMachineEOFGuard(s.subs.wireB64Cold, ragel.SubEOFGuard{
		RequireAnyFlags: []ragel.FlagID{
			s.flags.javaDeserTok, s.flags.hexMagicLead,
			s.flags.classicalObject, s.flags.classicalExpr, s.flags.jwtHeadLead,
			s.flags.ssTrigUpload, s.flags.ssTrigHPP, s.flags.ssTrigJSON, s.flags.ssTrigReqRec,
			s.flags.ssTrigDest, s.flags.ssTrigProve,
			s.flags.coldWireCue, s.flags.coldB64PadCue, s.flags.coldUploadPathCue, s.flags.coldHPPCue, s.flags.coldMiscCue,
			s.flags.pathSensitiveWire, s.flags.midSlashDotDot, s.flags.trailingDotDot,
			s.flags.sensFileAnyHit, s.flags.highRiskFile,
			s.flags.hardCmdUnix, s.flags.hardUnixShellTok, s.flags.pipeCommand,
			s.flags.trailingBareShellCmd, s.flags.shellDelay, s.flags.systemdBad,
			s.flags.hardSQLCore, s.flags.hardSQLConfirm, s.flags.hardSQLUnionNull,
			s.flags.sqlSleepCall, s.flags.encodedPredicate, s.flags.sqlDDLOrWaitfor,
			s.flags.hardFastjsonPkg, s.flags.hardFastjsonType, s.flags.escapedFastjsonType,
			s.flags.hardDeserPHPPy, s.flags.javaSerMagic,
			s.flags.oastCanaryHost, s.flags.highRiskSSRF,
			s.flags.tmplDelims, s.flags.phpOpenTag, s.flags.erbOpenTag,
			s.flags.sstiDoubleBraceGadget, s.flags.hardSSTIStandalone,
			s.flags.headerTransition, s.flags.nosqlActivePunct,
		},
		OrSubsets: [2]ragel.SubEOFSubsetGuard{
			{
				Enabled:              true,
				ByteMask:             [4]uint64{b64SubsetM0, b64SubsetM1, 0, 0},
				ReqMasks:             [3][4]uint64{{0, b64ReqUpper, 0, 0}, {0, b64ReqLower, 0, 0}, {b64ReqDigEq, 0, 0, 0}},
				StepMask:             [4]uint64{0, b64ASCIIFirst, 0, 0},
				DecodedMask:          [4]uint64{decPrintM0, decPrintM1, 0, 0},
				MagicPrefix2:         magicPfx2,
				AllowNulPrefix2:      allowNulPfx2,
				StepStride:           4,
				DecodedKind:          ragel.SubEOFDecodedRadix64,
				MagicPrefix2Count:    13,
				AllowNulPrefix2Count: 5,
				MinLen:               8,
				MaxLen:               384,
				Tracks:               bothTracks,
				LenModMask:           3,
			},
			{
				Enabled:           true,
				ByteMask:          [4]uint64{hexSubsetM0, hexSubsetM1, 0, 0},
				ReqMasks:          [3][4]uint64{{0, hexSubsetM1, 0, 0}, {hexSubsetM0, 0, 0, 0}},
				StepMask:          [4]uint64{hexASCIIEven0, 0, 0, 0},
				DecodedMask:       [4]uint64{decPrintM0, decPrintM1, 0, 0},
				MagicPrefix2:      magicPfx2,
				StepStride:        2,
				DecodedKind:       ragel.SubEOFDecodedRadix16,
				MagicPrefix2Count: 11,
				MinLen:            8,
				MaxLen:            384,
				Tracks:            bothTracks,
				LenModMask:        1,
			},
		},
		RequireMinLen: 3,
		RequireMaxLen: 24576,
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
		if n >= 6 && n <= 2048 && maskHas(m, 0xbd) && maskHas(m, 0x9b) {
			return true
		}
		return n >= 10 && n <= 1024 && maskHas(m, 0xbb) && maskHas(m, 0xbf) && maskHas(m, '{')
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
		if n >= 7 && n <= 512 && maskHas(m, ':') && maskHas(m, '\'') && !maskHas(m, '"') {
			return true
		}
		if n >= 7 && n <= 512 && maskHas(m, '"') && maskHas(m, ':') && maskHas(m, '/') && (maskHas(m, '*') || hasJSONCue) {
			return true
		}
		if !hasJSONCue {
			return false
		}
		return maskHas(m, '"') && (maskHas(m, ':') || n >= 24)
	}
	return false
}

// isTarUstarHeader matches the exact fixed-offset POSIX ustar link probe in
// vecplan.NewArchiveLayout (offset 156 in {'1','2'}, offset 157 != 0, offset
// 257..261 == "ustar") in O(1) without running BinaryLayoutReader.Eval.
func isTarUstarHeader(buf []byte) bool {
	return len(buf) >= 263 &&
		(buf[156] == '1' || buf[156] == '2') && buf[157] != 0 &&
		buf[257] == 'u' && buf[258] == 's' && buf[259] == 't' && buf[260] == 'a' && buf[261] == 'r'
}

func structColdPossibleZip(width int, m *[4]uint64, unescaped bool) bool {
	if width < 30 || width > maxProofBytes {
		return false
	}
	if unescaped {
		hasZipCtrl := m[0]&0x7e != 0 ||
			(maskHas(m, '\\') && structColdMaskLetter(m, 'u') && maskHas(m, '0') &&
				((maskHas(m, '3') && maskHas(m, '4')) || (maskHas(m, '1') && maskHas(m, '2'))))
		return hasZipCtrl && structColdMaskLetter(m, 'p') && structColdMaskLetter(m, 'k')
	}
	// ZIP LFH/CDH headers are case-sensitive "PK\x03\x04" or "PK\x01\x02".
	return maskHas(m, 'P') && maskHas(m, 'K') && (m[0]&0x18 == 0x18 || m[0]&0x06 == 0x06)
}

func structColdPossibleArchiveLabel(width int, m *[4]uint64, hasUploadCue, unescaped bool) bool {
	if width < 12 || width > maxProofBytes || (!hasUploadCue && !unescaped) {
		return false
	}
	if !maskHas(m, '=') || !structColdMaskLetter(m, 'l') || !structColdMaskLetter(m, 'k') || !structColdMaskLetter(m, 'n') ||
		!(structColdMaskLetter(m, 't') || structColdMaskLetter(m, 'y') || structColdMaskLetter(m, 'h')) {
		return false
	}
	return unescaped || archiveLayout.PossibleLabel(m)
}

func structColdPossibleArchive(width int, m *[4]uint64, unescaped bool) bool {
	if structColdPossibleZip(width, m, unescaped) {
		return true
	}
	if width >= 263 && width <= maxProofBytes &&
		((unescaped && structColdMaskLetter(m, 'u') && structColdMaskLetter(m, 's') && structColdMaskLetter(m, 't') && structColdMaskLetter(m, 'r')) ||
			(!unescaped && maskHas(m, 'u') && maskHas(m, 's') && maskHas(m, 't') && maskHas(m, 'a') && maskHas(m, 'r') && m[0]&(1<<'1'|1<<'2') != 0)) {
		return true
	}
	return structColdPossibleArchiveLabel(width, m, true, unescaped)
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
	if n >= 11 && maskHas(m, '.') && m[1]&eyJMask1 == eyJMask1 && (isJSONUnesc || c.Flag(fl.jwtHeadLead)) {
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
		(isJSONUnesc || c.Flag(fl.coldWireCue) || c.Flag(fl.coldB64PadCue) || c.Flag(fl.javaDeserTok) || c.Flag(fl.hexMagicLead) ||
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
		bareCand := n <= 256 && (maskHas(m, '.') || maskHas(m, ':')) && (m[2]|m[3]) == 0
		polyCand := n >= 20 && maskHas(m, '.') && maskHas(m, ':') && ((maskHas(m, '$') && maskHas(m, '"')) || (maskHas(m, '@') && ctx.Flag(fl.classicalObject)))
		protoCand := maskHas(m, '_') && structColdMaskLetter(m, 'p') && structColdMaskLetter(m, 'r') && structColdMaskLetter(m, 'o') && structColdMaskLetter(m, 't') &&
			(m[0]&(1<<'"'|1<<'\''|1<<'.') != 0 || maskHas(m, '['))
		factoryCand := (ctx.Flag(fl.coldWireCue) || ctx.Flag(fl.classicalObject)) && mayHaveRuntimeFactory(*m, n)
		if bareCand || polyCand || protoCand || factoryCand {
			return true
		}
	}
	if isPureB64OrHexCandidate(n, m, trim) {
		return true
	}
	if tr == ragel.TrackRaw && n >= 8 && n <= 512 && (ctx.Flag(fl.coldWireCue) || ctx.Flag(fl.coldB64PadCue)) {
		if ctx.Flag(fl.coldWireCue) && maskHas(m, '%') && maskHas(m, '2') && maskHas(m, '5') {
			return true
		}
		const pctB64M0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '/') | (1 << '=') | (1 << '%') | (1 << ' ') | (1 << '\t') | (1 << '\r') | (1 << '\n')
		const pctB64M1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		if (m[0]&^pctB64M0)|(m[1]&^pctB64M1)|m[2]|m[3] == 0 &&
			(trim.LastByte == '=' || (maskHas(m, '%') && maskHas(m, '3') && structColdMaskLetter(m, 'd'))) {
			return true
		}
	}
	if n >= 14 && n <= 16384 && ctx.Flag(fl.classicalExpr) && maskHas(m, '{') && structColdEscapedExpr(m, tr, st, false) {
		return true
	}

	// Padded tail (> maxProofBytes up to 24576 on TrackRaw, or large JSON up to 16384 on Raw/Decoded)
	if n > maxProofBytes {
		if maskHas(m, 0) {
			return false
		}
		fb := trim.FirstByte
		if n <= 16384 && (fb == '{' || fb == '[') &&
			(ctx.Flag(fl.ssTrigJSON) || (tr == ragel.TrackRaw && st.RawMaxBracketNest >= 12) || (tr == ragel.TrackDecoded && st.NormSymbols >= 23)) {
			return true
		}
		if tr != ragel.TrackRaw || !trim.LeadIdent64 {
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
			(structColdMaskLetter(m, 'u') && maskHas(m, '0') && m[0]&(0x3ff<<'0') != 0) ||
			((maskHas(m, '"') || structColdMaskLetter(m, 'n') || maskHas(m, '/')) &&
				(maskHas(m, ':') || maskHas(m, '.') || maskHas(m, '(') || maskHas(m, '=') || maskHas(m, '{'))) {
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
	if n >= 12 && !maskHas(m, 0) && ctx.Flag(fl.ssTrigReqRec) &&
		(maskHas(m, '\n') || maskHas(m, ':')) {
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
	hasMarkupEvtCue := ctx.Flag(fl.ssTrigProve)
	if !hasMarkupEvtCue {
		if cats := ctx.Scratch().TrackCatHits(tr); cats != nil && (cats[CatMarkupTag] != 0 || cats[CatEventProto] != 0) {
			hasMarkupEvtCue = true
		}
	}
	if hasMarkupEvtCue {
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
			((ctx.Flag(fl.coldMiscCue) || ctx.Flag(fl.ssTrigProve)) &&
				(m[0]&(1<<'('|1<<')'|1<<'=') == (1<<'('|1<<')'|1<<'=') ||
					(maskHas(m, '\'') && (maskHas(m, '|') || (maskHas(m, ';') && maskHas(m, ' ')) || (maskHas(m, ' ') && structColdMaskLetter(m, 'r')))) ||
					(maskHas(m, '(') && maskHas(m, '.') && structColdMaskLetter(m, 'r') && structColdMaskLetter(m, 'c')) ||
					(m[0]&(1<<'\''|1<<'"'|1<<'(') != 0 && maskHas(m, ' ') &&
						((structColdMaskLetter(m, 'e') && structColdMaskLetter(m, 'v') && structColdMaskLetter(m, 'a') && structColdMaskLetter(m, 'l')) ||
							(structColdMaskLetter(m, 's') && structColdMaskLetter(m, 'c') && structColdMaskLetter(m, 'r') && structColdMaskLetter(m, 'p')))))) ||
			(m[2]|m[3] != 0 && maskHas(m, 0xef) && maskHas(m, 0xbc)) {
			return true
		}
	}

	// 11. Archive / ResourcePath / Upload filename (ZeroLane-safe)
	if structColdPossibleZip(n, m, false) ||
		structColdPossibleArchiveLabel(n, m, ctx.Flag(fl.coldUploadPathCue), false) {
		return true
	}
	if n >= 263 && n <= maxProofBytes &&
		maskHas(m, 'u') && maskHas(m, 's') && maskHas(m, 't') && maskHas(m, 'a') && maskHas(m, 'r') &&
		m[0]&(1<<'1'|1<<'2') != 0 {
		if b := ctx.Lookbehind(n); len(b) >= 263 && isTarUstarHeader(b) {
			return true
		}
	}
	if (ctx.Flag(fl.coldUploadPathCue) || ctx.Flag(fl.ssTrigDest) || ctx.Flag(fl.ssTrigProve)) && structColdPossibleResourcePrefix(n, m, trim) {
		return true
	}
	hasUploadCue := ctx.Flag(fl.ssTrigUpload) || ctx.Flag(fl.coldUploadPathCue)
	cleanHTTPURL := ctx.Flag(fl.uriSchemeHTTP) && !structColdPossiblePathSubExpr(m, trim) &&
		!maskHas(m, 0) && !maskHas(m, '\t') && trim.TrailWS == 0 && trim.LastByte != '.' &&
		(m[2]|m[3]) == 0 && !maskHas(m, '\'') && !maskHas(m, '"') && !maskHas(m, ';')
	if !cleanHTTPURL && (hasUploadCue || structColdPossiblePathSubExpr(m, trim) || maskHas(m, 0)) &&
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

	// 14. Direct / peeled structural exploit rules (CMDi / SQLi / NoSQLi / LDAPi / SSTI / Path / PHP / Mail CRLF)
	if structColdPeelCandidate(ctx, fl, tr, n, m) {
		return true
	}
	return false
}

func structColdPeelCandidate(ctx *ragel.ActionCtx, fl *payloadFlagIDs, tr ragel.TrackKind, n int, m *[4]uint64) bool {
	if n < 5 || n > maxProofBytes {
		return false
	}
	if tr == ragel.TrackRaw && !ctx.Flag(fl.httpExecutable) && !(n <= 384 && maskHas(m, '`')) {
		return false
	}
	if ctx.Flag(fl.hardCmdUnix) || ctx.Flag(fl.hardUnixShellTok) || ctx.Flag(fl.pipeCommand) ||
		ctx.Flag(fl.trailingBareShellCmd) || ctx.Flag(fl.shellDelay) || ctx.Flag(fl.systemdBad) ||
		ctx.Flag(fl.hardSQLCore) || ctx.Flag(fl.hardSQLConfirm) || ctx.Flag(fl.hardSQLUnionNull) ||
		ctx.Flag(fl.sqlSleepCall) || ctx.Flag(fl.encodedPredicate) || ctx.Flag(fl.sqlDDLOrWaitfor) ||
		ctx.Flag(fl.midSlashDotDot) || ctx.Flag(fl.trailingDotDot) || ctx.Flag(fl.sensFileAnyHit) ||
		ctx.Flag(fl.highRiskFile) || ctx.Flag(fl.pathSensitiveWire) ||
		ctx.Flag(fl.tmplDelims) || ctx.Flag(fl.phpOpenTag) || ctx.Flag(fl.erbOpenTag) ||
		ctx.Flag(fl.sstiDoubleBraceGadget) || ctx.Flag(fl.hardSSTIStandalone) ||
		ctx.Flag(fl.nosqlActivePunct) || ctx.Flag(fl.ssTrigProve) {
		return true
	}
	if ctx.Flag(fl.ssTrigDest) {
		if tr == ragel.TrackRaw {
			const destRawPeelM0 = (1 << '\'') | (1 << '$') | (1 << ';') | (1 << '(') | (1 << '=') | (1 << '&') | (1 << '*') | (1 << '.')
			const destRawPeelM1 = (1 << ('|' - 64)) | (1 << ('`' - 64)) | (1 << ('\\' - 64)) | (1 << ('{' - 64)) | (1 << ('[' - 64))
			if m[0]&destRawPeelM0 != 0 || m[1]&destRawPeelM1 != 0 {
				return true
			}
		} else {
			const destPeelM0 = (1 << '<') | (1 << '>') | (1 << '\'') | (1 << '"') | (1 << '$') | (1 << ';') | (1 << '%') | (1 << '(') | (1 << '=') | (1 << '\n') | (1 << '/')
			const destPeelHTTPM0 = (1 << '<') | (1 << '>') | (1 << '\'') | (1 << '"') | (1 << '$') | (1 << ';') | (1 << '%') | (1 << '(') | (1 << '\n')
			const destPeelM1 = (1 << ('|' - 64)) | (1 << ('`' - 64)) | (1 << ('\\' - 64)) | (1 << ('{' - 64)) | (1 << ('[' - 64))
			m0Gate := uint64(destPeelM0)
			if ctx.Flag(fl.uriSchemeHTTP) {
				m0Gate = destPeelHTTPM0
			}
			if m[0]&m0Gate != 0 || m[1]&destPeelM1 != 0 || m[2]|m[3] != 0 {
				return true
			}
		}
	}
	if maskHas(m, '`') || (m[0]&(1<<'$'|1<<'('|1<<')') == (1<<'$' | 1<<'(' | 1<<')')) {
		return true
	}
	if maskHas(m, '\n') && (maskHas(m, ':') || structColdMaskLetter(m, 'q') || structColdMaskLetter(m, 'v') || structColdMaskLetter(m, 'e')) {
		return true
	}
	if tr == ragel.TrackDecoded && !ctx.Flag(fl.uriSchemeHTTP) {
		const decPeelM0 = (1 << '%') | (1 << ';') | (1 << '<') | (1 << '\'') | (1 << '$') | (1 << '#') | (1 << '!')
		const decPeelM1 = (1 << ('|' - 64)) | (1 << ('`' - 64)) | (1 << ('{' - 64))
		if m[0]&decPeelM0 != 0 || m[1]&decPeelM1 != 0 {
			return true
		}
		if maskHas(m, '.') && (maskHas(m, '/') || maskHas(m, '\\') || maskHas(m, '(')) {
			return true
		}
		if maskHas(m, '=') && (maskHas(m, ' ') || maskHas(m, '(')) {
			return true
		}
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
	if n <= vecplan.MaxNumericView {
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
		(ctx.Flag(fl.coldWireCue) || ctx.Flag(fl.coldB64PadCue) ||
			(tr == ragel.TrackDecoded && !ctx.Flag(fl.uriSchemeHTTP)) ||
			(tr == ragel.TrackRaw && ctx.Flag(fl.ssTrigProve) && !ctx.Flag(fl.uriSchemeHTTP))) {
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
	trBit := uint8(1) << tr
	if s.ranTrack&trBit != 0 {
		return
	}
	s.ranTrack |= trBit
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

	// Padded tail, large JSON (> 2KB..16KB), & VariantPlan padded-tail check (> maxProofBytes up to 24576B)
	if n > maxProofBytes {
		if !maskHas(mask, 0) {
			if n <= 16384 && (trim.FirstByte == '{' || trim.FirstByte == '[') &&
				(c.Flag(fl.ssTrigJSON) || (tr == ragel.TrackRaw && st.RawMaxBracketNest >= 12) || (tr == ragel.TrackDecoded && st.NormSymbols >= 23)) {
				if tr == ragel.TrackRaw && st.RawMaxBracketNest >= 45 {
					emit(scalarBehJSONParser)
					return
				}
				buf := c.Lookbehind(min(n, 16384))
				if len(buf) >= 32 {
					tb := trimScalar(buf)
					if len(tb) >= 32 && (tb[0] == '{' || tb[0] == '[') {
						if p := (*quoteIndex)(nil).scan(tb, true, true, true, mask); p.family != "" {
							if beh := scalarBehCode(p.family); beh != 0 {
								emit(beh)
								return
							}
						}
					}
					if len(buf) == n {
						if jf, ok := ragel.EvalJSONStructureBytesScratch(buf, httpJSONStructureSpec, mask, &s.jsonScratch); ok {
							if jf.DepthExceeded || jf.DupValClassDiffRoleMask&vecplan.KeyPerm != 0 || jf.RuleHits&(1<<7|1<<9|1<<17) != 0 {
								emit(scalarBehJSONParser)
								return
							}
							if jf.DupValClassDiffRoleMask&(vecplan.KeyRole|vecplan.KeyAdmin|vecplan.KeyAction|vecplan.KeyScope) != 0 {
								emit(scalarBehAuthTamper)
								return
							}
						}
					}
				}
			}
			if tr == ragel.TrackRaw && trim.LeadIdent64 {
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
		}
		return
	}

	buf := c.Lookbehind(n)
	if len(buf) != n {
		return
	}

	// Ultra-fast 30ns bypass for clean signed compact JWS (`eyJ...` / `Bearer eyJ...`):
	// when the field is purely JWS token characters (optional Bearer prefix) with a non-empty
	// signature and benign decoded header (no alg=none/kid/jku/x5u), neither WireFormatReader
	// nor any structural cold check can match.
	const jwsTokenM0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '-') | (1 << '.') | (1 << '=')
	const jwsTokenM1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if n >= 11 && maskHas(mask, '.') && (mask[0]&^jwsTokenM0)|(mask[1]&^jwsTokenM1)|mask[2]|mask[3] == 0 &&
		!c.Flag(fl.coldWireCue) && !c.Flag(fl.javaDeserTok) && !c.Flag(fl.hexMagicLead) &&
		!c.Flag(fl.classicalObject) && !c.Flag(fl.ssTrigProve) && !c.Flag(fl.ssTrigUpload) &&
		isBenignSignedJWS(buf, true) {
		return
	}

	// Ultra-fast path for pure Base64 / Hex tokens (no structural punctuation, no '/' prefix,
	// '=' only at trailing pad): jump directly to wire-container (if flagged), variant (if
	// printable Base64), and evalRawPureBase64Stream, skipping JSON/KV/Header/Config/Markup/
	// Bracket/Arrow/Ctrl/SQL/LDAP/Archive/Path/ReqRec/PeelDirect.
	if isPureB64OrHexCandidate(n, mask, trim) && trim.FirstByte != '/' && !c.Flag(fl.ssTrigProve) && !c.Flag(fl.ssTrigUpload) && !c.Flag(fl.coldUploadPathCue) {
		if beh := evalStructWire(c, fl, s, buf, mask, trim, tr, st, false); beh != 0 {
			emit(beh)
			return
		}
		if beh := evalStructVariant(c, fl, s, buf, mask, trim, tr, st); beh != 0 {
			emit(beh)
			return
		}
		if beh := evalRawPureBase64Stream(c, fl, s, trimScalar(buf), mask); beh != 0 {
			emit((beh & 0xff) | structFlagDecodedView)
		}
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
		(c.Flag(fl.classicalExpr) && maskHas(mask, '{') && structColdEscapedExpr(mask, tr, st, false))) {
		wireGateCand := c.Flag(fl.coldWireCue) || (c.Flag(fl.classicalExpr) && maskHas(mask, '{') && structColdEscapedExpr(mask, tr, st, false))
		if !wireGateCand && (c.Flag(fl.classicalObject) || c.Flag(fl.ssTrigJSON)) {
			bareCand := n <= 256 && (maskHas(mask, '.') || maskHas(mask, ':')) && (mask[2]|mask[3]) == 0
			polyCand := n >= 20 && maskHas(mask, '.') && maskHas(mask, ':') && ((maskHas(mask, '$') && maskHas(mask, '"')) || (maskHas(mask, '@') && c.Flag(fl.classicalObject)))
			protoCand := maskHas(mask, '_') && structColdMaskLetter(mask, 'p') && structColdMaskLetter(mask, 'r') && structColdMaskLetter(mask, 'o') && structColdMaskLetter(mask, 't') &&
				(mask[0]&(1<<'"'|1<<'\''|1<<'.') != 0 || maskHas(mask, '['))
			factoryCand := c.Flag(fl.classicalObject) && mayHaveRuntimeFactory(*mask, n)
			wireGateCand = bareCand || polyCand || protoCand || factoryCand
		}
		if wireGateCand {
			if wg, _ := fieldWireGateMask.MatchesMasked(buf, mask); wg != 0 {
				if beh := evalStructWireGateFast(c, fl, buf, mask, tr, st, wg); beh != 0 {
					emit(beh)
					return
				}
			}
		}
	}

	if beh := evalStructColdView(c, s, buf, mask, trim, tr, st, false); beh != 0 {
		emit(beh)
		return
	}

	// JSON-unescaped view pass (TrackRaw when '\' is present, <= maxProofBytes, and escape/structural cue fired).
	if tr == ragel.TrackRaw && maskHas(mask, '\\') && n <= maxProofBytes && hasRealJSONEscape(buf) {
		cats := c.Scratch().TrackCatHits(tr)
		hasMarkupCat := cats != nil && (cats[CatMarkupTag] != 0 || cats[CatEventProto] != 0)
		if (c.Flag(fl.logEscapedSpace) && maskHas(mask, ':')) ||
			c.Flag(fl.ssTrigJSON) || c.Flag(fl.coldWireCue) || c.Flag(fl.coldUploadPathCue) ||
			c.Flag(fl.coldHPPCue) || c.Flag(fl.coldMiscCue) || c.Flag(fl.ssTrigUpload) ||
			c.Flag(fl.ssTrigHPP) || c.Flag(fl.ssTrigReqRec) || c.Flag(fl.ssTrigProve) ||
			c.Flag(fl.classicalObject) || c.Flag(fl.classicalExpr) ||
			c.Flag(fl.classicalMarkup) || hasMarkupCat ||
			(structColdMaskLetter(mask, 'u') && maskHas(mask, '0')) ||
			structColdMaskLetter(mask, 'x') ||
			((maskHas(mask, '"') || structColdMaskLetter(mask, 'n') || maskHas(mask, '/')) &&
				(maskHas(mask, ':') || maskHas(mask, '.') || maskHas(mask, '(') || maskHas(mask, '=') || maskHas(mask, '{'))) {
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
	if wg&(1<<vecplan.RecordJavaDanger) != 0 && wg&(1<<vecplan.RecordJavaBenign) == 0 &&
		(maskHas(m, '.') || maskHas(m, ':')) {
		return scalarBehDeserialization | structFlagRequireScalarVec
	}
	if wg&(1<<vecplan.RecordDotNetDanger) != 0 && wg&(1<<vecplan.RecordDotNetBenign) == 0 &&
		maskHas(m, '.') && (maskHas(m, ',') || maskHas(m, ':') || maskHas(m, '$')) {
		return scalarBehDeserialization | structFlagRequireScalarVec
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

func matchJSONDeserValue(val string, dollarType bool) bool {
	return matchJSONDeserValueMasked(val, dollarType, nil)
}

func matchJSONDeserValueMasked(val string, dollarType bool, rawMask *[4]uint64) bool {
	if len(val) < 12 || len(val) > 512 {
		return false
	}
	var m [4]uint64
	if rawMask != nil {
		if !maskHas(rawMask, '.') && !maskHas(rawMask, ':') {
			return false
		}
		m = vecplan.FoldedMask(*rawMask)
	} else {
		if findStringByte(val, '.') < 0 && findStringByte(val, ':') < 0 {
			return false
		}
		m = computeBytePresenceMask(unsafeStrBytes(val))
	}
	b := unsafeStrBytes(val)
	wg, _ := fieldWireGateMask.MatchesMasked(b, &m)
	if wg&(1<<vecplan.RecordJavaDanger) != 0 && wg&(1<<vecplan.RecordJavaBenign) == 0 {
		return true
	}
	if dollarType && wg&(1<<vecplan.RecordDotNetDanger) != 0 && wg&(1<<vecplan.RecordDotNetBenign) == 0 {
		return true
	}
	return false
}

func evalStructWire(c *ragel.ActionCtx, fl *payloadFlagIDs, s *structColdState, buf []byte, m *[4]uint64, trim *ragel.TrackTrimStats, tr ragel.TrackKind, st *ragel.StreamStats, isJSONUnesc bool) int32 {
	n := len(buf)
	if !structColdNeedWireBuf(c, fl, buf, n, trim, m, tr, isJSONUnesc) {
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
		jf, jfOK := ragel.EvalJSONStructureBytesScratch(buf, httpJSONStructureSpec, m, &s.jsonScratch)
		if jfOK {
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
		// When !isJSONUnesc and scalarStream already evaluated proveScalarCoreWithLinkSkip
		// (which runs jsonParserDifferentialIndexed, pfJSONLarge, pfStructuredJSON, and pfHPP)
		// without setting scalarNavBehavior or settingBodyINI, both calls below are 100% redundant.
		ranScalarStream := !isJSONUnesc && c.Reg(s.spec.regs.scalarNavBehavior) == 0 && !c.Flag(fl.settingBodyINI) &&
			(c.Flag(fl.ssTrigJSON) || c.Flag(fl.ssTrigProve) || c.Flag(fl.ssTrigHPP) ||
				c.Flag(fl.ssTrigReqRec) || c.Flag(fl.ssTrigUpload) || c.Flag(fl.ssTrigDest))
		if !ranScalarStream {
			if n >= 7 && n <= 1024 && (trim.FirstByte == '{' || buf[0] == 0xef) {
				skipDiff := jfOK && jf.Valid && !jf.HasTrailingBytes &&
					!maskHas(m, '\'') && !maskHas(m, '/') && !maskHas(m, '[') && !maskHas(m, ']') &&
					!maskHas(m, 0xef) && !jsonMayHaveCtrlOrNonStdNum(m) &&
					!(maskHas(m, ',') && jsonMayHaveActionableKey(m))
				if !skipDiff {
					if p := jsonParserDifferentialMasked(buf, false, m); p.family != "" {
						if beh := scalarBehCode(p.family); beh != 0 {
							return beh
						}
					}
				}
			}
			if n <= maxProofBytes && (isJSONUnesc || (tr == ragel.TrackRaw && st.RawMaxBracketNest >= 12) || (tr == ragel.TrackDecoded && st.NormSymbols >= 23) || c.Flag(fl.ssTrigJSON)) {
				wantFams := uint32(pfStructuredJSON | pfHPP)
				if !(n < 1030 && jfOK && !jf.DepthExceeded && !(trim.FirstByte == '{' && maskHas(m, '"') && jsonMaskMayNeedSchemaCheck(n, m))) {
					wantFams |= pfJSONLarge
				}
				if p := (literalEvidence{}).proveScalarCoreWithLinkSkip(buf, m, nil, nil, nil, false, nil, nil, ^wantFams); p.family == ClassJSONParser || p.family == ClassAuthTamper || p.family == ClassHPP {
					if beh := scalarBehCode(p.family); beh != 0 {
						return beh
					}
				}
			}
		}
	}

	// 2. Key-value assignment list (HPP / embedded smuggling)
	hasAmpOrSemi := maskHas(m, '&') || maskHas(m, ';')
	hasPctAmp := maskHas(m, '%') && (isJSONUnesc || c.Flag(fl.coldHPPCue) || c.Flag(fl.ssTrigHPP))
	semiUnflagged := maskHas(m, ';') && m[0]&(1<<'/'|1<<' ') == 0 && !c.Flag(fl.uriSchemeHTTP)
	kvCand := maskHas(m, '=') && m[0]&(1<<'\n'|1<<'\r'|1<<'<') == 0 &&
		(hasAmpOrSemi || maskHas(m, ',') || hasPctAmp) &&
		((isJSONUnesc && trim.FirstByte != '{' && trim.FirstByte != '[') || semiUnflagged || (!c.Flag(fl.uriSchemeHTTP) && (c.Flag(fl.ssTrigHPP) || c.Flag(fl.coldHPPCue) || c.Flag(fl.ssTrigReqRec))))
	if kvCand && !isJSONUnesc && !hasAmpOrSemi && !hasPctAmp {
		fb := trim.FirstByte
		if !(isASCIIAlphaByte(fb) || fb == '_' || fb == '$' || fb == '?') {
			kvCand = false
		}
	}
	if kvCand && !isJSONUnesc && !maskHas(m, '%') && !maskHas(m, ';') && countByteSlice(buf, '=') < 2 {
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
		if p := hppScalarTokens(nil, buf, m, unknownScalarFacts); p.family != "" {
			if beh := scalarBehCode(p.family); beh != 0 {
				return beh | structFlagNotOpaqueBody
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
				if hf.MatchedPairBits&(1<<0) != 0 || (strongBreak && (hf.HasUnicodeLineSep || hf.StrongKey)) {
					if strongBreak || (tr == ragel.TrackDecoded && maskHas(&st.RawByteMask, '%')) {
						flags := structFlagNotOpaqueBody | structFlagRequireScalarVec | structFlagRequireNoProse
						if !((tr == ragel.TrackDecoded || isJSONUnesc) && strongBreak && (hf.MatchedPairBits&(1<<0) != 0 || hf.StrongKey)) {
							flags |= structFlagPayloadSkip
							if tr == ragel.TrackDecoded && !isJSONUnesc {
								flags |= structFlagFormOrCookieDec
							}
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
		hasMarkupCat := isJSONUnesc || c.Flag(fl.ssTrigProve)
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
		mayBracket := isJSONUnesc || c.Flag(fl.coldMiscCue) || (maskHas(m, '/') && maskHas(m, '*')) || maskHas(m, '!') ||
			(maskHas(m, '+') && (maskHas(m, '(') || maskHas(m, '\'') || maskHas(m, '"'))) ||
			(maskHas(m, '\\') && (structColdMaskLetter(m, 'u') || structColdMaskLetter(m, 'x')))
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
		scalarFilterCand := fspec == httpDirFilterSpec &&
			((maskHas(m, '\'') && (maskHas(m, '|') || (maskHas(m, ';') && maskHas(m, ' ')) || (maskHas(m, ' ') && structColdMaskLetter(m, 'r')))) ||
				(maskHas(m, '(') && maskHas(m, '.') && structColdMaskLetter(m, 'r') && structColdMaskLetter(m, 'c')) ||
				(maskHas(m, ' ') && structColdMaskLetter(m, 'e') && structColdMaskLetter(m, 'v') && structColdMaskLetter(m, 'a') && structColdMaskLetter(m, 'l')) ||
				(maskHas(m, ' ') && structColdMaskLetter(m, 's') && structColdMaskLetter(m, 'c') && structColdMaskLetter(m, 'r') && structColdMaskLetter(m, 'p')))
		mayFilter := scalarFilterCand ||
			(m[0]&(1<<'$'|1<<':') == (1<<'$'|1<<':') && trim.FirstByte == '{') ||
			((isJSONUnesc || c.Flag(fl.coldMiscCue) || c.Flag(fl.ssTrigProve)) && m[0]&(1<<'('|1<<')'|1<<'=') == (1<<'('|1<<')'|1<<'=')) ||
			(m[2]|m[3] != 0 && maskHas(m, 0xef) && maskHas(m, 0xbc) && (maskHas(m, 0x88) || maskHas(m, 0x89)))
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
	if n >= 263 && n <= maxProofBytes && isTarUstarHeader(buf) {
		return scalarBehFileUpload | structFlagNotPath | structFlagNotHeader | structFlagRequireScalarVec
	}
	if (structColdPossibleZip(n, m, false) && find2BytesStream(buf, 'P', 'K') >= 0) ||
		structColdPossibleArchiveLabel(n, m, c.Flag(fl.coldUploadPathCue), false) {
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
	if hasUploadFlag && maskHas(m, '=') && (maskHas(m, '`') || (maskHas(m, '$') && maskHas(m, '('))) {
		if idx := findFilenameEqStream(buf); idx >= 0 {
			fn := trimFilenameTokenStream(buf[idx:])
			if len(fn) >= 4 && (findByte(fn, '`') >= 0 || find2BytesStream(fn, '$', '(') >= 0) {
				fm := computeBytePresenceMask(fn)
				if ff, ok := httpPathNameSpec.EvalBytes(fn, fm); ok && ff.HasSubExpr && ff.SubExprWordBits != 0 {
					return scalarBehCommand
				}
			}
		}
	}
	cleanHTTPURLView := !isJSONUnesc && c.Flag(fl.uriSchemeHTTP) && !structColdPossiblePathSubExpr(m, trim) &&
		!maskHas(m, 0) && !maskHas(m, '\t') && trim.TrailWS == 0 && trim.LastByte != '.' &&
		(m[2]|m[3]) == 0 && !maskHas(m, '\'') && !maskHas(m, '"') && !maskHas(m, ';')
	if !cleanHTTPURLView && (hasUploadFlag || structColdPossiblePathSubExpr(m, trim) || maskHas(m, 0)) && structColdPossiblePath(n, m, trim, hasUploadFlag) {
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

	// 12b. Unified direct / peeled syntax rules (CMDi / SQLi / NoSQLi / LDAPi / SSTI / Path / PHP / Mail CRLF)
	if isJSONUnesc || structColdPeelCandidate(c, fl, tr, n, m) {
		if beh := evalPeelAndDirectStream(c, fl, buf, m, tr, isJSONUnesc, false); beh != 0 {
			return beh
		}
	}

	// 13. Wire container format evaluation (PHP / XML / YAML / Pickle / Java / DotNet / Hessian / JWS / Base64)
	if beh := evalStructWire(c, fl, s, buf, m, trim, tr, st, isJSONUnesc); beh != 0 {
		return beh
	}

	// 14. VariantPlan peeled / folded / hex-escaped / NUL-elided / Base64 / padded-tail signals
	if isJSONUnesc {
		if n >= 14 && (maskHas(m, '.') || maskHas(m, ':')) && !c.Flag(fl.docRefSuppressed) {
			if wg, _ := fieldWireGateMask.MatchesMasked(buf, m); wg != 0 {
				if beh := evalStructWireGateFast(c, fl, buf, m, tr, st, wg); beh != 0 {
					return beh | structFlagRequireNoProse
				}
			}
		}
		if isPureB64OrHexCandidate(n, m, trim) {
			if beh := evalRawPureBase64Stream(c, fl, s, trimScalar(buf), m); beh != 0 {
				return (beh & 0xff) | structFlagDecodedView
			}
		}
	} else {
		if tr == ragel.TrackRaw && c.Flag(fl.coldWireCue) && n >= 13 && maskHas(m, '$') && maskHas(m, '_') &&
			containsMIMEFoldASCII(buf, "_$$nd_func$$_") {
			return scalarBehDeserialization | structFlagRequireScalarVec
		}
		if beh := evalStructVariant(c, fl, s, buf, m, trim, tr, st); beh != 0 {
			return beh
		}
		// Case-preserving pure-Base64, double-Base64, URL-encoded %3D Base64, & pure-Hex encoded token check (8..384B):
		// handles hex-encoded commands/SQLi, short Base64, binary-magic Base64, and double/triple Base64.
		if isPureB64OrHexCandidate(n, m, trim) {
			if beh := evalRawPureBase64Stream(c, fl, s, trimScalar(buf), m); beh != 0 {
				return (beh & 0xff) | structFlagDecodedView
			}
		} else if tr == ragel.TrackRaw && maskHas(m, '%') && n >= 10 && n <= 512 && (c.Flag(fl.coldWireCue) || c.Flag(fl.coldB64PadCue)) {
			const pctB64M0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '/') | (1 << '=') | (1 << '%') | (1 << ' ') | (1 << '\t') | (1 << '\r') | (1 << '\n')
			const pctB64M1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
			if (m[0]&^pctB64M0)|(m[1]&^pctB64M1)|m[2]|m[3] == 0 {
				tb := trimScalar(buf)
				if sliceHasSuffixASCII(tb, "%3d") {
					if dec, ok := singlePercentDecodeUTF8(tb, false, s.pctBuf[:0]); ok && len(dec) >= 8 && len(dec) <= 384 && (len(dec)&3) != 1 {
						dm := computeBytePresenceMask(dec)
						if isPureBase64Mask(&dm) {
							if beh := evalRawPureBase64Stream(c, fl, s, dec, &dm); beh != 0 {
								return (beh & 0xff) | structFlagDecodedView
							}
						}
					}
				}
			}
		}
		// Double-encoded decoded track still carrying '%': peel one more URL layer on stack
		// and evaluate unified peel/direct rules (covers %252e%252e%252f, %253bwhoami, %2528%257c%2528, etc.).
		if tr == ragel.TrackDecoded && maskHas(m, '%') && n <= maxProofBytes && !c.Flag(fl.uriSchemeHTTP) && hasPctHexBytes(buf) {
			k := unescapePctFormInto(s.pctBuf[:], buf)
			if k >= 5 && k != n {
				pBuf := s.pctBuf[:k]
				pMask := computeBytePresenceMask(pBuf)
				if beh := evalPeelAndDirectStream(c, fl, pBuf, &pMask, ragel.TrackDecoded, true, false); beh != 0 {
					return beh | structFlagDecodedView
				}
			}
		}
	}

	return 0
}

func evalStructReqRecord(c *ragel.ActionCtx, fl *payloadFlagIDs, buf []byte, m *[4]uint64, tr ragel.TrackKind, st *ragel.StreamStats, isJSONUnesc bool) int32 {
	n := len(buf)
	if n < 12 || n > maxProofBytes || maskHas(m, 0) {
		return 0
	}
	if !isJSONUnesc && !c.Flag(fl.ssTrigReqRec) && !c.Flag(fl.coldHPPCue) {
		return 0
	}
	if isJSONUnesc && !hasHTTPReqRecordCue(buf, m) {
		return 0
	}
	const rrFlags = structFlagNotHeader | structFlagNotPath | structFlagRequireScalarVec | structFlagRequireNoProse
	if !maskHas(m, '\n') && maskHas(m, ':') {
		if p := singleLineHeaderSpoofProof(trimScalar(buf)); p.family != "" {
			if beh := scalarBehCode(p.family); beh != 0 {
				return beh | rrFlags
			}
		}
	}
	if n < 14 || (!maskHas(m, '\n') && !(maskHas(m, ':') && (maskHas(m, '/') || maskHas(m, '\r')))) {
		return 0
	}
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
	if maskHas(m, ':') && (maskHas(m, '\n') || trimScalar(buf)[0] == ':') {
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
			c0 == 'A' || c0 == 'B' || (c0 >= 'E' && c0 <= 'H') ||
			!isPrintableBase64Token(buf, true) {
			pureB64 = false
		}
	}
	leadSlashB64 := trim.FirstByte == '/' && n >= 9 && n <= 6144 && isPureBase64Mask(m) && isPrintableBase64Token(buf[trim.LeadWS+1:], true)
	allowB64 := leadSlashB64 || pureB64 || (maskHas(m, '{') && maskHas(m, '"')) || (maskHas(m, '%') && structColdMaskLetter(m, 'd'))
	hasQB64 := allowB64 && maskHas(m, '"') && n >= 14 && n <= 6144 && hasQuotedBase64Span(buf, 12)
	needB64 := allowB64 && n >= 8 && n <= 6144 && (pureB64 || leadSlashB64 || hasQB64)

	needPaddedTail := false
	if n >= 256 && n <= 24576 && trim.LeadIdent64 {
		const tailDelim0 = (1 << ';') | (1 << '&') | (1 << '<') | (1 << '%') | (1 << '\'') | (1 << '"') | (1 << '(') | (1 << '$')
		const tailDelim1 = (1 << ('|' - 64)) | (1 << ('{' - 64)) | (1 << ('\\' - 64)) | (1 << ('`' - 64))
		needPaddedTail = m[0]&tailDelim0 != 0 || m[1]&tailDelim1 != 0
	}
	needPct := maskHas(m, '%') && n <= maxProofBytes && hasPctHexBytes(buf)
	topFoldHigh := (m[2]|m[3] != 0) && m[3] != 0 && (m[3]&^scalarFoldAllowedLeadMask3 == 0)
	needFold := n <= vecplan.MaxNumericView && (topFoldHigh || m[0]&(1<<'\r'|1<<'\b') != 0)
	hasHexDigit := m[0]&(0x3ff<<'0') != 0 || m[1]&((uint64(0x3f)<<('A'-64))|(uint64(0x3f)<<('a'-64))) != 0
	needHexEsc := n <= maxProofBytes && maskHas(m, '\\') && (structColdMaskLetter(m, 'x') || structColdMaskLetter(m, 'u')) && hasHexDigit && hasHexOrUniEscape(buf)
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
		if sf.PeeledLayers == 1 && !sf.Base64Decoded && !sf.PaddedTail && !hasNUL && !needHexEsc {
			if isForm && hitsLo == (1<<vecplan.SignalWebShell) {
				hitsLo = 0
			} else if n >= 200 {
				hitsLo &^= (1 << vecplan.SignalWebShell) | (1 << vecplan.SignalCMD)
			}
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

	// Fast pure-fold path (<= 256B, no %/NUL/escape/B64/tail): matches VariantReader.Folded
	// 100% identically in ~50ns instead of ~13,500ns.
	if needFold && !needPct && !hasNUL && !needHexEsc && !needB64 && !needPaddedTail {
		fr := scalarFoldPlan.Apply(s.pctBuf[:vecplan.MaxNumericView], buf, nil)
		if fr.Status != 0 || fr.Bytes <= 0 {
			return 0
		}
		fBuf := s.pctBuf[:fr.Bytes]
		fMask := computeBytePresenceMask(fBuf)
		bLo, _ := scalarSignals.Base.MatchesMasked(fBuf, &fMask)
		eLo, _ := scalarSignals.Nested.MatchesMasked(fBuf, &fMask)
		hitsLo := bLo | eLo
		if hitsLo == 0 {
			return 0
		}
		if n >= 200 {
			hitsLo &^= (1 << vecplan.SignalWebShell) | (1 << vecplan.SignalCMD)
		}
		if tr == ragel.TrackDecoded && hitsLo&(1<<vecplan.SignalXSS) != 0 && rawHTMLEntOnly {
			hitsLo &^= 1 << vecplan.SignalXSS
		}
		if b := scalarMaskToBehCode(hitsLo); b != 0 {
			return b | structFlagDecodedView | structFlagRequireScalarVec | structFlagRequireNoProse
		}
		return 0
	}

	// Fast multi-layer %XX (1..4 layers + optional <=256B fold) and \x/\u paths in evalStructVariant:
	// evaluates VariantFacts.Layers[0..3] + Folded directly on stack buffers (~80ns) instead of
	// running VariantReader (~13,500ns). Bails out ONLY when allowB64 sees an inner Base64 token
	// or layer 2+ may match Search/First DFAs.
	if needPct && !hasNUL && !needHexEsc && !needB64 && !needPaddedTail && n <= maxProofBytes {
		evalFoldLayer := func(src []byte, sm *[4]uint64) uint64 {
			if len(src) > vecplan.MaxNumericView {
				return 0
			}
			if (sm[2]|sm[3] == 0) && sm[0]&(1<<'\r'|1<<'\b') == 0 {
				return 0
			}
			var fBuf [vecplan.MaxNumericView]byte
			fr := scalarFoldPlan.Apply(fBuf[:], src, nil)
			if fr.Status != 0 || fr.Bytes <= 0 {
				return 0
			}
			fb := fBuf[:fr.Bytes]
			fm := computeBytePresenceMask(fb)
			bLo, _ := scalarSignals.Base.MatchesMasked(fb, &fm)
			eLo, _ := scalarSignals.Nested.MatchesMasked(fb, &fm)
			return bLo | eLo
		}
		evalFastPctLayers := func(plusAsSpace bool) (beh int32, terminal bool) {
			var hitsLo uint64
			var peeledLayers uint8
			if needFold {
				if fHits := evalFoldLayer(buf, m); fHits != 0 {
					hitsLo |= fHits
					peeledLayers = 1
				}
			}
			cur := buf
			useSecond := false
			for layer := 1; layer <= 4; layer++ {
				dst := s.pctBuf[:]
				if useSecond {
					dst = s.pctBuf2[:]
				}
				pN, pMask, shortened := unescapePctVariantFast(dst, cur, plusAsSpace)
				if !shortened || pN == 0 {
					break
				}
				p := dst[:pN]
				if allowB64 &&
					((len(p) >= 8 && isPureBase64Mask(&pMask) && isPrintableBase64Token(p, true)) ||
						(maskHas(&pMask, '"') && len(p) >= 14 && hasQuotedBase64Span(p, 12))) {
					return 0, false
				}
				var lHits uint64
				if layer == 1 {
					bLo, _ := scalarSignals.Base.MatchesMasked(p, &pMask)
					lHits = bLo | evalFoldLayer(p, &pMask)
				} else {
					if (len(p) >= 7 && pMask[0]&(0x3ff<<'0') != 0 && pMask[0]&(1<<'='|1<<'<'|1<<'>'|1<<'!') != 0 && mayHaveVariantSearch(p)) ||
						(len(p) >= 7 && maskHas(&pMask, '{') && maskHas(&pMask, '}') && pMask[0]&(0x3ff<<'0') != 0 && pMask[0]&(1<<'-'|1<<'*'|1<<'/'|1<<'+') != 0 && find2BytesStream(p, '{', '{') >= 0 && find2BytesStream(p, '}', '}') >= 0) {
						return 0, false
					}
					bLo, _ := scalarSignals.Base.MatchesMasked(p, &pMask)
					eLo, _ := scalarSignals.Nested.MatchesMasked(p, &pMask)
					lHits = bLo | eLo | evalFoldLayer(p, &pMask)
				}
				if lHits != 0 {
					hitsLo |= lHits
					peeledLayers = uint8(layer)
				}
				if !maskHas(&pMask, '%') || !hasPctHexBytes(p) {
					break
				}
				cur = p
				useSecond = !useSecond
			}
			if hitsLo == 0 {
				return 0, true
			}
			if n > 576 {
				hitsLo &^= 1 << vecplan.SignalPath
			}
			if plusAsSpace && peeledLayers >= 2 && hitsLo&(1<<vecplan.SignalSQL) != 0 {
				hitsLo &^= 1 << vecplan.SignalSQL
			}
			if peeledLayers == 1 {
				if plusAsSpace && hitsLo == (1<<vecplan.SignalWebShell) {
					hitsLo = 0
				} else if n >= 200 {
					hitsLo &^= (1 << vecplan.SignalWebShell) | (1 << vecplan.SignalCMD)
				}
			}
			if tr == ragel.TrackDecoded && hitsLo&(1<<vecplan.SignalXSS) != 0 && rawHTMLEntOnly {
				hitsLo &^= 1 << vecplan.SignalXSS
			}
			if b := scalarMaskToBehCode(hitsLo); b != 0 {
				extra := structFlagDecodedView | structFlagRequireScalarVec | structFlagRequireNoProse
				if plusAsSpace {
					extra |= structFlagFormOnly
				}
				return b | extra, true
			}
			return 0, true
		}
		if bLit, okLit := evalFastPctLayers(false); okLit {
			if bLit != 0 {
				return bLit
			}
			if !maskHas(m, '+') {
				return 0
			}
			if bForm, okForm := evalFastPctLayers(true); okForm {
				return bForm
			}
		}
	} else if needHexEsc && !needPct && !hasNUL && !needFold && !needB64 && !needPaddedTail && n <= maxProofBytes {
		var uMask [4]uint64
		uBuf, _, okU := requestHexPlan.Decode(s.pctBuf[:0:len(s.pctBuf)], buf, &uMask)
		if okU {
			if len(uBuf) >= n {
				return 0
			}
			bLo, _ := scalarSignals.Base.MatchesMasked(uBuf, &uMask)
			eLo, _ := scalarSignals.Nested.MatchesMasked(uBuf, &uMask)
			hitsLo := bLo | eLo
			if n > 576 {
				hitsLo &^= 1 << vecplan.SignalPath
			}
			if tr == ragel.TrackDecoded && hitsLo&(1<<vecplan.SignalXSS) != 0 && rawHTMLEntOnly {
				hitsLo &^= 1 << vecplan.SignalXSS
			}
			if b := scalarMaskToBehCode(hitsLo); b != 0 {
				return b | structFlagDecodedView | structFlagRequireScalarVec | structFlagRequireNoProse
			}
			return 0
		}
	} else if pureB64 && !needPct && !hasNUL && !needFold && !needHexEsc && !needPaddedTail && !leadSlashB64 && !hasQB64 && n <= maxProofBytes {
		tb := trimScalar(buf)
		if dN, okB := decodeRawB64Into(s.pctBuf[:], tb); okB && dN > 0 {
			dec := s.pctBuf[:dN]
			dMask := computeBytePresenceMask(dec)
			simpleDec := dMask[0]&((1<<0)|(1<<'\r')|(1<<'\b')|(1<<'%')) == 0 &&
				!maskHas(&dMask, '\\') && (dMask[2]|dMask[3]) == 0 && (dN < 256 || !hasLeadIdent64(dec)) &&
				!(dN >= 8 && isPureBase64Mask(&dMask) && isPrintableBase64Token(dec, true)) &&
				!(maskHas(&dMask, '"') && dN >= 14 && hasQuotedBase64Span(dec, 12)) &&
				!(dN >= 6 && dMask[0]&(0x3ff<<'0') != 0 && dMask[0]&(1<<'='|1<<'<'|1<<'>'|1<<'!') != 0) &&
				!(dN >= 7 && maskHas(&dMask, '{') && maskHas(&dMask, '}') && dMask[0]&(0x3ff<<'0') != 0 && dMask[0]&(1<<'-'|1<<'*'|1<<'/'|1<<'+') != 0 && find2BytesStream(dec, '{', '{') >= 0 && find2BytesStream(dec, '}', '}') >= 0)
			if simpleDec {
				bLo, _ := scalarSignals.Base.MatchesMasked(dec, &dMask)
				eLo, _ := scalarSignals.Nested.MatchesMasked(dec, &dMask)
				if (bLo | eLo) == 0 {
					return 0
				}
			}
		}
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
	if len(tb) < 4 || len(tb) > 6144 {
		return 0
	}
	if len(tb) <= maxProofBytes {
		fl := &s.spec.flags
		if beh := evalBase64PeelLayers(c, fl, tb, m); beh != 0 {
			return beh & 0xff
		}
	}
	if len(tb) < 6 {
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
	// Fast O(1) direct path when decoded Base64 bytes cannot trigger any nested
	// peeling, folding, escaping, NUL-elision, padded-tail, nested Base64, or
	// Direct.Search/Direct.First patterns (matches VariantReader 100% identically).
	hasNested := maskHas(m, 0) || maskHas(m, '\\') ||
		(maskHas(m, '%') && hasPctHexBytes(tb)) ||
		(m[2]|m[3] != 0) || maskHas(m, '\b') || maskHas(m, '\r') ||
		hasLeadIdent64(tb) ||
		(len(tb) >= 8 && isPureBase64Mask(m) && isPrintableBase64Token(tb, true)) ||
		(maskHas(m, '"') && len(tb) >= 14 && hasQuotedBase64Span(tb, 12)) ||
		(len(tb) >= 7 && m[0]&(0x3ff<<'0') != 0 && m[0]&(1<<'='|1<<'<'|1<<'>'|1<<'!') != 0 && mayHaveVariantSearch(tb)) ||
		(len(tb) >= 7 && maskHas(m, '{') && maskHas(m, '}') && m[0]&(0x3ff<<'0') != 0 && m[0]&(1<<'-'|1<<'*'|1<<'/'|1<<'+') != 0 && find2BytesStream(tb, '{', '{') >= 0 && find2BytesStream(tb, '}', '}') >= 0)
	if !hasNested {
		bLo, _ := scalarSignals.Base.MatchesMasked(tb, m)
		eLo, _ := scalarSignals.Nested.MatchesMasked(tb, m)
		hitsLo := bLo | eLo
		if st.BytesTotal > 576 {
			hitsLo &^= 1 << vecplan.SignalPath
		}
		return scalarMaskToBehCode(hitsLo)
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

// isBenignSignedJWS returns true iff buf is a standalone (or `Bearer `) 3-part
// compact JWS (`eyJ<hdr>.<payload>.<sig>`) with a non-empty signature and a
// benign decoded JSON header containing none of "none", "kid", "jku", or "x5u".
// Such tokens provably produce zero WireFormatReader JWS alerts.
func isBenignSignedJWS(buf []byte, charsPreverified bool) bool {
	tb := trimScalar(buf)
	if len(tb) > 7 && hasPrefixFoldASCII(tb, "bearer ") {
		tb = trimScalar(tb[7:])
	}
	if len(tb) < 15 || tb[0] != 'e' || tb[1] != 'y' || tb[2] != 'J' {
		return false
	}
	if charsPreverified && findByte(tb, ' ') >= 0 {
		return false
	}
	dot1 := findByte(tb, '.')
	if dot1 < 8 || dot1 > 256 {
		return false
	}
	dot2Rel := findByte(tb[dot1+1:], '.')
	if dot2Rel < 4 {
		return false
	}
	dot2 := dot1 + 1 + dot2Rel
	if dot2+1 >= len(tb) || findByte(tb[dot2+1:], '.') >= 0 {
		return false
	}
	if !charsPreverified {
		for i := 0; i < len(tb); i++ {
			if i == dot1 || i == dot2 {
				continue
			}
			c := tb[i]
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '=') {
				return false
			}
		}
	}
	var hdrBuf [256]byte
	hn, ok := decodeRawB64Into(hdrBuf[:], tb[:dot1])
	if !ok || hn < 6 || hdrBuf[0] != '{' || hdrBuf[hn-1] != '}' {
		return false
	}
	hdr := hdrBuf[:hn]
	var hdrLetters uint64
	for i := 0; i < hn; i++ {
		c := hdr[i] | 0x20
		if c >= 'a' && c <= 'z' {
			hdrLetters |= 1 << (c - 'a')
		}
	}
	const dangerLetters = (1 << ('n' - 'a')) | (1 << ('j' - 'a')) | (1 << ('k' - 'a')) | (1 << ('x' - 'a'))
	if hdrLetters&dangerLetters == 0 {
		return true
	}
	if hdrLetters&(1<<('n'-'a')) != 0 && fastSeekLowerNeedle(hdr, "none") >= 0 {
		return false
	}
	if hdrLetters&(1<<('j'-'a')) != 0 && fastSeekLowerNeedle(hdr, "jku") >= 0 {
		return false
	}
	if hdrLetters&(1<<('x'-'a')) != 0 && fastSeekLowerNeedle(hdr, "x5u") >= 0 {
		return false
	}
	if hdrLetters&(1<<('k'-'a')) != 0 && fastSeekLowerNeedle(hdr, "kid") >= 0 {
		// Benign alphanumeric/UUID/hyphen/dot "kid" cannot match jwtKidDanger
		// ("../", "..\", ";", "|", "/etc/", "/proc/", "/dev/null", "' union ", `" union `).
		for i := 0; i < len(hdr); i++ {
			switch hdr[i] {
			case '/', '\\', ';', '|', '\'', ' ':
				return false
			case '.':
				if i+1 < len(hdr) && hdr[i+1] == '.' {
					return false
				}
			}
		}
	}
	return true
}

// isPrintableBase64Token mirrors ragel/variant_radix.go radixProbe.accept + ok
// in O(len(seg)) with zero heap allocations, rejecting binary/non-printable
// Base64 strings within the first 4 decoded bytes.
func isPrintableBase64Token(seg []byte, outer bool) bool {
	n, pad, decoded, printable := 0, 0, 0, 0
	var alphabet, left uint8
	var word uint16
	space := false
	for i := 0; i < len(seg); i++ {
		b := seg[i]
		if b == ' ' || (b >= '\t' && b <= '\r') {
			if n != 0 {
				space = true
			}
			continue
		}
		if space {
			return false
		}
		if b == '=' {
			pad++
			continue
		}
		if pad != 0 {
			return false
		}
		var x uint16
		var cls uint8
		switch {
		case b >= 'A' && b <= 'Z':
			x = uint16(b - 'A')
		case b >= 'a' && b <= 'z':
			x = uint16(b-'a') + 26
		case b >= '0' && b <= '9':
			x = uint16(b-'0') + 52
		case b == '+':
			x, cls = 62, 64
		case b == '/':
			x, cls = 63, 64
		case b == '-':
			x, cls = 62, 128
		case b == '_':
			x, cls = 63, 128
		default:
			return false
		}
		if outer && n == 0 && (x < 2 || (x >= 4 && x < 8)) {
			return false
		}
		alphabet |= cls
		if alphabet == 192 {
			return false
		}
		n++
		word = (word << 6) | x
		left += 6
		if left < 8 {
			continue
		}
		left -= 8
		c := byte(word >> left)
		if (c < 32 && c != '\t' && c != '\r' && c != '\n') || c == 127 {
			return false
		}
		if c < 127 {
			printable++
		}
		decoded++
	}
	if decoded < 6 || n < 8 || (n&3) == 1 || printable*100 < decoded*85 {
		return false
	}
	if alphabet != 128 && (n+pad)&3 == 0 && pad > 2 {
		return false
	}
	return true
}

// hasQuotedBase64Span reports whether buf contains a quoted span `"..."` of
// length [minLen, 512] that satisfies VariantSpec's radixStream probe.
func hasQuotedBase64Span(buf []byte, minLen int) bool {
	inside := false
	start := 0
	for i := 0; i < len(buf); i++ {
		if buf[i] == '"' {
			if inside {
				w := i - start
				if w >= minLen && w <= 512 && isPrintableBase64Token(buf[start:i], true) {
					return true
				}
			}
			inside = !inside
			start = i + 1
		}
	}
	return false
}

func hasLeadIdent64(b []byte) bool {
	if len(b) < 256 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := b[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// mayHaveVariantSearch matches the exact keyword/boundary precondition of
// VariantSpec.Search (`[0-9'")][ \t]*(?i:or|and|xor)[ \t(]*[0-9]+[ \t]*[=<>!][=>]?[ \t]*[0-9]+`).
func mayHaveVariantSearch(b []byte) bool {
	n := len(b)
	for i := 1; i+5 < n; i++ {
		c := b[i] | 0x20
		var kwLen int
		if c == 'o' && (b[i+1]|0x20) == 'r' {
			kwLen = 2
		} else if c == 'a' && (b[i+1]|0x20) == 'n' && (b[i+2]|0x20) == 'd' {
			kwLen = 3
		} else if c == 'x' && (b[i+1]|0x20) == 'o' && (b[i+2]|0x20) == 'r' {
			kwLen = 3
		} else {
			continue
		}
		// Preceded by optional spaces/tabs then [0-9'")].
		p := i - 1
		for p >= 0 && (b[p] == ' ' || b[p] == '\t') {
			p--
		}
		if p < 0 {
			continue
		}
		pc := b[p]
		if !((pc >= '0' && pc <= '9') || pc == '\'' || pc == '"' || pc == ')') {
			continue
		}
		// Followed by optional [ \t(] then digit.
		q := i + kwLen
		for q < n && (b[q] == ' ' || b[q] == '\t' || b[q] == '(') {
			q++
		}
		if q < n && b[q] >= '0' && b[q] <= '9' {
			return true
		}
	}
	return false
}

func hasRealJSONEscape(buf []byte) bool {
	for i := 0; i+1 < len(buf); i++ {
		if buf[i] == '\\' {
			c := buf[i+1]
			switch c {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't', 'u', 'U', 'x', 'X', '0', '1', '2', '3', '4', '5', '6', '7':
				return true
			}
		}
	}
	return false
}

func hasPHPSerLead(buf []byte) bool {
	for i := 0; i+4 < len(buf); i++ {
		if buf[i] != ':' {
			continue
		}
		if i == 0 {
			continue
		}
		prev := buf[i-1]
		if prev != 'O' && prev != 'o' && prev != 'a' && prev != 'C' && prev != 'c' && prev != 's' {
			continue
		}
		j := i + 1
		if j < len(buf) && buf[j] == '+' {
			j++
		}
		digStart := j
		for j < len(buf) && buf[j] >= '0' && buf[j] <= '9' {
			j++
		}
		if j > digStart && j < len(buf) && buf[j] == ':' {
			return true
		}
	}
	return false
}

func hasSuspiciousJWSInBuf(buf []byte) bool {
	for off := 0; off+11 <= len(buf); {
		idx := fastSeekLowerNeedle(buf[off:], "eyj")
		if idx < 0 {
			return false
		}
		pos := off + idx
		off = pos + 3
		if buf[pos] != 'e' || buf[pos+1] != 'y' || buf[pos+2] != 'J' {
			continue
		}
		// Extract the contiguous JWS token (`[A-Za-z0-9._-=]`) starting at pos.
		end := pos + 3
		for end < len(buf) {
			c := buf[end]
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '=' {
				end++
			} else {
				break
			}
		}
		tok := buf[pos:end]
		dot1 := findByte(tok, '.')
		if dot1 < 4 || dot1+2 >= len(tok) {
			off = end
			continue
		}
		if findByte(tok[dot1+1:], '.') < 1 {
			off = end
			continue
		}
		if !isBenignSignedJWS(tok, true) {
			return true
		}
		off = end
	}
	return false
}

func hasWireB64Header(buf []byte) bool {
	// Decode the first 8 Base64 chars (6 bytes) to check if the payload can start with
	// any Pure-Base64-admitted wire container magic (SkipPureBase64Formats excludes XML/YAML/JWS).
	var pfx [6]byte
	out := 0
	var acc uint32
	bits := 0
	for i := 0; i < len(buf) && out < 6; i++ {
		c := buf[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		var v uint32
		switch {
		case c >= 'A' && c <= 'Z':
			v = uint32(c - 'A')
		case c >= 'a' && c <= 'z':
			v = uint32(c-'a') + 26
		case c >= '0' && c <= '9':
			v = uint32(c-'0') + 52
		case c == '+' || c == '-':
			v = 62
		case c == '/' || c == '_':
			v = 63
		default:
			return false
		}
		acc = (acc << 6) | v
		bits += 6
		if bits >= 8 {
			bits -= 8
			pfx[out] = byte(acc >> uint(bits))
			out++
		}
	}
	if out < 4 {
		return false
	}
	b0, b1, b2, b3 := pfx[0], pfx[1], pfx[2], pfx[3]
	switch b0 {
	case 0xac:
		return b1 == 0xed && b2 == 0x00 && b3 == 0x05
	case 0x00:
		return b1 == 0x01 && b2 == 0x00 && b3 == 0x00
	case 0xff:
		return b1 == 0x01
	case 0x80:
		return b1 >= 2 && b1 <= 5
	case 0x04:
		if b1 != 0x08 {
			return false
		}
		switch b2 {
		case 'o', 'u', 'U', 'c', '[', '{', 'I', 'e', 'S', ':', '/', 'C', 'l', '"':
			return true
		}
		return false
	case 0x1f:
		return b1 == 0x8b
	case 'x':
		return b1 == 0x01 || b1 == 0x5e || b1 == 0x9c || b1 == 0xda
	case 'H', 'h':
		return b1 == 0x02 && b2 == 0x00
	case 'C', 'c':
		if b1 == 0x02 && b2 == 0x00 {
			return true
		}
		if b1 == ':' && ((b2 >= '0' && b2 <= '9') || b2 == '+') {
			return true
		}
		return b0 == 'c' && ((b1 >= 'a' && b1 <= 'z') || (b1 >= 'A' && b1 <= 'Z') || b1 == '_')
	case 'O', 'o':
		return b1 == ':' && ((b2 >= '0' && b2 <= '9') || b2 == '+')
	case 'a':
		return b1 == ':' && (b2 >= '0' && b2 <= '9')
	case '(':
		return b1 >= 0x20 && b1 < 0x7f
	case ' ', '\t', '\r', '\n':
		return true
	}
	return false
}

var (
	reqRecLitHTTP      = ragel.CompileFoldedLiteral("http/")
	reqRecLitCL        = ragel.CompileFoldedLiteral("content-length")
	reqRecLitTE        = ragel.CompileFoldedLiteral("transfer-encoding")
	reqRecLitXFwd      = ragel.CompileFoldedLiteral("x-forwarded-")
	reqRecLitXOrig     = ragel.CompileFoldedLiteral("x-original-")
	reqRecLitXRew      = ragel.CompileFoldedLiteral("x-rewrite-")
	reqRecLitXCustomIP = ragel.CompileFoldedLiteral("x-custom-ip")
	reqRecLitXHTTPMeth = ragel.CompileFoldedLiteral("x-http-method")
	reqRecLitXMethOver = ragel.CompileFoldedLiteral("x-method-override")
	reqRecLitXRemUser  = ragel.CompileFoldedLiteral("x-remote-user")
	reqRecLitXAuthUser = ragel.CompileFoldedLiteral("x-authenticated-user")
	reqRecLitMethod    = ragel.CompileFoldedLiteral(":method")
	reqRecLitAuth      = ragel.CompileFoldedLiteral("authorization:")
	reqRecLitDest      = ragel.CompileFoldedLiteral("destination:")
	reqRecLitDepth     = ragel.CompileFoldedLiteral("depth:")
	reqRecLitHost      = ragel.CompileFoldedLiteral("host:")
	reqRecLitLoc       = ragel.CompileFoldedLiteral("location:")

	wireB64LitRO0AB = ragel.CompileFoldedLiteral("ro0ab")
	wireB64LitH4sI  = ragel.CompileFoldedLiteral("h4si")
	wireB64LitEJx   = ragel.CompileFoldedLiteral("ejx")
	wireB64LitTzo   = ragel.CompileFoldedLiteral("tzo")
	wireB64LitYTo   = ragel.CompileFoldedLiteral("yto")
	wireB64LitGASV  = ragel.CompileFoldedLiteral("gasv")
	wireB64LitBAh   = ragel.CompileFoldedLiteral("bah")
	wireB64LitWEP   = ragel.CompileFoldedLiteral("/wep")
	wireB64LitWEY   = ragel.CompileFoldedLiteral("/wey")

	b64PeelLitU00 = ragel.CompileFoldedLiteral(`\u00`)
	b64PeelLitX   = ragel.CompileFoldedLiteral(`\x`)
)

func hasHTTPReqRecordCue(buf []byte, m *[4]uint64) bool {
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	const (
		lA = uint64(1) << ('a' - 64)
		lC = uint64(1) << ('c' - 64)
		lD = uint64(1) << ('d' - 64)
		lE = uint64(1) << ('e' - 64)
		lF = uint64(1) << ('f' - 64)
		lG = uint64(1) << ('g' - 64)
		lH = uint64(1) << ('h' - 64)
		lI = uint64(1) << ('i' - 64)
		lL = uint64(1) << ('l' - 64)
		lM = uint64(1) << ('m' - 64)
		lN = uint64(1) << ('n' - 64)
		lO = uint64(1) << ('o' - 64)
		lP = uint64(1) << ('p' - 64)
		lR = uint64(1) << ('r' - 64)
		lS = uint64(1) << ('s' - 64)
		lT = uint64(1) << ('t' - 64)
		lU = uint64(1) << ('u' - 64)
		lV = uint64(1) << ('v' - 64)
		lW = uint64(1) << ('w' - 64)
		lX = uint64(1) << ('x' - 64)
		lZ = uint64(1) << ('z' - 64)

		httpLetters      = lH | lT | lP
		clLetters        = lC | lO | lN | lT | lE | lL | lG | lH
		teLetters        = lT | lR | lA | lN | lS | lF | lE | lC | lO | lD | lI | lG
		xFwdLetters      = lX | lF | lO | lR | lW | lA | lD | lE
		xOrigLetters     = lX | lO | lR | lI | lG | lN | lA | lL
		xRewLetters      = lX | lR | lE | lW | lI | lT
		xCustomIPLetters = lX | lC | lU | lS | lT | lO | lM | lI | lP
		xHTTPMethLetters = lX | lH | lT | lP | lM | lE | lO | lD
		xMethOverLetters = lX | lM | lE | lT | lH | lO | lD | lV | lR | lI
		xRemUserLetters  = lX | lR | lE | lM | lO | lT | lU | lS
		xAuthUserLetters = lX | lA | lU | lT | lH | lE | lN | lI | lC | lD | lS | lR
		methodLetters    = lM | lE | lT | lH | lO | lD
		authLetters      = lA | lU | lT | lH | lO | lR | lI | lZ | lN
		destLetters      = lD | lE | lS | lT | lI | lN | lA | lO
		depthLetters     = lD | lE | lP | lT | lH
		hostLetters      = lH | lO | lS | lT
		locLetters       = lL | lO | lC | lA | lT | lI | lN
	)
	if maskHas(m, '/') && low1&httpLetters == httpLetters && reqRecLitHTTP.Index(buf) >= 0 {
		return true
	}
	if !maskHas(m, ':') {
		return false
	}
	if maskHas(m, '-') {
		if (low1&clLetters == clLetters && reqRecLitCL.Index(buf) >= 0) ||
			(low1&teLetters == teLetters && reqRecLitTE.Index(buf) >= 0) {
			return true
		}
		if low1&lX != 0 &&
			((low1&xFwdLetters == xFwdLetters && reqRecLitXFwd.Index(buf) >= 0) ||
				(low1&xOrigLetters == xOrigLetters && reqRecLitXOrig.Index(buf) >= 0) ||
				(low1&xRewLetters == xRewLetters && reqRecLitXRew.Index(buf) >= 0) ||
				(low1&xCustomIPLetters == xCustomIPLetters && reqRecLitXCustomIP.Index(buf) >= 0) ||
				(low1&xHTTPMethLetters == xHTTPMethLetters && reqRecLitXHTTPMeth.Index(buf) >= 0) ||
				(low1&xMethOverLetters == xMethOverLetters && reqRecLitXMethOver.Index(buf) >= 0) ||
				(low1&xRemUserLetters == xRemUserLetters && reqRecLitXRemUser.Index(buf) >= 0) ||
				(low1&xAuthUserLetters == xAuthUserLetters && reqRecLitXAuthUser.Index(buf) >= 0)) {
			return true
		}
	}
	if (low1&methodLetters == methodLetters && reqRecLitMethod.Index(buf) >= 0) ||
		(low1&authLetters == authLetters && reqRecLitAuth.Index(buf) >= 0) ||
		(low1&destLetters == destLetters && reqRecLitDest.Index(buf) >= 0) ||
		(low1&depthLetters == depthLetters && reqRecLitDepth.Index(buf) >= 0) ||
		(low1&hostLetters == hostLetters && reqRecLitHost.Index(buf) >= 0) ||
		(low1&locLetters == locLetters && reqRecLitLoc.Index(buf) >= 0) {
		return true
	}
	return false
}

// structColdNeedWireBuf refines structColdNeedWire with exact byte checks on buf
// to skip WireFormatReader on benign JSON objects, benign JWTs, and random Base64 cookies.
func structColdNeedWireBuf(c *ragel.ActionCtx, fl *payloadFlagIDs, buf []byte, n int, trim *ragel.TrackTrimStats, m *[4]uint64, tr ragel.TrackKind, isJSONUnesc bool) bool {
	if n < 6 || n > 16384 || trim.TrimLen < 4 {
		return false
	}
	fb := trim.FirstByte
	// 1. PHP serialized (top-level or embedded)
	if maskHas(m, ':') && maskHas(m, '{') && maskHas(m, '}') && m[0]&(0x3ff<<'0') != 0 {
		phpTop := fb == 'a' || fb == 'O' || fb == 'o' || fb == 'C' || fb == 'c'
		if (phpTop && (isJSONUnesc || c.Flag(fl.classicalObject) || c.Flag(fl.coldWireCue))) ||
			(n >= 8 && maskHas(m, '"') && (isJSONUnesc || c.Flag(fl.classicalObject))) {
			if hasPHPSerLead(buf) {
				return true
			}
		}
	}
	// 2. XML container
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
	// 5. Compact JWS (`eyJ...`) — skip completely when every eyJ token is a benign signed JWS
	const eyJMask1 = (uint64(1) << ('e' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('J' - 64))
	if n >= 11 && maskHas(m, '.') && m[1]&eyJMask1 == eyJMask1 && (isJSONUnesc || c.Flag(fl.jwtHeadLead)) {
		if hasSuspiciousJWSInBuf(buf) {
			return true
		}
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
	// 7. Spaced / escaped hex Java header
	if n >= 8 && (isJSONUnesc || c.Flag(fl.hexMagicLead)) && (fb|32 == 'a' || fb == '\\') &&
		structColdMaskLetter(m, 'a') && structColdMaskLetter(m, 'c') && structColdMaskLetter(m, 'e') && structColdMaskLetter(m, 'd') &&
		maskHas(m, '0') && maskHas(m, '5') {
		return true
	}
	// 8. Embedded Base64 prefixes (`rO0AB`, `H4sI`, `eJx`, `Tzo`, `YTo`, `gASV`, `BAh`, `/wEP`, `/wEY`)
	if n >= 12 && n <= 8192 && (isJSONUnesc || c.Flag(fl.coldWireCue) || c.Flag(fl.javaDeserTok)) && m[1]&0x7fffffe != 0 {
		m0, m1 := m[0], m[1]
		if tr == ragel.TrackDecoded {
			low1 := m1 | ((m1 & 0x07fffffe) << 32)
			const (
				dRO0AB0 = uint64(1) << '0'
				dRO0AB1 = (1 << ('r' - 64)) | (1 << ('o' - 64)) | (1 << ('a' - 64)) | (1 << ('b' - 64))
				dH4sI0  = uint64(1) << '4'
				dH4sI1  = (1 << ('h' - 64)) | (1 << ('s' - 64)) | (1 << ('i' - 64))
				dEJx1   = (1 << ('e' - 64)) | (1 << ('j' - 64)) | (1 << ('x' - 64))
				dTzo1   = (1 << ('t' - 64)) | (1 << ('z' - 64)) | (1 << ('o' - 64))
				dYTo1   = (1 << ('y' - 64)) | (1 << ('t' - 64)) | (1 << ('o' - 64))
				dGASV1  = (1 << ('g' - 64)) | (1 << ('a' - 64)) | (1 << ('s' - 64)) | (1 << ('v' - 64))
				dBAh1   = (1 << ('b' - 64)) | (1 << ('a' - 64)) | (1 << ('h' - 64))
				dWE0    = uint64(1) << '/'
				dWE1    = (1 << ('w' - 64)) | (1 << ('e' - 64))
				dPY1    = (1 << ('p' - 64)) | (1 << ('y' - 64))
			)
			if (m0&dRO0AB0 == dRO0AB0 && low1&dRO0AB1 == dRO0AB1 && wireB64LitRO0AB.Index(buf) >= 0) ||
				(m0&dH4sI0 == dH4sI0 && low1&dH4sI1 == dH4sI1 && wireB64LitH4sI.Index(buf) >= 0) ||
				(low1&dEJx1 == dEJx1 && wireB64LitEJx.Index(buf) >= 0) ||
				(low1&dTzo1 == dTzo1 && wireB64LitTzo.Index(buf) >= 0) ||
				(low1&dYTo1 == dYTo1 && wireB64LitYTo.Index(buf) >= 0) ||
				(low1&dGASV1 == dGASV1 && wireB64LitGASV.Index(buf) >= 0) ||
				(low1&dBAh1 == dBAh1 && wireB64LitBAh.Index(buf) >= 0) ||
				(m0&dWE0 == dWE0 && low1&dWE1 == dWE1 && low1&dPY1 != 0 && (wireB64LitWEP.Index(buf) >= 0 || wireB64LitWEY.Index(buf) >= 0)) {
				return true
			}
		} else {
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
			if (m0&rO0AB0 == rO0AB0 && m1&rO0AB1 == rO0AB1 && wireB64LitRO0AB.Index(buf) >= 0) ||
				(m0&h4sI0 == h4sI0 && m1&h4sI1 == h4sI1 && wireB64LitH4sI.Index(buf) >= 0) ||
				(m1&eJx1 == eJx1 && wireB64LitEJx.Index(buf) >= 0) ||
				(m1&tzo1 == tzo1 && wireB64LitTzo.Index(buf) >= 0) ||
				(m1&yto1 == yto1 && wireB64LitYTo.Index(buf) >= 0) ||
				(m1&gASV1 == gASV1 && wireB64LitGASV.Index(buf) >= 0) ||
				(m1&bAh1 == bAh1 && wireB64LitBAh.Index(buf) >= 0) ||
				(m0&wE0 == wE0 && m1&wE1 == wE1 && m1&py1 != 0 && (wireB64LitWEP.Index(buf) >= 0 || wireB64LitWEY.Index(buf) >= 0)) {
				return true
			}
		}
	}
	// 9. Pure Base64-wrapped container — decode first 6 bytes before running WireFormatReader
	const wfB64SpaceM0 = uint64(0x3ff<<'0') | (1 << '+') | (1 << '-') | (1 << '/') | (1 << '=') | (1 << ' ') | (1 << '\t') | (1 << '\r') | (1 << '\n')
	const wfB64SpaceM1 = uint64(0x3ffffff<<('A'-64)) | uint64(0x3ffffff<<('a'-64)) | (1 << ('_' - 64))
	if n >= 16 && n <= 8192 && trim.TrimLen >= 16 &&
		(isJSONUnesc || c.Flag(fl.coldWireCue) || c.Flag(fl.coldB64PadCue) || c.Flag(fl.javaDeserTok) || c.Flag(fl.hexMagicLead) ||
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
					case 'r', 'A', '/', '_', 'g', 'B', 'S', 'Q', 'Y', 'H', 'e', 'T', 'b', 'I', 'C':
						return hasWireB64Header(buf)
					}
				} else {
					switch fb {
					case 'r', 'a', '/', '_', 'g', 'b', 's', 'q', 'y', 'h', 'e', 't', 'i', 'c':
						return hasWireB64Header(buf)
					}
				}
			}
		}
	}
	return false
}

//go:noinline
func decodeRawB64Into(dst, src []byte) (int, bool) {
	n := len(src)
	for n > 0 && src[n-1] == '=' {
		n--
	}
	if n < 4 || (n&3) == 1 {
		return 0, false
	}
	// Validate no internal '=' before trailing pad
	out := 0
	var acc uint32
	bits := 0
	for i := 0; i < n; i++ {
		c := src[i]
		var v uint32
		switch {
		case c >= 'A' && c <= 'Z':
			v = uint32(c - 'A')
		case c >= 'a' && c <= 'z':
			v = uint32(c-'a') + 26
		case c >= '0' && c <= '9':
			v = uint32(c-'0') + 52
		case c == '+' || c == '-':
			v = 62
		case c == '/' || c == '_':
			v = 63
		default:
			return 0, false
		}
		acc = (acc << 6) | v
		bits += 6
		if bits >= 8 {
			bits -= 8
			if out >= len(dst) {
				return 0, false
			}
			dst[out] = byte(acc >> uint(bits))
			out++
		}
	}
	return out, out >= 4
}

func isPureB64OrHexCandidate(n int, m *[4]uint64, trim *ragel.TrackTrimStats) bool {
	if n < 8 || n > 384 {
		return false
	}
	const hexAlpha = (uint64(0x3f) << ('A' - 64)) | (uint64(0x3f) << ('a' - 64))
	if n&1 == 0 && isByteMaskSubset(*m, scalarHexAlphabet) && (m[1]&hexAlpha != 0) && (m[0]&(uint64(0x3ff)<<'0') != 0) {
		return true
	}
	if (n&3) != 0 || !isPureBase64Mask(m) ||
		((maskHas(m, '+') || maskHas(m, '/')) && (maskHas(m, '-') || maskHas(m, '_'))) ||
		(maskHas(m, '=') && trim.LastByte != '=') {
		return false
	}
	if trim.LastByte == '=' && (m[1]&(0x7fffffe|(uint64(0x3ffffff)<<33)) != 0) {
		return true
	}
	return (m[1]&0x7fffffe != 0) && (m[1]&(uint64(0x3ffffff)<<33) != 0) &&
		(m[0]&((uint64(0x3ff)<<'0')|(1<<'=')|(1<<'+')|(1<<'/')) != 0)
}

// unescapePctVariantFast mirrors PercentOptions{AllowMalformed: true, PreserveEscapedNUL: true}
// (with optional PlusAsSpace) in a single pass while accumulating the output byte presence mask.
func unescapePctVariantFast(dst, src []byte, plusAsSpace bool) (int, [4]uint64, bool) {
	var m [4]uint64
	k := 0
	shortened := false
	for i := 0; i < len(src) && k < len(dst); i++ {
		b := src[i]
		if b == '%' && i+2 < len(src) {
			if hi, ok1 := morphemeHexNibble(src[i+1]); ok1 {
				if lo, ok2 := morphemeHexNibble(src[i+2]); ok2 {
					v := (hi << 4) | lo
					if v != 0 {
						dst[k] = v
						m[v>>6] |= 1 << (v & 63)
						k++
						i += 2
						shortened = true
						continue
					}
					// PreserveEscapedNUL: keep literal %00 intact.
					dst[k] = '%'
					m['%'>>6] |= 1 << ('%' & 63)
					k++
					if k < len(dst) {
						dst[k] = src[i+1]
						m[src[i+1]>>6] |= 1 << (src[i+1] & 63)
						k++
					}
					if k < len(dst) {
						dst[k] = src[i+2]
						m[src[i+2]>>6] |= 1 << (src[i+2] & 63)
						k++
					}
					i += 2
					continue
				}
			}
		} else if plusAsSpace && b == '+' {
			b = ' '
		}
		dst[k] = b
		m[b>>6] |= 1 << (b & 63)
		k++
	}
	return k, m, shortened
}

// decodeRawB64StreamFast decodes Base64 while computing the byte presence mask
// in one pass and aborting immediately on the first non-printable/high byte
// (rejected by fieldplan.ScalarTransfers) unless the opening 2 bytes match a
// known binary/PHP deserialization header.
func decodeRawB64StreamFast(dst, src []byte) (int, [4]uint64, bool, bool) {
	var dm [4]uint64
	n := len(src)
	for n > 0 && src[n-1] == '=' {
		n--
	}
	if n < 4 || (n&3) == 1 {
		return 0, dm, false, false
	}
	out := 0
	var acc uint32
	bits := 0
	var b0, b1 byte
	allowBin := false
	allowNul := false
	for i := 0; i < n; i++ {
		c := src[i]
		var v uint32
		switch {
		case c >= 'A' && c <= 'Z':
			v = uint32(c - 'A')
		case c >= 'a' && c <= 'z':
			v = uint32(c-'a') + 26
		case c >= '0' && c <= '9':
			v = uint32(c-'0') + 52
		case c == '+' || c == '-':
			v = 62
		case c == '/' || c == '_':
			v = 63
		default:
			return 0, dm, false, false
		}
		acc = (acc << 6) | v
		bits += 6
		if bits >= 8 {
			bits -= 8
			if out >= len(dst) {
				return 0, dm, false, false
			}
			b := byte(acc >> uint(bits))
			dst[out] = b
			dm[b>>6] |= 1 << (b & 63)
			if out == 0 {
				b0 = b
			} else if out == 1 {
				b1 = b
				allowBin = (b0 == 0xac && b1 == 0xed) ||
					(b0 == 0x00 && b1 == 0x01) ||
					(b0 == 0x04 && b1 == 0x08) ||
					(b0 == 0x80 && b1 >= 1 && b1 <= 5) ||
					(b0 == 'c' && b1 <= 2) ||
					(b0 == 0x1f && b1 == 0x8b) ||
					(b0 == 0xff && b1 == 0x01)
				allowNul = allowBin || ((b0 == 'O' || b0 == 'C' || b0 == 'a' || b0 == 's' || b0 == 'c') && b1 == ':')
				if !allowBin && (((b0 < 0x20 && b0 != '\t' && b0 != '\r' && b0 != '\n') || b0 >= 0x7f) || ((b1 < 0x20 && b1 != '\t' && b1 != '\r' && b1 != '\n') || b1 >= 0x7f)) {
					return 0, dm, false, false
				}
			} else if !allowBin {
				if (b < 0x20 && b != '\t' && b != '\r' && b != '\n' && !(b == 0 && allowNul)) || b >= 0x7f {
					return 0, dm, false, false
				}
			}
			out++
		}
	}
	return out, dm, out >= 4, allowBin
}

//go:noinline
func evalRawPureBase64Stream(c *ragel.ActionCtx, fl *payloadFlagIDs, s *structColdState, raw []byte, m *[4]uint64) int32 {
	const hexAlpha = (uint64(0x3f) << ('A' - 64)) | (uint64(0x3f) << ('a' - 64))
	isHex := len(raw) >= 8 && len(raw) <= 384 && (len(raw)&1) == 0 &&
		isByteMaskSubset(*m, scalarHexAlphabet) && (m[1]&hexAlpha != 0) && (m[0]&(uint64(0x3ff)<<'0') != 0)
	if isHex {
		var hexBuf [192]byte
		hn := len(raw) / 2
		b0 := (decodeHexNibble(raw[0]) << 4) | decodeHexNibble(raw[1])
		b1 := (decodeHexNibble(raw[2]) << 4) | decodeHexNibble(raw[3])
		hexBin := (b0 == 0xac && b1 == 0xed) || (b0 == 0x00 && b1 == 0x01) ||
			(b0 == 0x04 && b1 == 0x08) || (b0 == 0x80 && b1 >= 1 && b1 <= 5) ||
			(b0 == 'c' && b1 <= 2)
		hexOK := hexBin || !(((b0 < 0x20 && b0 != '\t' && b0 != '\r' && b0 != '\n') || b0 >= 0x7f) || ((b1 < 0x20 && b1 != '\t' && b1 != '\r' && b1 != '\n') || b1 >= 0x7f))
		if hexOK {
			var hm [4]uint64
			hexBuf[0], hexBuf[1] = b0, b1
			hm[b0>>6] |= 1 << (b0 & 63)
			hm[b1>>6] |= 1 << (b1 & 63)
			for i := 2; i < hn; i++ {
				b := (decodeHexNibble(raw[2*i]) << 4) | decodeHexNibble(raw[2*i+1])
				if !hexBin && ((b < 0x20 && b != '\t' && b != '\r' && b != '\n') || b >= 0x7f) {
					hexOK = false
					break
				}
				hexBuf[i] = b
				hm[b>>6] |= 1 << (b & 63)
			}
			if hexOK {
				if p := encodedScalarMasked(raw, m); p.family != "" {
					if beh := scalarBehCode(p.family); beh != 0 {
						return beh
					}
				}
				hdec := hexBuf[:hn]
				if hexBin || maskHas(&hm, 0) {
					if p := binaryNulDeserProofStream(hdec); p.family != "" {
						return scalarBehCode(p.family)
					}
				}
				if fieldplan.ScalarTransfers().Allows(&hm) {
					td := trimScalar(hdec)
					if p := decodedScalarOperationMasked(td, &hm); p.family != "" {
						if beh := scalarBehCode(p.family); beh != 0 {
							return beh
						}
					}
					if beh := evalBase64PeelLayers(c, fl, hdec, &hm); beh != 0 {
						return beh
					}
				}
			}
		}
	}
	hasPad := len(raw) > 0 && raw[len(raw)-1] == '='
	if len(raw) < 8 || (len(raw)&3) != 0 || (!hasPad && ((m[1]&0x7fffffe == 0) || (m[1]&(uint64(0x3ffffff)<<33) == 0))) {
		if !isHex && len(raw) <= 344 {
			if p := encodedScalarMasked(raw, m); p.family != "" {
				if beh := scalarBehCode(p.family); beh != 0 {
					return beh
				}
			}
		}
		return 0
	}
	var decBuf [384]byte
	dn, dm, ok, _ := decodeRawB64StreamFast(decBuf[:], raw)
	if !ok {
		return 0
	}
	dec := decBuf[:dn]
	// 1. Binary deserialization magic inside Base64 (Java 0xAC 0xED, Pickle 0x80 0x02..0x05, DotNet 0x00 0x01, etc.)
	if maskHas(&dm, 0) || (dn >= 8 && ((dec[0] == 0xac && dec[1] == 0xed) || (dec[0] == 0x80 && dec[1] >= 2 && dec[1] <= 5))) {
		if p := binaryNulDeserProofStream(dec); p.family != "" {
			return scalarBehCode(p.family)
		}
		// Only invoke WireFormatReader when decoded bytes start with a known binary/PHP/DotNet
		// wire magic (not arbitrary random binary session/CSRF tokens containing a 0x00 byte).
		mayWireDec := dn >= 6 && ((dec[0] == 0xac && dec[1] == 0xed) ||
			(dec[0] == 0x80 && dec[1] >= 2 && dec[1] <= 5) ||
			(dec[0] == 0x00 && dec[1] == 0x01) ||
			(dec[0] == 0x04 && dec[1] == 0x08) ||
			(dec[0] == 0x1f && dec[1] == 0x8b) ||
			(dec[0] == 'O' || dec[0] == 'C' || dec[0] == 'a' || dec[0] == 's' || dec[0] == 'c') && dec[1] == ':' ||
			dec[0] == 0xff && dec[1] == 0x01)
		if mayWireDec {
			if wf, okW := s.wireReader.Eval(httpWireFormatPlan, dec); okW {
				hit := func(slot int) bool { return (wf.MaskHits[slot][0] | wf.MaskHits[slot][1]) != 0 }
				if (wf.Formats&ragel.WireFmtJava != 0 && hit(vecplan.SlotJavaDanger)) ||
					(wf.Formats&ragel.WireFmtPickle != 0 && hit(vecplan.SlotPickleDanger)) ||
					(wf.Formats&ragel.WireFmtDotNet != 0 && hit(vecplan.SlotDotNetDanger)) ||
					(wf.Formats&ragel.WireFmtPHP != 0 && hit(vecplan.SlotPHPDanger)) {
					return scalarBehDeserialization
				}
			}
		}
	}
	// 2. Printable layer-1 decoded payload — skip immediately on non-printable random binary tokens.
	if !fieldplan.ScalarTransfers().Allows(&dm) {
		return 0
	}
	td := trimScalar(dec)
	if p := decodedScalarOperationMasked(td, &dm); p.family != "" {
		if beh := scalarBehCode(p.family); beh != 0 {
			return beh
		}
	}
	if beh := evalBase64PeelLayers(c, fl, dec, &dm); beh != 0 {
		return beh
	}
	// 3. Nested layer-2/3 Base64, Hex, Percent, or \x/\u escapes inside printable decoded Base64.
	tdm := dm
	if len(td) != len(dec) {
		tdm = computeBytePresenceMask(td)
	}
	if len(td) >= 4 && len(td) <= 384 && (len(td)&3) != 1 && isPureBase64Mask(&tdm) {
		var dec2Buf [384]byte
		if d2n, ok2 := decodeRawB64Into(dec2Buf[:], td); ok2 {
			dec2 := dec2Buf[:d2n]
			dm2 := computeBytePresenceMask(dec2)
			if fieldplan.ScalarTransfers().Allows(&dm2) {
				td2 := trimScalar(dec2)
				if p := decodedScalarOperationMasked(td2, &dm2); p.family != "" {
					if beh := scalarBehCode(p.family); beh != 0 {
						return beh
					}
				}
				if beh := evalBase64PeelLayers(c, fl, dec2, &dm2); beh != 0 {
					return beh
				}
			}
		}
	}
	if !isHex && len(raw) <= 344 && (maskHas(&dm, '%') || (len(dec) >= 8 && dec[0] == '\\') || (len(td) >= 6 && (len(td)&1) == 0 && isByteMaskSubset(tdm, scalarHexAlphabet)) || (len(td) >= 4 && isPureBase64Mask(&tdm))) {
		if p := encodedScalarMasked(raw, m); p.family != "" {
			if beh := scalarBehCode(p.family); beh != 0 {
				return beh
			}
		}
	}
	return 0
}

// b64PeelCandidate is a sound O(1) precondition for evalBase64PeelLayers on
// TrackBase64 (where Pass-1 httpExecutable has already been evaluated).
func b64PeelCandidate(c *ragel.ActionCtx, fl *payloadFlagIDs, tb []byte, m *[4]uint64) bool {
	if c.Flag(fl.httpExecutable) {
		return true
	}
	// Branch 1 ({{...}} or #{...})
	if maskHas(m, '{') && maskHas(m, '}') && (maskHas(m, '#') || find2BytesStream(tb, '{', '{') >= 0) {
		return true
	}
	// Branch 3 (cueTag: <!--#, <?php, <!entity, <#assign) & matchActiveEmbedTagsStream
	if maskHas(m, '<') && (m[0]&((1<<'!')|(1<<'?')|(1<<'#')|(1<<'=')|(1<<'(')|(1<<'.')|(1<<'/')) != 0 || maskHas(m, '`')) {
		return true
	}
	// hasHTMLEventSinkStream (on*= with (, `, ., /)
	if maskHas(m, '=') && structColdMaskLetter(m, 'o') && structColdMaskLetter(m, 'n') &&
		(m[0]&((1<<'(')|(1<<'.')|(1<<'/')) != 0 || maskHas(m, '`')) {
		return true
	}
	// Percent unescape (%XX) & Hex/Unicode escape (\u00 / \x) & Windows path (\)
	if maskHas(m, '%') && hasPctHexBytes(tb) {
		return true
	}
	if maskHas(m, '\\') && (structColdMaskLetter(m, 'u') || structColdMaskLetter(m, 'x') || maskHas(m, '.') ||
		find2BytesStream(tb, '\\', '\\') >= 0 || structColdMaskLetter(m, 'w') || structColdMaskLetter(m, 's')) {
		return true
	}
	// Branch 5 (cuePath: ../, /etc/passwd, /etc/shadow, /web-inf/web.xml)
	if maskHas(m, '/') && (maskHas(m, '.') || (structColdMaskLetter(m, 'e') && structColdMaskLetter(m, 't') && structColdMaskLetter(m, 'c'))) {
		return true
	}
	// Branch 6 (backtick command, $(...) substitution)
	if maskHas(m, '`') || (maskHas(m, '$') && maskHas(m, '(') && maskHas(m, ')')) {
		return true
	}
	// Branch 7 (cuePredicate / decodedNumericSQL, including 1/*c*/or/*c*/1=1)
	if (m[0]&((1<<' ')|(1<<'\n')|(1<<'(')) != 0 || (maskHas(m, '/') && maskHas(m, '*'))) &&
		(m[0]&((1<<'\'')|(1<<'"')|(1<<'#')|(1<<'=')|(1<<'<')|(1<<'>')) != 0 ||
			(len(tb) >= 8 && (jsonDigit(tb[0]) || tb[0] <= ' '))) {
		return true
	}
	// Branch 8 (NoSQL $:{ / $:[ / LDAP (=))
	if (maskHas(m, '$') && maskHas(m, ':') && (maskHas(m, '[') || maskHas(m, '{'))) ||
		(maskHas(m, '(') && maskHas(m, '=') && maskHas(m, ')')) {
		return true
	}
	// Branch 9 (Mail CRLF: \nrcpt, \nmail, \nvrfy, \nexpn, \nquit)
	if maskHas(m, '\n') && (maskHas(m, ' ') || maskHas(m, ':') || maskHas(m, '\r') ||
		(structColdMaskLetter(m, 'q') && structColdMaskLetter(m, 'u') && structColdMaskLetter(m, 'i') && structColdMaskLetter(m, 't'))) {
		return true
	}
	return false
}

//go:noinline
func evalBase64PeelLayers(c *ragel.ActionCtx, fl *payloadFlagIDs, tb []byte, m *[4]uint64) int32 {
	if !b64PeelCandidate(c, fl, tb, m) {
		return 0
	}
	if beh := evalPeelAndDirectStream(c, fl, tb, m, ragel.TrackBase64, false, true); beh != 0 {
		return beh
	}
	if maskHas(m, '<') && len(tb) >= 10 &&
		(maskHas(m, '=') || maskHas(m, '(') || maskHas(m, '`') || maskHas(m, '.') || maskHas(m, '/')) &&
		matchActiveEmbedTagsStream(tb, m) {
		return scalarBehActiveMarkup
	}
	if maskHas(m, '=') && len(tb) >= 11 && structColdMaskLetter(m, 'o') && structColdMaskLetter(m, 'n') &&
		(maskHas(m, '(') || maskHas(m, '`') || maskHas(m, '.') || maskHas(m, '/')) &&
		hasHTMLEventSinkStream(tb) {
		return scalarBehActiveMarkup
	}
	if maskHas(m, '%') && hasPctHexBytes(tb) {
		var uBuf [maxProofBytes]byte
		if k := unescapePctFormInto(uBuf[:], tb); k >= 4 && k != len(tb) {
			u := uBuf[:k]
			um := computeBytePresenceMask(u)
			if beh := evalPeelAndDirectStream(c, fl, u, &um, ragel.TrackBase64, true, true); beh != 0 {
				return beh
			}
			if maskHas(&um, '<') && matchActiveEmbedTagsStream(u, &um) {
				return scalarBehActiveMarkup
			}
			if maskHas(&um, '=') && hasHTMLEventSinkStream(u) {
				return scalarBehActiveMarkup
			}
		}
	}
	if maskHas(m, '\\') && ((structColdMaskLetter(m, 'u') && maskHas(m, '0') && b64PeelLitU00.Index(tb) >= 0) ||
		(structColdMaskLetter(m, 'x') && b64PeelLitX.Index(tb) >= 0)) {
		var fBuf [maxProofBytes]byte
		if fn := foldUnicodeHexEscapes(tb, fBuf[:]); fn >= 4 && fn != len(tb) {
			f := fBuf[:fn]
			fm := computeBytePresenceMask(f)
			if beh := evalPeelAndDirectStream(c, fl, f, &fm, ragel.TrackBase64, true, true); beh != 0 {
				return beh
			}
			if maskHas(&fm, '<') && matchActiveEmbedTagsStream(f, &fm) {
				return scalarBehActiveMarkup
			}
			if maskHas(&fm, '=') && hasHTMLEventSinkStream(f) {
				return scalarBehActiveMarkup
			}
		}
	}
	return 0
}

var (
	peelEdgePlan = mustBytePatternPlan(
		ragel.BytePattern{ID: 0, Text: "--exec="},
		ragel.BytePattern{ID: 1, Text: "$("},
		ragel.BytePattern{ID: 2, Text: " -e"},
		ragel.BytePattern{ID: 3, Text: " -exec"},
		ragel.BytePattern{ID: 4, Text: ";)"},
		ragel.BytePattern{ID: 5, Text: "/*"},
		ragel.BytePattern{ID: 6, Text: `\\`},
		ragel.BytePattern{ID: 7, Text: ")("},
		ragel.BytePattern{ID: 8, Text: "--"},
		ragel.BytePattern{ID: 9, Text: "\nquit\r"},
		ragel.BytePattern{ID: 9, Text: "\nquit\n"},
		ragel.BytePattern{ID: 9, Text: "\nQUIT\r"},
		ragel.BytePattern{ID: 9, Text: "\nQUIT\n"},
	)
	peelTemplateObjMask = fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
		{Bit: 0, Text: "__class__"}, {Bit: 0, Text: "__globals__"}, {Bit: 0, Text: "__builtins__"},
		{Bit: 0, Text: "__mro__"}, {Bit: 0, Text: "getruntime"}, {Bit: 0, Text: "cycler"},
		{Bit: 0, Text: "lipsum"}, {Bit: 0, Text: "self."}, {Bit: 0, Text: "config."},
		{Bit: 1, Text: "t(java.lang."}, {Bit: 1, Text: "getruntime"}, {Bit: 1, Text: "processbuilder"},
	})
	peelPHPScriptMask = fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
		{Bit: 0, Text: "eval("}, {Bit: 0, Text: "system("}, {Bit: 0, Text: "passthru("},
		{Bit: 0, Text: "shell_exec("}, {Bit: 0, Text: "assert("}, {Bit: 0, Text: "exec("},
		{Bit: 0, Text: "popen("}, {Bit: 0, Text: "proc_open("},
		{Bit: 0, Text: "file_put_contents("}, {Bit: 0, Text: "call_user_func("},
		{Bit: 1, Text: "$_get"}, {Bit: 1, Text: "$_post"}, {Bit: 1, Text: "$_request"}, {Bit: 1, Text: "$_cookie"},
		{Bit: 2, Text: "include $"}, {Bit: 2, Text: "include($"}, {Bit: 2, Text: "include_once $"},
		{Bit: 2, Text: "include_once($"}, {Bit: 2, Text: "require $"}, {Bit: 2, Text: "require($"},
		{Bit: 2, Text: "require_once $"}, {Bit: 2, Text: "require_once($"},
		{Bit: 2, Text: "]("}, {Bit: 2, Text: "] ("}, {Bit: 2, Text: "echo $_"}, {Bit: 2, Text: "print $_"},
		{Bit: 2, Text: "eval "}, {Bit: 2, Text: "system "}, {Bit: 2, Text: "assert "},
	})
	peelMiscTermMask = fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
		{Bit: 0, Text: "exec("}, {Bit: 0, Text: "system("}, {Bit: 0, Text: "popen("}, {Bit: 0, Text: "processbuilder("},
		{Bit: 1, Text: "function"}, {Bit: 1, Text: "sleep("}, {Bit: 1, Text: "eval("}, {Bit: 1, Text: "return "}, {Bit: 1, Text: "while("},
		{Bit: 2, Text: "\nrcpt to:"}, {Bit: 2, Text: "\nmail from:"}, {Bit: 2, Text: "\nvrfy "}, {Bit: 2, Text: "\nexpn "},
		{Bit: 3, Text: " union all select "}, {Bit: 3, Text: " union select "},
		{Bit: 4, Text: "/etc/passwd"}, {Bit: 4, Text: "/etc/shadow"},
	})
)

// peelDirectNeedDict is an exact O(1) bitmask necessary condition proving whether
// any branch of evalPeelAndDirectStream after the backtick check can possibly fire.
// Skipping peelDictionary.MatchesMasked when false eliminates Pass-3 AC rescans on
// benign fields, clean JSON objects, and clean unescaped JSON views.
func peelDirectNeedDict(b []byte, m *[4]uint64, peeledView, peeledPathView, shortNonB64, closedSearch bool) bool {
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	const (
		lA = uint64(1) << ('a' - 64)
		lB = uint64(1) << ('b' - 64)
		lC = uint64(1) << ('c' - 64)
		lD = uint64(1) << ('d' - 64)
		lE = uint64(1) << ('e' - 64)
		lF = uint64(1) << ('f' - 64)
		lH = uint64(1) << ('h' - 64)
		lI = uint64(1) << ('i' - 64)
		lJ = uint64(1) << ('j' - 64)
		lL = uint64(1) << ('l' - 64)
		lM = uint64(1) << ('m' - 64)
		lN = uint64(1) << ('n' - 64)
		lO = uint64(1) << ('o' - 64)
		lP = uint64(1) << ('p' - 64)
		lR = uint64(1) << ('r' - 64)
		lS = uint64(1) << ('s' - 64)
		lT = uint64(1) << ('t' - 64)
		lU = uint64(1) << ('u' - 64)
		lV = uint64(1) << ('v' - 64)
		lW = uint64(1) << ('w' - 64)
		lY = uint64(1) << ('y' - 64)

		allowURLIncLetters   = lA | lL | lO | lW | lU | lR | lI | lN | lC | lD | lE
		scriptTimeoutLetters = lS | lC | lR | lI | lP | lT | lM | lE | lO | lU
		evalLetters          = lE | lV | lA | lL
		scriptColonLetters   = lV | lS | lC | lR | lI | lP | lT
		whiLetters           = lW | lH | lI
		jsonLetters          = lJ | lS | lO | lN
		declLetters          = lD | lE | lC | lL | lA | lR
		selFromLetters       = lS | lE | lL | lC | lT | lF | lR | lO | lM
		unionLetters         = lU | lN | lI | lO
		fromSleepLetters     = lF | lR | lO | lM | lS | lE | lL | lC | lT | lP
		waitforLetters       = lW | lA | lI | lT | lF | lO | lR | lD | lE | lL | lY
		dbLetters            = lD | lB
		whileDateLetters     = lW | lH | lI | lL | lE | lD | lA | lT
	)
	// Sec 1 (always): %{ or @java.lang.{system,runtime}@
	if (maskHas(m, '%') && maskHas(m, '{')) || (maskHas(m, '@') && maskHas(m, '.')) {
		return true
	}
	// Sec 2 (always): PHP CGI allow_url_include or VBScript scripttimeout / eval concat
	if maskHas(m, '_') && maskHas(m, '-') && (maskHas(m, ' ') || maskHas(m, '+')) && low1&allowURLIncLetters == allowURLIncLetters {
		return true
	}
	if (peeledView || (maskHas(m, '(') && (maskHas(m, '&') || maskHas(m, '.')))) && low1&scriptTimeoutLetters == scriptTimeoutLetters {
		return true
	}
	if (peeledView || maskHas(m, '(')) && maskHas(m, '&') && maskHas(m, '"') && low1&evalLetters == evalLetters {
		return true
	}
	// Sec 6 (always / peeled): shell separators or peeled substitution
	if shortNonB64 {
		if maskHas(m, '|') || maskHas(m, ';') ||
			(maskHas(m, '&') && (peeledView || maskHas(m, ' ') || maskHas(m, '$') || maskHas(m, '+') || low1&whiLetters == whiLetters)) {
			return true
		}
		if peeledView && (maskHas(m, '`') || maskHas(m, '$')) {
			return true
		}
	}
	// Sec 7 (always): direct SQLi
	if (maskHas(m, '/') && maskHas(m, '*') && maskHas(m, '!')) ||
		(maskHas(m, '_') && maskHas(m, '(') && maskHas(m, ' ') && maskHas(m, '=') && low1&jsonLetters == jsonLetters) ||
		(maskHas(m, '@') && maskHas(m, ' ') && low1&declLetters == declLetters) ||
		(maskHas(m, '\'') && maskHas(m, '|') && maskHas(m, '=') && maskHas(m, '(') && (maskHas(m, '#') || maskHas(m, '-'))) ||
		((peeledView || b[0] == ' ' || (b[0]|0x20) == 's') && maskHas(m, '*') && maskHas(m, ' ') && low1&selFromLetters == selFromLetters) {
		return true
	}
	// Sec 8 (always unless closedSearch): NoSQL / LDAP / DB
	if !closedSearch {
		if (maskHas(m, '$') && maskHas(m, ':')) ||
			(maskHas(m, '.') && maskHas(m, '(') && low1&dbLetters == dbLetters) ||
			((peeledView || maskHas(m, ';')) && maskHas(m, '(') && maskHas(m, ')') && maskHas(m, ' ') && low1&whileDateLetters == whileDateLetters) ||
			(maskHas(m, ':') && maskHas(m, '.') && maskHas(m, '=') && maskHas(m, '2') && maskHas(m, '5') && maskHas(m, '1') && maskHas(m, '3')) ||
			(maskHas(m, '(') && maskHas(m, ')') && maskHas(m, '=') && (maskHas(m, '&') || maskHas(m, '|'))) {
			return true
		}
	}
	if !peeledView {
		return false
	}
	// Peeled-only sections (1a/1b, 3, 4, 5, 7b, 9):
	if maskHas(m, '\n') { // Sec 9 Mail CRLF
		return true
	}
	if peeledPathView && shortNonB64 && (maskHas(m, '/') || maskHas(m, '\\')) { // Sec 5 Path
		return true
	}
	if maskHas(m, '<') && (maskHas(m, '!') || maskHas(m, '?') || maskHas(m, '#')) { // Sec 1b <#assign, Sec 3 tags
		return true
	}
	if maskHas(m, '{') && maskHas(m, '}') && (maskHas(m, '#') || find2BytesStream(b, '{', '{') >= 0) { // Sec 1a {{ / #{
		return true
	}
	if maskHas(m, '$') && maskHas(m, '{') && maskHas(m, ':') { // Sec 1b ${jndi:
		return true
	}
	// Sec 4 Active markup / pseudo-protocols
	if (maskHas(m, ':') && low1&scriptColonLetters == scriptColonLetters) ||
		((b[0] == '"' || b[0] == '\'') && maskHas(m, ')')) ||
		(maskHas(m, '/') && maskHas(m, '=') && (maskHas(m, '"') || maskHas(m, '\''))) {
		return true
	}
	// Sec 7b Peeled SQLi
	if (low1&unionLetters == unionLetters && (maskHas(m, ' ') || (maskHas(m, '/') && maskHas(m, '*')))) ||
		(maskHas(m, '(') && low1&fromSleepLetters == fromSleepLetters) ||
		(len(b) >= 8 && (jsonDigit(b[0]) || (m[0]&(0x3ff<<'0') != 0 && m[0]&(1<<'='|1<<'<'|1<<'>'|1<<'!') != 0))) ||
		((maskHas(m, '\'') || maskHas(m, '"')) && ((maskHas(m, ' ') && maskHas(m, '=')) || maskHas(m, '(') || (maskHas(m, ' ') && low1&waitforLetters == waitforLetters))) ||
		(maskHas(m, ')') && maskHas(m, '#') && maskHas(m, ' ')) {
		return true
	}
	return false
}

func evalPeelAndDirectStream(c *ragel.ActionCtx, fl *payloadFlagIDs, b []byte, m *[4]uint64, tr ragel.TrackKind, isJSONUnesc, isBase64 bool) int32 {
	if len(b) < 4 || len(b) > maxProofBytes {
		return 0
	}
	if !isBase64 && c.Flag(fl.docRefSuppressed) {
		return 0
	}
	rawM := &c.Stats().RawByteMask
	rawEscaped := maskHas(rawM, '%') || maskHas(rawM, '\\') || maskHas(rawM, '&')
	peeledView := isBase64 || isJSONUnesc || (tr == ragel.TrackDecoded && rawEscaped)
	peeledPathView := isBase64 || (tr == ragel.TrackDecoded && maskHas(rawM, '%')) ||
		(isJSONUnesc && maskHas(rawM, '\\') && (structColdMaskLetter(rawM, 'x') || structColdMaskLetter(rawM, 'u')))
	shortNonB64 := isBase64 || len(b) <= 384

	baseFlags := int32(structFlagRequireScalarVec)
	proseFlags := int32(structFlagRequireScalarVec | structFlagRequireNoProse)
	if isBase64 {
		baseFlags = 0
		proseFlags = 0
	}

	if !peelDirectNeedDict(b, m, peeledView, peeledPathView, shortNonB64, !isBase64 && c.Flag(fl.closedSearch)) {
		// Section 6a backtick command does not depend on peelDictionary.
		if shortNonB64 && maskHas(m, '`') && matchBacktickCmdStream(b) {
			return scalarBehCommand | proseFlags
		}
		return 0
	}

	lo, hi := peelDictionary.MatchesMasked(b, m)
	has := func(bit int) bool {
		if bit < 64 {
			return lo&(1<<uint(bit)) != 0
		}
		return hi&(1<<uint(bit-64)) != 0
	}
	cues := peelCue(lo) & ((1 << cueBitCount) - 1)

	// 1. Struts2 / OGNL / SSTI / JNDI
	if peeledView && (has(peelBraces) || has(peelInterpolation)) {
		if idx := find2BytesStream(b, '{', '{'); idx >= 0 {
			if end := find2BytesStream(b[idx+2:], '}', '}'); end >= 3 && end <= 128 {
				expr := trimASCIISpaceBytes(b[idx+2 : idx+2+end])
				lo, _ := peelTemplateObjMask.MatchesMasked(expr, m)
				if templateProduct(expr, 2) || lo&1 != 0 {
					return scalarBehTemplateProbe | baseFlags
				}
			}
		}
		if idx := find2BytesStream(b, '#', '{'); idx >= 0 {
			if end := findByte(b[idx+2:], '}'); end >= 3 && end <= 128 {
				expr := trimASCIISpaceBytes(b[idx+2 : idx+2+end])
				lo, _ := peelTemplateObjMask.MatchesMasked(expr, m)
				if templateProduct(expr, 2) || lo&2 != 0 {
					return scalarBehTemplateProbe | baseFlags
				}
			}
		}
	}
	if (peeledView && cues&cueTag != 0 && has(peelAssign) && has(peelConstructor)) ||
		(cues&(cueVM|cueDirect) != 0 &&
			((has(peelExpression) && (has(peelContext) || has(peelOgnl) || has(peelJavaLang) ||
				has(peelProcessBuilder) || has(peelMemberAccess) || has(peelGetRuntime) || has(peelRuntimeObject))) ||
				has(peelJavaSystem) || has(peelJavaRuntime) || (peeledView && cues&cueVM != 0 && hasLookupTargetStream(b)))) {
		return scalarBehTemplateProbe | baseFlags
	}

	// 2. PHP CGI & VBScript Eval/Execute concat
	if cues&(cueVM|cueDirect) != 0 {
		if has(peelAllowInclude) && (has(peelFlagSpace) || has(peelFlagPlus)) {
			return scalarBehCommand | baseFlags
		}
		if (peeledView || (maskHas(m, '(') && (maskHas(m, '&') || maskHas(m, '.')))) &&
			(has(peelScriptTimeout) || ((has(peelSplitEval) || has(peelEval) || has(peelEvalSpace)) && has(peelConcat) && has(peelScriptTarget))) {
			return scalarBehCommand | baseFlags
		}
	}

	// 3. Tag directives (SSI exec/include, PHP webshell, XML external entity) — peeled views only
	if peeledView && cues&cueTag != 0 {
		switch {
		case has(peelExecDirective) && has(peelExecAttribute):
			return scalarBehCommand | baseFlags
		case has(peelIncludeDirective) && has(peelIncludeAttribute):
			return scalarBehSystemPath | structFlagNotPassiveKey | proseFlags
		case (isBase64 || isJSONUnesc) && hasPHPActionStream(b):
			return scalarBehServerScript | proseFlags
		case has(peelEntity) && (has(peelExternalSystem) || has(peelLocalFile)) && (isBase64 || !c.Flag(fl.w3cDTD)):
			return scalarBehExternalEntity | proseFlags
		}
	}

	// 4. Active markup pseudo-protocols & quoted event breakout — peeled views only
	if peeledView && ((cues&cueScript != 0 && cues&cueAction != 0 && (has(peelJsScheme) || has(peelVbScheme)) && scriptActionStream(b)) ||
		(cues&cueAction != 0 && len(b) > 1 && (b[0] == '"' || b[0] == '\'') && (has(peelQuotedEndDouble) || has(peelQuotedEndSingle)) && scriptActionStream(b[1:])) ||
		(cues&cueScript != 0 && (has(peelOnErrorDoubleStart) || has(peelOnErrorSingleStart)) && has(peelEventOperand))) {
		return scalarBehActiveMarkup | proseFlags
	}

	// 5. Path traversal & system path targets — peeled views only (matching v0.4.2 matchPeeledCore)
	if peeledPathView && shortNonB64 && cues&cuePath != 0 {
		tp := trimASCIISpaceBytes(b)
		if has(peelParents) || has(peelParentsWin) || ((has(peelParent) || has(peelParentWin)) && has(peelSystemPath)) ||
			eqFoldASCII(tp, "/etc/passwd") || eqFoldASCII(tp, "/etc/shadow") || has(peelTerminatedPath) || has(peelWebDescriptor) ||
			(peelEdgePlan.MatchPrefix(tp)&(1<<6) != 0 && has(peelShare) && has(peelWindowsPath)) {
			return scalarBehSystemPath | structFlagNotPassiveKey | proseFlags
		}
	}

	// 6. Shell / Command injection
	if shortNonB64 && maskHas(m, '`') && matchBacktickCmdStream(b) {
		return scalarBehCommand | proseFlags
	}
	if peeledView && shortNonB64 && has(peelSubstitute) && shellSubstitutionStream(b) {
		return scalarBehCommand | proseFlags
	}
	if shortNonB64 && cues&cueShell != 0 {
		hasSep := maskHas(m, '|') || maskHas(m, ';') ||
			(maskHas(m, '&') && (peeledView || maskHas(m, ' ') || maskHas(m, '$') || maskHas(m, '+') ||
				(structColdMaskLetter(m, 'w') && structColdMaskLetter(m, 'h') && structColdMaskLetter(m, 'i'))))
		if hasSep {
			if (has(peelWhoami) && separatedCommandStream(b, "whoami") && !has(peelEcho)) ||
				has(peelListAnd) || has(peelListSemi) || has(peelListPipe) ||
				((has(peelWgetSemi) || has(peelCurlSemi) || has(peelWgetPipe) || has(peelCurlPipe) || has(peelRemoveTemp)) &&
					(has(peelChmod) || has(peelHttp) || has(peelHttps))) ||
				(has(peelIfs) && has(peelIfsOperand)) ||
				has(peelLookupHosts) || (has(peelArithmetic) && maskHas(m, '*')) ||
				(has(peelCat) && (maskHas(m, '\'') || maskHas(m, '"')) && hasQuoteSplitCatEtcStream(b)) {
				return scalarBehCommand | proseFlags
			}
		}
		if peeledView && (hasSep || maskHas(m, '`') || maskHas(m, '$')) &&
			((has(peelWhoami) && separatedCommandStream(b, "whoami")) ||
				hasInterpreterInvocationStream(b) || has(peelShellOperand)) {
			return scalarBehCommand | proseFlags
		}
	}

	// 7. SQL injection (direct + peeled)
	if cues&(cueSQL|cueUnion|cueDirect) != 0 {
		if has(peelCommentBang) && has(peelUnion) && has(peelSelect) {
			return scalarBehSQL | baseFlags
		}
		if ((has(peelJsonExtract) || has(peelJsonDepth)) && has(peelLogical) && maskHas(m, '=')) ||
			(has(peelDeclare) && has(peelDeclarationSource)) {
			return scalarBehSQL | baseFlags
		}
		if maskHas(m, '\'') && has(peelPipes) && has(peelSubSelect) && (maskHas(m, '#') || has(peelDashes)) {
			return scalarBehSQL | baseFlags
		}
		if has(peelSelectFrom) && (peeledView || b[0] == ' ' || (b[0]|0x20) == 's') {
			start := trimASCIISpaceBytes(b)
			if hasPrefixFoldASCII(start, "select * from ") {
				tail := start[len("select * from "):]
				if hasPrefixFoldASCII(tail, "all_tables") || hasPrefixFoldASCII(tail, "dba_users") ||
					hasPrefixFoldASCII(tail, "v$version") || hasPrefixFoldASCII(tail, "information_schema.") ||
					hasPrefixFoldASCII(tail, "pg_catalog.") || hasPrefixFoldASCII(tail, "sqlite_master") {
					return scalarBehSQL | baseFlags
				}
			}
		}
	}
	if peeledView && ((has(peelUnion) && hasUnionProjectionStream(b) && ((maskHas(m, '\'') || maskHas(m, ',') || maskHas(m, '(') || maskHas(m, ')')) || has(peelUnionProjection)) && !nestedUnionProjectionStream(b)) ||
		(cues&cueSQL != 0 && has(peelSelectSleep)) ||
		(len(b) >= 8 && (jsonDigit(b[0]) || cues&cuePredicate != 0) && decodedNumericSQL(trimASCIISpaceBytes(b), true)) ||
		(cues&cuePredicate != 0 && (((maskHas(m, '\'') || maskHas(m, '"')) && (hasQuotedSQLComparisonStream(b) || has(peelPredicate))) || (has(peelCloseHash) && has(peelOr))))) {
		return scalarBehSQL | baseFlags
	}

	// 8. Database / NoSQL / LDAP syntax
	if isBase64 || !c.Flag(fl.closedSearch) {
		if cues&cueDatabase != 0 || peeledView {
			if maskHas(m, '$') && maskHas(m, ':') {
				if has(peelWhere) && hasWherePredicateStream(b) {
					return scalarBehQueryOperator | proseFlags
				}
				if (maskHas(m, '[') || maskHas(m, '{')) && (maskHas(m, '\'') || maskHas(m, ',') || maskHas(m, '"')) && hasObjectOperatorStream(b) {
					return scalarBehQueryOperator | proseFlags
				}
			}
			if has(peelDb) && maskHas(m, '(') && hasDatabaseCallStream(b) {
				return scalarBehQueryOperator | proseFlags
			}
			if (peeledView || maskHas(m, ';')) && has(peelDate) && has(peelWhile) && has(peelDateDelta) {
				return scalarBehSQL | proseFlags
			}
			if has(peelOid) && has(peelAssignment) {
				return scalarBehQueryOperator | proseFlags
			}
		}
		if has(peelFilter) && maskHas(m, '=') && maskHas(m, ')') && hasCompoundFilterStream(b) {
			return scalarBehQueryOperator | proseFlags
		}
	}

	// 9. Mail CRLF command injection — peeled views only
	if peeledView && cues&cueMail != 0 && maskHas(m, '\n') && hasMailCRLFCommandStream(b, m) {
		return scalarBehEmbeddedSmuggling | structFlagNotOpaqueBody | proseFlags
	}

	return 0
}

func hasLookupTargetStream(b []byte) bool {
	const prefix = "${jndi:"
	for len(b) > len(prefix) {
		i := fastSeekLowerNeedle(b, prefix)
		if i < 0 {
			return false
		}
		b = b[i+len(prefix):]
		if len(b) > 0 && b[0] > ' ' && b[0] != '}' && b[0] != '"' && b[0] != '\'' {
			return true
		}
	}
	return false
}

func isCleanShellSpanStream(b []byte, allowUTF8 bool) bool {
	for i := 0; i < len(b); i++ {
		c := b[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == ' ' || c == '.' || c == '-' || c == '_' || c == '/' || c == ':' {
			continue
		}
		if allowUTF8 && c >= 0x80 {
			continue
		}
		return false
	}
	return true
}

func shellCmdPosStream(prefix []byte) bool {
	prefix = trimASCIISpaceBytes(prefix)
	if peelEdgePlan.MatchSuffix(prefix)&1 != 0 {
		return true
	}
	if n := len(prefix); n > 0 {
		switch prefix[n-1] {
		case ';', '|', '&':
			return true
		}
	}
	return false
}

func matchBacktickCmdStream(b []byte) bool {
	bt1 := findByte(b, '`')
	if bt1 < 0 || bt1+3 >= len(b) {
		return false
	}
	bt2 := findByte(b[bt1+1:], '`')
	if bt2 < 2 || bt2 > 160 {
		return false
	}
	inner := trimASCIISpaceBytes(b[bt1+1 : bt1+1+bt2])
	isNetCmd := hasPrefixFoldASCII(inner, "curl ") || hasPrefixFoldASCII(inner, "wget ")
	return isCleanShellSpanStream(inner, isNetCmd) &&
		(hasPrefixFoldASCII(inner, "ping ") || isNetCmd ||
			hasPrefixFoldASCII(inner, "nslookup ") ||
			hasPrefixFoldASCII(inner, "cat /") || eqFoldASCII(inner, "whoami") ||
			(eqFoldASCII(inner, "id") && shellCmdPosStream(b[:bt1])))
}

func shellSubstitutionStream(b []byte) bool {
	for len(b) > 2 {
		i := find2BytesStream(b, '$', '(')
		if i < 0 {
			return false
		}
		b = b[i+2:]
		cl := findByte(b, ')')
		if cl < 0 {
			return false
		}
		p := trimASCIISpaceBytes(b[:cl])
		if len(p) <= 160 && (eqFoldASCII(p, "whoami") || hasPrefixFoldASCII(p, "uname ") ||
			hasPrefixFoldASCII(p, "curl ") || hasPrefixFoldASCII(p, "wget ") || hasPrefixFoldASCII(p, "nslookup ") ||
			hasPrefixFoldASCII(p, "ping -c ") || hasPrefixFoldASCII(p, "printf ")) {
			return true
		}
		b = b[cl+1:]
	}
	return false
}

func separatedCommandStream(b []byte, name string) bool {
	for len(b) > len(name) {
		i := -1
		for k := 0; k < len(b); k++ {
			if b[k] == ';' || b[k] == '|' || b[k] == '&' {
				i = k
				break
			}
		}
		if i < 0 {
			return false
		}
		c := b[i]
		b = b[i+1:]
		if c == '&' {
			if len(b) == 0 || b[0] != '&' {
				continue
			}
			b = b[1:]
		}
		for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
			b = b[1:]
		}
		if hasPrefixFoldASCII(b, name) && (len(b) == len(name) || (!isWordByte(b[len(name)]) && b[len(name)] != '-' && b[len(name)] != '.')) {
			return true
		}
	}
	return false
}

//go:noinline
func hasQuoteSplitCatEtcStream(b []byte) bool {
	var stripped [512]byte
	n := 0
	for i := 0; i < len(b) && n < len(stripped); i++ {
		c := b[i]
		if c == '\'' || c == '"' || c == '\\' {
			continue
		}
		stripped[n] = c
		n++
	}
	if n < 10 {
		return false
	}
	lo, _ := peelMiscTermMask.MatchesMasked(stripped[:n], nil)
	return lo&(1<<4) != 0
}

func hasInterpreterNameStream(b []byte, name string) bool {
	for off := 0; off < len(b); {
		i := fastSeekLowerNeedle(b[off:], name)
		if i < 0 {
			return false
		}
		i += off
		off = i + len(name)
		if off < len(b) && isWordByte(b[off]) {
			continue
		}
		left := trimASCIISpaceBytes(b[:i])
		n := len(left)
		if n == 0 || shellCmdPosStream(left) || left[n-1] == '`' || peelEdgePlan.MatchSuffix(left)&(1<<1) != 0 {
			return true
		}
		if n > 96 {
			left = left[n-96:]
		}
		if peelEdgePlan.MatchSuffix(left)&((1<<2)|(1<<3)) != 0 {
			return true
		}
		if lo, _ := peelMiscTermMask.MatchesMasked(left, nil); lo&1 != 0 {
			return true
		}
	}
	return false
}

func hasInterpreterInvocationStream(b []byte) bool {
	return hasInterpreterNameStream(b, "/bin/sh") ||
		hasInterpreterNameStream(b, "/bin/bash") ||
		hasInterpreterNameStream(b, "powershell")
}

func hasPHPActionStream(b []byte) bool {
	for len(b) > 5 {
		i := fastSeekLowerNeedle(b, "<?php")
		if i < 0 {
			return false
		}
		after := b[i+5:]
		end := find2BytesStream(after, '?', '>')
		var code []byte
		if end >= 0 {
			code = after[:end]
			b = after[end+2:]
		} else {
			code = after
			b = nil
		}
		lo, _ := peelPHPScriptMask.MatchesMasked(code, nil)
		if lo&1 != 0 || (lo&(1<<1) != 0 && lo&(1<<2) != 0) {
			return true
		}
	}
	return false
}

func hasUnionProjectionStream(b []byte) bool {
	t := trimASCIISpaceBytes(b)
	if len(t) < 7 {
		return false
	}
	rule := hasPrefixFoldASCII(t, "rule ") && t[len(t)-1] == '}' && containsMIMEFoldASCII(t, "strings:") && containsMIMEFoldASCII(t, "condition:")
	alert := hasPrefixFoldASCII(t, "alert ") && peelEdgePlan.MatchSuffix(t)&(1<<4) != 0 && containsMIMEFoldASCII(t, " -> ") && containsMIMEFoldASCII(t, "content:")
	for len(t) >= 7 {
		i := fastSeekLowerNeedle(t, "union")
		if i < 0 {
			return false
		}
		after := t[i+5:]
		if hasPrefixFoldASCII(after, " select ") || hasPrefixFoldASCII(after, " all select ") || peelEdgePlan.MatchPrefix(after)&(1<<5) != 0 {
			if !rule && !alert {
				return true
			}
			left := t[:i]
			quote, oddQuotes := -1, false
			for qi, c := range left {
				if c == '"' {
					quote, oddQuotes = qi, !oddQuotes
				}
			}
			end := findByte(after, '"')
			if quote < 1 || !oddQuotes || end < 0 {
				return true
			}
			start := trimASCIISpaceBytes(left[:quote])
			if len(start) == 0 || (start[len(start)-1] != '=' && start[len(start)-1] != ':') {
				return true
			}
			after = after[end+1:]
		}
		t = after
	}
	return false
}

func nestedUnionProjectionStream(b []byte) bool {
	b = trimASCIISpaceBytes(b)
	if !hasPrefixFoldASCII(b, "select ") || peelEdgePlan.Scan(b)&(1<<8) != 0 {
		return false
	}
	for _, c := range b {
		switch c {
		case ';', '\'', '"', '/', '\\', '#', '=', '<', '>', '!':
			return false
		}
	}
	i := fastSeekLowerNeedle(b, " from (select ")
	if i < 0 {
		return false
	}
	sub := b[i+7:]
	cl := findByte(sub, ')')
	if cl < 0 || findByte(b[:i+7], '(') != i+6 || containsMIMEFoldASCII(sub[cl+1:], "union") {
		return false
	}
	proj := sub[:cl]
	for _, c := range proj {
		if c == '(' || c == ')' {
			return false
		}
	}
	lo, _ := peelMiscTermMask.MatchesMasked(proj, nil)
	return lo&(1<<3) != 0
}

func hasExplanatoryParagraphStream(b []byte) bool {
	for len(b) > 0 {
		nl := findByte(b, '\n')
		if nl < 0 {
			return false
		}
		line := trimASCIISpaceBytes(b[:nl])
		b = b[nl+1:]
		if len(line) < 80 || line[len(line)-1] != '.' {
			continue
		}
		words := 0
		for i, c := range line {
			if isASCIIAlphaByte(c) && (i == 0 || line[i-1] == ' ') {
				words++
			}
		}
		if words >= 16 {
			return true
		}
	}
	return false
}

func hasQuotedSQLNeedleStream(b []byte, test string) bool {
	for off := 0; off < len(b); {
		i := fastSeekLowerNeedle(b[off:], test)
		if i < 0 {
			return false
		}
		i += off
		off = i + len(test)
		before := trimASCIISpaceBytes(b[:i])
		if n := len(before); n == 0 || (before[n-1] != '\'' && before[n-1] != '"' && before[n-1] != ')') {
			continue
		}
		if !hasExplanatoryParagraphStream(before) || !hasExplanatoryParagraphStream(b[off:]) {
			return true
		}
	}
	return false
}

func hasQuotedSQLComparisonStream(b []byte) bool {
	return hasQuotedSQLNeedleStream(b, " or 1=1") ||
		hasQuotedSQLNeedleStream(b, " and 1=2") ||
		hasQuotedSQLNeedleStream(b, " or '1'='1") ||
		hasQuotedSQLNeedleStream(b, " and '1'='2")
}

func hasObjectOperatorStream(b []byte) bool {
	for len(b) > 3 {
		i := findByte(b, '$')
		if i < 0 {
			return false
		}
		prefix := b[:i]
		b = b[i+1:]
		for len(prefix) > 0 && prefix[len(prefix)-1] <= ' ' {
			prefix = prefix[:len(prefix)-1]
		}
		if len(prefix) > 0 && prefix[len(prefix)-1] != '{' && prefix[len(prefix)-1] != ',' {
			continue
		}
		j := 0
		for j < len(b) && j < 6 && isASCIIAlphaByte(b[j]) {
			j++
		}
		if j < 2 || j+1 >= len(b) || b[j] != ':' {
			continue
		}
		op := b[:j]
		if eqFoldASCII(op, "or") || eqFoldASCII(op, "ne") || eqFoldASCII(op, "gt") ||
			eqFoldASCII(op, "gte") || eqFoldASCII(op, "lt") || eqFoldASCII(op, "lte") ||
			eqFoldASCII(op, "regex") {
			return true
		}
	}
	return false
}

func hasWherePredicateStream(b []byte) bool {
	for off := 0; off < len(b); {
		i := fastSeekLowerNeedle(b[off:], "$where")
		if i < 0 {
			return false
		}
		i += off
		off = i + len("$where")
		keyEnd := off
		if i > 0 && (b[i-1] == '"' || b[i-1] == '\'') {
			if keyEnd == len(b) || b[keyEnd] != b[i-1] {
				continue
			}
			i--
			keyEnd++
		}
		before, after := trimASCIISpaceBytes(b[:i]), trimASCIISpaceBytes(b[keyEnd:])
		if len(before) > 0 && before[len(before)-1] != '{' && before[len(before)-1] != ',' {
			continue
		}
		if len(after) < 2 || after[0] != ':' {
			continue
		}
		expr := trimASCIISpaceBytes(after[1:])
		if hasPrefixFoldASCII(expr, "function") {
			return true
		}
		if len(expr) < 2 || (expr[0] != '"' && expr[0] != '\'') {
			continue
		}
		if n := len(before); n > 0 && before[n-1] == '{' {
			left := trimASCIISpaceBytes(before[:n-1])
			if len(left) > 0 && left[len(left)-1] == '=' && (hasPrefixFoldASCII(left, "const ") || hasPrefixFoldASCII(left, "let ") || hasPrefixFoldASCII(left, "var ")) {
				if lo, _ := peelMiscTermMask.MatchesMasked(expr, nil); lo&(1<<1) == 0 {
					continue
				}
			}
		}
		return true
	}
	return false
}

func matchDBMethodCallStream(method []byte, op string, requireDollar bool) bool {
	if !hasPrefixFoldASCII(method, op) {
		return false
	}
	arg := trimASCIISpaceBytes(method[len(op):])
	return len(arg) > 0 && (arg[0] == '{' || arg[0] == '[' || arg[0] == ')') &&
		(!requireDollar || findByte(arg, '$') >= 0)
}

func hasDatabaseCallStream(b []byte) bool {
	for off := 0; off < len(b); {
		i := fastSeekLowerNeedle(b[off:], "db.")
		if i < 0 {
			return false
		}
		i += off
		off = i + 3
		if i > 0 && isWordByte(b[i-1]) {
			continue
		}
		method := b[off:]
		for j := 0; j < len(method); j++ {
			if method[j] == '.' && j > 0 {
				method = method[j+1:]
				break
			}
			if !isWordByte(method[j]) {
				break
			}
		}
		if hasPrefixFoldASCII(method, "drop(") ||
			matchDBMethodCallStream(method, "insert(", false) ||
			matchDBMethodCallStream(method, "update(", false) ||
			matchDBMethodCallStream(method, "remove(", false) ||
			matchDBMethodCallStream(method, "deleteone(", false) ||
			matchDBMethodCallStream(method, "deletemany(", false) ||
			matchDBMethodCallStream(method, "find(", true) {
			return true
		}
	}
	return false
}

func hasCompoundFilterStream(b []byte) bool {
	if len(b) < 8 || findByte(b, '=') < 0 || (findByte(b, '&') < 0 && findByte(b, '|') < 0) {
		return false
	}
	numericOnly := false
	for len(b) >= 8 {
		i := findByte(b, '(')
		if i < 0 {
			return false
		}
		b = b[i+1:]
		if len(b) < 7 || (b[0] != '&' && b[0] != '|') || b[1] != '(' {
			continue
		}
		start := b
		attr := b[2:]
		for len(attr) > 2 && (attr[0] == '&' || attr[0] == '|' || attr[0] == '!') && attr[1] == '(' {
			attr = attr[2:]
		}
		b = attr
		numeric := attr[0] >= '0' && attr[0] <= '9'
		if numericOnly && !numeric {
			continue
		}
		j := 0
		for j < len(attr) && j < 96 && (isWordByte(attr[j]) || attr[j] == '-' || attr[j] == '.') {
			j++
		}
		if j == 0 || j == len(attr) {
			continue
		}
		if attr[j] == '>' || attr[j] == '<' || attr[j] == '~' {
			j++
		}
		if j == len(attr) || attr[j] != '=' {
			continue
		}
		if peelEdgePlan.Scan(attr[j+1:])&(1<<7) == 0 {
			return false
		}
		if numeric {
			return true
		}
		for _, c := range start {
			if c == '|' || c == '!' || c == '*' {
				return true
			}
		}
		numericOnly = true
	}
	return false
}

func hasMailCRLFCommandStream(b []byte, m *[4]uint64) bool {
	if lo, _ := peelMiscTermMask.MatchesMasked(b, m); lo&(1<<2) != 0 {
		return true
	}
	if peelEdgePlan.Scan(b)&(1<<9) != 0 {
		return true
	}
	if m != nil {
		low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
		const capFetchLetters = (uint64(1) << ('c' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('p' - 64)) |
			(uint64(1) << ('b' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('l' - 64)) |
			(uint64(1) << ('t' - 64)) | (uint64(1) << ('y' - 64)) | (uint64(1) << ('f' - 64)) |
			(uint64(1) << ('e' - 64)) | (uint64(1) << ('h' - 64))
		if !maskHas(m, ' ') || low1&capFetchLetters != capFetchLetters {
			return false
		}
	}
	return containsMIMEFoldASCII(b, "capability") && containsMIMEFoldASCII(b, "fetch ")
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
